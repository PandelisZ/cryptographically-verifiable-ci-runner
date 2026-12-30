//! The metrics log (2.5.0): one JSON line per `vci` command, written when
//! it exits, and `vci metrics`, which summarizes them.
//!
//! Each line holds what the command measured about itself (every step vci
//! times, the lines `VCI_TIMING` prints: [`vci_core::metrics`]), how long it
//! took and how it ended, the attestation store's kind (`git-meta`,
//! `sqlite`, ...; never its location), and the machine (OS, architecture,
//! CPUs, whether it ran in CI). Flags are recorded by name only, never their
//! values (a key path), and no file name or test id is: a step's label can
//! name a count, a project or a git command. The log is the repository's
//! `<git common dir>/vci-metrics.jsonl`, or the file `VCI_METRICS` names;
//! `VCI_METRICS=0` writes nothing. It keeps about the last 4 MB.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::RwLock;

use anyhow::{Context, Result};
use camino::Utf8PathBuf;
use serde_json::{Value, json};

const MAX_BYTES: u64 = 4 << 20;
const MAX_GITFILE_BYTES: u64 = 1 << 20;
const MAX_COMMON_DIR_CACHE_ENTRIES: usize = 128;

/// Environment variables that affect Git repository discovery.
#[derive(Default, Debug)]
struct GitEnv {
    git_dir: Option<OsString>,
    git_common_dir: Option<OsString>,
    git_object_directory: Option<OsString>,
    git_ceiling_directories: Option<OsString>,
    discovery_across_filesystem: bool,
}

impl GitEnv {
    fn from_process() -> Self {
        Self {
            git_dir: std::env::var_os("GIT_DIR"),
            git_common_dir: std::env::var_os("GIT_COMMON_DIR"),
            git_object_directory: std::env::var_os("GIT_OBJECT_DIRECTORY"),
            git_ceiling_directories: std::env::var_os("GIT_CEILING_DIRECTORIES"),
            discovery_across_filesystem: std::env::var_os("GIT_DISCOVERY_ACROSS_FILESYSTEM")
                .is_some_and(|v| parse_git_bool(&v)),
        }
    }

    fn has_overrides(&self) -> bool {
        self.git_dir.is_some()
            || self.git_common_dir.is_some()
            || self.git_object_directory.is_some()
            || self.git_ceiling_directories.is_some()
    }
}

fn has_git_discovery_env() -> bool {
    std::env::var_os("GIT_DIR").is_some()
        || std::env::var_os("GIT_COMMON_DIR").is_some()
        || std::env::var_os("GIT_OBJECT_DIRECTORY").is_some()
        || std::env::var_os("GIT_CEILING_DIRECTORIES").is_some()
}

fn common_dir_cache() -> &'static RwLock<Vec<(PathBuf, Utf8PathBuf)>> {
    static CACHE: RwLock<Vec<(PathBuf, Utf8PathBuf)>> = RwLock::new(Vec::new());
    &CACHE
}

fn clean_utf8_path(path: &Path) -> Option<Utf8PathBuf> {
    #[cfg(windows)]
    if let Some(s) = path.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        return Some(Utf8PathBuf::from(s));
    }
    Utf8PathBuf::from_path_buf(path.to_path_buf()).ok()
}

/// Record the resolved `common_dir` for `repo_dir` (e.g. from
/// [`crate::store::open_context`]) so [`log_path`] can reuse it at command
/// exit without re-walking the filesystem. Skipped whenever Git discovery
/// override env vars are set in the process environment.
pub(crate) fn cache_git_common_dir(repo_dir: &Path, common_dir: &Path) {
    if has_git_discovery_env() {
        return;
    }
    let Some(common) = clean_utf8_path(common_dir) else {
        return;
    };
    if let Ok(mut g) = common_dir_cache().write() {
        if let Some((_, existing)) = g.iter_mut().find(|(k, _)| k.as_path() == repo_dir) {
            *existing = common;
            return;
        }
        if g.len() >= MAX_COMMON_DIR_CACHE_ENTRIES {
            g.clear();
        }
        g.push((repo_dir.to_path_buf(), common));
    }
}

fn parse_git_bool(raw: &OsStr) -> bool {
    let Some(s) = raw.to_str() else {
        return false;
    };
    let s = s.trim();
    if s.is_empty()
        || s.eq_ignore_ascii_case("false")
        || s.eq_ignore_ascii_case("no")
        || s.eq_ignore_ascii_case("off")
    {
        return false;
    }
    if s.eq_ignore_ascii_case("true")
        || s.eq_ignore_ascii_case("yes")
        || s.eq_ignore_ascii_case("on")
    {
        return true;
    }
    s.parse::<i64>().is_ok_and(|n| n != 0)
}

fn canonicalize_clean(path: &Path) -> std::io::Result<PathBuf> {
    let canon = std::fs::canonicalize(path)?;
    #[cfg(windows)]
    if let Some(s) = canon.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        return Ok(PathBuf::from(s));
    }
    Ok(canon)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn split_ceiling_entries(raw: &OsStr) -> Vec<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        raw.as_bytes()
            .split(|&b| b == b':')
            .map(|s| PathBuf::from(OsStr::from_bytes(s)))
            .collect()
    }
    #[cfg(not(unix))]
    {
        raw.to_string_lossy()
            .split(';')
            .map(PathBuf::from)
            .collect()
    }
}

/// Longest strict ancestor of canonical `cwd` named in `GIT_CEILING_DIRECTORIES`,
/// matching Git's `longest_ancestor_length` (including the empty-entry sentinel
/// that disables symlink resolution for subsequent entries).
fn longest_ceiling(cwd: &Path, raw: Option<&OsStr>) -> Option<PathBuf> {
    let raw = raw?;
    let mut resolve_symlinks = true;
    let mut best: Option<PathBuf> = None;
    for entry in split_ceiling_entries(raw) {
        if entry.as_os_str().is_empty() {
            resolve_symlinks = false;
            continue;
        }
        if !entry.is_absolute() {
            continue;
        }
        let cand = if resolve_symlinks {
            canonicalize_clean(&entry).unwrap_or_else(|_| normalize_lexical(&entry))
        } else {
            normalize_lexical(&entry)
        };
        if cwd.starts_with(&cand)
            && cwd != cand
            && best
                .as_ref()
                .is_none_or(|b| cand.as_os_str().len() > b.as_os_str().len())
        {
            best = Some(cand);
        }
    }
    best
}

fn validate_headref(path: &Path) -> bool {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
        && let Ok(target) = std::fs::read_link(path)
        && target.to_str().is_some_and(|s| s.starts_with("refs/"))
    {
        return true;
    }
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 256];
    let Ok(n) = file.read(&mut buf) else {
        return false;
    };
    let bytes = &buf[..n];
    if let Some(rest) = bytes.strip_prefix(b"ref:") {
        let line = rest
            .split(|&b| b == b'\n' || b == b'\r')
            .next()
            .unwrap_or(b"");
        return line.iter().any(|&b| b != b' ' && b != b'\t');
    }
    let hex_len = bytes.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    (hex_len == 40 || hex_len == 64)
        && bytes
            .get(hex_len)
            .is_none_or(|&b| matches!(b, b'\n' | b'\r' | b' ' | b'\t'))
}

fn read_gitfile(path: &Path, meta: &std::fs::Metadata) -> Option<PathBuf> {
    if meta.len() > MAX_GITFILE_BYTES {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let rest = text.strip_prefix("gitdir: ")?;
    let target = rest.trim_end_matches(['\r', '\n']);
    if target.is_empty() {
        return None;
    }
    let p = Path::new(target);
    Some(if p.is_absolute() {
        p.to_path_buf()
    } else {
        path.parent()?.join(p)
    })
}

fn read_commondir_file(git_dir: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(git_dir.join("commondir")).ok()?;
    let trimmed = text.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return None;
    }
    let p = Path::new(trimmed);
    Some(if p.is_absolute() {
        p.to_path_buf()
    } else {
        git_dir.join(p)
    })
}

fn resolve_common_dir(git_dir: &Path, env_common: Option<&Path>, env_base: &Path) -> PathBuf {
    if let Some(override_dir) = env_common {
        if override_dir.as_os_str().is_empty() {
            return PathBuf::new();
        }
        return if override_dir.is_absolute() {
            override_dir.to_path_buf()
        } else {
            env_base.join(override_dir)
        };
    }
    read_commondir_file(git_dir).unwrap_or_else(|| git_dir.to_path_buf())
}

fn is_git_directory(
    git_dir: &Path,
    common_dir: &Path,
    env_obj_dir: Option<&Path>,
    env_base: &Path,
) -> bool {
    if !git_dir.is_dir() || !validate_headref(&git_dir.join("HEAD")) {
        return false;
    }
    let has_objects = match env_obj_dir {
        Some(p) if !p.as_os_str().is_empty() => {
            if p.is_absolute() {
                p.is_dir()
            } else {
                env_base.join(p).is_dir()
            }
        }
        _ => common_dir.join("objects").is_dir(),
    };
    has_objects && common_dir.join("refs").is_dir()
}

fn finalize_common_dir(common_dir: &Path) -> Option<Utf8PathBuf> {
    let canon = canonicalize_clean(common_dir).ok()?;
    Utf8PathBuf::from_path_buf(canon).ok()
}

#[cfg(unix)]
fn device_id(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| m.dev())
}

#[cfg(not(unix))]
fn device_id(_path: &Path) -> Option<u64> {
    None
}

/// Pure-Rust equivalent of `git rev-parse --path-format=absolute --git-common-dir`,
/// avoiding a `git` subprocess spawn at the exit of every `vci` command.
fn find_git_common_dir(cwd: &Path, env: &GitEnv) -> Option<Utf8PathBuf> {
    let cwd = canonicalize_clean(cwd).ok()?;
    let env_common = env.git_common_dir.as_deref().map(Path::new);
    let env_obj = env.git_object_directory.as_deref().map(Path::new);

    if let Some(raw_git_dir) = env.git_dir.as_deref() {
        if raw_git_dir.is_empty() {
            return None;
        }
        let raw_path = Path::new(raw_git_dir);
        let candidate = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            cwd.join(raw_path)
        };
        let meta = std::fs::metadata(&candidate).ok()?;
        let git_dir = if meta.is_file() {
            read_gitfile(&candidate, &meta)?
        } else if meta.is_dir() {
            candidate
        } else {
            return None;
        };
        let common_dir = resolve_common_dir(&git_dir, env_common, &cwd);
        if is_git_directory(&git_dir, &common_dir, env_obj, &cwd) {
            return finalize_common_dir(&common_dir);
        }
        return None;
    }

    let ceiling = longest_ceiling(&cwd, env.git_ceiling_directories.as_deref());
    let start_dev = (!env.discovery_across_filesystem)
        .then(|| device_id(&cwd))
        .flatten();

    let mut cur = cwd.as_path();
    loop {
        let dot_git = cur.join(".git");
        if let Ok(meta) = std::fs::metadata(&dot_git) {
            if meta.is_file() {
                // Corrupt or broken `.git` file is fatal (do not walk to parent).
                let git_dir = read_gitfile(&dot_git, &meta)?;
                let common_dir = resolve_common_dir(&git_dir, env_common, cur);
                return is_git_directory(&git_dir, &common_dir, env_obj, cur)
                    .then(|| finalize_common_dir(&common_dir))
                    .flatten();
            }
            if meta.is_dir() {
                let common_dir = resolve_common_dir(&dot_git, env_common, cur);
                if is_git_directory(&dot_git, &common_dir, env_obj, cur) {
                    return finalize_common_dir(&common_dir);
                }
            }
        }

        let common_dir = resolve_common_dir(cur, env_common, cur);
        if is_git_directory(cur, &common_dir, env_obj, cur) {
            return finalize_common_dir(&common_dir);
        }

        let parent = cur.parent()?;
        if ceiling.as_deref() == Some(parent) {
            return None;
        }
        if let Some(sd) = start_dev
            && device_id(parent).is_some_and(|d| d != sd)
        {
            return None;
        }
        cur = parent;
    }
}

fn lookup_cached_git_common_dir(cwd: &Path, env: &GitEnv) -> Option<Utf8PathBuf> {
    if env.has_overrides() {
        return None;
    }
    let ancestor_hit = {
        let g = common_dir_cache().read().ok()?;
        if let Some((_, hit)) = g.iter().find(|(k, _)| k.as_path() == cwd) {
            return Some(hit.clone());
        }
        cwd.ancestors().skip(1).find_map(|anc| {
            g.iter()
                .find(|(k, _)| k.as_path() == anc)
                .map(|(_, hit)| (anc.to_path_buf(), hit.clone()))
        })
    };
    let (anc, common) = ancestor_hit?;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        let expected_dev = if !env.discovery_across_filesystem {
            let st = crate::externals::file_cache::stat_follow_path(&anc).ok()?;
            Some(st.dir_fp?.dev)
        } else {
            None
        };
        let mut cur = cwd;
        while cur != anc {
            let st = crate::externals::file_cache::lstat_nofollow_path(cur).ok()?;
            if !st.is_dir || st.is_symlink {
                return None;
            }
            if let Some(ed) = expected_dev
                && st.dir_fp?.dev != ed
            {
                return None;
            }
            if !matches!(
                crate::externals::file_cache::lstat_nofollow_path(&cur.join(".git")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            ) {
                return None;
            }
            if !matches!(
                crate::externals::file_cache::lstat_nofollow_path(&cur.join("HEAD")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            ) {
                return None;
            }
            cur = cur.parent()?;
        }
        Some(common)
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        #[cfg(unix)]
        let expected_dev = if !env.discovery_across_filesystem {
            Some(device_id(&anc)?)
        } else {
            None
        };
        let mut cur = cwd;
        while cur != anc {
            let meta = std::fs::symlink_metadata(cur).ok()?;
            if !meta.file_type().is_dir() {
                return None;
            }
            #[cfg(unix)]
            if let Some(ed) = expected_dev {
                use std::os::unix::fs::MetadataExt as _;
                if meta.dev() != ed {
                    return None;
                }
            }
            if !matches!(
                std::fs::symlink_metadata(cur.join(".git")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            ) {
                return None;
            }
            if !matches!(
                std::fs::symlink_metadata(cur.join("HEAD")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            ) {
                return None;
            }
            cur = cur.parent()?;
        }
        Some(common)
    }
}

fn resolve_git_common_dir_cached(cwd: &Path, env: &GitEnv) -> Option<Utf8PathBuf> {
    lookup_cached_git_common_dir(cwd, env).or_else(|| find_git_common_dir(cwd, env))
}

#[cfg(test)]
pub(crate) fn lookup_cached_git_common_dir_for_test(cwd: &Path) -> Option<Utf8PathBuf> {
    lookup_cached_git_common_dir(cwd, &GitEnv::default())
}

fn log_path_from_env(
    vci_metrics: Option<&OsStr>,
    cwd: impl FnOnce() -> Option<PathBuf>,
    git_env: impl FnOnce() -> GitEnv,
) -> Option<Utf8PathBuf> {
    if let Some(raw) = vci_metrics
        && let Some(val) = raw.to_str()
    {
        match val {
            "0" | "off" | "false" => return None,
            p if !p.is_empty() && p != "1" && p != "on" => return Some(Utf8PathBuf::from(p)),
            _ => {}
        }
    }
    let cwd = cwd()?;
    let dir = resolve_git_common_dir_cached(&cwd, &git_env())?;
    Some(dir.join("vci-metrics.jsonl"))
}

/// Where the log is, or `None` when it is off or there is no repository.
pub fn log_path() -> Option<Utf8PathBuf> {
    let raw = std::env::var_os("VCI_METRICS");
    log_path_from_env(
        raw.as_deref(),
        || {
            crate::ctx::cwd()
                .map(Utf8PathBuf::into_std_path_buf)
                .or_else(|_| std::env::current_dir())
                .ok()
        },
        GitEnv::from_process,
    )
}

/// Append this command's line (best effort: the log never fails a command).
/// `store`: the kind of the attestation store it used, if it used one.
pub fn write(args: &[String], exit: i32, secs: f64, store: Option<&str>) {
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    if cmd == "metrics" {
        return;
    }
    let Some(path) = log_path() else { return };
    let lines = vci_core::metrics::take();
    let flags: Vec<&str> = args
        .iter()
        .skip(2)
        .filter(|a| a.starts_with("--"))
        .map(|a| a.split('=').next().unwrap_or(a))
        .collect();
    let mut steps = Vec::new();
    let mut notes = Vec::new();
    for l in &lines {
        match vci_core::metrics::split(l) {
            Some((step, s)) => steps.push(json!({"step": step, "secs": s})),
            None => notes.push(json!(l)),
        }
    }
    let ci = std::env::var_os("GITHUB_ACTIONS").is_some() || std::env::var_os("CI").is_some();
    let line = json!({
        "v": 1,
        "at": jiff::Timestamp::now().to_string(),
        "vci": env!("CARGO_PKG_VERSION"),
        "cmd": cmd,
        "flags": flags,
        "exit": exit,
        "secs": (secs * 1000.0).round() / 1000.0,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "cpus": crate::store::available_parallelism(),
        "ci": ci,
        "store": store,
        "steps": steps,
        "notes": notes,
    });
    let _ = append(&path, &line.to_string());
    if cmd == "ci" {
        step_summary(&lines, secs);
    }
}

/// In GitHub Actions (`GITHUB_STEP_SUMMARY`): `vci ci`'s slowest steps, so
/// every job's breakdown is on its summary page.
fn step_summary(lines: &[String], secs: f64) {
    let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") else {
        return;
    };
    let mut steps: Vec<(&str, f64)> = lines
        .iter()
        .filter_map(|l| vci_core::metrics::split(l))
        .collect();
    steps.sort_by(|a, b| b.1.total_cmp(&a.1));
    let mut md = format!(
        "\n<details><summary>vci ci: {secs:.1} s; its slowest steps</summary>\n\n| seconds | step |\n|---:|---|\n"
    );
    for (step, s) in steps.iter().take(15) {
        md.push_str(&format!("| {s:.2} | {} |\n", step.replace('|', "\\|")));
    }
    md.push_str("\n</details>\n");
    if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(path) {
        let _ = f.write_all(md.as_bytes());
    }
}

fn write_jsonl_line(f: &mut std::fs::File, line: &str) -> std::io::Result<()> {
    let bytes = line.as_bytes();
    const STACK_CAP: usize = 4096;
    if bytes.len() < STACK_CAP {
        let mut stack = std::mem::MaybeUninit::<[u8; STACK_CAP]>::uninit();
        let ptr = stack.as_mut_ptr().cast::<u8>();
        let total = bytes.len() + 1;
        // SAFETY: `bytes.len() < STACK_CAP`, so copying `bytes` and trailing `\n`
        // stays strictly inside `stack` and initializes `stack[..total]`.
        let slice = unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
            *ptr.add(bytes.len()) = b'\n';
            std::slice::from_raw_parts(ptr.cast_const(), total)
        };
        return f.write_all(slice);
    }
    let mut owned = Vec::with_capacity(bytes.len() + 1);
    owned.extend_from_slice(bytes);
    owned.push(b'\n');
    f.write_all(&owned)
}

fn read_all_no_statx(f: &mut std::fs::File, hint_len: u64) -> std::io::Result<Vec<u8>> {
    // Read with raw `Read::read` chunks directly into a pre-sized buffer so
    // Linux rotation never calls `File::read_to_end` / `buffer_capacity_required`
    // / `statx` and avoids an extra intermediate copy.
    const CHUNK_BYTES: usize = 256 * 1024;
    let initial_cap = usize::try_from(hint_len).unwrap_or(0).saturating_add(1);
    let mut buf = Vec::new();
    let _ = buf.try_reserve_exact(initial_cap);
    let mut filled = 0usize;
    loop {
        if buf.len() == filled {
            let next_len = filled.saturating_add(CHUNK_BYTES);
            buf.resize(next_len, 0);
        }
        match f.read(&mut buf[filled..]) {
            Ok(0) => {
                buf.truncate(filled);
                return Ok(buf);
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

#[cfg(any(unix, test))]
const FAST_EXIT_BLOCKING_ENVS: &[&str] = &[
    "LLVM_PROFILE_FILE",
    "CARGO_LLVM_COV",
    "ASAN_OPTIONS",
    "TSAN_OPTIONS",
    "MSAN_OPTIONS",
    "LSAN_OPTIONS",
    "UBSAN_OPTIONS",
];

#[cfg(any(unix, test))]
fn env_disables_fast_exit(val: &OsStr) -> bool {
    let Some(s) = val.to_str() else {
        return !val.is_empty();
    };
    let s = s.trim();
    !(s.is_empty()
        || s.eq_ignore_ascii_case("0")
        || s.eq_ignore_ascii_case("false")
        || s.eq_ignore_ascii_case("off")
        || s.eq_ignore_ascii_case("no"))
}

#[cfg(any(unix, test))]
fn should_leak_fd_for_fast_exit_with<F>(get_env: F) -> bool
where
    F: Fn(&str) -> Option<OsString>,
{
    if let Some(val) = get_env("VCI_DISABLE_FAST_EXIT")
        && env_disables_fast_exit(&val)
    {
        return false;
    }
    !FAST_EXIT_BLOCKING_ENVS
        .iter()
        .any(|name| get_env(name).is_some_and(|v| !v.is_empty()))
}

fn append_with_limit_opts(
    path: &Path,
    line: &str,
    max_bytes: u64,
    leak_fd_for_fast_exit: bool,
) -> std::io::Result<()> {
    let (mut f, can_read) = match std::fs::OpenOptions::new()
        .read(true)
        .create(true)
        .append(true)
        .open(path)
    {
        Ok(f) => (f, true),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => (
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)?,
            false,
        ),
        Err(e) => return Err(e),
    };
    let len = f.seek(SeekFrom::End(0)).unwrap_or(0);
    if len > max_bytes {
        // Keep the newer half. Reuse the already-opened read+append FD to read,
        // truncate, and rewrite in place (eliminating 2 extra openat/close pairs
        // while keeping `statx == 0`), validating UTF-8 before truncating.
        let buf = if can_read {
            f.seek(SeekFrom::Start(0))?;
            read_all_no_statx(&mut f, len)?
        } else {
            let mut rf = std::fs::File::open(path)?;
            read_all_no_statx(&mut rf, len)?
        };
        let text = String::from_utf8(buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let all: Vec<&str> = text.lines().collect();
        let keep = all[all.len() / 2..].join("\n");
        let rotated = format!("{keep}\n{line}\n");
        if can_read {
            f.set_len(0)?;
            f.write_all(rotated.as_bytes())?;
            if leak_fd_for_fast_exit {
                // `write_all` already committed all bytes to the kernel via
                // unbuffered `SYS_write`; `main::exit_process` immediately
                // calls `_exit`, which atomically closes all open FDs.
                std::mem::forget(f);
            }
            return Ok(());
        }
        drop(f);
        return std::fs::write(path, rotated);
    }
    write_jsonl_line(&mut f, line)?;
    if leak_fd_for_fast_exit {
        // `write_jsonl_line` already committed the full line to the kernel via
        // unbuffered `SYS_write`; skip the redundant `close(fd)` right before
        // `main::exit_process` invokes `_exit`.
        std::mem::forget(f);
    }
    Ok(())
}

#[cfg(test)]
fn append_with_limit(path: &Path, line: &str, max_bytes: u64) -> std::io::Result<()> {
    append_with_limit_opts(path, line, max_bytes, false)
}

fn append(path: &Utf8PathBuf, line: &str) -> std::io::Result<()> {
    #[cfg(all(unix, not(test)))]
    let leak_fd = should_leak_fd_for_fast_exit_with(|k| std::env::var_os(k));
    #[cfg(not(all(unix, not(test))))]
    let leak_fd = false;
    append_with_limit_opts(path.as_std_path(), line, MAX_BYTES, leak_fd)
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let i = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[i.min(sorted.len() - 1)]
}

/// `vci metrics`: the last `last` commands (of `command`, when given) and
/// their steps' usual times.
pub fn report(last: usize, command: Option<&str>, json_out: bool) -> Result<i32> {
    let path = log_path().context("no metrics log: not in a git repository, or VCI_METRICS=0")?;
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {path}")),
    };
    let mut runs: Vec<Value> = text
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["cmd"] != "metrics")
        .filter(|v| command.is_none_or(|c| v["cmd"] == c))
        .collect();
    let skip = runs.len().saturating_sub(last.max(1));
    runs.drain(..skip);
    // step -> (seconds in each run that had it, summed per run)
    let mut steps: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    for r in &runs {
        let mut per: BTreeMap<String, f64> = BTreeMap::new();
        for s in r["steps"].as_array().into_iter().flatten() {
            if let (Some(step), Some(secs)) = (s["step"].as_str(), s["secs"].as_f64()) {
                *per.entry(vci_core::metrics::step_key(step)).or_default() += secs;
            }
        }
        for (k, v) in per {
            steps.entry(k).or_default().push(v);
        }
    }
    let mut rows: Vec<(String, usize, f64, f64, f64)> = steps
        .into_iter()
        .map(|(k, mut v)| {
            v.sort_by(|a, b| a.total_cmp(b));
            let n = v.len();
            (k, n, percentile(&v, 0.5), percentile(&v, 0.95), v[n - 1])
        })
        .collect();
    rows.sort_by(|a, b| (b.2 * b.1 as f64).total_cmp(&(a.2 * a.1 as f64)));
    let mut totals: Vec<f64> = runs.iter().filter_map(|r| r["secs"].as_f64()).collect();
    totals.sort_by(|a, b| a.total_cmp(b));
    if json_out {
        let out = json!({
            "log": path.as_str(),
            "runs": runs.len(),
            "totalSecs": {"p50": percentile(&totals, 0.5), "p95": percentile(&totals, 0.95)},
            "steps": rows.iter().map(|(k, n, p50, p95, max)| json!({"step": k, "runs": n, "p50": p50, "p95": p95, "max": max})).collect::<Vec<_>>(),
            "last": runs.last(),
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(0);
    }
    println!("metrics log: {path}");
    if runs.is_empty() {
        println!(
            "no runs recorded yet{}",
            command
                .map(|c| format!(" of `vci {c}`"))
                .unwrap_or_default()
        );
        return Ok(0);
    }
    println!(
        "{} run(s){}: {:.1} s median, {:.1} s at the 95th percentile",
        runs.len(),
        command
            .map(|c| format!(" of `vci {c}`"))
            .unwrap_or_default(),
        percentile(&totals, 0.5),
        percentile(&totals, 0.95)
    );
    println!();
    println!(
        "{:>8} {:>8} {:>8} {:>5}  step",
        "p50 s", "p95 s", "max s", "runs"
    );
    for (k, n, p50, p95, max) in rows.iter().take(30) {
        println!("{p50:>8.2} {p95:>8.2} {max:>8.2} {n:>5}  {k}");
    }
    if rows.len() > 30 {
        println!(
            "... and {} more step(s) (--format json lists them all)",
            rows.len() - 30
        );
    }
    println!();
    println!("recent runs:");
    for r in runs.iter().rev().take(10) {
        println!(
            "  {}  vci {} {}  {:.1} s  exit {}",
            r["at"].as_str().unwrap_or("?"),
            r["cmd"].as_str().unwrap_or("?"),
            r["flags"]
                .as_array()
                .map(|f| f
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" "))
                .unwrap_or_default(),
            r["secs"].as_f64().unwrap_or(0.0),
            r["exit"]
        );
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn git_run(cwd: &Path, args: &[&str]) {
        let out = Command::new("git")
            .args(args)
            .current_dir(cwd)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_CEILING_DIRECTORIES")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed in {}: {}",
            cwd.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn real_git_common_dir(cwd: &Path, env: &GitEnv) -> Option<Utf8PathBuf> {
        let mut cmd = Command::new("git");
        cmd.args(["rev-parse", "--path-format=absolute", "--git-common-dir"])
            .current_dir(cwd)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_CEILING_DIRECTORIES")
            .env_remove("GIT_DISCOVERY_ACROSS_FILESYSTEM")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1");
        if let Some(v) = &env.git_dir {
            cmd.env("GIT_DIR", v);
        }
        if let Some(v) = &env.git_common_dir {
            cmd.env("GIT_COMMON_DIR", v);
        }
        if let Some(v) = &env.git_object_directory {
            cmd.env("GIT_OBJECT_DIRECTORY", v);
        }
        if let Some(v) = &env.git_ceiling_directories {
            cmd.env("GIT_CEILING_DIRECTORIES", v);
        }
        if env.discovery_across_filesystem {
            cmd.env("GIT_DISCOVERY_ACROSS_FILESYSTEM", "1");
        }
        let out = cmd.output().expect("spawn git rev-parse");
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8(out.stdout).expect("utf-8 git output");
        Some(Utf8PathBuf::from(s.trim()))
    }

    fn assert_matches_git(label: &str, cwd: &Path, env: &GitEnv) {
        let expected = real_git_common_dir(cwd, env);
        let actual = find_git_common_dir(cwd, env);
        assert_eq!(
            actual,
            expected,
            "mismatch for {label} (cwd={}, env={env:?})",
            cwd.display()
        );
    }

    fn init_commit_repo(dir: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        git_run(dir, &["init", "-q"]);
        git_run(dir, &["config", "user.email", "test@example.com"]);
        git_run(dir, &["config", "user.name", "Test"]);
        std::fs::write(dir.join("file.txt"), "hello\n").unwrap();
        git_run(dir, &["add", "file.txt"]);
        git_run(dir, &["commit", "-q", "-m", "init"]);
    }

    #[test]
    fn matches_git_across_repo_layouts_and_worktrees() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let env = GitEnv::default();

        // 1. Normal repo + nested subdir + inside .git
        let repo = root.join("repo");
        init_commit_repo(&repo);
        let sub = repo.join("a").join("b").join("c");
        std::fs::create_dir_all(&sub).unwrap();
        let expected_common =
            Utf8PathBuf::from_path_buf(canonicalize_clean(&repo.join(".git")).unwrap()).unwrap();

        assert_matches_git("normal root", &repo, &env);
        assert_eq!(
            find_git_common_dir(&repo, &env),
            Some(expected_common.clone())
        );
        assert_matches_git("normal subdir", &sub, &env);
        assert_matches_git("inside .git", &repo.join(".git"), &env);
        assert_matches_git(
            "inside .git/objects",
            &repo.join(".git").join("objects"),
            &env,
        );

        // 2. Linked worktree + nested subdir + inside worktree gitdir
        let wt = root.join("worktree");
        git_run(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "wt-branch",
                wt.to_str().unwrap(),
            ],
        );
        let wt_sub = wt.join("nested").join("dir");
        std::fs::create_dir_all(&wt_sub).unwrap();
        let wt_gitdir_line = std::fs::read_to_string(wt.join(".git")).unwrap();
        let wt_gitdir = PathBuf::from(wt_gitdir_line.trim().strip_prefix("gitdir: ").unwrap());

        assert_matches_git("worktree root", &wt, &env);
        assert_eq!(
            find_git_common_dir(&wt, &env),
            Some(expected_common.clone())
        );
        assert_matches_git("worktree subdir", &wt_sub, &env);
        assert_matches_git("inside worktree gitdir", &wt_gitdir, &env);

        // 3. Submodule-style .git file (relative and absolute gitdir:, no commondir)
        let submod_git = root.join("modules").join("submod");
        std::fs::create_dir_all(&submod_git).unwrap();
        git_run(&submod_git, &["init", "-q", "--bare"]);

        let submod_rel = root.join("submod-rel");
        let submod_rel_sub = submod_rel.join("src");
        std::fs::create_dir_all(&submod_rel_sub).unwrap();
        std::fs::write(submod_rel.join(".git"), "gitdir: ../modules/submod\n").unwrap();
        assert_matches_git("submodule relative gitdir", &submod_rel, &env);
        assert_matches_git("submodule relative gitdir subdir", &submod_rel_sub, &env);

        let submod_abs = root.join("submod-abs");
        std::fs::create_dir_all(&submod_abs).unwrap();
        std::fs::write(
            submod_abs.join(".git"),
            format!("gitdir: {}\n", submod_git.display()),
        )
        .unwrap();
        assert_matches_git("submodule absolute gitdir", &submod_abs, &env);

        // 4. Relative gitdir + CRLF commondir file
        let custom_wt_git = root.join("custom-wt-git");
        std::fs::create_dir_all(&custom_wt_git).unwrap();
        std::fs::write(custom_wt_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(custom_wt_git.join("commondir"), "../repo/.git\r\n").unwrap();
        let custom_wt = root.join("custom-wt");
        std::fs::create_dir_all(&custom_wt).unwrap();
        std::fs::write(custom_wt.join(".git"), "gitdir: ../custom-wt-git\r\n").unwrap();
        assert_matches_git("custom rel gitdir + CRLF commondir", &custom_wt, &env);

        // 5. Bare repo + subdirs + detached HEAD + invalid HEAD
        let bare = root.join("bare.git");
        std::fs::create_dir_all(&bare).unwrap();
        git_run(&bare, &["init", "-q", "--bare"]);
        assert_matches_git("bare root", &bare, &env);
        assert_matches_git("bare refs subdir", &bare.join("refs"), &env);

        let detached = root.join("detached.git");
        std::fs::create_dir_all(detached.join("objects")).unwrap();
        std::fs::create_dir_all(detached.join("refs")).unwrap();
        std::fs::write(
            detached.join("HEAD"),
            "0123456789abcdef0123456789abcdef01234567\n",
        )
        .unwrap();
        assert_matches_git("bare detached HEAD", &detached, &env);

        let bad_head = root.join("bad-head.git");
        std::fs::create_dir_all(bad_head.join("objects")).unwrap();
        std::fs::create_dir_all(bad_head.join("refs")).unwrap();
        std::fs::write(bad_head.join("HEAD"), "not-a-valid-head\n").unwrap();
        assert_matches_git("bare invalid HEAD", &bad_head, &env);

        // 6. Empty .git dir inside valid repo walks up; corrupt/broken .git file stops
        let empty_dotgit_sub = repo.join("empty-dotgit");
        std::fs::create_dir_all(empty_dotgit_sub.join(".git")).unwrap();
        assert_matches_git("empty .git dir inside repo", &empty_dotgit_sub, &env);

        let corrupt_gitfile_sub = repo.join("corrupt-gitfile");
        std::fs::create_dir_all(&corrupt_gitfile_sub).unwrap();
        std::fs::write(corrupt_gitfile_sub.join(".git"), "not a gitfile\n").unwrap();
        assert_matches_git("corrupt .git file inside repo", &corrupt_gitfile_sub, &env);

        let broken_gitfile_sub = repo.join("broken-gitfile");
        std::fs::create_dir_all(&broken_gitfile_sub).unwrap();
        std::fs::write(
            broken_gitfile_sub.join(".git"),
            "gitdir: ./does-not-exist\n",
        )
        .unwrap();
        assert_matches_git("broken .git file inside repo", &broken_gitfile_sub, &env);

        // 7. Non-git directory
        let non_git = root.join("not-a-repo");
        std::fs::create_dir_all(&non_git).unwrap();
        assert_matches_git("non-git temp dir", &non_git, &env);
        assert_eq!(find_git_common_dir(&non_git, &env), None);
    }

    #[test]
    fn matches_git_with_env_overrides_and_ceilings() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        let repo = root.join("repo");
        init_commit_repo(&repo);
        let sub = repo.join("a").join("b");
        std::fs::create_dir_all(&sub).unwrap();

        let wt = root.join("wt");
        git_run(
            &repo,
            &["worktree", "add", "-q", "-b", "wt", wt.to_str().unwrap()],
        );
        let wt_gitdir_line = std::fs::read_to_string(wt.join(".git")).unwrap();
        let wt_gitdir = PathBuf::from(wt_gitdir_line.trim().strip_prefix("gitdir: ").unwrap());

        let bare = root.join("bare.git");
        std::fs::create_dir_all(&bare).unwrap();
        git_run(&bare, &["init", "-q", "--bare"]);

        // GIT_DIR relative, absolute, empty, invalid, and pointing to a .git file
        assert_matches_git(
            "GIT_DIR relative",
            root,
            &GitEnv {
                git_dir: Some(OsString::from("repo/.git")),
                ..Default::default()
            },
        );
        assert_matches_git(
            "GIT_DIR absolute",
            root,
            &GitEnv {
                git_dir: Some(repo.join(".git").into_os_string()),
                ..Default::default()
            },
        );
        assert_matches_git(
            "GIT_DIR empty",
            &repo,
            &GitEnv {
                git_dir: Some(OsString::new()),
                ..Default::default()
            },
        );
        assert_matches_git(
            "GIT_DIR nonexistent",
            &repo,
            &GitEnv {
                git_dir: Some(root.join("missing").into_os_string()),
                ..Default::default()
            },
        );
        assert_matches_git(
            "GIT_DIR pointing to .git file",
            root,
            &GitEnv {
                git_dir: Some(wt.join(".git").into_os_string()),
                ..Default::default()
            },
        );

        // GIT_DIR + GIT_COMMON_DIR (relative override, thin GIT_DIR, missing common dir)
        assert_matches_git(
            "GIT_DIR + GIT_COMMON_DIR relative",
            root,
            &GitEnv {
                git_dir: Some(wt_gitdir.clone().into_os_string()),
                git_common_dir: Some(OsString::from("bare.git")),
                ..Default::default()
            },
        );
        let thin = root.join("thin");
        std::fs::create_dir_all(&thin).unwrap();
        std::fs::write(thin.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        assert_matches_git(
            "thin GIT_DIR + GIT_COMMON_DIR",
            root,
            &GitEnv {
                git_dir: Some(thin.clone().into_os_string()),
                git_common_dir: Some(bare.clone().into_os_string()),
                ..Default::default()
            },
        );
        assert_matches_git(
            "thin GIT_DIR alone",
            root,
            &GitEnv {
                git_dir: Some(thin.into_os_string()),
                ..Default::default()
            },
        );
        assert_matches_git(
            "valid GIT_DIR + missing GIT_COMMON_DIR",
            root,
            &GitEnv {
                git_dir: Some(repo.join(".git").into_os_string()),
                git_common_dir: Some(root.join("missing").into_os_string()),
                ..Default::default()
            },
        );
        assert_matches_git(
            "GIT_COMMON_DIR alone in repo",
            &repo,
            &GitEnv {
                git_common_dir: Some(bare.clone().into_os_string()),
                ..Default::default()
            },
        );
        assert_matches_git(
            "GIT_COMMON_DIR empty in repo",
            &repo,
            &GitEnv {
                git_common_dir: Some(OsString::new()),
                ..Default::default()
            },
        );

        // GIT_CEILING_DIRECTORIES
        assert_matches_git(
            "ceiling == repo from subdir",
            &sub,
            &GitEnv {
                git_ceiling_directories: Some(repo.clone().into_os_string()),
                ..Default::default()
            },
        );
        assert_matches_git(
            "ceiling == repo/ (trailing slash) from subdir",
            &sub,
            &GitEnv {
                git_ceiling_directories: Some(OsString::from(format!("{}/", repo.display()))),
                ..Default::default()
            },
        );
        assert_matches_git(
            "ceiling == cwd (not strict ancestor)",
            &sub,
            &GitEnv {
                git_ceiling_directories: Some(sub.clone().into_os_string()),
                ..Default::default()
            },
        );
        assert_matches_git(
            "ceiling == parent of repo from repo root",
            &repo,
            &GitEnv {
                git_ceiling_directories: Some(root.as_os_str().to_os_string()),
                ..Default::default()
            },
        );
        assert_matches_git(
            "ceiling == intermediate dir from subdir",
            &sub,
            &GitEnv {
                git_ceiling_directories: Some(repo.join("a").into_os_string()),
                ..Default::default()
            },
        );
    }

    #[cfg(unix)]
    #[test]
    fn matches_git_with_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let env = GitEnv::default();

        let repo = root.join("repo");
        init_commit_repo(&repo);
        let sub = repo.join("a").join("b");
        std::fs::create_dir_all(&sub).unwrap();

        let wt = root.join("wt");
        git_run(
            &repo,
            &["worktree", "add", "-q", "-b", "wt", wt.to_str().unwrap()],
        );
        let wt_gitdir_line = std::fs::read_to_string(wt.join(".git")).unwrap();
        let wt_gitdir = PathBuf::from(wt_gitdir_line.trim().strip_prefix("gitdir: ").unwrap());

        // Symlinked repo cwd
        let sym_repo = root.join("sym-repo");
        symlink(&repo, &sym_repo).unwrap();
        assert_matches_git("symlinked repo cwd", &sym_repo, &env);

        // Symlinked .git dir
        let sym_dotgit_parent = root.join("sym-dotgit-parent");
        std::fs::create_dir_all(&sym_dotgit_parent).unwrap();
        symlink(repo.join(".git"), sym_dotgit_parent.join(".git")).unwrap();
        assert_matches_git("symlinked .git dir", &sym_dotgit_parent, &env);

        // Worktree .git file pointing through a symlinked gitdir
        let sym_wt_git = root.join("sym-wt-git");
        symlink(&wt_gitdir, &sym_wt_git).unwrap();
        let wt_via_sym = root.join("wt-via-sym");
        std::fs::create_dir_all(&wt_via_sym).unwrap();
        std::fs::write(
            wt_via_sym.join(".git"),
            format!("gitdir: {}\n", sym_wt_git.display()),
        )
        .unwrap();
        assert_matches_git("worktree via symlinked gitdir", &wt_via_sym, &env);

        // Symlinked GIT_DIR
        let sym_git = root.join("sym-git");
        symlink(repo.join(".git"), &sym_git).unwrap();
        assert_matches_git(
            "symlinked GIT_DIR",
            root,
            &GitEnv {
                git_dir: Some(sym_git.into_os_string()),
                ..Default::default()
            },
        );

        // Symlinked ceiling resolved before empty entry, not resolved after empty entry
        assert_matches_git(
            "symlinked ceiling resolved",
            &sub,
            &GitEnv {
                git_ceiling_directories: Some(sym_repo.clone().into_os_string()),
                ..Default::default()
            },
        );
        assert_matches_git(
            "symlinked ceiling after empty sentinel not resolved",
            &sub,
            &GitEnv {
                git_ceiling_directories: Some(OsString::from(format!(":{}", sym_repo.display()))),
                ..Default::default()
            },
        );
    }

    #[test]
    fn common_dir_cache_isolates_multiple_repos_subdirs_and_env_overrides() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let env = GitEnv::default();

        let repo_a = root.join("repo-a");
        let repo_b = root.join("repo-b");
        init_commit_repo(&repo_a);
        init_commit_repo(&repo_b);
        let canon_a = canonicalize_clean(&repo_a).unwrap();
        let canon_b = canonicalize_clean(&repo_b).unwrap();
        let common_a = canonicalize_clean(&repo_a.join(".git")).unwrap();
        let common_b = canonicalize_clean(&repo_b.join(".git")).unwrap();

        let wt_a = root.join("wt-a");
        git_run(
            &repo_a,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "wt-a",
                wt_a.to_str().unwrap(),
            ],
        );
        let canon_wt_a = canonicalize_clean(&wt_a).unwrap();

        cache_git_common_dir(&canon_a, &common_a);
        cache_git_common_dir(&canon_b, &common_b);
        cache_git_common_dir(&canon_wt_a, &common_a);

        // Exact hits stay strictly isolated across repos and worktrees.
        assert_eq!(
            lookup_cached_git_common_dir(&canon_a, &env).as_deref(),
            Some(
                Utf8PathBuf::from_path_buf(common_a.clone())
                    .unwrap()
                    .as_path()
            )
        );
        assert_eq!(
            lookup_cached_git_common_dir(&canon_b, &env).as_deref(),
            Some(
                Utf8PathBuf::from_path_buf(common_b.clone())
                    .unwrap()
                    .as_path()
            )
        );
        assert_eq!(
            lookup_cached_git_common_dir(&canon_wt_a, &env).as_deref(),
            Some(
                Utf8PathBuf::from_path_buf(common_a.clone())
                    .unwrap()
                    .as_path()
            )
        );

        // Clean subdirectory under repo_a resolves to repo_a's common dir.
        let sub_a = canon_a.join("pkg").join("src");
        std::fs::create_dir_all(&sub_a).unwrap();
        assert_eq!(
            lookup_cached_git_common_dir(&sub_a, &env),
            find_git_common_dir(&sub_a, &env)
        );

        // Inside `.git` (`HEAD` present) and corrupt `.git` file inside repo_a
        // MUST fail closed in the cache lookup and match `git rev-parse`.
        assert_eq!(lookup_cached_git_common_dir(&common_a, &env), None);
        assert_eq!(
            resolve_git_common_dir_cached(&common_a, &env),
            real_git_common_dir(&common_a, &env)
        );

        let corrupt = canon_a.join("corrupt-sub");
        std::fs::create_dir_all(&corrupt).unwrap();
        std::fs::write(corrupt.join(".git"), "not a gitfile\n").unwrap();
        assert_eq!(lookup_cached_git_common_dir(&corrupt, &env), None);
        assert_eq!(resolve_git_common_dir_cached(&corrupt, &env), None);

        // Nested repo inside repo_a MUST NOT bleed repo_a's cached common_dir.
        let nested = canon_a.join("nested-repo");
        init_commit_repo(&nested);
        let nested_sub = nested.join("inner");
        std::fs::create_dir_all(&nested_sub).unwrap();
        assert_eq!(lookup_cached_git_common_dir(&nested_sub, &env), None);
        assert_eq!(
            resolve_git_common_dir_cached(&nested_sub, &env),
            real_git_common_dir(&nested_sub, &env)
        );

        // Any Git discovery env override bypasses the cache completely.
        let env_git_dir = GitEnv {
            git_dir: Some(common_b.clone().into_os_string()),
            ..Default::default()
        };
        assert_eq!(lookup_cached_git_common_dir(&canon_a, &env_git_dir), None);
        assert_eq!(
            resolve_git_common_dir_cached(&canon_a, &env_git_dir),
            real_git_common_dir(&canon_a, &env_git_dir)
        );

        let env_ceiling = GitEnv {
            git_ceiling_directories: Some(canon_a.clone().into_os_string()),
            ..Default::default()
        };
        assert_eq!(lookup_cached_git_common_dir(&sub_a, &env_ceiling), None);
        assert_eq!(resolve_git_common_dir_cached(&sub_a, &env_ceiling), None);

        // Symlinked subdir inside repo_a pointing outside MUST NOT hit repo_a's cache.
        #[cfg(unix)]
        {
            let outside = root.join("outside-dir");
            std::fs::create_dir_all(&outside).unwrap();
            let sym_out = canon_a.join("sym-outside");
            std::os::unix::fs::symlink(&outside, &sym_out).unwrap();
            assert_eq!(lookup_cached_git_common_dir(&sym_out, &env), None);
            assert_eq!(resolve_git_common_dir_cached(&sym_out, &env), None);
        }

        // Concurrent readers across distinct repos never cross-contaminate.
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for i in 0..16 {
                let (dir, expected) = if i % 2 == 0 {
                    (&canon_a, &common_a)
                } else {
                    (&canon_b, &common_b)
                };
                handles.push(s.spawn(move || {
                    for _ in 0..20 {
                        let got = resolve_git_common_dir_cached(dir, &GitEnv::default())
                            .expect("resolved");
                        assert_eq!(got.as_std_path(), expected.as_path());
                    }
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
        });
    }

    #[test]
    fn append_with_limit_preserves_exact_rotation_and_jsonl_parity() {
        fn append_reference(path: &Path, line: &str, max_bytes: u64) -> std::io::Result<()> {
            if std::fs::metadata(path).is_ok_and(|m| m.len() > max_bytes) {
                let text = std::fs::read_to_string(path)?;
                let all: Vec<&str> = text.lines().collect();
                let keep = all[all.len() / 2..].join("\n");
                std::fs::write(path, format!("{keep}\n"))?;
            }
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)?;
            f.write_all(format!("{line}\n").as_bytes())
        }

        let t = tempfile::tempdir().unwrap();
        let actual = t.path().join("actual.jsonl");
        let expected = t.path().join("expected.jsonl");

        // Exercise creation, below-limit appends, exact boundary (`len == limit`),
        // `len == limit + 1` rotation, and repeated post-rotation appends.
        let lines: Vec<String> = (0..12)
            .map(|i| format!(r#"{{"v":1,"cmd":"plan","seq":{i}}}"#))
            .collect();
        let boundary = (lines[0].len() + 1 + lines[1].len() + 1) as u64;

        for (i, line) in lines.iter().enumerate() {
            append_with_limit(&actual, line, boundary).unwrap();
            append_reference(&expected, line, boundary).unwrap();
            assert_eq!(
                std::fs::read(&actual).unwrap(),
                std::fs::read(&expected).unwrap(),
                "byte mismatch at step {i}"
            );
        }

        // Verify valid JSONL on every surviving line.
        let final_text = std::fs::read_to_string(&actual).unwrap();
        assert!(!final_text.is_empty());
        for line in final_text.lines() {
            let v: Value = serde_json::from_str(line).unwrap();
            assert_eq!(v["v"], 1);
            assert_eq!(v["cmd"], "plan");
        }

        // Exercise heap-fallback path for lines >= 4096 bytes.
        let long_path = t.path().join("long.jsonl");
        let long_line = format!(r#"{{"pad":"{}"}}"#, "x".repeat(5000));
        append_with_limit(&long_path, &long_line, MAX_BYTES).unwrap();
        assert_eq!(
            std::fs::read_to_string(&long_path).unwrap(),
            format!("{long_line}\n")
        );
    }

    #[test]
    fn append_with_limit_single_fd_rotation_preserves_exact_tail_and_invalid_utf8_fails_closed() {
        let t = tempfile::tempdir().unwrap();

        // Multi-chunk rotation (> 256 KiB read chunk size) matches reference
        // retained-tail byte-for-byte.
        let p = t.path().join("rotate-multi-chunk.jsonl");
        let mut initial = String::new();
        for i in 0..4000usize {
            initial.push_str(&format!(
                r#"{{"v":1,"idx":{i},"pad":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}"#
            ));
            initial.push('\n');
        }
        assert!(initial.len() > 300 * 1024);
        std::fs::write(&p, &initial).unwrap();
        let all_before: Vec<&str> = initial.lines().collect();
        let new_line = r#"{"v":1,"idx":4000,"cmd":"plan"}"#;
        let expected = format!(
            "{}\n{new_line}\n",
            all_before[all_before.len() / 2..].join("\n")
        );

        append_with_limit(&p, new_line, 200 * 1024).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), expected);

        // Invalid UTF-8 file must fail closed BEFORE truncating, leaving original
        // bytes intact on disk.
        let bad = t.path().join("invalid-utf8.jsonl");
        let raw_bad: Vec<u8> = [0xffu8, 0xfeu8, b'\n'].repeat(100);
        std::fs::write(&bad, &raw_bad).unwrap();
        let err = append_with_limit(&bad, new_line, 10).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(std::fs::read(&bad).unwrap(), raw_bad);
    }

    #[test]
    fn log_path_respects_vci_metrics_disabled_custom_and_enabled_modes() {
        let t = tempfile::tempdir().unwrap();
        let repo = t.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let status = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .unwrap();
        assert!(status.success());
        let canon = repo.canonicalize().unwrap();
        let expected = Utf8PathBuf::from_path_buf(canon.join(".git/vci-metrics.jsonl")).unwrap();

        for off in ["0", "off", "false"] {
            let mut cwd_called = false;
            let got = log_path_from_env(
                Some(OsStr::new(off)),
                || {
                    cwd_called = true;
                    Some(canon.clone())
                },
                GitEnv::default,
            );
            assert_eq!(got, None, "VCI_METRICS={off} must disable logging");
            assert!(!cwd_called, "VCI_METRICS={off} must not resolve cwd");
        }

        let custom = t.path().join("custom-metrics.jsonl");
        let mut cwd_called = false;
        let got_custom = log_path_from_env(
            Some(custom.as_os_str()),
            || {
                cwd_called = true;
                Some(canon.clone())
            },
            GitEnv::default,
        );
        assert_eq!(
            got_custom,
            Some(Utf8PathBuf::from_path_buf(custom).unwrap())
        );
        assert!(!cwd_called, "custom VCI_METRICS must not resolve cwd");

        for enabled in [
            None,
            Some(OsStr::new("")),
            Some(OsStr::new("1")),
            Some(OsStr::new("on")),
        ] {
            let got = log_path_from_env(enabled, || Some(canon.clone()), GitEnv::default);
            assert_eq!(got, Some(expected.clone()), "VCI_METRICS={enabled:?}");
        }
    }

    #[test]
    fn fast_exit_fd_policy_matches_main_and_subdir_cache_fails_closed() {
        assert!(should_leak_fd_for_fast_exit_with(|_| None));
        for disable in ["1", "true", "yes", "on"] {
            assert!(
                !should_leak_fd_for_fast_exit_with(|k| {
                    (k == "VCI_DISABLE_FAST_EXIT").then(|| OsString::from(disable))
                }),
                "VCI_DISABLE_FAST_EXIT={disable} must disable fd elision"
            );
        }
        for keep in ["", "0", "false", "off", "no"] {
            assert!(
                should_leak_fd_for_fast_exit_with(|k| {
                    (k == "VCI_DISABLE_FAST_EXIT").then(|| OsString::from(keep))
                }),
                "VCI_DISABLE_FAST_EXIT={keep:?} must keep fd elision enabled"
            );
        }
        for blocker in FAST_EXIT_BLOCKING_ENVS {
            assert!(
                !should_leak_fd_for_fast_exit_with(|k| {
                    (k == *blocker).then(|| OsString::from("1"))
                }),
                "{blocker} must disable fd elision"
            );
        }

        // Verify zero-statx Linux subdir lookup succeeds under cached repo root
        // and fails closed on nested `.git` marker.
        let t = tempfile::tempdir().unwrap();
        let repo = t.path().join("repo");
        let sub = repo.join("a/b/c");
        let nested = repo.join("a/nested/d");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::write(repo.join("a/nested/.git"), "gitdir: /nowhere\n").unwrap();
        let canon_repo = repo.canonicalize().unwrap();
        let canon_common = canon_repo.join(".git");
        cache_git_common_dir(&canon_repo, &canon_common);

        assert_eq!(
            lookup_cached_git_common_dir_for_test(&canon_repo.join("a/b/c"))
                .map(Utf8PathBuf::into_std_path_buf),
            Some(canon_common.clone())
        );
        assert_eq!(
            lookup_cached_git_common_dir_for_test(&canon_repo.join("a/nested/d")),
            None
        );
    }
}
