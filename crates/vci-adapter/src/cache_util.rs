//! Shared probe-cache, native-binary identity, git-root discovery, and child
//! process helpers used across adapters (`golang`, `pytest`, `vitest`, `cargo`,
//! `rails`, `nodetest`).

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;

use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::ChildEnv;

pub(crate) const PROBE_CACHE_ENVELOPE_VERSION: u32 = 1;

pub(crate) fn apply_env(cmd: &mut Command, env: &ChildEnv) {
    if let Some(vars) = env {
        cmd.env_clear();
        for (k, v) in vars {
            cmd.env(k, v);
        }
    }
    // The collectors only switch on when VCI_OUT is set; never inherit one.
    cmd.env_remove("VCI_OUT");
}

pub(crate) fn describe(cmd: &Command) -> String {
    let mut s = cmd.get_program().to_string_lossy().into_owned();
    for a in cmd.get_args() {
        s.push(' ');
        s.push_str(&a.to_string_lossy());
    }
    s
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GitRepo {
    /// Canonical working-tree root (ancestor containing `.git`).
    pub(crate) root: Utf8PathBuf,
    /// Uncanonicalized working-tree root as reached from `start`.
    pub(crate) raw_root: Utf8PathBuf,
    /// Resolved git common directory (e.g. `<root>/.git` or main repo's `.git`
    /// for linked worktrees).
    pub(crate) common_dir: Utf8PathBuf,
}

/// Locate the enclosing git repository's working-tree root and common git dir
/// without spawning `git`.
pub(crate) fn find_git_repo(start: &Utf8Path) -> Option<GitRepo> {
    for dir in start.ancestors() {
        let dot_git = dir.join(".git");
        let Ok(lmeta) = std::fs::symlink_metadata(&dot_git) else {
            continue;
        };
        let (git_dir, dot_git_is_real_dir) = if lmeta.file_type().is_dir() {
            (dot_git, true)
        } else if lmeta.file_type().is_file()
            || (lmeta.file_type().is_symlink() && dot_git.is_file())
        {
            let content = std::fs::read_to_string(&dot_git).ok()?;
            let raw = content
                .lines()
                .next()
                .and_then(|l| l.strip_prefix("gitdir:"))
                .map(str::trim)
                .filter(|s| !s.is_empty())?;
            let p = Utf8Path::new(raw);
            let resolved = if p.is_absolute() {
                p.to_owned()
            } else {
                dir.join(p)
            };
            (resolved, false)
        } else if lmeta.file_type().is_symlink() && dot_git.is_dir() {
            (dot_git, false)
        } else {
            continue;
        };
        let (common_dir, is_plain_dot_git) =
            match std::fs::read_to_string(git_dir.join("commondir")) {
                Ok(s) if !s.trim().is_empty() => {
                    let c = Utf8Path::new(s.trim());
                    let resolved = if c.is_absolute() {
                        c.to_owned()
                    } else {
                        git_dir.join(c)
                    };
                    (resolved, false)
                }
                _ => (git_dir, dot_git_is_real_dir),
            };
        let raw_root = dir.to_owned();
        let root = dir.canonicalize_utf8().unwrap_or_else(|_| raw_root.clone());
        let common_dir = if is_plain_dot_git {
            root.join(".git")
        } else {
            let c = common_dir.canonicalize_utf8().unwrap_or(common_dir);
            if !c.is_dir() {
                return None;
            }
            c
        };
        return Some(GitRepo {
            root,
            raw_root,
            common_dir,
        });
    }
    None
}

pub(crate) fn env_var(env: &ChildEnv, key: &str) -> Option<OsString> {
    match env {
        Some(vars) => vars
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone()),
        None => std::env::var_os(key),
    }
}

pub(crate) fn env_var_pub(env: &ChildEnv, key: &str) -> Option<OsString> {
    env_var(env, key)
}

/// Resolve `path` for containment checks even when its leaf components do not
/// exist yet: canonicalize the deepest existing ancestor and lexically apply
/// the remaining components.
pub(crate) fn resolve_for_containment(path: &Utf8Path) -> Option<Utf8PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut existing = path.to_owned();
    let mut tail: Vec<String> = Vec::new();
    while !existing.exists() {
        let name = existing.file_name()?.to_owned();
        tail.push(name);
        existing = existing.parent()?.to_owned();
    }
    let mut out = existing.canonicalize_utf8().ok()?;
    for seg in tail.into_iter().rev() {
        match seg.as_str() {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            _ => out.push(seg),
        }
    }
    Some(out)
}

pub(crate) fn is_inside_any(path: &Utf8Path, roots: &[Utf8PathBuf]) -> bool {
    if roots.iter().any(|root| path.starts_with(root)) {
        return true;
    }
    let resolved = resolve_for_containment(path);
    resolved
        .as_deref()
        .is_some_and(|r| roots.iter().any(|root| r.starts_with(root)))
}

pub(crate) fn push_unique(list: &mut Vec<Utf8PathBuf>, p: Utf8PathBuf) {
    if !list.contains(&p) {
        list.push(p);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StatFingerprint {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) size: u64,
    pub(crate) mtime_sec: i64,
    pub(crate) mtime_nsec: u32,
    pub(crate) ctime_sec: i64,
    pub(crate) ctime_nsec: u32,
    pub(crate) mode: u32,
}

impl StatFingerprint {
    pub(crate) fn hash_into(&self, h: &mut Sha256) {
        h.update(self.dev.to_le_bytes());
        h.update(self.ino.to_le_bytes());
        h.update(self.size.to_le_bytes());
        h.update(self.mtime_sec.to_le_bytes());
        h.update(self.mtime_nsec.to_le_bytes());
        h.update(self.ctime_sec.to_le_bytes());
        h.update(self.ctime_nsec.to_le_bytes());
        h.update(self.mode.to_le_bytes());
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct NativeBinaryIdentity {
    pub(crate) canonical_path: String,
    pub(crate) stat: StatFingerprint,
    pub(crate) edge_sha256: String,
}

impl NativeBinaryIdentity {
    pub(crate) fn hash_into(&self, h: &mut Sha256) {
        h.update(self.canonical_path.as_bytes());
        h.update(b"\0");
        self.stat.hash_into(h);
        h.update(self.edge_sha256.as_bytes());
        h.update(b"\0");
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct CheckedCacheEnvelope {
    version: u32,
    sha256: String,
    payload: String,
}

pub(crate) fn probe_cache_disabled(env: &ChildEnv, adapter_var: &str) -> bool {
    let is_zero = |v: Option<OsString>| v.as_deref() == Some(OsStr::new("0"));
    is_zero(env_var(env, adapter_var))
        || is_zero(std::env::var_os(adapter_var))
        || is_zero(env_var(env, "VCI_PROBE_CACHE"))
        || is_zero(std::env::var_os("VCI_PROBE_CACHE"))
}

pub(crate) fn stat_fingerprint_from_meta(meta: &std::fs::Metadata) -> StatFingerprint {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        StatFingerprint {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: u32::try_from(meta.mtime_nsec()).unwrap_or(0),
            ctime_sec: meta.ctime(),
            ctime_nsec: u32::try_from(meta.ctime_nsec()).unwrap_or(0),
            mode: meta.mode(),
        }
    }
    #[cfg(not(unix))]
    {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .unwrap_or_default();
        StatFingerprint {
            dev: 0,
            ino: 0,
            size: meta.len(),
            mtime_sec: i64::try_from(mtime.as_secs()).unwrap_or(0),
            mtime_nsec: mtime.subsec_nanos(),
            ctime_sec: 0,
            ctime_nsec: 0,
            mode: 0,
        }
    }
}

pub(crate) fn stat_fingerprint(path: &Path) -> Option<StatFingerprint> {
    let meta = std::fs::metadata(path).ok()?;
    Some(stat_fingerprint_from_meta(&meta))
}

fn is_native_binary_magic(head: &[u8]) -> bool {
    if head.len() >= 4 {
        let m = &head[..4];
        if m == b"\x7fELF"
            || m == [0xfe, 0xed, 0xfa, 0xce]
            || m == [0xfe, 0xed, 0xfa, 0xcf]
            || m == [0xce, 0xfa, 0xed, 0xfe]
            || m == [0xcf, 0xfa, 0xed, 0xfe]
            || m == [0xca, 0xfe, 0xba, 0xbe]
            || m == [0xbe, 0xba, 0xfe, 0xca]
        {
            return true;
        }
    }
    head.len() >= 2 && &head[..2] == b"MZ"
}

pub(crate) fn looks_like_shim_path(original: &Path, canonical: &Path) -> bool {
    for comp in original.components() {
        if comp
            .as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case("shims")
        {
            return true;
        }
    }
    if let Some(name) = canonical.file_name() {
        let low = name.to_string_lossy().to_ascii_lowercase();
        let stem = low.strip_suffix(".exe").unwrap_or(&low);
        if matches!(
            stem,
            "mise" | "rtx" | "asdf" | "rbenv" | "pyenv" | "chruby" | "nodenv" | "shim"
        ) {
            return true;
        }
    }
    false
}

pub(crate) fn native_binary_identity_at(original: &Path) -> Option<NativeBinaryIdentity> {
    native_binary_identity_and_file(original).map(|(id, _)| id)
}

pub(crate) fn native_binary_identity_and_file(
    original: &Path,
) -> Option<(NativeBinaryIdentity, std::fs::File)> {
    let canonical = std::fs::canonicalize(original).ok()?;
    if looks_like_shim_path(original, &canonical) {
        return None;
    }
    let mut f = std::fs::File::open(&canonical).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let stat = stat_fingerprint_from_meta(&meta);
    const EDGE: usize = 4096;
    let mut head = vec![0u8; EDGE.min(meta.len() as usize)];
    f.read_exact(&mut head).ok()?;
    if !is_native_binary_magic(&head) {
        return None;
    }
    let mut h = Sha256::new();
    h.update(&head);
    if meta.len() > EDGE as u64 {
        let mut tail = vec![0u8; EDGE];
        f.seek(SeekFrom::End(-(EDGE as i64))).ok()?;
        f.read_exact(&mut tail).ok()?;
        h.update(&tail);
    }
    Some((
        NativeBinaryIdentity {
            canonical_path: canonical.to_string_lossy().into_owned(),
            stat,
            edge_sha256: hex::encode(h.finalize()),
        },
        f,
    ))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub(crate) fn resolve_executable_path(program: &OsStr, env: &ChildEnv) -> Option<PathBuf> {
    let p = Path::new(program);
    let has_sep = program.to_string_lossy().contains(['/', '\\']);
    if has_sep {
        if !p.is_absolute() || !is_executable_file(p) {
            return None;
        }
        return Some(p.to_path_buf());
    }
    let path_env = env_var(env, "PATH")?;
    for dir in std::env::split_paths(&path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let cand = dir.join(p);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

pub(crate) fn resolve_native_executable(
    program: &OsStr,
    env: &ChildEnv,
) -> Option<NativeBinaryIdentity> {
    let resolved = resolve_executable_path(program, env)?;
    native_binary_identity_at(&resolved)
}

pub(crate) fn hash_optional_file(h: &mut Sha256, label: &str, path: &Path) -> std::io::Result<()> {
    h.update(label.as_bytes());
    h.update(b"\0");
    match std::fs::read(path) {
        Ok(bytes) => {
            h.update(b"F");
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(&bytes);
            h.update(b"\0");
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            h.update(b"A\0");
            Ok(())
        }
        Err(e) => Err(e),
    }
}

pub(crate) fn hash_required_file(h: &mut Sha256, label: &str, path: &Path) -> std::io::Result<()> {
    let bytes = std::fs::read(path)?;
    h.update(label.as_bytes());
    h.update(b"\0F");
    h.update((bytes.len() as u64).to_le_bytes());
    h.update(&bytes);
    h.update(b"\0");
    Ok(())
}

pub(crate) fn hash_env_matching<F>(h: &mut Sha256, env: &ChildEnv, mut pred: F)
where
    F: FnMut(&str) -> bool,
{
    let mut map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    match env {
        Some(vars) => {
            for (k, v) in vars {
                let ks = k.to_string_lossy();
                if pred(ks.as_ref()) {
                    map.insert(ks.into_owned(), os_bytes(v));
                }
            }
        }
        None => {
            for (k, v) in std::env::vars_os() {
                let ks = k.to_string_lossy();
                if pred(ks.as_ref()) {
                    map.insert(ks.into_owned(), os_bytes(&v));
                }
            }
        }
    }
    h.update((map.len() as u64).to_le_bytes());
    for (k, v) in map {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update((v.len() as u64).to_le_bytes());
        h.update(&v);
        h.update(b"\0");
    }
}

pub(crate) fn os_bytes(v: &OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        v.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        v.to_string_lossy().into_owned().into_bytes()
    }
}

fn explicit_xdg_cache_root(env: &ChildEnv) -> Option<Utf8PathBuf> {
    let v = env_var(env, "XDG_CACHE_HOME")?;
    let p = Utf8PathBuf::from_path_buf(v.into()).ok()?;
    p.is_absolute().then_some(p)
}

fn default_user_cache_root(env: &ChildEnv) -> Option<Utf8PathBuf> {
    #[cfg(windows)]
    if let Some(v) = env_var(env, "LOCALAPPDATA")
        && let Ok(p) = Utf8PathBuf::from_path_buf(v.into())
        && p.is_absolute()
    {
        return Some(p);
    }
    let v = env_var(env, "HOME")?;
    let p = Utf8PathBuf::from_path_buf(v.into()).ok()?;
    p.is_absolute().then(|| p.join(".cache"))
}

/// Pre-validated external cache roots (`$XDG_CACHE_HOME`, `<git-common-dir>`,
/// `$HOME/.cache`) so `run_probe` resolves containment once across all cache
/// buckets instead of re-canonicalizing the same roots per bucket.
pub(crate) struct ExternalCacheRoots {
    working_tree_roots: Vec<Utf8PathBuf>,
    explicit_xdg: Option<Utf8PathBuf>,
    git_common: Option<Utf8PathBuf>,
    default_user: Option<Utf8PathBuf>,
}

impl ExternalCacheRoots {
    pub(crate) fn resolve(
        project_dir: &Utf8Path,
        raw_project_dir: &Utf8Path,
        git_repo: Option<&GitRepo>,
        raw_git_repo: Option<&GitRepo>,
        env: &ChildEnv,
    ) -> Self {
        let mut working_tree_roots = Vec::new();
        if let Some(g) = git_repo {
            push_unique(&mut working_tree_roots, g.root.clone());
            push_unique(&mut working_tree_roots, g.raw_root.clone());
        }
        if let Some(g) = raw_git_repo {
            push_unique(&mut working_tree_roots, g.root.clone());
            push_unique(&mut working_tree_roots, g.raw_root.clone());
        }
        push_unique(&mut working_tree_roots, project_dir.to_owned());
        push_unique(&mut working_tree_roots, raw_project_dir.to_owned());

        let check_vci_dir = |root: Utf8PathBuf| -> Option<Utf8PathBuf> {
            let vci_dir = root.join("vci");
            (!is_inside_any(&vci_dir, &working_tree_roots)).then_some(vci_dir)
        };
        let explicit_xdg = explicit_xdg_cache_root(env).and_then(check_vci_dir);
        let git_common = git_repo.map(|g| g.common_dir.join("vci"));
        let default_user = default_user_cache_root(env).and_then(check_vci_dir);
        Self {
            working_tree_roots,
            explicit_xdg,
            git_common,
            default_user,
        }
    }

    fn bucket_dir(&self, base: &Utf8Path, bucket: &str) -> Option<Utf8PathBuf> {
        let dir = base.join(bucket);
        if std::fs::symlink_metadata(dir.as_std_path()).is_ok_and(|m| m.file_type().is_symlink())
            && is_inside_any(&dir, &self.working_tree_roots)
        {
            return None;
        }
        Some(dir)
    }

    pub(crate) fn probe_dirs(&self, bucket: &str) -> Vec<Utf8PathBuf> {
        let mut out = Vec::new();
        if let Some(ref d) = self.explicit_xdg
            && let Some(b) = self.bucket_dir(d, bucket)
        {
            push_unique(&mut out, b);
        }
        if let Some(ref d) = self.git_common {
            push_unique(&mut out, d.join(bucket));
        }
        if let Some(ref d) = self.default_user
            && let Some(b) = self.bucket_dir(d, bucket)
        {
            push_unique(&mut out, b);
        }
        out
    }

    pub(crate) fn xdg_first_dirs(&self, bucket: &str) -> Vec<Utf8PathBuf> {
        let mut out = Vec::new();
        if let Some(ref d) = self.explicit_xdg
            && let Some(b) = self.bucket_dir(d, bucket)
        {
            push_unique(&mut out, b);
        }
        if out.is_empty()
            && let Some(ref d) = self.default_user
            && let Some(b) = self.bucket_dir(d, bucket)
        {
            push_unique(&mut out, b);
        }
        if let Some(ref d) = self.git_common {
            push_unique(&mut out, d.join(bucket));
        }
        out
    }
}

/// External cache directory candidates for probe caches, strictly outside the
/// repository working tree:
/// 1. Explicit `$XDG_CACHE_HOME/vci/<bucket>` (when set and outside the tree)
/// 2. `<git-common-dir>/vci/<bucket>` (outside the tree, shared across worktrees)
/// 3. Default user cache (`$HOME/.cache/vci/<bucket>`, when outside the tree)
pub(crate) fn probe_cache_dirs_with_git(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    git_repo: Option<&GitRepo>,
    raw_git_repo: Option<&GitRepo>,
    env: &ChildEnv,
    bucket: &str,
) -> Vec<Utf8PathBuf> {
    ExternalCacheRoots::resolve(project_dir, raw_project_dir, git_repo, raw_git_repo, env)
        .probe_dirs(bucket)
}

pub(crate) fn probe_cache_dirs(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    env: &ChildEnv,
    bucket: &str,
) -> Vec<Utf8PathBuf> {
    let git_repo = find_git_repo(project_dir);
    let raw_git_repo = if raw_project_dir != project_dir {
        find_git_repo(raw_project_dir)
    } else {
        None
    };
    probe_cache_dirs_with_git(
        project_dir,
        raw_project_dir,
        git_repo.as_ref(),
        raw_git_repo.as_ref(),
        env,
        bucket,
    )
}

pub(crate) fn read_checked_cache<T: for<'de> Deserialize<'de>>(
    dirs: &[Utf8PathBuf],
    key: &str,
) -> Option<T> {
    read_checked_cache_with_path(dirs, key).map(|(entry, _)| entry)
}

pub(crate) fn read_checked_cache_with_path<T: for<'de> Deserialize<'de>>(
    dirs: &[Utf8PathBuf],
    key: &str,
) -> Option<(T, Utf8PathBuf)> {
    let fname = format!("{key}.json");
    for dir in dirs {
        let path = dir.join(&fname);
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let Ok(env) = serde_json::from_slice::<CheckedCacheEnvelope>(&bytes) else {
            continue;
        };
        if env.version != PROBE_CACHE_ENVELOPE_VERSION {
            continue;
        }
        let actual = hex::encode(Sha256::digest(env.payload.as_bytes()));
        if actual != env.sha256 {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<T>(&env.payload) {
            return Some((entry, path));
        }
    }
    None
}

pub(crate) fn write_checked_cache<T: Serialize>(dirs: &[Utf8PathBuf], key: &str, entry: &T) {
    let _ = write_checked_cache_returning_path(dirs, key, entry);
}

pub(crate) fn write_checked_cache_returning_path<T: Serialize>(
    dirs: &[Utf8PathBuf],
    key: &str,
    entry: &T,
) -> Option<Utf8PathBuf> {
    let payload = serde_json::to_string(entry).ok()?;
    let sha256 = hex::encode(Sha256::digest(payload.as_bytes()));
    let envelope = CheckedCacheEnvelope {
        version: PROBE_CACHE_ENVELOPE_VERSION,
        sha256,
        payload,
    };
    let bytes = serde_json::to_vec(&envelope).ok()?;
    let fname = format!("{key}.json");
    for dir in dirs {
        if std::fs::create_dir_all(dir).is_err() {
            continue;
        }
        let Ok(mut tmp) = tempfile::NamedTempFile::new_in(dir) else {
            continue;
        };
        if tmp.write_all(&bytes).is_err() {
            continue;
        }
        let dest = dir.join(&fname);
        if tmp.persist(&dest).is_ok() {
            return Some(dest);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct SampleEntry {
        value: String,
        count: u32,
    }

    #[test]
    fn checked_cache_roundtrip_and_integrity_checks() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let dirs = vec![dir.clone()];
        let entry = SampleEntry {
            value: "ok".into(),
            count: 7,
        };
        let written = write_checked_cache_returning_path(&dirs, "sample", &entry).unwrap();
        assert_eq!(written, dir.join("sample.json"));

        let (got, path): (SampleEntry, Utf8PathBuf) =
            read_checked_cache_with_path(&dirs, "sample").unwrap();
        assert_eq!(got, entry);
        assert_eq!(path, written);

        // Tampering with the payload invalidates the SHA-256 envelope check.
        let mut raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&written).unwrap()).unwrap();
        assert_eq!(raw["version"], PROBE_CACHE_ENVELOPE_VERSION);
        raw["payload"] = serde_json::Value::String(r#"{"value":"evil","count":7}"#.into());
        std::fs::write(&written, serde_json::to_vec(&raw).unwrap()).unwrap();
        assert!(read_checked_cache::<SampleEntry>(&dirs, "sample").is_none());

        // Unsupported envelope version is rejected fail-closed.
        let payload = serde_json::to_string(&entry).unwrap();
        let bad_ver = CheckedCacheEnvelope {
            version: PROBE_CACHE_ENVELOPE_VERSION + 1,
            sha256: hex::encode(Sha256::digest(payload.as_bytes())),
            payload,
        };
        std::fs::write(&written, serde_json::to_vec(&bad_ver).unwrap()).unwrap();
        assert!(read_checked_cache::<SampleEntry>(&dirs, "sample").is_none());
    }

    #[test]
    fn probe_cache_disabled_respects_global_and_adapter_vars() {
        let env_none: ChildEnv = Some(vec![("PATH".into(), "/usr/bin".into())]);
        assert!(!probe_cache_disabled(&env_none, "VCI_TEST_PROBE_CACHE"));

        let env_adapter: ChildEnv = Some(vec![("VCI_TEST_PROBE_CACHE".into(), "0".into())]);
        assert!(probe_cache_disabled(&env_adapter, "VCI_TEST_PROBE_CACHE"));

        let env_global: ChildEnv = Some(vec![("VCI_PROBE_CACHE".into(), "0".into())]);
        assert!(probe_cache_disabled(&env_global, "VCI_TEST_PROBE_CACHE"));
    }

    #[test]
    fn external_cache_roots_exclude_working_tree_and_preserve_ordering() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        let xdg = base.join("xdg");
        let home = base.join("home");

        let env_ok: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
            ("HOME".into(), home.as_str().into()),
        ]);
        let probe = probe_cache_dirs(&repo, &repo, &env_ok, "bkt");
        assert_eq!(
            probe,
            vec![
                xdg.join("vci").join("bkt"),
                repo.join(".git").join("vci").join("bkt"),
                home.join(".cache").join("vci").join("bkt"),
            ]
        );

        let inside_xdg = repo.join("cache");
        let env_inside: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), inside_xdg.as_str().into()),
            ("HOME".into(), home.as_str().into()),
        ]);
        let probe_inside = probe_cache_dirs(&repo, &repo, &env_inside, "bkt");
        assert_eq!(
            probe_inside,
            vec![
                repo.join(".git").join("vci").join("bkt"),
                home.join(".cache").join("vci").join("bkt"),
            ]
        );
    }

    #[test]
    fn apply_env_clears_vci_out_and_describe_formats_argv() {
        let mut cmd = Command::new("go");
        cmd.args(["test", "./..."]);
        assert_eq!(describe(&cmd), "go test ./...");

        let env: ChildEnv = Some(vec![
            ("FOO".into(), "bar".into()),
            ("VCI_OUT".into(), "/should/be/removed".into()),
        ]);
        apply_env(&mut cmd, &env);
        let envs: BTreeMap<_, _> = cmd
            .get_envs()
            .map(|(k, v)| (k.to_os_string(), v.map(OsStr::to_os_string)))
            .collect();
        assert_eq!(
            envs.get(OsStr::new("FOO")),
            Some(&Some(OsString::from("bar")))
        );
        assert_eq!(envs.get(OsStr::new("VCI_OUT")), None);

        let mut cmd_inherit = Command::new("go");
        apply_env(&mut cmd_inherit, &None);
        let envs_inherit: BTreeMap<_, _> = cmd_inherit
            .get_envs()
            .map(|(k, v)| (k.to_os_string(), v.map(OsStr::to_os_string)))
            .collect();
        assert_eq!(envs_inherit.get(OsStr::new("VCI_OUT")), Some(&None));
    }

    #[test]
    fn hash_helpers_distinguish_present_and_absent_files_and_sort_env() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, b"hello").unwrap();

        let mut h1 = Sha256::new();
        hash_optional_file(&mut h1, "a", &f).unwrap();
        let mut h2 = Sha256::new();
        hash_optional_file(&mut h2, "a", &tmp.path().join("missing.txt")).unwrap();
        assert_ne!(h1.finalize(), h2.finalize());

        let env_a: ChildEnv = Some(vec![
            ("GO_B".into(), "2".into()),
            ("GO_A".into(), "1".into()),
            ("OTHER".into(), "x".into()),
        ]);
        let env_b: ChildEnv = Some(vec![
            ("GO_A".into(), "1".into()),
            ("GO_B".into(), "2".into()),
        ]);
        let mut ha = Sha256::new();
        let mut hb = Sha256::new();
        hash_env_matching(&mut ha, &env_a, |k| k.starts_with("GO_"));
        hash_env_matching(&mut hb, &env_b, |k| k.starts_with("GO_"));
        assert_eq!(ha.finalize(), hb.finalize());
    }

    #[test]
    fn shim_path_and_native_magic_detection() {
        assert!(looks_like_shim_path(
            Path::new("/home/u/.asdf/shims/go"),
            Path::new("/usr/bin/go")
        ));
        assert!(looks_like_shim_path(
            Path::new("/usr/bin/go"),
            Path::new("/opt/mise/bin/mise")
        ));
        assert!(!looks_like_shim_path(
            Path::new("/usr/bin/go"),
            Path::new("/usr/lib/go/bin/go")
        ));
        assert!(is_native_binary_magic(b"\x7fELF\x02\x01"));
        assert!(is_native_binary_magic(b"MZ\x90\x00"));
        assert!(!is_native_binary_magic(b"#!/bin/sh\n"));
    }
}
