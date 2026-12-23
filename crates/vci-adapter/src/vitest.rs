//! Vitest adapter: drives `vitest` through a generated wrapper config that
//! adds the `@vci/vitest` collectors, and parses their JSONL output.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::pytest::{
    NativeBinaryIdentity, StatFingerprint, env_var_pub, hash_env_matching, probe_cache_dirs,
    probe_cache_disabled, read_checked_cache, resolve_native_executable, stat_fingerprint,
    write_checked_cache,
};
use crate::{
    Adapter, AdapterError, ChildEnv, ListedFile, RunOutput, ToolVersions, parse_jsonl_dir,
};

/// Env var naming the `@vci/vitest` package directory (overrides the
/// project's `node_modules/@vci/vitest`).
pub const JS_PLUGIN_ENV: &str = "VCI_JS_PLUGIN";

/// Built-in hash for Vitest (docs/ENV.md): what Node and Vite read where no
/// collector sees it. ICU reads `LANG`/`LC_ALL`/`LC_MESSAGES` for the default
/// locale; `NODE_OPTIONS` reaches every process before the collector (vci adds
/// its own options; the user's value is also a global input);
/// `UV_THREADPOOL_SIZE` sizes libuv's pool; Vite exposes `VITE_*` through
/// `import.meta.env`.
pub const VITEST_HASH: &[&str] = &[
    "LANG",
    "LC_ALL",
    "LC_MESSAGES",
    "NODE_OPTIONS",
    "UV_THREADPOOL_SIZE",
    "VITE_*",
];

/// Built-in ignore for Vitest: its per-worker variables.
pub const VITEST_IGNORE: &[&str] = &["VITEST*"];

/// Env var naming the `node` binary to use (default: `node` on PATH).
pub const NODE_ENV: &str = "VCI_NODE";

const JS_PACKAGE_NAME: &str = "@vci/vitest";

const VITEST_PROBE_CACHE_ENV: &str = "VCI_VITEST_PROBE_CACHE";
const VITEST_NODE_CACHE_BUCKET: &str = "vitest-node-v1";
const VITEST_TOOLS_CACHE_BUCKET: &str = "vitest-tools-v1";
const VITEST_LIST_CACHE_BUCKET: &str = "vitest-list-v1";
const MAX_WALKED_DIRS: usize = 4096;
const MAX_RACY_HASH_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CONFIG_IMPORT_DEPTH: usize = 8;

/// Config file names Vitest considers when loading a single project config
/// (matching `findUserConfig` in `js/vitest-plugin/src/wrapper.js`).
const USER_CONFIG_NAMES: &[&str] = &[
    "vitest.config.ts",
    "vitest.config.mts",
    "vitest.config.cts",
    "vitest.config.js",
    "vitest.config.mjs",
    "vitest.config.cjs",
    "vite.config.ts",
    "vite.config.mts",
    "vite.config.cts",
    "vite.config.js",
    "vite.config.mjs",
    "vite.config.cjs",
];

/// Config file names Vitest considers, in its lookup order. Every candidate is
/// a global input (present = read, absent = probe) so that adding a config
/// that shadows another one is noticed.
const CONFIG_NAMES: &[&str] = &[
    "vitest.config.ts",
    "vitest.config.mts",
    "vitest.config.cts",
    "vitest.config.js",
    "vitest.config.mjs",
    "vitest.config.cjs",
    "vite.config.ts",
    "vite.config.mts",
    "vite.config.cts",
    "vite.config.js",
    "vite.config.mjs",
    "vite.config.cjs",
    "vitest.workspace.ts",
    "vitest.workspace.mts",
    "vitest.workspace.js",
    "vitest.workspace.mjs",
    "vitest.workspace.json",
];

const WORKSPACE_CONFIG_NAMES: &[&str] = &[
    "vitest.workspace.ts",
    "vitest.workspace.mts",
    "vitest.workspace.js",
    "vitest.workspace.mjs",
    "vitest.workspace.json",
];

const LOCKFILE_NAMES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
];

const NODE_MODULES_SENTINELS: &[&str] = &[
    "node_modules/.package-lock.json",
    "node_modules/.modules.yaml",
    "node_modules/.yarn-integrity",
];

const DOTENV_NAMES: &[&str] = &[".env", ".env.local", ".env.test", ".env.test.local"];

const SKIP_WALK_DIRS: &[&str] = &[".git", "node_modules", ".vci"];

const CONFIG_RESOLVE_EXTS: &[&str] = &[".ts", ".mts", ".cts", ".js", ".mjs", ".cjs", ".json"];

/// The Vitest adapter.
#[derive(Debug, Clone)]
pub struct VitestAdapter {
    project_dir: Utf8PathBuf,
    raw_project_dir: Utf8PathBuf,
    node: OsString,
    js_plugin: Option<Utf8PathBuf>,
}

pub(crate) fn walk_up_find(start: &Utf8Path, rel: &str) -> Option<Utf8PathBuf> {
    let mut dir = Some(start);
    while let Some(d) = dir {
        let p = d.join(rel);
        if p.exists() {
            return Some(p);
        }
        dir = d.parent();
    }
    None
}

fn read_json(p: &Utf8Path) -> Result<Value, AdapterError> {
    let text = std::fs::read_to_string(p)?;
    serde_json::from_str(&text).map_err(|e| AdapterError::Parse {
        what: p.to_string(),
        detail: e.to_string(),
    })
}

fn package_version(pkg_json: &Utf8Path) -> Result<String, AdapterError> {
    read_json(pkg_json)?
        .get("version")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| AdapterError::Parse {
            what: pkg_json.to_string(),
            detail: "no version".into(),
        })
}

/// Locate the `@vci/vitest` package: `$VCI_JS_PLUGIN`, else
/// `node_modules/@vci/vitest` found by walking up from the project dir.
/// Returns the package directory.
pub fn find_js_plugin(project_dir: &Utf8Path) -> Result<Utf8PathBuf, AdapterError> {
    let dir = match std::env::var(JS_PLUGIN_ENV) {
        Ok(v) if !v.is_empty() => {
            let p = Utf8PathBuf::from(v);
            if p.is_absolute() {
                p
            } else {
                Utf8PathBuf::from_path_buf(std::env::current_dir()?)
                    .map_err(|p| AdapterError::NotFound(format!("non-UTF-8 cwd {p:?}")))?
                    .join(p)
            }
        }
        _ => walk_up_find(project_dir, "node_modules/@vci/vitest").ok_or_else(|| {
            AdapterError::NotFound(format!(
                "{JS_PACKAGE_NAME} not found: set {JS_PLUGIN_ENV} or install it in {project_dir}"
            ))
        })?,
    };
    let pj = dir.join("package.json");
    let name = read_json(&pj)?
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_owned);
    if name.as_deref() != Some(JS_PACKAGE_NAME) {
        return Err(AdapterError::NotFound(format!(
            "{pj} is not the {JS_PACKAGE_NAME} package (name {name:?})"
        )));
    }
    // Its real path: an install reached through a symlinked prefix
    // (Homebrew's `opt/vci` -> `Cellar/vci/<version>`, which the formula
    // puts in VCI_JS_PLUGIN; a pnpm link) would otherwise give Node one
    // spelling of the collector's files and the collector another, and its
    // own files would look like inputs outside the repository.
    Ok(dir.canonicalize_utf8()?)
}

fn wrapper_module(plugin_dir: &Utf8Path) -> Result<Utf8PathBuf, AdapterError> {
    let pj = read_json(&plugin_dir.join("package.json"))?;
    let rel = pj
        .get("exports")
        .and_then(|e| e.get("./wrapper"))
        .and_then(Value::as_str)
        .unwrap_or("./src/wrapper.js");
    let p = plugin_dir.join(rel.trim_start_matches("./"));
    if !p.is_file() {
        return Err(AdapterError::NotFound(format!(
            "wrapper module {p} missing"
        )));
    }
    Ok(p)
}

/// Resolve the plugin entry module (`./index.js` next to the wrapper module,
/// matching `new URL("./index.js", import.meta.url)` in `wrapper.js`).
fn index_module(plugin_dir: &Utf8Path) -> Result<Utf8PathBuf, AdapterError> {
    let wrapper = wrapper_module(plugin_dir)?;
    let index = wrapper.parent().unwrap_or(plugin_dir).join("index.js");
    if !index.is_file() {
        return Err(AdapterError::NotFound(format!(
            "plugin index module {index} missing"
        )));
    }
    if index.is_absolute() {
        Ok(index)
    } else {
        Ok(Utf8PathBuf::from_path_buf(std::env::current_dir()?)
            .map_err(|p| AdapterError::NotFound(format!("non-UTF-8 cwd {p:?}")))?
            .join(index))
    }
}

/// The main-process collector (`@vci/vitest/main-preload`), loaded with
/// `node --import` so it is installed before Vitest reads the config. Without
/// it the reporter taints every file (`vci:main-collector-missing`).
fn main_preload_module(plugin_dir: &Utf8Path) -> Result<Utf8PathBuf, AdapterError> {
    let pj = read_json(&plugin_dir.join("package.json"))?;
    let rel = pj
        .get("exports")
        .and_then(|e| e.get("./main-preload"))
        .and_then(Value::as_str)
        .unwrap_or("./src/main/preload.js");
    let p = plugin_dir.join(rel.trim_start_matches("./"));
    if !p.is_file() {
        return Err(AdapterError::NotFound(format!(
            "main-process collector {p} missing (the {JS_PACKAGE_NAME} package is too old)"
        )));
    }
    Ok(p)
}

pub(crate) fn file_url(p: &Utf8Path) -> String {
    // Percent-encode everything outside the unreserved set (plus '/').
    let mut s = String::from("file://");
    for b in p.as_str().bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            s.push(b as char);
        } else {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s
}

/// Format an absolute filesystem path as a `file://` URL matching Node's
/// `url.pathToFileURL(p).href` byte-for-byte.
fn path_to_file_url(p: &Utf8Path) -> String {
    let raw = p.as_str();
    let mut s = String::with_capacity(raw.len() + 16);
    s.push_str("file://");
    #[cfg(windows)]
    let normalized = {
        let mut t = raw.replace('\\', "/");
        if !t.starts_with('/') {
            t.insert(0, '/');
        }
        t
    };
    #[cfg(not(windows))]
    let normalized = raw;

    for b in normalized.bytes() {
        // Node's WHATWG file URL serializer percent-encodes bytes <= 0x20, >= 0x7F,
        // and the ASCII set `"#%<>?[\]^`{|}~`.
        let encode = b <= 0x20
            || b >= 0x7F
            || matches!(
                b,
                b'"' | b'#'
                    | b'%'
                    | b'<'
                    | b'>'
                    | b'?'
                    | b'['
                    | b'\\'
                    | b']'
                    | b'^'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
                    | b'~'
            );
        if encode {
            s.push_str(&format!("%{b:02X}"));
        } else {
            s.push(b as char);
        }
    }
    s
}

fn find_user_config(root: &Utf8Path) -> Option<Utf8PathBuf> {
    for name in USER_CONFIG_NAMES {
        let p = root.join(name);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn render_wrapper_source(
    root: &Utf8Path,
    config_file: Option<&Utf8Path>,
    index_url: &str,
) -> Result<String, AdapterError> {
    let user_import = match config_file {
        Some(cfg) => {
            let quoted = serde_json::to_string(cfg.as_str()).map_err(|e| AdapterError::Parse {
                what: "wrapper config path".into(),
                detail: e.to_string(),
            })?;
            format!("import * as userModule from {quoted};")
        }
        None => "const userModule = {};".to_owned(),
    };
    let quoted_url = serde_json::to_string(index_url).map_err(|e| AdapterError::Parse {
        what: "wrapper plugin url".into(),
        detail: e.to_string(),
    })?;
    let quoted_root = serde_json::to_string(root.as_str()).map_err(|e| AdapterError::Parse {
        what: "wrapper project root".into(),
        detail: e.to_string(),
    })?;

    Ok(format!(
        "// Generated by @vci/vitest writeWrapperConfig(). Do not edit.\n{user_import}\n\nconst pluginUrl = {quoted_url};\nconst pluginOptions = {{}};\nconst projectRoot = {quoted_root};\n\nexport default async function vciWrappedConfig(env) {{\n  // Loaded natively (not bundled with the config) so the plugin's file paths stay valid.\n  const {{ default: vci }} = await import(/* @vite-ignore */ pluginUrl);\n  let config = userModule.default ?? {{}};\n  if (typeof config === 'function') config = await config(env);\n  config = await config;\n  config = {{ ...(config ?? {{}}) }};\n  config.plugins = [...(config.plugins ?? []), vci(pluginOptions)];\n  if (config.root === undefined) config.root = projectRoot;\n  return config;\n}}\n"
    ))
}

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

// ---------------------------------------------------------------------------
// Fail-closed stat-keyed caching for `tool_versions` and `list_test_files`.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ResolvedFileCheck {
    canonical_path: String,
    link_stat: Option<StatFingerprint>,
    target_stat: StatFingerprint,
    stable_at_write: bool,
    content_sha256: Option<String>,
}

type FileProbeList = Vec<(String, Option<ResolvedFileCheck>)>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DirCheck {
    path: String,
    stat: StatFingerprint,
    stable_at_write: bool,
    entries_sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct NodeVersionCacheEntry {
    node_bin: NativeBinaryIdentity,
    stable_at_write: bool,
    node_version: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct VitestToolsCacheEntry {
    stop_root: String,
    node_bin: NativeBinaryIdentity,
    node_stable_at_write: bool,
    vitest_pj_probes: Vec<(String, Option<ResolvedFileCheck>)>,
    vite_pj_probes: Vec<(String, Option<ResolvedFileCheck>)>,
    manifest_checks: Vec<(String, Option<ResolvedFileCheck>)>,
    node: String,
    runner: String,
    bundler: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CachedListedFile {
    abs: String,
    project: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct VitestListCacheEntry {
    stop_root: String,
    node_bin: NativeBinaryIdentity,
    node_stable_at_write: bool,
    vitest_bin_probes: Vec<(String, Option<ResolvedFileCheck>)>,
    vitest_pj_probes: Vec<(String, Option<ResolvedFileCheck>)>,
    vite_pj_probes: Vec<(String, Option<ResolvedFileCheck>)>,
    file_checks: Vec<(String, Option<ResolvedFileCheck>)>,
    dir_checks: Vec<DirCheck>,
    files: Vec<CachedListedFile>,
}

fn current_unix_time() -> Option<(i64, u32)> {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some((i64::try_from(dur.as_secs()).ok()?, dur.subsec_nanos()))
}

/// Racy-timestamp guard (modeled after racy-git): refuse to trust a stat
/// fingerprint alone when the latest mtime/ctime is in the future or within
/// the coarse kernel clock tick window of `now` (20 ms on sub-second
/// filesystems, 2 s on coarse 1-second filesystems).
fn stat_is_stable_for_cache(st: &StatFingerprint, now: (i64, u32)) -> bool {
    if !cfg!(unix) {
        return false;
    }
    let m = (st.mtime_sec, st.mtime_nsec);
    let c = (st.ctime_sec, st.ctime_nsec);
    let latest = if m >= c { m } else { c };
    if latest > now {
        return false;
    }
    if st.mtime_nsec == 0 && st.ctime_nsec == 0 {
        return now.0.saturating_sub(latest.0) >= 2;
    }
    let diff_sec = now.0.saturating_sub(latest.0);
    if diff_sec >= 1 {
        return true;
    }
    now.1.saturating_sub(latest.1) >= 20_000_000
}

fn lstat_fingerprint(path: &Path) -> Option<StatFingerprint> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        Some(StatFingerprint {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: u32::try_from(meta.mtime_nsec()).unwrap_or(0),
            ctime_sec: meta.ctime(),
            ctime_nsec: u32::try_from(meta.ctime_nsec()).unwrap_or(0),
            mode: meta.mode(),
        })
    }
    #[cfg(not(unix))]
    {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .unwrap_or_default();
        Some(StatFingerprint {
            dev: 0,
            ino: 0,
            size: meta.len(),
            mtime_sec: i64::try_from(mtime.as_secs()).unwrap_or(0),
            mtime_nsec: mtime.subsec_nanos(),
            ctime_sec: 0,
            ctime_nsec: 0,
            mode: 0,
        })
    }
}

fn sha256_file_hex(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_RACY_HASH_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    Some(hex::encode(Sha256::digest(&bytes)))
}

fn dir_entries_digest(dir: &Path) -> Option<String> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut rows: Vec<(Vec<u8>, u8)> = Vec::new();
    for ent in entries {
        let ent = ent.ok()?;
        let ft = ent.file_type().ok()?;
        let kind = if ft.is_symlink() {
            b'L'
        } else if ft.is_dir() {
            b'D'
        } else if ft.is_file() {
            b'F'
        } else {
            b'O'
        };
        rows.push((os_name_bytes(&ent.file_name()), kind));
    }
    rows.sort();
    let mut h = Sha256::new();
    h.update(b"vitest-dir-v1\0");
    h.update((rows.len() as u64).to_le_bytes());
    for (name, kind) in rows {
        h.update([kind]);
        h.update((name.len() as u64).to_le_bytes());
        h.update(&name);
        h.update(b"\0");
    }
    Some(hex::encode(h.finalize()))
}

fn os_name_bytes(s: &OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        s.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        s.to_string_lossy().into_owned().into_bytes()
    }
}

fn find_git_root(start: &Utf8Path) -> Option<Utf8PathBuf> {
    for ancestor in start.ancestors() {
        let dot_git = ancestor.join(".git");
        if std::fs::symlink_metadata(&dot_git).is_ok() {
            return Some(ancestor.to_owned());
        }
    }
    None
}

fn stop_root_for(project_dir: &Utf8Path) -> Utf8PathBuf {
    find_git_root(project_dir).unwrap_or_else(|| project_dir.to_owned())
}

fn ancestors_up_to<'a>(project_dir: &'a Utf8Path, stop_root: &Utf8Path) -> Vec<&'a Utf8Path> {
    let mut out = Vec::new();
    for dir in project_dir.ancestors() {
        out.push(dir);
        if dir == stop_root {
            break;
        }
    }
    out
}

fn capture_file_check(path: &Path, now: (i64, u32)) -> Option<Option<ResolvedFileCheck>> {
    let lmeta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Some(None);
        }
        Err(_) => return None,
    };
    let (link_stat, canon) = if lmeta.file_type().is_symlink() {
        let ls = lstat_fingerprint(path)?;
        let c = std::fs::canonicalize(path).ok()?;
        (Some(ls), c)
    } else {
        (None, path.to_path_buf())
    };
    let target_meta = std::fs::metadata(&canon).ok()?;
    let target_stat = stat_fingerprint(&canon)?;
    let stable_at_write = stat_is_stable_for_cache(&target_stat, now)
        && link_stat
            .as_ref()
            .is_none_or(|ls| stat_is_stable_for_cache(ls, now));
    let content_sha256 = if !stable_at_write {
        if target_meta.is_dir() {
            Some(dir_entries_digest(&canon)?)
        } else if target_meta.is_file() {
            Some(sha256_file_hex(&canon)?)
        } else {
            return None;
        }
    } else {
        None
    };
    Some(Some(ResolvedFileCheck {
        canonical_path: canon.to_string_lossy().into_owned(),
        link_stat,
        target_stat,
        stable_at_write,
        content_sha256,
    }))
}

fn verify_file_check(path: &Path, expected: Option<&ResolvedFileCheck>, now: (i64, u32)) -> bool {
    let Some(exp) = expected else {
        return matches!(
            std::fs::symlink_metadata(path),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                )
        );
    };
    let Ok(lmeta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let check_path: PathBuf = if let Some(ref exp_link_stat) = exp.link_stat {
        if !lmeta.file_type().is_symlink() {
            return false;
        }
        if lstat_fingerprint(path).as_ref() != Some(exp_link_stat) {
            return false;
        }
        let Ok(canon) = std::fs::canonicalize(path) else {
            return false;
        };
        if canon.to_string_lossy() != exp.canonical_path {
            return false;
        }
        canon
    } else {
        if lmeta.file_type().is_symlink() {
            return false;
        }
        path.to_path_buf()
    };
    let Some(cur_stat) = stat_fingerprint(&check_path) else {
        return false;
    };
    if cur_stat != exp.target_stat {
        return false;
    }
    if exp.stable_at_write && stat_is_stable_for_cache(&cur_stat, now) {
        return true;
    }
    let Some(ref exp_sha) = exp.content_sha256 else {
        return false;
    };
    let Ok(tmeta) = std::fs::metadata(&check_path) else {
        return false;
    };
    let cur_sha = if tmeta.is_dir() {
        dir_entries_digest(&check_path)
    } else if tmeta.is_file() {
        sha256_file_hex(&check_path)
    } else {
        None
    };
    cur_sha.as_deref() == Some(exp_sha.as_str())
}

fn verify_dir_check(check: &DirCheck, now: (i64, u32)) -> bool {
    let p = Path::new(&check.path);
    let Ok(lmeta) = std::fs::symlink_metadata(p) else {
        return false;
    };
    if lmeta.file_type().is_symlink() || !lmeta.is_dir() {
        return false;
    }
    let Some(cur_stat) = stat_fingerprint(p) else {
        return false;
    };
    if cur_stat != check.stat {
        return false;
    }
    if check.stable_at_write && stat_is_stable_for_cache(&cur_stat, now) {
        return true;
    }
    dir_entries_digest(p).as_deref() == Some(check.entries_sha256.as_str())
}

fn capture_walk_up_probes(
    start: &Utf8Path,
    rel: &str,
    now: (i64, u32),
) -> Option<(Utf8PathBuf, FileProbeList)> {
    let mut probes = Vec::new();
    for dir in start.ancestors() {
        let p = dir.join(rel);
        let check = capture_file_check(p.as_std_path(), now)?;
        let hit = check.is_some();
        probes.push((p.to_string(), check));
        if hit {
            return Some((p, probes));
        }
    }
    None
}

fn capture_vite_pj_probes(
    project_dir: &Utf8Path,
    vitest_pj: &Utf8Path,
    now: (i64, u32),
) -> Option<(Utf8PathBuf, FileProbeList)> {
    let mut probes = Vec::new();
    for dir in project_dir.ancestors() {
        let p = dir.join("node_modules/vite/package.json");
        let check = capture_file_check(p.as_std_path(), now)?;
        let hit = check.is_some();
        probes.push((p.to_string(), check));
        if hit {
            return Some((p, probes));
        }
    }
    let real = vitest_pj.parent()?.canonicalize_utf8().ok()?;
    for dir in real.ancestors() {
        let p = dir.join("node_modules/vite/package.json");
        let check = capture_file_check(p.as_std_path(), now)?;
        let hit = check.is_some();
        probes.push((p.to_string(), check));
        if hit {
            return Some((p, probes));
        }
    }
    None
}

fn verify_probe_list(probes: &[(String, Option<ResolvedFileCheck>)], now: (i64, u32)) -> bool {
    probes
        .iter()
        .all(|(p, exp)| verify_file_check(Path::new(p), exp.as_ref(), now))
}

fn node_options_non_empty(env: &ChildEnv) -> bool {
    env_var_pub(env, "NODE_OPTIONS").is_some_and(|v| !v.is_empty())
}

fn list_env_relevant(key: &str) -> bool {
    if key.starts_with("VCI_") {
        return false;
    }
    !matches!(
        key,
        "XDG_CACHE_HOME" | "TMPDIR" | "TEMP" | "TMP" | "OLDPWD" | "SHLVL" | "_"
    )
}

fn node_cache_key(node_bin: &NativeBinaryIdentity) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-vitest-node-v1\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(node_bin.canonical_path.as_bytes());
    hex::encode(h.finalize())
}

fn tools_cache_key(project_dir: &Utf8Path, node: &OsStr) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-vitest-tools-v1\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(project_dir.as_str().as_bytes());
    h.update(b"\0");
    h.update(os_name_bytes(node));
    hex::encode(h.finalize())
}

fn list_cache_key(project_dir: &Utf8Path, node: &OsStr, env: &ChildEnv) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-vitest-list-v1\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(project_dir.as_str().as_bytes());
    h.update(b"\0");
    h.update(os_name_bytes(node));
    h.update(b"\0");
    hash_env_matching(&mut h, env, list_env_relevant);
    hex::encode(h.finalize())
}

/// Strip JS/TS single-line (`//`) and block (`/* */`) comments while keeping
/// string literals intact so our conservative import/dynamic-API scanner does
/// not get fooled by comments.
fn strip_js_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' || b == b'"' || b == b'`' {
            let quote = b;
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == quote {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            out.push_str(&src[start..i]);
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
        } else {
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn read_quoted_literal(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    let quote = *bytes.get(start)?;
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    let mut i = start + 1;
    let mut buf = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            let next = *bytes.get(i + 1)?;
            buf.push(next);
            i += 2;
        } else if b == quote {
            let s = String::from_utf8(buf).ok()?;
            return Some((s, i + 1));
        } else if b == b'\n' || b == b'\r' {
            return None;
        } else {
            buf.push(b);
            i += 1;
        }
    }
    None
}

/// Conservatively inspect a JS/TS Vitest/Vite config (or helper module it
/// imports) for cacheability. Returns `None` (fail closed) if the config uses
/// in-source testing (`includeSource`), filesystem/glob APIs, or computed
/// dynamic imports/requires. Otherwise returns every static module specifier
/// referenced by `import`, `export ... from`, or `require`.
fn scan_js_config_specifiers(src: &str) -> Option<Vec<String>> {
    let clean = strip_js_comments(src);
    // Reject dynamic config patterns where test discovery depends on file
    // contents or arbitrary filesystem reads outside the tracked tree.
    for forbidden in [
        "includeSource",
        "node:fs",
        "\"fs\"",
        "'fs'",
        "readdir",
        "readFile",
        "statSync",
        "existsSync",
        "globSync",
        "fast-glob",
        "tinyglobby",
        "fg.",
    ] {
        if clean.contains(forbidden) {
            return None;
        }
    }

    let bytes = clean.as_bytes();
    let mut specs = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        // Skip string literals so keywords inside strings are ignored.
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let quote = bytes[i];
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == quote {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }

        if is_ident_byte(bytes[i]) {
            let word_start = i;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let word = &clean[word_start..i];
            let prev_is_dot = word_start > 0 && bytes[word_start - 1] == b'.';
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            match word {
                "from" if !prev_is_dot => {
                    if let Some((spec, end)) = read_quoted_literal(bytes, j) {
                        specs.push(spec);
                        i = end;
                    }
                }
                "import" if !prev_is_dot => {
                    if j < bytes.len() && (bytes[j] == b'\'' || bytes[j] == b'"') {
                        if let Some((spec, end)) = read_quoted_literal(bytes, j) {
                            specs.push(spec);
                            i = end;
                        }
                    } else if j < bytes.len() && bytes[j] == b'(' {
                        // Dynamic `import(...)`: allow only a static string literal.
                        let mut k = j + 1;
                        while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        let (spec, end) = read_quoted_literal(bytes, k)?;
                        let mut m = end;
                        while m < bytes.len() && bytes[m].is_ascii_whitespace() {
                            m += 1;
                        }
                        if bytes.get(m) != Some(&b')') && bytes.get(m) != Some(&b',') {
                            return None;
                        }
                        specs.push(spec);
                        i = end;
                    }
                }
                "require" if !prev_is_dot && j < bytes.len() && bytes[j] == b'(' => {
                    let mut k = j + 1;
                    while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    let (spec, end) = read_quoted_literal(bytes, k)?;
                    let mut m = end;
                    while m < bytes.len() && bytes[m].is_ascii_whitespace() {
                        m += 1;
                    }
                    if bytes.get(m) != Some(&b')') {
                        return None;
                    }
                    specs.push(spec);
                    i = end;
                }
                _ => {}
            }
        } else {
            i += 1;
        }
    }
    Some(specs)
}

fn resolve_local_config_import(
    base_dir: &Utf8Path,
    spec: &str,
    now: (i64, u32),
    checks: &mut BTreeMap<String, Option<ResolvedFileCheck>>,
) -> Option<Utf8PathBuf> {
    let raw = if let Some(rest) = spec.strip_prefix("file://") {
        Utf8PathBuf::from(rest)
    } else if spec.starts_with('/') {
        Utf8PathBuf::from(spec)
    } else {
        base_dir.join(spec)
    };
    let mut candidates = Vec::new();
    candidates.push(raw.clone());
    // TypeScript ESM configs may import `./helper.js` when `./helper.ts` is on disk.
    for (js_ext, ts_ext) in [(".js", ".ts"), (".mjs", ".mts"), (".cjs", ".cts")] {
        if let Some(stem) = raw.as_str().strip_suffix(js_ext) {
            candidates.push(Utf8PathBuf::from(format!("{stem}{ts_ext}")));
        }
    }
    for ext in CONFIG_RESOLVE_EXTS {
        candidates.push(Utf8PathBuf::from(format!("{raw}{ext}")));
    }
    for ext in CONFIG_RESOLVE_EXTS {
        candidates.push(raw.join(format!("index{ext}")));
    }
    for cand in candidates {
        let std_p = cand.as_std_path();
        if std_p.is_file() {
            let check = capture_file_check(std_p, now)?;
            checks.insert(cand.to_string(), check);
            return Some(cand);
        } else if !std_p.is_dir() {
            checks.entry(cand.to_string()).or_insert(None);
        }
    }
    None
}

fn track_js_config_graph(
    config_path: &Utf8Path,
    now: (i64, u32),
    checks: &mut BTreeMap<String, Option<ResolvedFileCheck>>,
    visited: &mut BTreeSet<String>,
    depth: usize,
) -> Option<()> {
    if depth > MAX_CONFIG_IMPORT_DEPTH {
        return None;
    }
    let key = config_path.to_string();
    if !visited.insert(key) {
        return Some(());
    }
    let text = std::fs::read_to_string(config_path).ok()?;
    let specs = scan_js_config_specifiers(&text)?;
    let base_dir = config_path.parent()?;
    for spec in specs {
        if spec.starts_with("./")
            || spec.starts_with("../")
            || spec.starts_with('/')
            || spec.starts_with("file:")
        {
            let target = resolve_local_config_import(base_dir, &spec, now, checks)?;
            if target.extension() != Some("json") {
                track_js_config_graph(&target, now, checks, visited, depth + 1)?;
            }
        } else if spec.starts_with('#') || spec.starts_with("@/") || spec.starts_with("~/") {
            // Subpath imports or custom path aliases can point to local files.
            return None;
        }
    }
    Some(())
}

fn track_tsconfig_extends(
    tsconfig_path: &Utf8Path,
    now: (i64, u32),
    checks: &mut BTreeMap<String, Option<ResolvedFileCheck>>,
    depth: usize,
) -> Option<()> {
    if depth > MAX_CONFIG_IMPORT_DEPTH {
        return Some(());
    }
    let Ok(text) = std::fs::read_to_string(tsconfig_path) else {
        return Some(());
    };
    let clean = strip_js_comments(&text);
    let Ok(val) = serde_json::from_str::<Value>(&clean) else {
        // JSONC with trailing commas: conservatively bail out if "extends" is present.
        return (!clean.contains("\"extends\"")).then_some(());
    };
    let Some(ext) = val.get("extends") else {
        return Some(());
    };
    let mut specs = Vec::new();
    match ext {
        Value::String(s) => specs.push(s.as_str()),
        Value::Array(arr) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    specs.push(s);
                }
            }
        }
        _ => return None,
    }
    let base_dir = tsconfig_path.parent()?;
    for spec in specs {
        if spec.starts_with("./") || spec.starts_with("../") || spec.starts_with('/') {
            let base = if spec.starts_with('/') {
                Utf8PathBuf::from(spec)
            } else {
                base_dir.join(spec)
            };
            let candidates = [
                base.clone(),
                Utf8PathBuf::from(format!("{base}.json")),
                base.join("tsconfig.json"),
            ];
            let mut found = None;
            for cand in candidates {
                if cand.as_std_path().is_file() {
                    let check = capture_file_check(cand.as_std_path(), now)?;
                    checks.insert(cand.to_string(), check);
                    found = Some(cand);
                    break;
                } else {
                    checks.entry(cand.to_string()).or_insert(None);
                }
            }
            let target = found?;
            track_tsconfig_extends(&target, now, checks, depth + 1)?;
        }
    }
    Some(())
}

/// Recursively walk `project_dir` capturing `DirCheck` for every directory
/// outside `SKIP_WALK_DIRS`. Fails closed (`None`) if any symlinked directory
/// is encountered or if the directory count exceeds `MAX_WALKED_DIRS`.
fn capture_project_dir_checks(project_dir: &Utf8Path, now: (i64, u32)) -> Option<Vec<DirCheck>> {
    let mut out = Vec::new();
    let mut stack = vec![project_dir.to_owned()];
    while let Some(dir) = stack.pop() {
        if out.len() >= MAX_WALKED_DIRS {
            return None;
        }
        let std_dir = dir.as_std_path();
        let lmeta = std::fs::symlink_metadata(std_dir).ok()?;
        if lmeta.file_type().is_symlink() || !lmeta.is_dir() {
            return None;
        }
        let stat = stat_fingerprint(std_dir)?;
        let stable_at_write = stat_is_stable_for_cache(&stat, now);
        let entries_sha256 = dir_entries_digest(std_dir)?;
        out.push(DirCheck {
            path: dir.to_string(),
            stat,
            stable_at_write,
            entries_sha256,
        });

        let mut subdirs = Vec::new();
        for ent in std::fs::read_dir(std_dir).ok()? {
            let ent = ent.ok()?;
            let name = ent.file_name();
            let name_str = name.to_str()?;
            if SKIP_WALK_DIRS.contains(&name_str) {
                continue;
            }
            let ft = ent.file_type().ok()?;
            let child = dir.join(name_str);
            if ft.is_symlink() {
                // Fail closed on symlinked directories (or broken symlinks) inside the project tree.
                let Ok(tmeta) = std::fs::metadata(child.as_std_path()) else {
                    return None;
                };
                if tmeta.is_dir() {
                    return None;
                }
            } else if ft.is_dir() {
                subdirs.push(child);
            }
        }
        subdirs.sort();
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Some(out)
}

fn collect_manifest_checks(
    project_dir: &Utf8Path,
    stop_root: &Utf8Path,
    now: (i64, u32),
) -> Option<Vec<(String, Option<ResolvedFileCheck>)>> {
    let mut map = BTreeMap::new();
    for dir in ancestors_up_to(project_dir, stop_root) {
        let pj = dir.join("package.json");
        map.insert(pj.to_string(), capture_file_check(pj.as_std_path(), now)?);
        for lock in LOCKFILE_NAMES {
            let p = dir.join(lock);
            map.insert(p.to_string(), capture_file_check(p.as_std_path(), now)?);
        }
    }
    Some(map.into_iter().collect())
}

impl VitestAdapter {
    /// `project_dir` must be absolute (it is canonicalised if possible).
    pub fn new(project_dir: &Utf8Path) -> Self {
        let raw_project_dir = project_dir.to_owned();
        let project_dir = project_dir
            .canonicalize_utf8()
            .unwrap_or_else(|_| project_dir.to_owned());
        let node = std::env::var_os(NODE_ENV)
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "node".into());
        Self {
            project_dir,
            raw_project_dir,
            node,
            js_plugin: None,
        }
    }

    /// Use this `@vci/vitest` package directory instead of looking it up.
    pub fn with_js_plugin(mut self, dir: impl Into<Utf8PathBuf>) -> Self {
        self.js_plugin = Some(dir.into());
        self
    }

    fn vitest_bin(&self) -> Result<Utf8PathBuf, AdapterError> {
        walk_up_find(&self.project_dir, "node_modules/vitest/vitest.mjs").ok_or_else(|| {
            AdapterError::NotFound(format!(
                "vitest is not installed (no node_modules/vitest/vitest.mjs above {})",
                self.project_dir
            ))
        })
    }

    fn node_cmd(&self) -> Command {
        let mut c = Command::new(&self.node);
        c.current_dir(&self.project_dir);
        c
    }

    /// Write the wrapper config into `dir`; returns its path.
    pub fn write_wrapper(
        &self,
        plugin_dir: &Utf8Path,
        dir: &Utf8Path,
    ) -> Result<Utf8PathBuf, AdapterError> {
        let _s = vci_core::span!(info, "vci.adapter.write_wrapper", adapter = "vitest");
        let index = index_module(plugin_dir)?;
        let index_url = path_to_file_url(&index);
        let config_file = find_user_config(&self.project_dir);
        let out_file = if dir.is_absolute() {
            dir.join("vitest.config.vci.mjs")
        } else {
            Utf8PathBuf::from_path_buf(std::env::current_dir()?)
                .map_err(|p| AdapterError::NotFound(format!("non-UTF-8 cwd {p:?}")))?
                .join(dir)
                .join("vitest.config.vci.mjs")
        };
        if let Some(parent) = out_file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let source = render_wrapper_source(&self.project_dir, config_file.as_deref(), &index_url)?;
        std::fs::write(&out_file, source)?;
        Ok(out_file)
    }

    fn vitest_cache_dirs(&self, env: &ChildEnv, bucket: &str) -> Vec<Utf8PathBuf> {
        if env.is_some()
            && env_var_pub(env, "XDG_CACHE_HOME").is_none()
            && let Some(host_xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty())
        {
            let mut vars = vec![(OsString::from("XDG_CACHE_HOME"), host_xdg)];
            if let Some(home) = env_var_pub(env, "HOME").or_else(|| std::env::var_os("HOME")) {
                vars.push((OsString::from("HOME"), home));
            }
            #[cfg(windows)]
            if let Some(local) =
                env_var_pub(env, "LOCALAPPDATA").or_else(|| std::env::var_os("LOCALAPPDATA"))
            {
                vars.push((OsString::from("LOCALAPPDATA"), local));
            }
            return probe_cache_dirs(
                &self.project_dir,
                &self.raw_project_dir,
                &Some(vars),
                bucket,
            );
        }
        probe_cache_dirs(&self.project_dir, &self.raw_project_dir, env, bucket)
    }

    fn read_node_version_cache(&self, env: &ChildEnv) -> Option<String> {
        if !cfg!(unix)
            || probe_cache_disabled(env, VITEST_PROBE_CACHE_ENV)
            || node_options_non_empty(env)
        {
            return None;
        }
        let now = current_unix_time()?;
        let node_bin = resolve_native_executable(&self.node, env)?;
        if !stat_is_stable_for_cache(&node_bin.stat, now) {
            return None;
        }
        let key = node_cache_key(&node_bin);
        let dirs = self.vitest_cache_dirs(env, VITEST_NODE_CACHE_BUCKET);
        let entry: NodeVersionCacheEntry = read_checked_cache(&dirs, &key)?;
        if !entry.stable_at_write || entry.node_bin != node_bin {
            return None;
        }
        Some(entry.node_version)
    }

    fn write_node_version_cache(&self, env: &ChildEnv, node_version: &str) {
        if !cfg!(unix)
            || probe_cache_disabled(env, VITEST_PROBE_CACHE_ENV)
            || node_options_non_empty(env)
        {
            return;
        }
        let Some(now) = current_unix_time() else {
            return;
        };
        let Some(node_bin) = resolve_native_executable(&self.node, env) else {
            return;
        };
        let stable_at_write = stat_is_stable_for_cache(&node_bin.stat, now);
        if !stable_at_write {
            return;
        }
        let key = node_cache_key(&node_bin);
        let dirs = self.vitest_cache_dirs(env, VITEST_NODE_CACHE_BUCKET);
        let entry = NodeVersionCacheEntry {
            node_bin,
            stable_at_write,
            node_version: node_version.to_owned(),
        };
        write_checked_cache(&dirs, &key, &entry);
    }

    fn read_tools_cache(&self, env: &ChildEnv) -> Option<ToolVersions> {
        if !cfg!(unix)
            || probe_cache_disabled(env, VITEST_PROBE_CACHE_ENV)
            || node_options_non_empty(env)
        {
            return None;
        }
        let now = current_unix_time()?;
        let key = tools_cache_key(&self.project_dir, &self.node);
        let dirs = self.vitest_cache_dirs(env, VITEST_TOOLS_CACHE_BUCKET);
        let entry: VitestToolsCacheEntry = read_checked_cache(&dirs, &key)?;
        if stop_root_for(&self.project_dir).as_str() != entry.stop_root {
            return None;
        }
        let node_bin = resolve_native_executable(&self.node, env)?;
        if !entry.node_stable_at_write
            || !stat_is_stable_for_cache(&node_bin.stat, now)
            || entry.node_bin != node_bin
        {
            return None;
        }
        if !verify_probe_list(&entry.vitest_pj_probes, now)
            || !verify_probe_list(&entry.vite_pj_probes, now)
            || !verify_probe_list(&entry.manifest_checks, now)
        {
            return None;
        }
        Some(ToolVersions {
            node: entry.node,
            runner: entry.runner,
            bundler: entry.bundler,
            ..Default::default()
        })
    }

    fn write_tools_cache(&self, env: &ChildEnv, versions: &ToolVersions) {
        if !cfg!(unix)
            || probe_cache_disabled(env, VITEST_PROBE_CACHE_ENV)
            || node_options_non_empty(env)
        {
            return;
        }
        let Some(now) = current_unix_time() else {
            return;
        };
        let Some(node_bin) = resolve_native_executable(&self.node, env) else {
            return;
        };
        let node_stable_at_write = stat_is_stable_for_cache(&node_bin.stat, now);
        if !node_stable_at_write {
            return;
        }
        let stop_root = stop_root_for(&self.project_dir);
        let Some((vitest_pj, vitest_pj_probes)) =
            capture_walk_up_probes(&self.project_dir, "node_modules/vitest/package.json", now)
        else {
            return;
        };
        let Some((_, vite_pj_probes)) = capture_vite_pj_probes(&self.project_dir, &vitest_pj, now)
        else {
            return;
        };
        let Some(manifest_checks) = collect_manifest_checks(&self.project_dir, &stop_root, now)
        else {
            return;
        };
        let key = tools_cache_key(&self.project_dir, &self.node);
        let dirs = self.vitest_cache_dirs(env, VITEST_TOOLS_CACHE_BUCKET);
        let entry = VitestToolsCacheEntry {
            stop_root: stop_root.into_string(),
            node_bin,
            node_stable_at_write,
            vitest_pj_probes,
            vite_pj_probes,
            manifest_checks,
            node: versions.node.clone(),
            runner: versions.runner.clone(),
            bundler: versions.bundler.clone(),
        };
        write_checked_cache(&dirs, &key, &entry);
    }

    fn read_list_cache(&self, env: &ChildEnv) -> Option<Vec<ListedFile>> {
        if !cfg!(unix) || probe_cache_disabled(env, VITEST_PROBE_CACHE_ENV) {
            return None;
        }
        let now = current_unix_time()?;
        let key = list_cache_key(&self.project_dir, &self.node, env);
        let dirs = self.vitest_cache_dirs(env, VITEST_LIST_CACHE_BUCKET);
        let entry: VitestListCacheEntry = read_checked_cache(&dirs, &key)?;
        if stop_root_for(&self.project_dir).as_str() != entry.stop_root {
            return None;
        }
        let node_bin = resolve_native_executable(&self.node, env)?;
        if !entry.node_stable_at_write
            || !stat_is_stable_for_cache(&node_bin.stat, now)
            || entry.node_bin != node_bin
        {
            return None;
        }
        if !verify_probe_list(&entry.vitest_bin_probes, now)
            || !verify_probe_list(&entry.vitest_pj_probes, now)
            || !verify_probe_list(&entry.vite_pj_probes, now)
            || !verify_probe_list(&entry.file_checks, now)
        {
            return None;
        }
        if !entry.dir_checks.iter().all(|dc| verify_dir_check(dc, now)) {
            return None;
        }
        let mut out = Vec::with_capacity(entry.files.len());
        for f in entry.files {
            if !Path::new(&f.abs).is_file() {
                return None;
            }
            out.push(ListedFile {
                abs: Utf8PathBuf::from(f.abs),
                project: f.project,
            });
        }
        Some(out)
    }

    fn write_list_cache(&self, env: &ChildEnv, files: &[ListedFile]) {
        if !cfg!(unix) || probe_cache_disabled(env, VITEST_PROBE_CACHE_ENV) {
            return;
        }
        let Some(now) = current_unix_time() else {
            return;
        };
        let Some(node_bin) = resolve_native_executable(&self.node, env) else {
            return;
        };
        let node_stable_at_write = stat_is_stable_for_cache(&node_bin.stat, now);
        if !node_stable_at_write {
            return;
        }
        let stop_root = stop_root_for(&self.project_dir);
        let Some((_, vitest_bin_probes)) =
            capture_walk_up_probes(&self.project_dir, "node_modules/vitest/vitest.mjs", now)
        else {
            return;
        };
        let Some((vitest_pj, vitest_pj_probes)) =
            capture_walk_up_probes(&self.project_dir, "node_modules/vitest/package.json", now)
        else {
            return;
        };
        let Some((_, vite_pj_probes)) = capture_vite_pj_probes(&self.project_dir, &vitest_pj, now)
        else {
            return;
        };
        let Some(dir_checks) = capture_project_dir_checks(&self.project_dir, now) else {
            return;
        };
        let walked_dirs: BTreeSet<&str> = dir_checks.iter().map(|d| d.path.as_str()).collect();
        for f in files {
            let Some(parent) = f.abs.parent() else {
                return;
            };
            if !walked_dirs.contains(parent.as_str()) {
                // Fail closed if Vitest listed a test file outside the walked tree
                // (e.g., sibling workspace package or inside node_modules).
                return;
            }
        }

        let Some(file_checks) = self.capture_list_file_checks(&stop_root, now) else {
            return;
        };

        let key = list_cache_key(&self.project_dir, &self.node, env);
        let dirs = self.vitest_cache_dirs(env, VITEST_LIST_CACHE_BUCKET);
        let entry = VitestListCacheEntry {
            stop_root: stop_root.into_string(),
            node_bin,
            node_stable_at_write,
            vitest_bin_probes,
            vitest_pj_probes,
            vite_pj_probes,
            file_checks,
            dir_checks,
            files: files
                .iter()
                .map(|f| CachedListedFile {
                    abs: f.abs.to_string(),
                    project: f.project.clone(),
                })
                .collect(),
        };
        write_checked_cache(&dirs, &key, &entry);
    }

    fn capture_list_file_checks(
        &self,
        stop_root: &Utf8Path,
        now: (i64, u32),
    ) -> Option<Vec<(String, Option<ResolvedFileCheck>)>> {
        let mut checks: BTreeMap<String, Option<ResolvedFileCheck>> = BTreeMap::new();

        // Package manifests, lockfiles, node_modules dirs & sentinels, ancestor tsconfigs.
        for dir in ancestors_up_to(&self.project_dir, stop_root) {
            for rel in ["package.json", "node_modules", "tsconfig.json"]
                .into_iter()
                .chain(LOCKFILE_NAMES.iter().copied())
                .chain(NODE_MODULES_SENTINELS.iter().copied())
            {
                let p = dir.join(rel);
                checks.insert(p.to_string(), capture_file_check(p.as_std_path(), now)?);
            }
        }

        // Project-local Vitest, Vite, Workspace, and dotenv files.
        let mut active_js_configs = Vec::new();
        for name in CONFIG_NAMES {
            let p = self.project_dir.join(name);
            let check = capture_file_check(p.as_std_path(), now)?;
            let exists = check.is_some();
            checks.insert(p.to_string(), check);
            if exists {
                if WORKSPACE_CONFIG_NAMES.contains(name) {
                    let text = std::fs::read_to_string(&p).ok()?;
                    // Workspace referencing parent/sibling directories outside project_dir: fail closed.
                    if text.contains("..") {
                        return None;
                    }
                    if *name != "vitest.workspace.json" {
                        active_js_configs.push(p);
                    }
                } else {
                    active_js_configs.push(p);
                }
            }
        }
        for name in DOTENV_NAMES {
            let p = self.project_dir.join(name);
            checks.insert(p.to_string(), capture_file_check(p.as_std_path(), now)?);
        }

        // Project-local `tsconfig*.json` and `jsconfig.json` (plus relative `extends`).
        let jsconfig = self.project_dir.join("jsconfig.json");
        checks.insert(
            jsconfig.to_string(),
            capture_file_check(jsconfig.as_std_path(), now)?,
        );
        let mut tsconfigs = Vec::new();
        for ent in std::fs::read_dir(self.project_dir.as_std_path()).ok()? {
            let ent = ent.ok()?;
            let name = ent.file_name();
            let Some(s) = name.to_str() else {
                continue;
            };
            if s.starts_with("tsconfig") && s.ends_with(".json") {
                let p = self.project_dir.join(s);
                if p.as_std_path().is_file() {
                    checks.insert(p.to_string(), capture_file_check(p.as_std_path(), now)?);
                    tsconfigs.push(p);
                }
            }
        }
        for ts in tsconfigs {
            track_tsconfig_extends(&ts, now, &mut checks, 0)?;
        }

        // Statically verify every active JS/TS config is cacheable and track
        // any relative helper modules it imports.
        let mut visited = BTreeSet::new();
        for cfg in active_js_configs {
            track_js_config_graph(&cfg, now, &mut checks, &mut visited, 0)?;
        }

        Some(checks.into_iter().collect())
    }

    fn resolve_node_version(&self, env: &ChildEnv) -> Result<String, AdapterError> {
        if let Some(cached) = self.read_node_version_cache(env) {
            return Ok(cached);
        }
        let _s = vci_core::span!(info, "vci.adapter.tool", tool = "node --version");
        let mut cmd = self.node_cmd();
        cmd.arg("--version");
        apply_env(&mut cmd, env);
        let out = cmd.stdin(Stdio::null()).output()?;
        if !out.status.success() {
            return Err(AdapterError::Command {
                cmd: describe(&cmd),
                status: out.status.to_string(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
        }
        let node = String::from_utf8_lossy(&out.stdout)
            .trim()
            .trim_start_matches('v')
            .to_owned();
        self.write_node_version_cache(env, &node);
        Ok(node)
    }
}

impl Adapter for VitestAdapter {
    fn name(&self) -> &'static str {
        "vitest"
    }

    fn project_dir(&self) -> &Utf8Path {
        &self.project_dir
    }

    fn list_test_files(&self, env: &ChildEnv) -> Result<Vec<ListedFile>, AdapterError> {
        let _s = vci_core::span!(info, "vci.adapter.list_test_files", adapter = "vitest");
        if let Some(cached) = self.read_list_cache(env) {
            return Ok(cached);
        }
        let bin = self.vitest_bin()?;
        let tmp = tempfile::tempdir()?;
        let json_path = tmp.path().join("list.json");
        let mut cmd = self.node_cmd();
        cmd.arg(bin.as_str())
            .args(["list", "--filesOnly"])
            .arg(format!("--json={}", json_path.display()));
        apply_env(&mut cmd, env);
        let out = {
            let _t = vci_core::span!(info, "vci.adapter.tool", tool = "vitest list");
            cmd.stdin(Stdio::null()).output()?
        };
        if !out.status.success() {
            return Err(AdapterError::Command {
                cmd: describe(&cmd),
                status: out.status.to_string(),
                stderr: format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
            });
        }
        let text = std::fs::read_to_string(&json_path)?;
        let v: Value = serde_json::from_str(&text).map_err(|e| AdapterError::Parse {
            what: "vitest list --json".into(),
            detail: e.to_string(),
        })?;
        let arr = v.as_array().ok_or_else(|| AdapterError::Parse {
            what: "vitest list --json".into(),
            detail: "not an array".into(),
        })?;
        let mut files = Vec::new();
        for item in arr {
            let file =
                item.get("file")
                    .and_then(Value::as_str)
                    .ok_or_else(|| AdapterError::Parse {
                        what: "vitest list --json".into(),
                        detail: format!("entry without file: {item}"),
                    })?;
            let p = Utf8Path::new(file);
            let abs = if p.is_absolute() {
                p.to_owned()
            } else {
                self.project_dir.join(p)
            };
            let project = item
                .get("projectName")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            files.push(ListedFile { abs, project });
        }
        self.write_list_cache(env, &files);
        Ok(files)
    }

    fn tool_versions(&self) -> Result<ToolVersions, AdapterError> {
        self.tool_versions_with_env(&None)
    }

    fn tool_versions_with_env(&self, env: &ChildEnv) -> Result<ToolVersions, AdapterError> {
        let _s = vci_core::span!(info, "vci.adapter.tool_versions", adapter = "vitest");
        if let Some(cached) = self.read_tools_cache(env) {
            return Ok(cached);
        }
        let node = self.resolve_node_version(env)?;
        let vitest_pj = walk_up_find(&self.project_dir, "node_modules/vitest/package.json")
            .ok_or_else(|| AdapterError::NotFound("vitest package.json".into()))?;
        let runner = package_version(&vitest_pj)?;
        // Same lookup order as the collector: vite resolved from the project
        // root first, then from vitest's own location.
        let vite_pj = walk_up_find(&self.project_dir, "node_modules/vite/package.json")
            .or_else(|| {
                let real = vitest_pj.parent()?.canonicalize_utf8().ok()?;
                walk_up_find(&real, "node_modules/vite/package.json")
            })
            .ok_or_else(|| AdapterError::NotFound("vite package.json".into()))?;
        let bundler = package_version(&vite_pj)?;
        let versions = ToolVersions {
            node,
            runner,
            bundler,
            ..Default::default()
        };
        self.write_tools_cache(env, &versions);
        Ok(versions)
    }

    fn canonical_argv(&self, project_dir_rel_to_repo: &str, project_rel: &str) -> Vec<String> {
        vec![
            "vitest".into(),
            "run".into(),
            "--root".into(),
            project_dir_rel_to_repo.into(),
            project_rel.into(),
        ]
    }

    fn config_candidates(&self) -> Vec<Utf8PathBuf> {
        CONFIG_NAMES
            .iter()
            .map(|n| self.project_dir.join(n))
            .collect()
    }

    fn snapshot_candidates(&self, test_abs: &Utf8Path) -> Vec<Utf8PathBuf> {
        match (test_abs.parent(), test_abs.file_name()) {
            (Some(dir), Some(name)) => vec![dir.join("__snapshots__").join(format!("{name}.snap"))],
            _ => vec![],
        }
    }

    fn collector_dirs(&self) -> Vec<Utf8PathBuf> {
        match &self.js_plugin {
            Some(p) => p.canonicalize_utf8().ok().into_iter().collect(),
            None => find_js_plugin(&self.project_dir).ok().into_iter().collect(),
        }
    }

    fn builtin_hash(&self) -> &'static [&'static str] {
        VITEST_HASH
    }

    fn builtin_ignore(&self) -> &'static [&'static str] {
        VITEST_IGNORE
    }

    fn run_collect(&self, files: &[String], env: &ChildEnv) -> Result<RunOutput, AdapterError> {
        let bin = self.vitest_bin()?;
        let plugin = match &self.js_plugin {
            Some(p) => p.canonicalize_utf8().unwrap_or_else(|_| p.clone()),
            None => find_js_plugin(&self.project_dir)?,
        };
        let wrapper_dir = tempfile::Builder::new().prefix("vci-wrapper-").tempdir()?;
        let out_dir = tempfile::Builder::new().prefix("vci-out-").tempdir()?;
        let wrapper_dir_p = Utf8Path::from_path(wrapper_dir.path())
            .ok_or_else(|| AdapterError::NotFound("non-UTF-8 temp dir".into()))?;
        let out_dir_p = Utf8Path::from_path(out_dir.path())
            .ok_or_else(|| AdapterError::NotFound("non-UTF-8 temp dir".into()))?;
        let wrapper = self.write_wrapper(&plugin, wrapper_dir_p)?;
        let main_preload = main_preload_module(&plugin)?;

        let mut cmd = self.node_cmd();
        cmd.arg("--import")
            .arg(file_url(&main_preload))
            .arg(bin.as_str())
            .arg("run")
            .arg("--config")
            .arg(wrapper.as_str())
            .args(files);
        apply_env(&mut cmd, env);
        cmd.env("VCI_OUT", out_dir_p.as_str());
        // Vitest's own output goes to our stderr so that stdout stays clean for
        // machine-readable output of the CLI.
        cmd.stdin(Stdio::null()).stdout(std::io::stderr());
        let status = {
            let _t = vci_core::span!(info, "vci.adapter.tool", tool = "vitest run");
            cmd.status()?
        };
        let files = parse_jsonl_dir(out_dir_p)?;
        Ok(RunOutput {
            exit_code: status.code(),
            files,
        })
    }

    fn run_plain(&self, files: &[String], env: &ChildEnv) -> Result<Option<i32>, AdapterError> {
        let bin = self.vitest_bin()?;
        let mut cmd = self.node_cmd();
        cmd.arg(bin.as_str()).arg("run").args(files);
        apply_env(&mut cmd, env);
        cmd.stdin(Stdio::null()).stdout(std::io::stderr());
        Ok(cmd.status()?.code())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_url_escapes() {
        assert_eq!(
            file_url(Utf8Path::new("/a b/c#d.js")),
            "file:///a%20b/c%23d.js"
        );
    }

    #[test]
    fn path_to_file_url_matches_node() {
        assert_eq!(
            path_to_file_url(Utf8Path::new("/a b/c#d.js")),
            "file:///a%20b/c%23d.js"
        );
        assert_eq!(
            path_to_file_url(Utf8Path::new("/tmp/@vci/vitest/src/index.js")),
            "file:///tmp/@vci/vitest/src/index.js"
        );
        assert_eq!(
            path_to_file_url(Utf8Path::new("/tmp/a+b~c[d]/café.js")),
            "file:///tmp/a+b%7Ec%5Bd%5D/caf%C3%A9.js"
        );
        assert_eq!(
            path_to_file_url(Utf8Path::new("/tmp/a:b=c,d;e!f$g&h'i(j)k*l")),
            "file:///tmp/a:b=c,d;e!f$g&h'i(j)k*l"
        );
    }

    #[test]
    fn snapshot_candidates_follow_vitest_layout() {
        let a = VitestAdapter::new(Utf8Path::new("/nonexistent/proj"));
        assert_eq!(
            a.snapshot_candidates(Utf8Path::new("/p/src/b.test.ts")),
            vec![Utf8PathBuf::from("/p/src/__snapshots__/b.test.ts.snap")]
        );
        assert_eq!(
            a.canonical_argv(".", "src/b.test.ts"),
            ["vitest", "run", "--root", ".", "src/b.test.ts"]
        );
        assert!(
            a.config_candidates()
                .iter()
                .any(|p| p.ends_with("vitest.config.ts"))
        );
    }

    #[test]
    fn config_scanner_accepts_static_and_rejects_dynamic_or_insource() {
        let simple = r#"
            import { defineConfig } from "vitest/config";
            // includeSource in a comment should not trip the scanner
            export default defineConfig({ test: { include: ["src/**/*.test.ts"] } });
        "#;
        assert_eq!(
            scan_js_config_specifiers(simple),
            Some(vec!["vitest/config".to_owned()])
        );

        let with_local = r#"
            import base from "./vitest.base";
            const extra = require("../shared/extra");
            export default { ...base, ...extra };
        "#;
        assert_eq!(
            scan_js_config_specifiers(with_local),
            Some(vec![
                "./vitest.base".to_owned(),
                "../shared/extra".to_owned()
            ])
        );

        assert_eq!(
            scan_js_config_specifiers(
                "export default { test: { includeSource: ['src/**/*.ts'] } };"
            ),
            None
        );
        assert_eq!(
            scan_js_config_specifiers("import fs from 'node:fs'; export default {};"),
            None
        );
        assert_eq!(
            scan_js_config_specifiers("const m = await import(dynamicPath); export default m;"),
            None
        );
        assert_eq!(
            scan_js_config_specifiers("const m = require(getPath()); export default m;"),
            None
        );
    }

    #[test]
    fn stat_is_stable_for_cache_rejects_future_and_racy_timestamps() {
        let mk = |ms, mns, cs, cns| StatFingerprint {
            dev: 1,
            ino: 2,
            size: 100,
            mtime_sec: ms,
            mtime_nsec: mns,
            ctime_sec: cs,
            ctime_nsec: cns,
            mode: 0o100644,
        };
        let now = (1_700_000_000, 500_000_000);
        assert!(!stat_is_stable_for_cache(
            &mk(now.0 + 1, 0, now.0 - 5, 1),
            now
        ));
        assert!(!stat_is_stable_for_cache(
            &mk(now.0, now.1 - 5_000_000, now.0, now.1 - 5_000_000),
            now
        ));
        assert!(stat_is_stable_for_cache(
            &mk(now.0, now.1 - 25_000_000, now.0, now.1 - 25_000_000),
            now
        ));
        // Coarse 1-second timestamp (nsec == 0) requires >= 2s margin.
        assert!(!stat_is_stable_for_cache(
            &mk(now.0 - 1, 0, now.0 - 1, 0),
            now
        ));
        assert!(stat_is_stable_for_cache(
            &mk(now.0 - 2, 0, now.0 - 2, 0),
            now
        ));
    }

    #[test]
    fn racy_same_tick_file_and_dir_mutation_is_caught_via_digest() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let dir = root.join("src");
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = root.join("vitest.config.ts");
        std::fs::write(&cfg, "export default { test: { include: ['a'] } };\n").unwrap();

        let now = current_unix_time().unwrap();
        let file_check = capture_file_check(cfg.as_std_path(), now).unwrap().unwrap();
        assert!(!file_check.stable_at_write);
        assert!(file_check.content_sha256.is_some());
        assert!(verify_file_check(cfg.as_std_path(), Some(&file_check), now));

        // Same-length overwrite inside the same timestamp tick must fail verification.
        std::fs::write(&cfg, "export default { test: { include: ['b'] } };\n").unwrap();
        assert!(!verify_file_check(
            cfg.as_std_path(),
            Some(&file_check),
            (now.0 + 10, now.1)
        ));

        // Same for directory entries within the racy window.
        let dir_checks = capture_project_dir_checks(&root, now).unwrap();
        let src_check = dir_checks
            .iter()
            .find(|d| d.path == dir.as_str())
            .unwrap()
            .clone();
        assert!(!src_check.stable_at_write);
        assert!(verify_dir_check(&src_check, now));
        std::fs::write(dir.join("new.test.ts"), "").unwrap();
        assert!(!verify_dir_check(&src_check, (now.0 + 10, now.1)));
    }
}
