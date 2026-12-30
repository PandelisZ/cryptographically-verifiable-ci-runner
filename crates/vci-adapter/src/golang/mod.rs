//! Go adapter: the unit is a package (a directory with `_test.go` files),
//! run with `go test`. Test ids are the package directories.
//!
//! What a package's test depends on comes from two sources:
//!
//! * compile time, `go list -e -deps -test -json`: the import closure of the
//!   test variants (see [`golist`]): every file of every package inside the
//!   repository (sources, embedded files, files build constraints exclude
//!   here), the directory listing of each such package and every go:embed
//!   tree, and external modules as `path@version` (the extracted module in
//!   the cache is checked against its go.sum hash first);
//! * run time, the test log of package os: every file opened (a directory
//!   open is a listing) or stat'ed, every environment variable looked up,
//!   every chdir. vci overlays `vci_testlog.go` into the standard library's
//!   internal/testlog (`go test -overlay`), which installs a logger when that
//!   package is initialised, before package os and so before any package
//!   initialiser or TestMain, and records `os.StartProcess` as `exec`. The
//!   same overlay patches a few functions of packages os and time that do not
//!   report to the log ([`hooks`]): symlink reads and creation, hard links,
//!   `os.Environ`, `File.Chdir`, the first use of the local time zone.
//!
//! Collection runs all requested packages in one `go test` process:
//!
//! ```text
//! TMPDIR=<fresh empty dir> VCI_GO_TESTLOG=<fresh empty dir>/ \
//!   go test -count=1 -json -overlay=<tmp>/overlay.json <pkgs...>
//! ```
//!
//! `go test` runs each package's test binary in its package directory, as
//! `vci ci` does (`go test -count=1 -json <pkgs>`, output converted back to
//! text). `-count=1` disables go's test cache (a cached result would not
//! run), and `-json` makes both runs verbose (`testing.Verbose()` is true in
//! both). Each test binary's overlaid `internal/testlog` creates its own log
//! file in `$VCI_GO_TESTLOG` (tagged with its package directory) and its own
//! private subdirectory under `$TMPDIR`, so packages never collide and files
//! created via `t.TempDir()` are isolated per package.

pub(crate) mod direct_env;
pub(crate) mod dirhash;
pub(crate) mod golist;
pub(crate) mod hooks;
pub(crate) mod scan;
pub(crate) mod scan_cache;
pub(crate) mod testlog;
pub(crate) mod wave;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{BufRead as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

#[cfg(test)]
use crate::cache_util::probe_cache_dirs;
use crate::cache_util::{
    GitRepo, NativeBinaryIdentity, StatFingerprint, apply_env, canonicalize_path_cached,
    canonicalize_utf8_cached, describe, env_var_ref, find_git_repo, find_git_root_fast,
    hash_env_matching, hash_optional_file, native_binary_identity_at, probe_cache_dirs_with_git,
    probe_cache_disabled, read_checked_cache, resolve_for_containment, resolve_native_executable,
    write_checked_cache,
};
use crate::{
    Adapter, AdapterError, ChildEnv, InstalledExternals, ListedFile, Observed, RunOutput,
    ToolVersions,
};
pub use golist::GO_NET_TAINT;

/// Env var naming the `go` binary (default: `go` on PATH).
pub const GO_BIN_ENV: &str = "VCI_GO";

/// Env var the overlaid logger writes its records to.
const TESTLOG_ENV: &str = "VCI_GO_TESTLOG";

/// The logger overlaid into internal/testlog.
const TESTLOG_SRC: &str = include_str!("vci_testlog.go");

/// Built-in ignore for Go (docs/ENV.md): where modules, the build cache and
/// the toolchain live and how modules are fetched, so that the go command
/// works. The modules and toolchain they lead to are checked directly.
pub const GO_IGNORE: &[&str] = &[
    "GOPATH",
    "GOROOT",
    "GOCACHE",
    "GOCACHEPROG",
    "GOMODCACHE",
    "GOENV",
    "GOPROXY",
    "GONOPROXY",
    "GOPRIVATE",
    "GONOSUMDB",
    "GONOSUMCHECK",
    "GOSUMDB",
    "GOINSECURE",
    "GOVCS",
    "GOAUTH",
    "GOTELEMETRY",
    "GOTELEMETRYDIR",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "SSH_AUTH_SOCK",
];

/// Hashed whenever present in loose mode (deprecated), where every variable
/// reaches the tests: vci 1.5's list of what the runtime reads where nothing
/// observes it, kept so that loose mode hashes what it did. Strict mode removes
/// these unless they are built-in or vci.toml lists them.
pub const GO_LOOSE_HASH: &[&str] = &[
    "GO*",
    "CGO_*",
    "!GOPATH",
    "!GOROOT",
    "!GOCACHE",
    "!GOCACHEPROG",
    "!GOMODCACHE",
    "!GOENV",
    "!GOPROXY",
    "!GONOPROXY",
    "!GOPRIVATE",
    "!GONOSUMDB",
    "!GONOSUMCHECK",
    "!GOSUMDB",
    "!GOINSECURE",
    "!GOVCS",
    "!GOAUTH",
    "!GOTELEMETRY",
    "!GOTELEMETRYDIR",
];

/// Built-in hash for Go (docs/ENV.md): what the go command, the compiler,
/// cgo's C toolchain and the runtime read where no test log sees it, and that
/// changes what is built or how it runs. Every other `GO*` variable
/// (`GOMAXPROCS`, `GOGC`, `GOWORK`, ...) is removed unless vci.toml lists it.
pub const GO_HASH: &[&str] = &[
    "ZONEINFO",
    "GOFLAGS",
    "GOEXPERIMENT",
    "GODEBUG",
    "GOTOOLCHAIN",
    "GOOS",
    "GOARCH",
    "GOAMD64",
    "GOARM",
    "GOARM64",
    "GO386",
    "GOPPC64",
    "GORISCV64",
    "GOMIPS",
    "GOMIPS64",
    "GOWASM",
    "CGO_*",
    "CC",
    "CXX",
    "AR",
    "CFLAGS",
    "CXXFLAGS",
    "CPPFLAGS",
    "LDFLAGS",
    "PKG_CONFIG*",
];

/// Read by package time through syscall.Getenv, which package os does not
/// log: reported as read by every package (hashed, set or not).
pub const GO_ALWAYS_READ_ENV: &[&str] = &["TZ", "ZONEINFO"];

/// Variables `go test` or vci set to per-run values: `PWD` (go test sets it
/// to the package directory; os.Getwd and filepath.Abs read it) and
/// `TMPDIR` (vci's fresh directory). Reads of them are not inputs, like
/// the checkout location in every adapter.
const RUN_SPECIFIC_ENV: &[&str] = &["PWD", "TMPDIR", TESTLOG_ENV];

/// Files outside the repository a test may open without that being an
/// input.
const HARMLESS_OUTSIDE: &[&str] = &["/dev/null"];

/// Every `go env` variable the adapter reads.
const GO_ENV_VARS: &[&str] = &[
    "GOVERSION",
    "GOOS",
    "GOARCH",
    "GOHOSTOS",
    "GOHOSTARCH",
    "GOROOT",
    "GOMOD",
    "GOMODCACHE",
    "GOWORK",
    "GOFLAGS",
    "CGO_ENABLED",
    "GOEXPERIMENT",
    "GOFIPS140",
    "GODEBUG",
    "GOAMD64",
    "GOARM64",
    "GOARM",
    "GO386",
    "GOPPC64",
    "GORISCV64",
    "GOMIPS",
    "GOMIPS64",
    "GOWASM",
];

/// `go env` settings recorded in the toolchain because they change what is
/// built on every platform.
const GO_ENV_RECORDED: &[&str] = &[
    "CGO_ENABLED",
    "GOEXPERIMENT",
    "GOFLAGS",
    "GOFIPS140",
    "GODEBUG",
];

/// The architecture level variable of each GOARCH.
fn arch_level_var(goarch: &str) -> Option<&'static str> {
    Some(match goarch {
        "amd64" => "GOAMD64",
        "arm64" => "GOARM64",
        "arm" => "GOARM",
        "386" => "GO386",
        "ppc64" | "ppc64le" => "GOPPC64",
        "riscv64" => "GORISCV64",
        "mips" | "mipsle" => "GOMIPS",
        "mips64" | "mips64le" => "GOMIPS64",
        "wasm" => "GOWASM",
        _ => return None,
    })
}

#[derive(Debug, Clone)]
pub(crate) struct GoEnv {
    pub(crate) versions: ToolVersions,
    pub(crate) vars: BTreeMap<String, String>,
}

type ModulesFlightSlot = Arc<OnceLock<Result<InstalledExternals, String>>>;
type DirEntriesArc = Arc<[(String, DirEntryKind)]>;
type AncestorDirStamps = Vec<(String, Option<StatFingerprint>)>;

#[derive(Debug, Clone)]
struct DirectModulesCache {
    go_mod_sha256: [u8; 32],
    go_sum_stat: Option<StatFingerprint>,
    stat_valid: bool,
    gomodcache: String,
    modules: InstalledExternals,
    dep_stamps: Vec<scan_cache::DirectModDepStamp>,
}

#[derive(Debug, Clone)]
struct CachedGoBinId {
    path_env: Option<OsString>,
    id: NativeBinaryIdentity,
}

#[derive(Debug, Clone)]
struct CachedCacheBaseDirs {
    xdg_cache_home: Option<OsString>,
    user_home: Option<OsString>,
    portable_bases: Vec<Utf8PathBuf>,
    non_portable_bases: Vec<Utf8PathBuf>,
}

/// The Go adapter.
#[derive(Debug)]
pub struct GoAdapter {
    raw_project_dir: Utf8PathBuf,
    project_dir: Utf8PathBuf,
    project_dir_is_canonical: bool,
    git_repo: OnceLock<Option<GitRepo>>,
    repo_root: OnceLock<Utf8PathBuf>,
    go: OsString,
    probe: OnceLock<Result<GoEnv, String>>,
    direct_probe_flight: Mutex<()>,
    direct_modules_flight: Mutex<()>,
    direct_plan_cache_flight: Mutex<()>,
    direct_plan_mem: Mutex<Option<(String, Option<scan_cache::ValidatedDirectPlan>)>>,
    direct_plan_persisted: Mutex<Option<(String, bool, bool)>>,
    direct_plan_write_dirs: Mutex<Option<(Utf8PathBuf, Vec<Utf8PathBuf>)>>,
    list_in_flight: AtomicUsize,
    root_entries: OnceLock<Option<DirEntriesArc>>,
    root_dir_full: OnceLock<Option<(StatFingerprint, DirEntriesArc)>>,
    ancestor_go_work: OnceLock<bool>,
    ancestor_dir_stamps: OnceLock<Option<AncestorDirStamps>>,
    ancestor_go_work_sum: OnceLock<bool>,
    vendor_present: OnceLock<bool>,
    direct_go_mod_bytes: OnceLock<Option<Arc<Vec<u8>>>>,
    direct_go_mod_full: OnceLock<Option<(StatFingerprint, Arc<Vec<u8>>)>>,
    goroot_env_sha256: Mutex<Option<(String, Option<String>)>>,
    go_bin_id_cache: Mutex<Option<CachedGoBinId>>,
    cache_base_dirs: Mutex<Option<CachedCacheBaseDirs>>,
    goroot_check: Mutex<Option<(String, GoRootCheck)>>,
    direct_modules_mem: Mutex<Option<DirectModulesCache>>,
    modules_mem: Mutex<Option<(String, InstalledExternals)>>,
    modules_flight: Mutex<BTreeMap<String, ModulesFlightSlot>>,
    #[cfg(test)]
    spawns: AtomicUsize,
}

fn utf8_tmp(t: &tempfile::TempDir) -> Result<Utf8PathBuf, AdapterError> {
    let p = canonicalize_path_cached(t.path())?;
    Utf8PathBuf::from_path_buf(p)
        .map_err(|p| AdapterError::NotFound(format!("non-UTF-8 temp dir {p:?}")))
}

/// `./b` for the package directory `b` (project-relative), `.` for the
/// module root.
fn pkg_arg(rel: &str) -> String {
    if rel == "." || rel.is_empty() {
        ".".to_owned()
    } else {
        format!("./{}", rel.trim_start_matches("./"))
    }
}

/// Lexical path from `base` to `target` (both absolute), with `..` as needed.
fn relative_to(base: &Utf8Path, target: &Utf8Path) -> String {
    let b: Vec<&str> = base.components().map(|c| c.as_str()).collect();
    let t: Vec<&str> = target.components().map(|c| c.as_str()).collect();
    let common = b.iter().zip(&t).take_while(|(x, y)| x == y).count();
    let mut parts: Vec<&str> = vec![".."; b.len() - common];
    parts.extend(&t[common..]);
    if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    }
}

/// Remove `.`/`..` components when that is what the kernel does too: a `..`
/// is only resolved lexically when the directory it leaves is a real
/// directory, not a symlink. Otherwise the path is returned unchanged (and
/// then refused as unrepresentable).
pub(crate) fn normalise(p: &Utf8Path) -> Utf8PathBuf {
    if !p.components().any(|c| {
        matches!(
            c,
            camino::Utf8Component::ParentDir | camino::Utf8Component::CurDir
        )
    }) {
        return p.to_owned();
    }
    let mut out = Utf8PathBuf::new();
    for c in p.components() {
        match c {
            camino::Utf8Component::CurDir => {}
            camino::Utf8Component::ParentDir => {
                match std::fs::symlink_metadata(&out) {
                    Ok(m) if m.is_dir() => {}
                    _ => return p.to_owned(),
                }
                out.pop();
            }
            other => out.push(other.as_str()),
        }
    }
    out
}

impl GoAdapter {
    /// `project_dir` must be absolute (it is canonicalised if possible).
    pub fn new(project_dir: &Utf8Path) -> Self {
        let raw_project_dir = project_dir.to_owned();
        let (project_dir, project_dir_is_canonical) = match canonicalize_utf8_cached(project_dir) {
            Ok(canon) => (canon, true),
            Err(_) => (project_dir.to_owned(), false),
        };
        let go = env_var_ref(&None, GO_BIN_ENV)
            .filter(|v| !v.is_empty())
            .map(std::borrow::Cow::into_owned)
            .unwrap_or_else(|| "go".into());
        Self {
            raw_project_dir,
            project_dir,
            project_dir_is_canonical,
            git_repo: OnceLock::new(),
            repo_root: OnceLock::new(),
            go,
            probe: OnceLock::new(),
            direct_probe_flight: Mutex::new(()),
            direct_modules_flight: Mutex::new(()),
            direct_plan_cache_flight: Mutex::new(()),
            direct_plan_mem: Mutex::new(None),
            direct_plan_persisted: Mutex::new(None),
            direct_plan_write_dirs: Mutex::new(None),
            list_in_flight: AtomicUsize::new(0),
            root_entries: OnceLock::new(),
            root_dir_full: OnceLock::new(),
            ancestor_go_work: OnceLock::new(),
            ancestor_dir_stamps: OnceLock::new(),
            ancestor_go_work_sum: OnceLock::new(),
            vendor_present: OnceLock::new(),
            direct_go_mod_bytes: OnceLock::new(),
            direct_go_mod_full: OnceLock::new(),
            goroot_env_sha256: Mutex::new(None),
            go_bin_id_cache: Mutex::new(None),
            cache_base_dirs: Mutex::new(None),
            goroot_check: Mutex::new(None),
            direct_modules_mem: Mutex::new(None),
            modules_mem: Mutex::new(None),
            modules_flight: Mutex::new(BTreeMap::new()),
            #[cfg(test)]
            spawns: AtomicUsize::new(0),
        }
    }

    fn repo_root(&self) -> &Utf8Path {
        self.repo_root
            .get_or_init(|| {
                if let Some(Some(entries)) = self.root_entries.get()
                    && !entries.iter().any(|(name, _)| name == ".git")
                {
                    return self
                        .project_dir
                        .parent()
                        .and_then(find_git_root_fast)
                        .unwrap_or_else(|| self.project_dir.clone());
                }
                repo_root_of(&self.project_dir)
            })
            .as_path()
    }

    fn root_entries_with_stat(&self) -> Option<(StatFingerprint, &[(String, DirEntryKind)])> {
        if dirfd_scope::stat_elided() {
            let entries = self.root_entries()?;
            return Some((ELIDED_STAT_FINGERPRINT, entries));
        }
        let (st, entries) = self
            .root_dir_full
            .get_or_init(|| {
                if let Some(entries_opt) = self.root_entries.get() {
                    let entries = entries_opt.as_ref()?.clone();
                    let std_dir = self.project_dir.as_std_path();
                    let st = dirfd_scope::get_pre_stat(std_dir)
                        .filter(|fp| {
                            #[cfg(unix)]
                            {
                                #[allow(clippy::unnecessary_cast)]
                                {
                                    (fp.mode & libc::S_IFMT as u32) == libc::S_IFDIR as u32
                                }
                            }
                            #[cfg(not(unix))]
                            {
                                let _ = fp;
                                true
                            }
                        })
                        .or_else(|| match wave::get_lstat_if_cached(std_dir) {
                            Some(wave::GoWaveLstat::Dir(fp)) => Some(fp),
                            _ => None,
                        })
                        .or_else(|| stat_fingerprint_no_follow(std_dir))?;
                    return Some((st, entries));
                }
                match read_dir_entries_fast_with_stat(&self.project_dir) {
                    Ok((st, entries)) => {
                        let arc: DirEntriesArc = entries.into();
                        let _ = self.root_entries.set(Some(arc.clone()));
                        Some((st, arc))
                    }
                    Err(_) => {
                        let _ = self.root_entries.set(None);
                        None
                    }
                }
            })
            .as_ref()?;
        Some((st.clone(), entries.as_ref()))
    }

    fn root_entries(&self) -> Option<&[(String, DirEntryKind)]> {
        if let Some(Some((_, entries))) = self.root_dir_full.get() {
            return Some(entries.as_ref());
        }
        self.root_entries
            .get_or_init(|| {
                read_dir_entries_fast(&self.project_dir)
                    .ok()
                    .map(DirEntriesArc::from)
            })
            .as_deref()
    }

    fn resolve_go_bin_id_cached(&self, env: &ChildEnv) -> Option<NativeBinaryIdentity> {
        let go_str = self.go.to_string_lossy();
        let path_key = if go_str.contains('/') || go_str.contains('\\') {
            None
        } else {
            env_var_ref(env, "PATH")
        };
        {
            let guard = self
                .go_bin_id_cache
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(cached) = guard.as_ref()
                && cached.path_env.as_deref() == path_key.as_deref()
                && stat_fingerprint_no_follow(Path::new(&cached.id.canonical_path)).as_ref()
                    == Some(&cached.id.stat)
            {
                return Some(cached.id.clone());
            }
        }
        let id = resolve_native_executable(&self.go, env)?;
        let mut guard = self
            .go_bin_id_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *guard = Some(CachedGoBinId {
            path_env: path_key.map(std::borrow::Cow::into_owned),
            id: id.clone(),
        });
        Some(id)
    }

    fn capture_goroot_check_cached(&self, goroot: &str) -> Option<GoRootCheck> {
        self.capture_goroot_check_with_hint(goroot, None)
    }

    fn capture_goroot_check_with_hint(
        &self,
        goroot: &str,
        go_id_hint: Option<&NativeBinaryIdentity>,
    ) -> Option<GoRootCheck> {
        {
            let guard = self.goroot_check.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((cached_root, cached)) = guard.as_ref()
                && cached_root == goroot
            {
                return Some(cached.clone());
            }
        }
        let cached_id = if go_id_hint.is_none() {
            let guard = self
                .go_bin_id_cache
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            guard.as_ref().map(|c| c.id.clone())
        } else {
            None
        };
        let env_sha_hint = {
            let guard = self
                .goroot_env_sha256
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            guard
                .as_ref()
                .filter(|(r, _)| r == goroot)
                .map(|(_, sha)| sha.clone())
        };
        let check = capture_goroot_check_with_hints(
            goroot,
            go_id_hint.or(cached_id.as_ref()),
            env_sha_hint.as_ref().map(|o| o.as_deref()),
        )?;
        let mut guard = self.goroot_check.lock().unwrap_or_else(|p| p.into_inner());
        *guard = Some((goroot.to_owned(), check.clone()));
        Some(check)
    }

    fn verify_goroot_check_cached(&self, check: &GoRootCheck) -> bool {
        self.capture_goroot_check_cached(&check.goroot)
            .is_some_and(|actual| actual == *check)
    }

    /// `go <args>` in the project dir with `env` applied.
    fn go_cmd(&self, env: &ChildEnv) -> Command {
        let mut c = Command::new(&self.go);
        c.current_dir(&self.project_dir).stdin(Stdio::null());
        apply_env(&mut c, env);
        c.env_remove(TESTLOG_ENV);
        c
    }

    /// Read-only `go` probe (`go env`, `go list`): disables Go toolchain
    /// telemetry sidecar spawns (`go ** telemetry **`) without altering the
    /// environment seen by user test binaries (`go test`).
    fn go_probe_cmd(&self, env: &ChildEnv) -> Command {
        let mut c = self.go_cmd(env);
        c.env("GOTELEMETRY", "off");
        c.env("GO_TELEMETRY_CHILD", "2");
        c
    }

    fn not_installed(&self, e: std::io::Error) -> AdapterError {
        if e.kind() == std::io::ErrorKind::NotFound {
            AdapterError::NotFound(format!(
                "`{}` was not found: the go adapter needs the Go toolchain on PATH, or {GO_BIN_ENV} naming the go binary",
                self.go.to_string_lossy()
            ))
        } else {
            AdapterError::Io(e)
        }
    }

    fn output(&self, cmd: &mut Command) -> Result<std::process::Output, AdapterError> {
        let _s = vci_core::span!(
            info,
            "vci.adapter.tool",
            tool = "go",
            args = cmd
                .get_args()
                .take(3)
                .map(|a| a.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        );
        #[cfg(test)]
        self.spawns.fetch_add(1, Ordering::Relaxed);
        let out = cmd.output().map_err(|e| self.not_installed(e))?;
        if !out.status.success() {
            return Err(AdapterError::Command {
                cmd: describe(cmd),
                status: out.status.to_string(),
                stderr: String::from_utf8_lossy(&out.stderr).trim_end().to_owned(),
            });
        }
        Ok(out)
    }

    fn probe(&self, env: &ChildEnv) -> Result<GoEnv, AdapterError> {
        self.probe_with_hints(env, None, None, None)
    }

    fn probe_with_key(
        &self,
        env: &ChildEnv,
        precomputed_key: Option<GoCacheKey>,
    ) -> Result<GoEnv, AdapterError> {
        self.probe_with_hints(env, precomputed_key, None, None)
    }

    fn probe_with_hints(
        &self,
        env: &ChildEnv,
        precomputed_key: Option<GoCacheKey>,
        preloaded_go_mod: Option<&[u8]>,
        prechecked_ancestor_go_work: Option<bool>,
    ) -> Result<GoEnv, AdapterError> {
        let _wave = wave::GoWaveGuard::enter(&self.project_dir, &self.go, env);
        if let Some(direct) =
            self.try_direct_probe_no_spawn(env, preloaded_go_mod, prechecked_ancestor_go_work)
        {
            return Ok(direct);
        }
        self.probe
            .get_or_init(|| {
                self.run_probe_fallback(env, precomputed_key)
                    .map_err(|e| e.to_string())
            })
            .clone()
            .map_err(|e| AdapterError::Parse {
                what: "go env".into(),
                detail: e,
            })
    }

    fn try_direct_go_env_probe_with_stamps(
        &self,
        env: &ChildEnv,
        preloaded_go_mod: Option<(StatFingerprint, &[u8])>,
        prechecked_ancestor_go_work: Option<bool>,
    ) -> Option<(GoEnv, scan_cache::DirectEnvSection)> {
        let _s = vci_core::span!(info, "vci.adapter.go_direct_env");
        let effective_prechecked_go_work =
            prechecked_ancestor_go_work.or_else(|| self.ancestor_go_work.get().copied());
        if effective_prechecked_go_work == Some(true) {
            return None;
        }
        let caches_off = scan_cache::caches_disabled(env);
        let root_dir_stat = if caches_off {
            Some(ELIDED_STAT_FINGERPRINT)
        } else {
            self.root_dir_full
                .get()
                .and_then(|o| o.as_ref().map(|(st, _)| st.clone()))
        };
        let prechecked_ancestors = if caches_off && effective_prechecked_go_work == Some(false) {
            Some(Vec::new())
        } else {
            self.ancestor_dir_stamps.get().and_then(Clone::clone)
        };
        let (direct, stamps) = direct_env::try_direct_go_env_with_stamps_and_ancestors(
            &self.go,
            &self.project_dir,
            self.project_dir_is_canonical,
            env,
            preloaded_go_mod,
            effective_prechecked_go_work,
            root_dir_stat,
            prechecked_ancestors,
        )
        .ok()?;
        if direct.vars.get("GOWORK").map(String::as_str) != Some("off") {
            let _ = self.ancestor_go_work.set(false);
            if !stamps.ancestor_dirs.is_empty() {
                let _ = self
                    .ancestor_dir_stamps
                    .set(Some(stamps.ancestor_dirs.clone()));
            }
        }
        let goroot = direct.goroot;
        let goroot_go_env_sha256 = direct.goroot_go_env_sha256;
        {
            let mut guard = self
                .goroot_env_sha256
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            *guard = Some((goroot.clone(), goroot_go_env_sha256.clone()));
        }
        let go_env = self.build_go_env_from_vars(direct.vars, true).ok()?;
        let section = scan_cache::DirectEnvSection::from_go_env(
            &go_env,
            goroot,
            goroot_go_env_sha256,
            stamps,
        );
        Some((go_env, section))
    }

    fn run_probe_fallback(
        &self,
        env: &ChildEnv,
        precomputed_key: Option<GoCacheKey>,
    ) -> Result<GoEnv, AdapterError> {
        let cache_key = precomputed_key.or_else(|| self.go_cache_key(GO_PROBE_CACHE_TAG, env));
        if let Some(key) = &cache_key
            && let Some(cached) = self.read_probe_cache(key, env)
        {
            return Ok(cached);
        }

        let mut cmd = self.go_probe_cmd(env);
        cmd.args(["env", "-json"]).args(GO_ENV_VARS);
        let out = self.output(&mut cmd)?;
        let v: BTreeMap<String, String> =
            serde_json::from_slice(&out.stdout).map_err(|e| AdapterError::Parse {
                what: "go env -json".into(),
                detail: e.to_string(),
            })?;
        let go_env_val = self.build_go_env_from_vars(v, false)?;
        if let Some(key) = &cache_key {
            self.write_probe_cache(key, env, &go_env_val);
        }
        Ok(go_env_val)
    }

    fn build_go_env_from_vars(
        &self,
        v: BTreeMap<String, String>,
        from_direct: bool,
    ) -> Result<GoEnv, AdapterError> {
        let get = |k: &str| v.get(k).cloned().unwrap_or_default();
        let bad = |d: String| AdapterError::Parse {
            what: "go env".into(),
            detail: d,
        };
        if get("GOVERSION").is_empty() {
            return Err(bad("no GOVERSION".into()));
        }
        if get("GOOS") != get("GOHOSTOS") || get("GOARCH") != get("GOHOSTARCH") {
            return Err(bad(format!(
                "GOOS/GOARCH {}/{} differ from the host {}/{}: cross-compiled test runs are not supported",
                get("GOOS"),
                get("GOARCH"),
                get("GOHOSTOS"),
                get("GOHOSTARCH")
            )));
        }
        let gomod = get("GOMOD");
        let want = self.project_dir.join("go.mod");
        let same = if from_direct && self.project_dir_is_canonical && gomod == want.as_str() {
            true
        } else {
            canonicalize_utf8_cached(Utf8Path::new(&gomod))
                .ok()
                .as_deref()
                == Some(want.as_path())
        };
        if !same {
            return Err(bad(format!(
                "the project dir {} is not the root of a Go module (go env GOMOD = {gomod:?})",
                self.project_dir
            )));
        }
        let mut go_env: Vec<String> = GO_ENV_RECORDED
            .iter()
            .map(|k| format!("{k}={}", get(k)))
            .collect();
        let work = get("GOWORK");
        let work_rel = if work.is_empty() || work == "off" {
            work.clone()
        } else {
            relative_to(&self.project_dir, Utf8Path::new(&work))
        };
        go_env.push(format!("GOWORK={work_rel}"));
        go_env.sort();
        let go_arch_level = arch_level_var(&get("GOARCH"))
            .map(|k| format!("{k}={}", get(k)))
            .unwrap_or_default();
        Ok(GoEnv {
            versions: ToolVersions {
                runner: get("GOVERSION"),
                go_env,
                go_arch_level,
                go_work: work,
                ..Default::default()
            },
            vars: v,
        })
    }

    /// `go list -e -deps -test -json=<DEPS_FIELDS> <patterns>`.
    /// Naming the exact fields of [`golist::GoPackage`] avoids computing
    /// staleness (`Stale`/`StaleReason`) and `Target`/`Export`/`BuildID`;
    /// `-buildvcs=false` (Go 1.18+) skips `git status` / `git log` stamping on
    /// the synthetic test main package that vci never reads.
    #[cfg(test)]
    fn list_deps(
        &self,
        patterns: &[String],
        env: &ChildEnv,
    ) -> Result<Vec<golist::GoPackage>, String> {
        self.list_deps_with_buildvcs(patterns, env, true)
    }

    fn list_deps_with_buildvcs(
        &self,
        patterns: &[String],
        env: &ChildEnv,
        buildvcs_false: bool,
    ) -> Result<Vec<golist::GoPackage>, String> {
        let mut cmd = self.go_probe_cmd(env);
        cmd.arg("list");
        if buildvcs_false {
            cmd.arg("-buildvcs=false");
        }
        cmd.args([
            "-e",
            "-deps",
            "-test",
            &format!("-json={}", DEPS_FIELDS.join(",")),
        ])
        .args(patterns);
        let out = self.output(&mut cmd).map_err(|e| e.to_string())?;
        golist::parse_packages(&String::from_utf8_lossy(&out.stdout))
    }

    /// Canonical directory of the package identified by project-relative `rel`.
    fn pkg_dir_for(&self, rel: &str) -> Utf8PathBuf {
        let trimmed = rel.trim_start_matches("./").trim_end_matches('/');
        let p = if trimmed.is_empty() || trimmed == "." {
            self.project_dir.clone()
        } else {
            self.project_dir.join(trimmed)
        };
        canonicalize_utf8_cached(&p).unwrap_or(p)
    }

    fn observed(
        &self,
        rel: &str,
        analysis: Result<golist::Analysis, String>,
        ev: testlog::LogEvents,
        run: testlog::TestRun,
        tmp: &Utf8Path,
        go: &GoEnv,
    ) -> Observed {
        let testlog::TestRun { result, passed, .. } = run;
        // Skipped tests ran (they are in `passed`) and are the result's
        // business (`result:skipped`).
        let passed_all = result.state == "passed" && result.failed == 0;
        let mut o = Observed {
            shared_group: None,
            test_id: rel.to_owned(),
            root: self.project_dir.to_string(),
            adapter: "go".into(),
            collector: "vci_testlog.go".into(),
            result: Some(result),
            ..Default::default()
        };
        match analysis {
            Ok(a) => {
                // Every Test/Fuzz function the compiled test files declare
                // must have run: a TestMain that exits before m.Run, or
                // filters with -test.run, runs less than a plain go test
                // elsewhere may (the reason can be an input vci does not see,
                // such as the user id).
                let missing: Vec<&String> = a
                    .declared_tests
                    .iter()
                    .filter(|t| !passed.contains(*t))
                    .collect();
                if passed_all && !missing.is_empty() {
                    o.taints.push(format!(
                        "go: declared tests did not run: {} (a TestMain that exits before m.Run or filters the tests?)",
                        missing
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                o.modules = a.files;
                o.probes = a.probes;
                o.readdirs = a.dirs;
                o.externals = a.externals;
                o.taints.extend(a.taints);
                o.platform_files = a.platform_files;
                o.arch_specific = a.arch_specific;
            }
            Err(e) => o.taints.push(format!("go list: {e}")),
        }
        match ev.starts.first() {
            Some(s) => {
                let mut it = s.split_whitespace();
                o.runner_version = it.next().unwrap_or_default().to_owned();
                let platform = it.last().unwrap_or_default();
                let (os, arch) = platform.split_once('/').unwrap_or((platform, ""));
                o.platform = os.to_owned();
                o.arch = arch.to_owned();
                let want = (go.vars.get("GOOS"), go.vars.get("GOARCH"));
                if want != (Some(&o.platform), Some(&o.arch)) {
                    o.taints.push(format!(
                        "go: the test binary ran as {platform}, go env says {:?}/{:?}",
                        want.0, want.1
                    ));
                }
            }
            None => o.taints.push(
                "vci:no-testlog (the test binary did not start with the vci logger; the overlay did not apply or the build failed)"
                    .into(),
            ),
        }
        o.taints.extend(ev.taints);
        for e in &ev.execs {
            o.taints.push(format!(
                "exec: {e} (os.StartProcess; what a child process reads is not observed)"
            ));
        }
        let tmp_raw = Utf8Path::new(tmp.as_str());
        // A link in the temp dir to a file elsewhere: reads through it are
        // logged under the link's name (ignored) instead of the file's.
        for t in &ev.links {
            let n = normalise(t);
            let lexical = n.components().any(|c| {
                matches!(
                    c,
                    camino::Utf8Component::ParentDir | camino::Utf8Component::CurDir
                )
            });
            if lexical || !n.starts_with(tmp_raw) {
                o.taints.push(format!(
                    "go: created a link to {t} (os.Symlink/os.Link; reads through the link would not be recorded as reads of its target)"
                ));
            }
        }
        let ignored =
            |p: &Utf8Path| p.starts_with(tmp_raw) || HARMLESS_OUTSIDE.contains(&p.as_str());
        let classify = |p: &Utf8Path, o: &mut Observed, stat_only: bool| {
            if !p.is_absolute() {
                o.taints
                    .push(format!("go: relative path in the test log: {p}"));
                return;
            }
            let p = normalise(p);
            if ignored(&p) {
                return;
            }
            match std::fs::metadata(&p) {
                Ok(m) if m.is_dir() && !stat_only => {
                    o.readdirs.insert(p);
                }
                Ok(_) if stat_only => {
                    o.stats.insert(p);
                }
                Ok(_) => {
                    o.reads.insert(p);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    o.probes.insert(p);
                }
                Err(e) => o.taints.push(format!("go: cannot inspect {p}: {e}")),
            }
        };
        for p in &ev.opens {
            classify(p, &mut o, false);
        }
        for p in ev.stats.iter().chain(&ev.chdirs) {
            classify(p, &mut o, true);
        }
        for k in ev.env {
            if !RUN_SPECIFIC_ENV.contains(&k.as_str()) {
                o.env_keys.insert(k);
            }
        }
        for k in GO_ALWAYS_READ_ENV {
            o.env_keys.insert((*k).to_owned());
        }
        o
    }
}

/// Why a `GOFLAGS` setting prevents attestation: `-overlay` (vci needs it
/// for the test log); `-modfile`, `-pgo=<file>`, `-toolexec`, `-exec`,
/// `-pkgdir`, and tool flags that name files or external tools (`-I` search
/// paths, `-importcfg`, `@file` argument files, an external linker): they
/// name programs or files vci would not hash, so a change to them would
/// not invalidate the attestation (only the flag text is compared); a
/// compiler other than gc is not identified by the Go version.
fn unsupported_goflag(goflags: &str) -> Option<&'static str> {
    for f in goflags.split_whitespace() {
        let f = f.strip_prefix('-').unwrap_or(f);
        let f = f.strip_prefix('-').unwrap_or(f);
        let (name, value) = f.split_once('=').unwrap_or((f, ""));
        match name {
            "overlay" => return Some("-overlay is what vci uses for its test log"),
            "modfile" => return Some("-modfile names a module file vci does not hash"),
            "pgo" if !matches!(value, "auto" | "off" | "") => {
                return Some("-pgo names a profile vci does not hash");
            }
            "toolexec" => {
                return Some("-toolexec runs a program vci does not hash around every tool");
            }
            "exec" => {
                return Some("-exec runs the test binary through a program vci does not hash");
            }
            "pkgdir" => return Some("-pkgdir names prebuilt packages vci does not hash"),
            "compiler" if value != "gc" => {
                return Some("-compiler: only the gc toolchain is identified by the Go version");
            }
            "gccgoflags" => return Some("-gccgoflags: only the gc toolchain is supported"),
            "buildvcs"
                if !matches!(
                    value,
                    "false" | "0" | "f" | "F" | "FALSE" | "False" | "auto"
                ) =>
            {
                return Some("-buildvcs=true embeds git VCS metadata that vci does not hash");
            }
            "asmflags" | "gcflags" | "ldflags" => {
                const PATHY: &[&str] = &[
                    "/",
                    "-I",
                    "@",
                    "importcfg",
                    "embedcfg",
                    "linkmode",
                    "extld",
                    "extar",
                    "pgoprofile",
                    "-r",
                    "-L",
                    "installsuffix",
                ];
                if value.is_empty() || PATHY.iter().any(|p| value.contains(p)) {
                    return Some(
                        "-asmflags/-gcflags/-ldflags name files, search paths or an external linker that vci does not hash",
                    );
                }
            }
            _ => {}
        }
    }
    None
}

/// True when `GOFLAGS` already sets `-p` / `--p`, so vci should not pass its
/// own `-p` flag.
fn goflags_sets_p(goflags: &str) -> bool {
    goflags.split_whitespace().any(|f| {
        let f = f
            .strip_prefix("--")
            .or_else(|| f.strip_prefix('-'))
            .unwrap_or(f);
        f == "p" || f.starts_with("p=")
    })
}

/// True when `GOFLAGS` already sets `-buildvcs` / `--buildvcs`, so `go test`
/// does not receive a duplicate flag.
fn goflags_sets_buildvcs(goflags: &str) -> bool {
    goflags.split_whitespace().any(|f| {
        let f = f
            .strip_prefix("--")
            .or_else(|| f.strip_prefix('-'))
            .unwrap_or(f);
        f == "buildvcs" || f.starts_with("buildvcs=")
    })
}

/// True when `goversion` (e.g. `go1.18`, `go1.26.2`, `go1.25rc1`) supports the
/// `-buildvcs=false` build flag introduced in Go 1.18. Fails closed (`false`)
/// on older or unrecognized version strings.
fn go_supports_buildvcs(goversion: &str) -> bool {
    let Some(rest) = goversion.strip_prefix("go") else {
        return false;
    };
    let major_end = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if major_end == 0 {
        return false;
    }
    let Ok(major) = rest[..major_end].parse::<u32>() else {
        return false;
    };
    if major > 1 {
        return true;
    }
    if major < 1 {
        return false;
    }
    let Some(after_dot) = rest[major_end..].strip_prefix('.') else {
        return false;
    };
    let minor_end = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
    if minor_end == 0 {
        return false;
    }
    after_dot[..minor_end]
        .parse::<u32>()
        .is_ok_and(|minor| minor >= 18)
}

/// Explicit `$VCI_JOBS` override, if set to a positive integer.
fn explicit_vci_jobs() -> Option<usize> {
    std::env::var(crate::JOBS_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
}

#[derive(Debug, Default)]
struct CollectedLogs {
    by_dir: BTreeMap<Utf8PathBuf, testlog::LogEvents>,
    global_taints: Vec<String>,
}

/// Read every per-package log file written into `logdir` by `vci_testlog.go`.
/// Any unreadable, malformed, duplicate, or unattributed log file records a
/// fail-closed taint so no affected package can be attested.
fn read_testlog_dir(
    logdir: &Utf8Path,
    expected_dirs: &BTreeSet<Utf8PathBuf>,
    tmp_root: &Utf8Path,
) -> Result<CollectedLogs, AdapterError> {
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for ent in std::fs::read_dir(logdir)? {
        let ent = ent?;
        entries.push((ent.file_name().to_string_lossy().into_owned(), ent.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = CollectedLogs::default();
    for (name, path) in entries {
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                out.global_taints
                    .push(format!("vci:corrupt-testlog: cannot stat {name}: {e}"));
                continue;
            }
        };
        if !meta.is_file() {
            out.global_taints.push(format!(
                "vci:corrupt-testlog-dir: unexpected non-file entry {name}"
            ));
            continue;
        }
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => {
                out.global_taints
                    .push(format!("vci:corrupt-testlog: cannot read {name}: {e}"));
                continue;
            }
        };
        let mut ev = testlog::parse_testlog(&text);
        if ev.pkgdirs.is_empty() {
            out.global_taints.push(format!(
                "vci:corrupt-testlog: {name} is missing pkgdir header"
            ));
            continue;
        }
        if ev.pkgdirs.len() > 1 {
            out.global_taints.push(format!(
                "vci:corrupt-testlog: {name} has multiple pkgdir headers"
            ));
            continue;
        }
        let raw_dir = &ev.pkgdirs[0];
        let canon = canonicalize_utf8_cached(raw_dir).unwrap_or_else(|_| raw_dir.clone());
        if !expected_dirs.contains(&canon) {
            out.global_taints.push(format!(
                "vci:unexpected-testlog: {name} has pkgdir {canon} not matching any requested package"
            ));
            continue;
        }
        if ev.tmpdirs.len() > 1 {
            ev.taints
                .push("vci:corrupt-testlog: multiple tmpdir headers".into());
        } else if let Some(td) = ev.tmpdirs.first()
            && (!td.is_absolute() || !normalise(td).starts_with(tmp_root))
        {
            ev.taints.push(format!(
                "vci:corrupt-testlog: tmpdir {td} is outside run temp dir"
            ));
        }
        if let Some(existing) = out.by_dir.get_mut(&canon) {
            existing.taints.push(format!(
                "vci:duplicate-testlog: multiple test logs recorded for {canon}"
            ));
        } else {
            out.by_dir.insert(canon, ev);
        }
    }
    Ok(out)
}

/// The `go list -json` fields listing the test packages reads. Naming them
/// spares `go list` what no listed field needs (the staleness of every
/// package, which hashes the build; VCS stamping); the embed fields keep
/// `//go:embed` patterns resolved, so a broken one is still a package error.
const LIST_FIELDS: &[&str] = &[
    "Dir",
    "ImportPath",
    "Error",
    "TestGoFiles",
    "XTestGoFiles",
    "EmbedFiles",
    "TestEmbedFiles",
    "XTestEmbedFiles",
];

/// Every field deserialised into [`golist::GoPackage`]. Passing this exact set
/// to `go list -e -deps -test -json=...` skips computing `Stale`, `StaleReason`,
/// `Target`, `Export`, `BuildID`, and VCS stamping while producing an identical
/// [`golist::GoPackage`] graph.
const DEPS_FIELDS: &[&str] = &[
    "Dir",
    "ImportPath",
    "Name",
    "ForTest",
    "Standard",
    "Module",
    "Match",
    "GoFiles",
    "CgoFiles",
    "CFiles",
    "CXXFiles",
    "MFiles",
    "HFiles",
    "FFiles",
    "SFiles",
    "SwigFiles",
    "SwigCXXFiles",
    "SysoFiles",
    "TestGoFiles",
    "XTestGoFiles",
    "IgnoredGoFiles",
    "IgnoredOtherFiles",
    "EmbedPatterns",
    "EmbedFiles",
    "TestEmbedPatterns",
    "TestEmbedFiles",
    "XTestEmbedPatterns",
    "XTestEmbedFiles",
    "Imports",
    "Error",
    "DepsErrors",
];

/// Parse `go list -m -json all` into module path -> versions, in the form
/// [`golist::module_id`] records them. A module replaced by a directory maps
/// to `local:<dir>`, which never equals an attested version.
#[cfg(test)]
fn parse_modules(text: &str) -> Result<InstalledExternals, String> {
    parse_modules_with_local_mods(text, "").map(|(mods, _)| mods)
}

fn parse_modules_with_local_mods(
    text: &str,
    gomodcache: &str,
) -> Result<(InstalledExternals, Vec<String>), String> {
    let mut out: InstalledExternals = BTreeMap::new();
    let mut local_mods: Vec<String> = Vec::new();
    let cache_canon = if gomodcache.is_empty() {
        None
    } else {
        canonicalize_path_cached(Path::new(gomodcache)).ok()
    };
    let mut record_local = |m: &golist::GoModule| {
        if m.go_mod.is_empty() {
            return;
        }
        let in_cache = cache_canon.as_ref().is_some_and(|c| {
            canonicalize_path_cached(Path::new(&m.go_mod))
                .ok()
                .is_some_and(|p| p.starts_with(c))
        });
        if !in_cache && !local_mods.contains(&m.go_mod) {
            local_mods.push(m.go_mod.clone());
        }
    };
    for m in serde_json::Deserializer::from_str(text).into_iter::<golist::GoModule>() {
        let m = m.map_err(|e| e.to_string())?;
        record_local(&m);
        if let Some(r) = &m.replace {
            record_local(r);
        }
        if m.main {
            continue;
        }
        let v = match golist::module_id(&m) {
            Some((_, v)) => v,
            None => format!(
                "local:{}",
                m.replace
                    .as_deref()
                    .map_or(m.dir.as_str(), |r| r.path.as_str())
            ),
        };
        let vs = out.entry(m.path.clone()).or_default();
        if !vs.contains(&v) {
            vs.push(v);
        }
    }
    local_mods.sort();
    Ok((out, local_mods))
}

const GO_PROBE_CACHE_ENV: &str = "VCI_GO_PROBE_CACHE";
const GO_PROBE_CACHE_TAG: &str = "vci-go-probe-v2";
const GO_MODULES_CACHE_TAG: &str = "vci-go-modules-v2";
const GO_LIST_CACHE_TAG: &str = "vci-go-list-v2";
const GO_DEPS_CACHE_TAG: &str = "vci-go-deps-v2";
const GO_PROBE_CACHE_BUCKET: &str = "go-probe-v2";
const GO_MODULES_CACHE_BUCKET: &str = "go-modules-v2";
const GO_LIST_CACHE_BUCKET: &str = "go-list-v2";
const GO_DEPS_CACHE_BUCKET: &str = "go-deps-v2";
const GO_OVERLAY_CACHE_BUCKET: &str = "go-overlay-v1";
const GO_OVERLAY_FORMAT_VERSION: &str = "vci-go-overlay-v1";
const GO_LIST_MAX_DIRS: usize = 4096;
const GO_LIST_MAX_GO_FILES: usize = 2000;
const GO_LIST_MAX_GO_BYTES: u64 = 32 * 1024 * 1024;

/// GOROOT stdlib source files patched by [`hooks::write_overlay`] and added
/// files checked for absence. Keep in sync with `hooks.rs`.
const GO_OVERLAY_PATCHED_STDLIB: &[&str] = &[
    "os/env.go",
    "os/file.go",
    "os/file_posix.go",
    "os/file_unix.go",
    "os/root.go",
    "time/zoneinfo_unix.go",
];
const GO_OVERLAY_ADDED_STDLIB: &[&str] = &["os/vci_hooks.go", "time/vci_hooks.go"];

#[derive(Debug, Clone, PartialEq, Eq)]
struct GoCacheKey {
    key: String,
    portable: bool,
}

struct GoCacheParts {
    hasher: Sha256,
    portable: bool,
    repo_root: Utf8PathBuf,
    go_mod_bytes: Vec<u8>,
    has_ancestor_go_work: bool,
    vendor_present: bool,
}

impl GoCacheParts {
    fn finish_tagged(&self, adapter: &GoAdapter, tag: &str) -> GoCacheKey {
        let mut h = self.hasher.clone();
        hash_str(&mut h, "tag", tag);
        if self.portable {
            hash_str(&mut h, "scope", "portable");
        } else {
            hash_str(&mut h, "scope", "project");
            hash_str(&mut h, "project", adapter.project_dir.as_str());
            hash_str(&mut h, "raw-project", adapter.raw_project_dir.as_str());
            hash_str(&mut h, "repo", self.repo_root.as_str());
        }
        GoCacheKey {
            key: hex::encode(h.finalize()),
            portable: self.portable,
        }
    }

    fn finish_deps(&self, adapter: &GoAdapter, go: &GoEnv) -> GoCacheKey {
        let mut portable = self.portable;
        if !go.versions.go_work.is_empty() && go.versions.go_work != "off" {
            portable = false;
        }
        if portable {
            let goroot = go.vars.get("GOROOT").map(String::as_str).unwrap_or("");
            let gomodcache = go.vars.get("GOMODCACHE").map(String::as_str).unwrap_or("");
            if goroot.is_empty()
                || gomodcache.is_empty()
                || is_inside_clone(
                    Path::new(goroot),
                    &adapter.project_dir,
                    &adapter.raw_project_dir,
                    &self.repo_root,
                )
                || is_inside_clone(
                    Path::new(gomodcache),
                    &adapter.project_dir,
                    &adapter.raw_project_dir,
                    &self.repo_root,
                )
                || contains_clone_path(
                    &go.versions.runner,
                    &adapter.project_dir,
                    &adapter.raw_project_dir,
                    &self.repo_root,
                )
                || contains_clone_path(
                    &go.versions.go_arch_level,
                    &adapter.project_dir,
                    &adapter.raw_project_dir,
                    &self.repo_root,
                )
                || go.versions.go_env.iter().any(|s| {
                    contains_clone_path(
                        s,
                        &adapter.project_dir,
                        &adapter.raw_project_dir,
                        &self.repo_root,
                    )
                })
                || go.vars.iter().any(|(k, v)| {
                    k != "GOMOD"
                        && contains_clone_path(
                            v,
                            &adapter.project_dir,
                            &adapter.raw_project_dir,
                            &self.repo_root,
                        )
                })
            {
                portable = false;
            }
        }

        let mut h = self.hasher.clone();
        hash_str(&mut h, "tag", GO_DEPS_CACHE_TAG);
        hash_str(&mut h, "layout", "per-pkg-v1");
        h.update(b"deps-fields:");
        h.update((DEPS_FIELDS.len() as u64).to_le_bytes());
        for f in DEPS_FIELDS {
            hash_str(&mut h, "f", f);
        }
        hash_str(&mut h, "go-runner", &go.versions.runner);
        hash_str(&mut h, "go-arch-level", &go.versions.go_arch_level);
        hash_str(&mut h, "go-work", &go.versions.go_work);
        h.update(b"go-env-recorded:");
        h.update((go.versions.go_env.len() as u64).to_le_bytes());
        for item in &go.versions.go_env {
            hash_str(&mut h, "e", item);
        }
        h.update(b"go-vars:");
        for (k, v) in &go.vars {
            if portable && k == "GOMOD" {
                continue;
            }
            hash_str(&mut h, k, v);
        }
        if portable {
            hash_str(&mut h, "scope", "portable");
        } else {
            hash_str(&mut h, "scope", "project");
            hash_str(&mut h, "project", adapter.project_dir.as_str());
            hash_str(&mut h, "raw-project", adapter.raw_project_dir.as_str());
            hash_str(&mut h, "repo", self.repo_root.as_str());
        }
        GoCacheKey {
            key: hex::encode(h.finalize()),
            portable,
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum CachedPath {
    Empty,
    ProjectRel(String),
    Abs(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedGoModule {
    path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    version: String,
    #[serde(default, skip_serializing_if = "is_false")]
    main: bool,
    dir: CachedPath,
    go_mod: CachedPath,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    sum: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replace: Option<Box<CachedGoModule>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedGoPackage {
    dir: CachedPath,
    import_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    for_test: String,
    #[serde(default, skip_serializing_if = "is_false")]
    standard: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    module: Option<CachedGoModule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    match_: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    go_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cgo_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    c_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cxx_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    m_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    h_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    f_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    s_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    swig_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    swig_cxx_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    syso_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    test_go_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    x_test_go_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    ignored_go_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    ignored_other_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    embed_patterns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    embed_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    test_embed_patterns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    test_embed_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    x_test_embed_patterns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    x_test_embed_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    imports: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct GoDepsCacheEntry {
    fixed_root: Option<String>,
    go_version: String,
    gomodcache: String,
    patterns: Vec<String>,
    tree_digest: String,
    goroot: GoRootCheck,
    packages: Vec<CachedGoPackage>,
}

struct DepsCacheLookup {
    pkgs: Vec<golist::GoPackage>,
    cached_patterns: Vec<String>,
    missing: Vec<String>,
}

const GO_OVERLAY_STAT_FILE: &str = "stat.json";
const GO_OVERLAY_EXPECTED_FILES: usize =
    GO_OVERLAY_PATCHED_STDLIB.len() + GO_OVERLAY_ADDED_STDLIB.len() + 1;

#[derive(Debug, Serialize, Deserialize)]
struct GoOverlayManifest {
    key: String,
    goroot: String,
    overlay_sha256: String,
    files: Vec<(String, u64)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    file_sha256s: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GoOverlayStatSidecar {
    key: String,
    goroot: String,
    meta_stat: StatFingerprint,
    overlay_stat: StatFingerprint,
    file_stats: Vec<(String, StatFingerprint)>,
}

struct PreparedOverlay {
    _temp: Option<tempfile::TempDir>,
    overlay_json: Utf8PathBuf,
    hooks: Result<(), String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GoRootCheck {
    goroot: String,
    go_bin: NativeBinaryIdentity,
    go_env_sha256: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct GoProbeCacheEntry {
    fixed_root: Option<String>,
    runner: String,
    go_env: Vec<String>,
    go_arch_level: String,
    go_work: String,
    vars: BTreeMap<String, String>,
    goroot: GoRootCheck,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum LocalModCheck {
    Rel { rel_path: String, sha256: String },
    Abs { path: String, sha256: String },
}

#[derive(Debug, Serialize, Deserialize)]
struct GoModulesCacheEntry {
    fixed_root: Option<String>,
    modules: InstalledExternals,
    local_mods: Vec<LocalModCheck>,
    goroot: GoRootCheck,
}

#[derive(Debug, Serialize, Deserialize)]
struct GoListCacheEntry {
    fixed_root: Option<String>,
    rel_files: Vec<String>,
    tree_digest: String,
    goroot: GoRootCheck,
}

fn go_exe_name() -> &'static str {
    if cfg!(windows) { "go.exe" } else { "go" }
}

fn sha256_file_hex(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    Some(hex::encode(Sha256::digest(&bytes)))
}

#[cfg(any(not(target_os = "linux"), test))]
fn stat_fingerprint_from_meta(meta: &std::fs::Metadata) -> StatFingerprint {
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

fn stat_fingerprint_no_follow(path: &Path) -> Option<StatFingerprint> {
    match wave::wave_lstat_shared(path) {
        wave::GoWaveLstat::RegularFile { fp, .. } => Some(fp),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn with_stack_cstr<R>(bytes: &[u8], f: impl FnOnce(&std::ffi::CStr) -> R) -> Option<R> {
    if bytes.contains(&0) {
        return None;
    }
    const STACK_PATH_CAP: usize = 256;
    if bytes.len() < STACK_PATH_CAP {
        let mut buf = [0u8; STACK_PATH_CAP];
        buf[..bytes.len()].copy_from_slice(bytes);
        // SAFETY: `bytes` contains no interior NUL and `buf[bytes.len()] == 0`.
        let cstr = unsafe { std::ffi::CStr::from_bytes_with_nul_unchecked(&buf[..=bytes.len()]) };
        return Some(f(cstr));
    }
    let cstr = std::ffi::CString::new(bytes).ok()?;
    Some(f(&cstr))
}

#[cfg(target_os = "linux")]
pub(crate) fn readlink_proc_fd_linux(fd: std::os::fd::RawFd) -> Option<PathBuf> {
    use std::ffi::OsStr;
    use std::io::Write as _;
    use std::os::unix::ffi::OsStrExt as _;

    let mut proc_buf = [0u8; 32];
    let mut cur = std::io::Cursor::new(&mut proc_buf[..31]);
    write!(cur, "/proc/self/fd/{fd}").ok()?;
    let proc_len = cur.position() as usize;
    proc_buf[proc_len] = 0;
    let c_proc_ptr = proc_buf.as_ptr().cast::<libc::c_char>();

    let mut stack_out = [0u8; 512];
    // SAFETY: `c_proc_ptr` is NUL-terminated and `stack_out` has 512 writable bytes.
    let n = unsafe { libc::readlink(c_proc_ptr, stack_out.as_mut_ptr().cast(), stack_out.len()) };
    if n < 0 {
        return None;
    }
    let n = usize::try_from(n).ok()?;
    if n < stack_out.len() {
        return Some(PathBuf::from(OsStr::from_bytes(&stack_out[..n])));
    }

    let mut cap = 1024usize;
    loop {
        let mut buf = vec![0u8; cap];
        // SAFETY: `c_proc_ptr` is NUL-terminated and `buf` has `cap` writable bytes.
        let n = unsafe { libc::readlink(c_proc_ptr, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            return None;
        }
        let n = usize::try_from(n).ok()?;
        if n < buf.len() {
            buf.truncate(n);
            return Some(PathBuf::from(OsStr::from_bytes(&buf)));
        }
        if cap >= 64 * 1024 {
            return None;
        }
        cap *= 2;
    }
}

/// Fail-closed sentinel returned when a caller explicitly elides `fstat`
/// (bytes-only / entries-only / cache-disabled paths). `mtime_sec = i64::MAX`
/// guarantees [`scan_cache::stat_is_stable_for_cache`] always rejects it.
const ELIDED_STAT_FINGERPRINT: StatFingerprint = StatFingerprint {
    dev: 0,
    ino: 0,
    size: 0,
    mtime_sec: i64::MAX,
    mtime_nsec: 0,
    ctime_sec: i64::MAX,
    ctime_nsec: 0,
    mode: 0,
};

#[cfg(target_os = "linux")]
const SMALL_STACK_CAP: usize = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegularReadErr {
    NotFound,
    NotRegular,
    Io,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirEntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

#[cfg(target_os = "linux")]
pub(crate) fn fstat_fd_linux(fd: std::os::fd::RawFd) -> Option<libc::stat> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fd` is an open file descriptor and `st` is writable.
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: `fstat` succeeded so `st` is initialized.
    Some(unsafe { st.assume_init() })
}

#[allow(clippy::unnecessary_cast)]
#[cfg(target_os = "linux")]
pub(crate) fn stat_fingerprint_from_libc_stat(st: &libc::stat) -> StatFingerprint {
    StatFingerprint {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        size: u64::try_from(st.st_size).unwrap_or(0),
        mtime_sec: st.st_mtime as i64,
        mtime_nsec: u32::try_from(st.st_mtime_nsec).unwrap_or(0),
        ctime_sec: st.st_ctime as i64,
        ctime_nsec: u32::try_from(st.st_ctime_nsec).unwrap_or(0),
        mode: st.st_mode as u32,
    }
}

#[cfg(target_os = "linux")]
fn lstat_from_libc_stat(st: &libc::stat) -> wave::GoWaveLstat {
    match st.st_mode & libc::S_IFMT {
        libc::S_IFLNK => wave::GoWaveLstat::Symlink,
        libc::S_IFDIR => wave::GoWaveLstat::Dir(stat_fingerprint_from_libc_stat(st)),
        libc::S_IFREG => wave::GoWaveLstat::RegularFile {
            fp: stat_fingerprint_from_libc_stat(st),
            exec: (st.st_mode & 0o111) != 0,
        },
        _ => wave::GoWaveLstat::Other,
    }
}

#[cfg(target_os = "linux")]
fn fstatat_nofollow_linux(dir_fd: libc::c_int, c_name: &std::ffi::CStr) -> wave::GoWaveLstat {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir_fd` is `AT_FDCWD` or an open `O_DIRECTORY` fd, `c_name` is
    // NUL-terminated, and `st` is writable.
    if unsafe {
        libc::fstatat(
            dir_fd,
            c_name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let err = std::io::Error::last_os_error();
        return if err.raw_os_error() == Some(libc::ENOENT) {
            wave::GoWaveLstat::NotFound
        } else {
            wave::GoWaveLstat::Other
        };
    }
    // SAFETY: `fstatat` returned 0 so `st` is initialized.
    lstat_from_libc_stat(&unsafe { st.assume_init() })
}

#[cfg(target_os = "linux")]
fn clean_rel_subpath_bytes(rel: &Path) -> Option<&[u8]> {
    use std::os::unix::ffi::OsStrExt as _;
    let bytes = rel.as_os_str().as_bytes();
    if bytes.is_empty() || bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' || bytes.contains(&0)
    {
        return None;
    }
    for seg in bytes.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." || seg == b".." {
            return None;
        }
    }
    Some(bytes)
}

#[cfg(target_os = "linux")]
mod dirfd_scope {
    use std::cell::RefCell;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, RawFd};
    use std::path::{Path, PathBuf};

    use crate::cache_util::{FxHashMap, StatFingerprint};

    const RECENT_SLOTS: usize = 3;
    const MAX_PRE_STAT_ENTRIES: usize = 2048;

    struct CachedDirEntry {
        path: PathBuf,
        file: std::fs::File,
        stat: Option<StatFingerprint>,
        has_go_work: Option<bool>,
    }

    #[derive(Default)]
    struct ScopeState {
        depth: usize,
        stat_elide_depth: usize,
        root: Option<CachedDirEntry>,
        recent: [Option<CachedDirEntry>; RECENT_SLOTS],
        pre_stats: FxHashMap<PathBuf, StatFingerprint>,
    }

    thread_local! {
        static STATE: RefCell<ScopeState> = RefCell::new(ScopeState::default());
    }

    pub(super) struct GoDirFdScope {
        elide_stat: bool,
    }

    impl GoDirFdScope {
        pub(super) fn enter() -> Self {
            Self::enter_with_stat_elision(false)
        }

        pub(super) fn enter_stat_elided() -> Self {
            Self::enter_with_stat_elision(true)
        }

        pub(super) fn enter_with_stat_elision(elide_stat: bool) -> Self {
            STATE.with(|cell| {
                let mut st = cell.borrow_mut();
                st.depth += 1;
                if elide_stat {
                    st.stat_elide_depth += 1;
                }
            });
            Self { elide_stat }
        }
    }

    impl Drop for GoDirFdScope {
        fn drop(&mut self) {
            STATE.with(|cell| {
                let mut st = cell.borrow_mut();
                st.depth = st.depth.saturating_sub(1);
                if self.elide_stat {
                    st.stat_elide_depth = st.stat_elide_depth.saturating_sub(1);
                }
                if st.depth == 0 {
                    st.root = None;
                    st.recent = Default::default();
                    st.pre_stats.clear();
                }
            });
        }
    }

    pub(super) fn stat_elided() -> bool {
        STATE.with(|cell| cell.borrow().stat_elide_depth > 0)
    }

    pub(super) fn record_pre_stat(path: &Path, fp: StatFingerprint) {
        if super::wave::go_wave_recheck_active() {
            return;
        }
        STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            if st.depth == 0 {
                return;
            }
            if st.pre_stats.len() >= MAX_PRE_STAT_ENTRIES && !st.pre_stats.contains_key(path) {
                st.pre_stats.clear();
            }
            st.pre_stats.insert(path.to_path_buf(), fp);
        });
    }

    pub(super) fn get_pre_stat_child(parent: &Path, child: &str) -> Option<StatFingerprint> {
        if super::wave::go_wave_recheck_active() {
            return None;
        }
        STATE.with(|cell| {
            let st = cell.borrow();
            if st.depth == 0 || st.pre_stats.is_empty() {
                return None;
            }
            let child_os = std::ffi::OsStr::new(child);
            for (p, fp) in &st.pre_stats {
                if p.parent() == Some(parent) && p.file_name() == Some(child_os) {
                    return Some(fp.clone());
                }
            }
            None
        })
    }

    pub(super) fn get_pre_stat(path: &Path) -> Option<StatFingerprint> {
        if super::wave::go_wave_recheck_active() {
            return None;
        }
        STATE.with(|cell| {
            let st = cell.borrow();
            if st.depth == 0 {
                return None;
            }
            if let Some(fp) = st.pre_stats.get(path) {
                return Some(fp.clone());
            }
            for slot in &st.recent {
                if let Some(entry) = slot.as_ref()
                    && entry.path.as_path() == path
                    && let Some(ref fp) = entry.stat
                {
                    return Some(fp.clone());
                }
            }
            if let Some(entry) = st.root.as_ref()
                && entry.path.as_path() == path
                && let Some(ref fp) = entry.stat
            {
                return Some(fp.clone());
            }
            None
        })
    }

    pub(super) fn with_parent_fd<R, F: FnOnce(Option<RawFd>) -> R>(parent: &Path, f: F) -> R {
        STATE.with(|cell| {
            let st = cell.borrow();
            if st.depth == 0 {
                return f(None);
            }
            for slot in &st.recent {
                if let Some(entry) = slot.as_ref()
                    && entry.path.as_path() == parent
                {
                    return f(Some(entry.file.as_raw_fd()));
                }
            }
            if let Some(entry) = st.root.as_ref()
                && entry.path.as_path() == parent
            {
                return f(Some(entry.file.as_raw_fd()));
            }
            f(None)
        })
    }

    pub(super) fn store_open_dir_with_snapshot(
        dir: &Path,
        file: std::fs::File,
        stat: Option<StatFingerprint>,
        has_go_work: Option<bool>,
    ) {
        STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            if st.depth == 0 {
                return;
            }
            let entry = CachedDirEntry {
                path: dir.to_path_buf(),
                file,
                stat,
                has_go_work,
            };
            if st.root.is_none() || st.root.as_ref().is_some_and(|e| e.path.as_path() == dir) {
                st.root = Some(entry);
                return;
            }
            let existing = st
                .recent
                .iter()
                .position(|slot| slot.as_ref().is_some_and(|e| e.path.as_path() == dir));
            let shift_end = existing.unwrap_or(RECENT_SLOTS - 1);
            st.recent[..=shift_end].rotate_right(1);
            st.recent[0] = Some(entry);
        });
    }

    /// Open `dir` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_DIRECTORY`,
    /// verify `S_IFDIR` via `fstat`, and store it as the active scope's root
    /// dir-fd so subsequent descendant `lstat` calls execute via relative
    /// `fstatat(root_fd, rel, AT_SYMLINK_NOFOLLOW)` without walking `/...`.
    pub(super) fn open_and_store_root_dir(dir: &Path) -> Option<StatFingerprint> {
        use std::os::unix::ffi::OsStrExt as _;

        if !super::wave::go_wave_recheck_active() {
            let cached = STATE.with(|cell| {
                let st = cell.borrow();
                if st.depth == 0 {
                    return None;
                }
                st.root
                    .as_ref()
                    .filter(|e| e.path.as_path() == dir)
                    .and_then(|e| e.stat.clone())
            });
            if let Some(fp) = cached {
                return Some(fp);
            }
        }
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_DIRECTORY;
        let fd = super::with_stack_cstr(dir.as_os_str().as_bytes(), |c_path| {
            // SAFETY: `c_path` is NUL-terminated; `O_NOFOLLOW | O_DIRECTORY`
            // rejects symlinks and non-directories atomically.
            unsafe { libc::open(c_path.as_ptr(), flags) }
        })?;
        if fd < 0 {
            return None;
        }
        // SAFETY: `fd` is a freshly opened owned descriptor; `File` closes on drop.
        let dir_file = unsafe { std::fs::File::from_raw_fd(fd) };
        let fp = if (!super::wave::go_wave_recheck_active()
            || crate::cache_util::recheck_plan_wave_active())
            && let Some(super::wave::GoWaveLstat::Dir(cached_fp)) =
                super::wave::get_lstat_if_cached(dir)
        {
            cached_fp
        } else {
            let st = super::fstat_fd_linux(fd)?;
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                return None;
            }
            let fp = super::stat_fingerprint_from_libc_stat(&st);
            super::wave::record_lstat_if_active(dir, &super::wave::GoWaveLstat::Dir(fp.clone()));
            fp
        };
        store_open_dir_with_snapshot(dir, dir_file, Some(fp.clone()), None);
        Some(fp)
    }

    /// Perform `AT_SYMLINK_NOFOLLOW` `fstatat` on a clean relative path
    /// directly against the active scope's open root `dir_fd`, avoiding
    /// `PathBuf` allocation and `strip_prefix` overhead.
    pub(super) fn lstat_rel_from_root(rel: &str) -> Option<super::wave::GoWaveLstat> {
        let rel_bytes = rel.as_bytes();
        if rel_bytes.is_empty() || rel_bytes.contains(&0) {
            return None;
        }
        STATE.with(|cell| {
            let st = cell.borrow();
            if st.depth == 0 {
                return None;
            }
            let root = st.root.as_ref()?;
            super::with_stack_cstr(rel_bytes, |c_rel| {
                super::fstatat_nofollow_linux(root.file.as_raw_fd(), c_rel)
            })
        })
    }

    /// Return `(StatFingerprint, has_go_work)` when `dir` was already listed by
    /// `open_dir_entries_fast_linux` in the current `GoDirFdScope` (avoiding
    /// redundant `statx(anc)` and `statx(anc/go.work)` calls).
    pub(super) fn cached_dir_go_work_snapshot(dir: &Path) -> Option<(StatFingerprint, bool)> {
        if super::wave::go_wave_recheck_active() {
            return None;
        }
        STATE.with(|cell| {
            let st = cell.borrow();
            if st.depth == 0 {
                return None;
            }
            let find_entry = |entry: &CachedDirEntry| -> Option<(StatFingerprint, bool)> {
                if entry.path.as_path() != dir {
                    return None;
                }
                let has_gw = entry.has_go_work?;
                if let Some(ref fp) = entry.stat {
                    return Some((fp.clone(), has_gw));
                }
                let raw = super::fstat_fd_linux(entry.file.as_raw_fd())?;
                if (raw.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                    return None;
                }
                Some((super::stat_fingerprint_from_libc_stat(&raw), has_gw))
            };
            for slot in &st.recent {
                if let Some(entry) = slot.as_ref()
                    && let Some(hit) = find_entry(entry)
                {
                    return Some(hit);
                }
            }
            st.root.as_ref().and_then(find_entry)
        })
    }

    /// Perform `AT_SYMLINK_NOFOLLOW` `fstatat` (`newfstatat`) for `path`,
    /// preferring an open cached `dir_fd` in the active `GoDirFdScope` before
    /// falling back to `fstatat(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW)`.
    pub(super) fn lstat_via_scope(path: &Path) -> super::wave::GoWaveLstat {
        use std::os::unix::ffi::OsStrExt as _;

        let recheck = super::wave::go_wave_recheck_active();
        let scoped = STATE.with(|cell| {
            let st = cell.borrow();
            if st.depth == 0 {
                return None;
            }
            let check_exact = |entry: &CachedDirEntry| -> Option<super::wave::GoWaveLstat> {
                if entry.path.as_path() != path {
                    return None;
                }
                if !recheck && let Some(ref fp) = entry.stat {
                    return Some(super::wave::GoWaveLstat::Dir(fp.clone()));
                }
                let raw = super::fstat_fd_linux(entry.file.as_raw_fd())?;
                Some(super::lstat_from_libc_stat(&raw))
            };
            for slot in &st.recent {
                if let Some(entry) = slot.as_ref()
                    && let Some(hit) = check_exact(entry)
                {
                    return Some(hit);
                }
            }
            if let Some(entry) = st.root.as_ref()
                && let Some(hit) = check_exact(entry)
            {
                return Some(hit);
            }

            if let (Some(parent), Some(fname)) = (path.parent(), path.file_name())
                && let Some(entry_bytes) = super::clean_single_entry_bytes(fname)
            {
                let check_parent = |entry: &CachedDirEntry| -> Option<super::wave::GoWaveLstat> {
                    if entry.path.as_path() != parent {
                        return None;
                    }
                    if !recheck && entry_bytes == b"go.work" && entry.has_go_work == Some(false) {
                        return Some(super::wave::GoWaveLstat::NotFound);
                    }
                    super::with_stack_cstr(entry_bytes, |c_name| {
                        super::fstatat_nofollow_linux(entry.file.as_raw_fd(), c_name)
                    })
                };
                for slot in &st.recent {
                    if let Some(entry) = slot.as_ref()
                        && let Some(hit) = check_parent(entry)
                    {
                        return Some(hit);
                    }
                }
                if let Some(entry) = st.root.as_ref()
                    && let Some(hit) = check_parent(entry)
                {
                    return Some(hit);
                }
            }

            if let Some(root) = st.root.as_ref()
                && let Ok(rel) = path.strip_prefix(&root.path)
                && let Some(rel_bytes) = super::clean_rel_subpath_bytes(rel)
                && let Some(hit) = super::with_stack_cstr(rel_bytes, |c_rel| {
                    super::fstatat_nofollow_linux(root.file.as_raw_fd(), c_rel)
                })
            {
                return Some(hit);
            }
            None
        });
        if let Some(hit) = scoped {
            return hit;
        }
        super::with_stack_cstr(path.as_os_str().as_bytes(), |c_path| {
            super::fstatat_nofollow_linux(libc::AT_FDCWD, c_path)
        })
        .unwrap_or(super::wave::GoWaveLstat::Other)
    }

    #[cfg(test)]
    pub(super) fn has_cached_dir(dir: &Path) -> bool {
        STATE.with(|cell| {
            let st = cell.borrow();
            st.root.as_ref().is_some_and(|e| e.path.as_path() == dir)
                || st
                    .recent
                    .iter()
                    .any(|slot| slot.as_ref().is_some_and(|e| e.path.as_path() == dir))
        })
    }
}

#[cfg(not(target_os = "linux"))]
mod dirfd_scope {
    use std::path::Path;

    use crate::cache_util::{StatFingerprint, stat_fingerprint_from_meta};

    pub(super) struct GoDirFdScope;

    impl GoDirFdScope {
        pub(super) fn enter() -> Self {
            Self
        }

        pub(super) fn enter_stat_elided() -> Self {
            Self
        }

        pub(super) fn enter_with_stat_elision(_elide_stat: bool) -> Self {
            Self
        }
    }

    pub(super) fn stat_elided() -> bool {
        false
    }

    pub(super) fn open_and_store_root_dir(dir: &Path) -> Option<StatFingerprint> {
        let meta = std::fs::symlink_metadata(dir).ok()?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return None;
        }
        Some(stat_fingerprint_from_meta(&meta))
    }

    pub(super) fn cached_dir_go_work_snapshot(_dir: &Path) -> Option<(StatFingerprint, bool)> {
        None
    }

    pub(super) fn lstat_rel_from_root(_rel: &str) -> Option<super::wave::GoWaveLstat> {
        None
    }

    pub(super) fn record_pre_stat(_path: &Path, _fp: StatFingerprint) {}
}

/// Linux fast path for reading a regular non-symlink file via a single 32 KiB
/// uninitialized stack `pread(fd, buf, 32768, 0)`.
///
/// Opens with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` (atomically rejecting
/// symlinks with `ELOOP`, Unix sockets with `ENXIO`, and avoiding blocking on
/// FIFOs). `pread` atomically rejects directories (`EISDIR`) and non-seekable
/// special files such as FIFOs/pipes/ttys (`ESPIPE`) even when a FIFO has an
/// open writer with buffered bytes.
///
/// When `!need_stat` and `0 < first_n < 32 KiB`, returns immediately with zero
/// `fstat` syscalls. Otherwise (caller requested `StatFingerprint`, or boundary
/// `first_n == 0` / `first_n == 32 KiB` such as empty file, `/dev/null`,
/// `>= 32 KiB` file, or `/dev/zero`), calls `fstat` to enforce `S_IFREG`,
/// short-circuits exact `0 B` / `< 32 KiB` / `32 KiB` files in one `pread`,
/// and drains any `> 32 KiB` tail via `pread` without `lseek`.
#[cfg(target_os = "linux")]
fn read_regular_non_symlink_at_fd_linux(
    dir_fd: libc::c_int,
    c_name: &std::ffi::CStr,
    need_stat: bool,
    pre_stat: Option<&StatFingerprint>,
) -> Result<(Option<StatFingerprint>, Vec<u8>), RegularReadErr> {
    use std::mem::MaybeUninit;
    use std::os::fd::FromRawFd as _;

    // SAFETY: `dir_fd` is `AT_FDCWD` or an open `O_DIRECTORY` fd, `c_name` is
    // NUL-terminated, and `O_NOFOLLOW | O_NONBLOCK` rejects symlinks atomically
    // and avoids blocking on FIFOs.
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(match err.raw_os_error() {
            Some(libc::ENOENT | libc::ENOTDIR) => RegularReadErr::NotFound,
            Some(libc::ELOOP | libc::EISDIR | libc::ENXIO) => RegularReadErr::NotRegular,
            _ => RegularReadErr::Io,
        });
    }
    // SAFETY: `fd` is a freshly opened owned descriptor; `File` closes on drop.
    let _file = unsafe { std::fs::File::from_raw_fd(fd) };

    let mut stack_buf = MaybeUninit::<[u8; SMALL_STACK_CAP]>::uninit();
    let buf_ptr = stack_buf.as_mut_ptr().cast::<libc::c_void>();
    let first_n = loop {
        // SAFETY: `fd` is open for reading and `SMALL_STACK_CAP` matches `stack_buf`.
        let n = unsafe { libc::pread(fd, buf_ptr, SMALL_STACK_CAP, 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(match err.raw_os_error() {
                Some(libc::EISDIR | libc::ESPIPE) => RegularReadErr::NotRegular,
                _ => RegularReadErr::Io,
            });
        }
        break usize::try_from(n).map_err(|_| RegularReadErr::Io)?;
    };
    // SAFETY: kernel initialized the first `first_n` bytes of `stack_buf`.
    let first_slice =
        unsafe { std::slice::from_raw_parts(buf_ptr.cast::<u8>().cast_const(), first_n) };

    if !need_stat && first_n > 0 && first_n < SMALL_STACK_CAP {
        return Ok((None, first_slice.to_vec()));
    }

    // Elide `fstat_fd_linux` when the caller already holds a verified non-symlink
    // regular `StatFingerprint` for a non-empty `< 32 KiB` file and the
    // single-shot `pread` returned the exact expected byte length. Any empty
    // file, size mismatch, or `>= 32 KiB` file falls through to live `fstat` +
    // tail drain.
    if let Some(fp) = pre_stat
        && first_n > 0
        && first_n < SMALL_STACK_CAP
        && (first_n as u64) == fp.size
    {
        return Ok((need_stat.then(|| fp.clone()), first_slice.to_vec()));
    }

    let st = fstat_fd_linux(fd).ok_or(RegularReadErr::Io)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(RegularReadErr::NotRegular);
    }
    let stat = need_stat.then(|| stat_fingerprint_from_libc_stat(&st));
    let file_len = u64::try_from(st.st_size).unwrap_or(0);

    if first_n < SMALL_STACK_CAP {
        if first_n == 0 && file_len == 0 {
            return Ok((stat, Vec::new()));
        }
        if first_n > 0 && (first_n as u64) >= file_len {
            return Ok((stat, first_slice.to_vec()));
        }
    } else if file_len == SMALL_STACK_CAP as u64 {
        return Ok((stat, first_slice.to_vec()));
    }

    const MAX_SINGLE_TAIL: u64 = 1024 * 1024;
    let init_cap = usize::try_from(file_len)
        .unwrap_or(first_n)
        .max(first_n)
        .min(MAX_SINGLE_TAIL as usize);
    let reserve = if file_len <= MAX_SINGLE_TAIL {
        init_cap.saturating_add(1)
    } else {
        init_cap
    };
    let mut data = Vec::with_capacity(reserve);
    data.extend_from_slice(first_slice);

    let mut offset = first_n as u64;
    loop {
        let remaining_hint = file_len.saturating_sub(offset);
        let chunk = if remaining_hint > 0 && remaining_hint <= MAX_SINGLE_TAIL {
            (remaining_hint as usize).saturating_add(1)
        } else {
            64 * 1024
        };
        data.reserve(chunk);
        let spare = data.spare_capacity_mut();
        let req = chunk.min(spare.len());
        let off = libc::off_t::try_from(offset).map_err(|_| RegularReadErr::Io)?;
        let n = loop {
            // SAFETY: `fd` is a verified `S_IFREG` descriptor and `spare[..req]` is writable.
            let r = unsafe { libc::pread(fd, spare.as_mut_ptr().cast::<libc::c_void>(), req, off) };
            if r < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(RegularReadErr::Io);
            }
            break usize::try_from(r).map_err(|_| RegularReadErr::Io)?;
        };
        if n == 0 {
            break;
        }
        // SAFETY: kernel initialized the first `n` bytes of `spare`.
        unsafe {
            let new_len = data.len() + n;
            data.set_len(new_len);
        }
        offset = offset.saturating_add(n as u64);
        if remaining_hint > 0 && remaining_hint <= MAX_SINGLE_TAIL && n == remaining_hint as usize {
            break;
        }
    }
    Ok((stat, data))
}

#[cfg(target_os = "linux")]
fn read_regular_non_symlink_bytes_at_fd_linux(
    dir_fd: libc::c_int,
    c_name: &std::ffi::CStr,
) -> Result<Vec<u8>, RegularReadErr> {
    read_regular_non_symlink_at_fd_linux(dir_fd, c_name, false, None).map(|(_, bytes)| bytes)
}

#[cfg(target_os = "linux")]
fn clean_single_entry_bytes(name: &std::ffi::OsStr) -> Option<&[u8]> {
    use std::os::unix::ffi::OsStrExt as _;
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes == b"."
        || bytes == b".."
        || bytes.contains(&b'/')
        || bytes.contains(&0)
    {
        return None;
    }
    Some(bytes)
}

pub(crate) fn read_regular_non_symlink_bytes_err(path: &Path) -> Result<Vec<u8>, RegularReadErr> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt as _;

        if let (Some(parent), Some(fname)) = (path.parent(), path.file_name())
            && let Some(entry_bytes) = clean_single_entry_bytes(fname)
            && let Some(res) = dirfd_scope::with_parent_fd(parent, |fd_opt| {
                fd_opt.and_then(|dir_fd| {
                    with_stack_cstr(entry_bytes, |c_name| {
                        read_regular_non_symlink_bytes_at_fd_linux(dir_fd, c_name)
                    })
                })
            })
        {
            return res;
        }
        with_stack_cstr(path.as_os_str().as_bytes(), |c_path| {
            read_regular_non_symlink_bytes_at_fd_linux(libc::AT_FDCWD, c_path)
        })
        .ok_or(RegularReadErr::Io)?
    }
    #[cfg(not(target_os = "linux"))]
    {
        read_regular_non_symlink_with_stat(path).map(|(_, bytes)| bytes)
    }
}

pub(crate) fn read_regular_non_symlink_with_stat(
    path: &Path,
) -> Result<(StatFingerprint, Vec<u8>), RegularReadErr> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt as _;

        if dirfd_scope::stat_elided() {
            let bytes = read_regular_non_symlink_bytes_err(path)?;
            return Ok((ELIDED_STAT_FINGERPRINT, bytes));
        }
        let pre_stat = dirfd_scope::get_pre_stat(path)
            .filter(|fp| {
                (fp.mode & libc::S_IFMT) == libc::S_IFREG && fp.size < SMALL_STACK_CAP as u64
            })
            .or_else(|| match wave::get_lstat_if_cached(path) {
                Some(wave::GoWaveLstat::RegularFile { fp, .. })
                    if fp.size < SMALL_STACK_CAP as u64 =>
                {
                    Some(fp)
                }
                _ => None,
            });
        let had_pre_stat = pre_stat.is_some();
        let read_with_stat = |dir_fd: libc::c_int, c_name: &std::ffi::CStr| {
            read_regular_non_symlink_at_fd_linux(dir_fd, c_name, true, pre_stat.as_ref())
                .map(|(st, bytes)| (st.unwrap_or(ELIDED_STAT_FINGERPRINT), bytes))
        };
        let res = if let (Some(parent), Some(fname)) = (path.parent(), path.file_name())
            && let Some(entry_bytes) = clean_single_entry_bytes(fname)
            && let Some(res) = dirfd_scope::with_parent_fd(parent, |fd_opt| {
                fd_opt.and_then(|dir_fd| {
                    with_stack_cstr(entry_bytes, |c_name| read_with_stat(dir_fd, c_name))
                })
            }) {
            res
        } else {
            with_stack_cstr(path.as_os_str().as_bytes(), |c_path| {
                read_with_stat(libc::AT_FDCWD, c_path)
            })
            .ok_or(RegularReadErr::Io)?
        };
        if !had_pre_stat && let Ok((ref fp, _)) = res {
            dirfd_scope::record_pre_stat(path, fp.clone());
            wave::record_lstat_if_active(
                path,
                &wave::GoWaveLstat::RegularFile {
                    fp: fp.clone(),
                    exec: (fp.mode & 0o111) != 0,
                },
            );
        }
        res
    }
    #[cfg(not(target_os = "linux"))]
    {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(RegularReadErr::NotFound);
            }
            Err(_) => return Err(RegularReadErr::Io),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(RegularReadErr::NotRegular);
        }
        let stat = stat_fingerprint_from_meta(&meta);
        let bytes = std::fs::read(path).map_err(|_| RegularReadErr::Io)?;
        Ok((stat, bytes))
    }
}

pub(crate) fn read_regular_non_symlink_bytes(path: &Path) -> Result<Vec<u8>, &'static str> {
    read_regular_non_symlink_bytes_err(path).map_err(|e| match e {
        RegularReadErr::NotFound => "stat failed",
        RegularReadErr::NotRegular => "not a regular non-symlink file",
        RegularReadErr::Io => "read failed",
    })
}

pub(crate) type DirEntriesWithStat = (StatFingerprint, Vec<(String, DirEntryKind)>);

#[cfg(target_os = "linux")]
type OpenDirEntriesFast = (
    Option<StatFingerprint>,
    Vec<(String, DirEntryKind)>,
    std::fs::File,
    bool,
);

#[cfg(target_os = "linux")]
fn open_dir_entries_fast_linux(
    dir: &Utf8Path,
    need_stat: bool,
) -> Result<OpenDirEntriesFast, &'static str> {
    use std::mem::MaybeUninit;
    use std::os::fd::FromRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;

    let std_dir = dir.as_std_path();
    let dir_flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_DIRECTORY;
    let fd = if let (Some(parent), Some(fname)) = (std_dir.parent(), std_dir.file_name())
        && let Some(entry_bytes) = clean_single_entry_bytes(fname)
        && let Some(opened) = dirfd_scope::with_parent_fd(parent, |fd_opt| {
            fd_opt.and_then(|parent_fd| {
                with_stack_cstr(entry_bytes, |c_name| {
                    // SAFETY: `parent_fd` is an open `O_DIRECTORY` fd and `c_name`
                    // is NUL-terminated; `O_NOFOLLOW | O_DIRECTORY` rejects
                    // symlinks and non-directories atomically.
                    unsafe { libc::openat(parent_fd, c_name.as_ptr(), dir_flags) }
                })
            })
        }) {
        opened
    } else {
        with_stack_cstr(std_dir.as_os_str().as_bytes(), |c_path| {
            // SAFETY: `c_path` is NUL-terminated; `O_NOFOLLOW | O_DIRECTORY` rejects
            // symlinks and non-directories atomically without a separate `stat`.
            unsafe { libc::open(c_path.as_ptr(), dir_flags) }
        })
        .ok_or("read_dir failed")?
    };
    if fd < 0 {
        return Err("read_dir failed");
    }
    // SAFETY: `fd` is a freshly opened owned directory descriptor; `File` closes on drop.
    let dir_file = unsafe { std::fs::File::from_raw_fd(fd) };
    let dir_stat = if need_stat {
        let pre_dir_stat = dirfd_scope::get_pre_stat(std_dir)
            .filter(|fp| (fp.mode & libc::S_IFMT) == libc::S_IFDIR)
            .or_else(|| match wave::get_lstat_if_cached(std_dir) {
                Some(wave::GoWaveLstat::Dir(fp)) => Some(fp),
                _ => None,
            });
        if let Some(fp) = pre_dir_stat {
            Some(fp)
        } else {
            let st = fstat_fd_linux(fd).ok_or("read_dir failed")?;
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                return Err("read_dir failed");
            }
            let fp = stat_fingerprint_from_libc_stat(&st);
            dirfd_scope::record_pre_stat(std_dir, fp.clone());
            wave::record_lstat_if_active(std_dir, &wave::GoWaveLstat::Dir(fp.clone()));
            Some(fp)
        }
    } else {
        None
    };

    // 64 KiB aligned buffer reduces `getdents64` round-trips on larger Go
    // packages without heap allocation.
    let mut aligned_buf = MaybeUninit::<[u64; 8192]>::uninit();
    let buf_ptr = aligned_buf.as_mut_ptr().cast::<u8>();
    let buf_len = std::mem::size_of::<[u64; 8192]>();
    let mut out = Vec::new();

    loop {
        // SAFETY: `fd` is open and `[buf_ptr, buf_ptr + buf_len)` is writable.
        let nread = unsafe { libc::syscall(libc::SYS_getdents64, fd, buf_ptr, buf_len) };
        if nread < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            drop(dir_file);
            return Err("dir entry error");
        }
        if nread == 0 {
            break;
        }
        let total = usize::try_from(nread).map_err(|_| "dir entry error")?;
        if total > buf_len {
            drop(dir_file);
            return Err("dir entry error");
        }
        // SAFETY: kernel initialized `total` bytes in `aligned_buf`.
        let bytes = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), total) };
        let mut pos = 0usize;
        while pos < total {
            if pos + 19 > total {
                drop(dir_file);
                return Err("dir entry error");
            }
            let reclen = usize::from(u16::from_ne_bytes([bytes[pos + 16], bytes[pos + 17]]));
            if reclen < 19 || pos + reclen > total {
                drop(dir_file);
                return Err("dir entry error");
            }
            let d_type = bytes[pos + 18];
            let raw_name = &bytes[pos + 19..pos + reclen];
            let name_end = raw_name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_name.len());
            let raw_name = &raw_name[..name_end];
            pos += reclen;

            if raw_name.is_empty() || raw_name == b"." || raw_name == b".." {
                continue;
            }
            let Ok(name) = std::str::from_utf8(raw_name) else {
                drop(dir_file);
                return Err("non-utf8 entry name");
            };
            let kind = match d_type {
                libc::DT_REG => DirEntryKind::File,
                libc::DT_DIR => DirEntryKind::Dir,
                libc::DT_LNK => DirEntryKind::Symlink,
                libc::DT_UNKNOWN => {
                    let mut entry_st = MaybeUninit::<libc::stat>::uninit();
                    let ok = with_stack_cstr(raw_name, |c_name| {
                        // SAFETY: `fd` is an open `O_NOFOLLOW | O_DIRECTORY` dirfd,
                        // `c_name` is NUL-terminated, and `entry_st` is writable.
                        unsafe {
                            libc::fstatat(
                                fd,
                                c_name.as_ptr(),
                                entry_st.as_mut_ptr(),
                                libc::AT_SYMLINK_NOFOLLOW,
                            ) == 0
                        }
                    })
                    .unwrap_or(false);
                    if !ok {
                        drop(dir_file);
                        return Err("file_type error");
                    }
                    // SAFETY: `fstatat` returned 0 so `entry_st` is initialized.
                    match unsafe { entry_st.assume_init() }.st_mode & libc::S_IFMT {
                        libc::S_IFLNK => DirEntryKind::Symlink,
                        libc::S_IFDIR => DirEntryKind::Dir,
                        libc::S_IFREG => DirEntryKind::File,
                        _ => DirEntryKind::Other,
                    }
                }
                _ => DirEntryKind::Other,
            };
            out.push((name.to_owned(), kind));
        }
    }
    let has_go_work = out.iter().any(|(name, _)| name == "go.work");
    if let Some(ref fp) = dir_stat {
        wave::record_ancestor_dir_snapshot(dir, fp, has_go_work);
    }
    Ok((dir_stat, out, dir_file, has_go_work))
}

pub(crate) fn read_dir_entries_fast(
    dir: &Utf8Path,
) -> Result<Vec<(String, DirEntryKind)>, &'static str> {
    #[cfg(target_os = "linux")]
    {
        let (_, entries, dir_file, has_go_work) = open_dir_entries_fast_linux(dir, false)?;
        dirfd_scope::store_open_dir_with_snapshot(
            dir.as_std_path(),
            dir_file,
            None,
            Some(has_go_work),
        );
        Ok(entries)
    }
    #[cfg(not(target_os = "linux"))]
    {
        read_dir_entries_fast_with_stat(dir).map(|(_, entries)| entries)
    }
}

pub(crate) fn read_dir_entries_fast_with_stat(
    dir: &Utf8Path,
) -> Result<DirEntriesWithStat, &'static str> {
    #[cfg(target_os = "linux")]
    {
        let need_stat = !dirfd_scope::stat_elided();
        let (dir_stat, entries, dir_file, has_go_work) =
            open_dir_entries_fast_linux(dir, need_stat)?;
        dirfd_scope::store_open_dir_with_snapshot(
            dir.as_std_path(),
            dir_file,
            dir_stat.clone(),
            Some(has_go_work),
        );
        Ok((dir_stat.unwrap_or(ELIDED_STAT_FINGERPRINT), entries))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let meta = std::fs::symlink_metadata(dir).map_err(|_| "read_dir failed")?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err("read_dir failed");
        }
        let dir_stat = stat_fingerprint_from_meta(&meta);
        let rd = std::fs::read_dir(dir).map_err(|_| "read_dir failed")?;
        let mut out = Vec::new();
        for ent in rd {
            let ent = ent.map_err(|_| "dir entry error")?;
            let fname = ent.file_name();
            let Some(name) = fname.to_str() else {
                return Err("non-utf8 entry name");
            };
            let ft = ent.file_type().map_err(|_| "file_type error")?;
            let kind = if ft.is_symlink() {
                DirEntryKind::Symlink
            } else if ft.is_dir() {
                DirEntryKind::Dir
            } else if ft.is_file() {
                DirEntryKind::File
            } else {
                DirEntryKind::Other
            };
            out.push((name.to_owned(), kind));
        }
        Ok((dir_stat, out))
    }
}

fn capture_goroot_check_with_hints(
    goroot: &str,
    go_id_hint: Option<&NativeBinaryIdentity>,
    go_env_sha256_hint: Option<Option<&str>>,
) -> Option<GoRootCheck> {
    if goroot.is_empty() {
        return None;
    }
    let root = Path::new(goroot);
    let go_bin_path = root.join("bin").join(go_exe_name());
    let go_bin = match go_id_hint {
        Some(hint)
            if Path::new(&hint.canonical_path) == go_bin_path
                || crate::cache_util::canonicalize_path_cached(&go_bin_path)
                    .ok()
                    .as_deref()
                    == Some(Path::new(&hint.canonical_path)) =>
        {
            hint.clone()
        }
        _ => native_binary_identity_at(&go_bin_path)?,
    };
    let go_env_sha256 = match go_env_sha256_hint {
        Some(sha) => sha.map(str::to_owned),
        None => {
            let go_env_path = root.join("go.env");
            if go_env_path.exists() {
                Some(sha256_file_hex(&go_env_path)?)
            } else {
                None
            }
        }
    };
    Some(GoRootCheck {
        goroot: goroot.to_owned(),
        go_bin,
        go_env_sha256,
    })
}

fn go_probe_env_relevant(k: &str) -> bool {
    k.starts_with("GO")
        || k.starts_with("CGO_")
        || k.starts_with("PKG_CONFIG")
        || matches!(
            k,
            "PATH"
                | "HOME"
                | "XDG_CONFIG_HOME"
                | "APPDATA"
                | "USERPROFILE"
                | "CC"
                | "CXX"
                | "AR"
                | "CFLAGS"
                | "CXXFLAGS"
                | "CPPFLAGS"
                | "LDFLAGS"
                | "LD_LIBRARY_PATH"
                | "LD_PRELOAD"
                | "DYLD_LIBRARY_PATH"
                | "DYLD_FALLBACK_LIBRARY_PATH"
                | "DYLD_INSERT_LIBRARIES"
        )
}

fn user_go_env_path(env: &ChildEnv) -> Option<PathBuf> {
    if let Some(v) = env_var_ref(env, "GOENV") {
        let s = v.to_string_lossy();
        if s == "off" {
            return None;
        }
        if !s.is_empty() {
            return Some(PathBuf::from(v.into_owned()));
        }
    }
    if cfg!(target_os = "macos") {
        let home = env_var_ref(env, "HOME")?;
        return Some(Path::new(&*home).join("Library/Application Support/go/env"));
    }
    if cfg!(windows) {
        let appdata = env_var_ref(env, "APPDATA")?;
        return Some(Path::new(&*appdata).join("go\\env"));
    }
    if let Some(xdg) = env_var_ref(env, "XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(Path::new(&*xdg).join("go/env"));
    }
    let home = env_var_ref(env, "HOME")?;
    Some(Path::new(&*home).join(".config/go/env"))
}

fn hash_str(h: &mut Sha256, tag: &str, val: &str) {
    h.update(tag.as_bytes());
    h.update(b"=");
    h.update((val.len() as u64).to_le_bytes());
    h.update(val.as_bytes());
    h.update(b"\0");
}

fn hash_opt_bytes(h: &mut Sha256, tag: &str, bytes: Option<&[u8]>) {
    h.update(tag.as_bytes());
    h.update(b"\0");
    match bytes {
        Some(b) => {
            h.update(b"F");
            h.update((b.len() as u64).to_le_bytes());
            h.update(Sha256::digest(b));
            h.update(b"\0");
        }
        None => h.update(b"A\0"),
    }
}

/// The directory holding `.git` above (or at) `dir`; `dir` itself if none.
fn repo_root_of(dir: &Utf8Path) -> Utf8PathBuf {
    find_git_root_fast(dir).unwrap_or_else(|| dir.to_owned())
}

fn is_inside_clone_canonical(
    canon_path: &Path,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    repo_root: &Utf8Path,
) -> bool {
    [
        project_dir.as_std_path(),
        raw_project_dir.as_std_path(),
        repo_root.as_std_path(),
    ]
    .iter()
    .any(|r| canon_path.starts_with(r))
}

fn is_inside_clone(
    path: &Path,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    repo_root: &Utf8Path,
) -> bool {
    if is_inside_clone_canonical(path, project_dir, raw_project_dir, repo_root) {
        return true;
    }
    if let Ok(canon) = canonicalize_path_cached(path)
        && is_inside_clone_canonical(&canon, project_dir, raw_project_dir, repo_root)
    {
        return true;
    }
    false
}

/// Longest common ancestor of two absolute `Utf8Path`s (`None` if they share
/// no root, e.g. different drives).
fn common_ancestor_utf8(a: &Utf8Path, b: &Utf8Path) -> Option<Utf8PathBuf> {
    let mut out = Utf8PathBuf::new();
    let mut matched = false;
    for (ca, cb) in a.components().zip(b.components()) {
        if ca == cb {
            out.push(ca.as_str());
            matched = true;
        } else {
            break;
        }
    }
    matched.then_some(out)
}

fn contains_clone_path(
    s: &str,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    repo_root: &Utf8Path,
) -> bool {
    [
        project_dir.as_str(),
        raw_project_dir.as_str(),
        repo_root.as_str(),
    ]
    .into_iter()
    .filter(|r| !r.is_empty() && *r != "/")
    .any(|r| s.contains(r))
}

fn is_clean_rel_path(rel: &Utf8Path) -> bool {
    let mut has_component = false;
    for c in rel.components() {
        match c {
            camino::Utf8Component::Normal(_) => has_component = true,
            _ => return false,
        }
    }
    has_component
}

fn reorder_xdg_first(mut dirs: Vec<Utf8PathBuf>, env: &ChildEnv, bucket: &str) -> Vec<Utf8PathBuf> {
    let explicit_xdg_dir = env_var_ref(env, "XDG_CACHE_HOME").and_then(|v| {
        let p = Utf8Path::from_path(Path::new(&*v))?;
        p.is_absolute().then(|| p.join("vci").join(bucket))
    });
    let default_user_dir = {
        #[cfg(windows)]
        let base = env_var_ref(env, "LOCALAPPDATA").and_then(|v| {
            let p = Utf8Path::from_path(Path::new(&*v))?;
            p.is_absolute().then(|| p.to_owned())
        });
        #[cfg(not(windows))]
        let base = env_var_ref(env, "HOME").and_then(|h| {
            let p = Utf8Path::from_path(Path::new(&*h))?;
            p.is_absolute().then(|| p.join(".cache"))
        });
        base.map(|u| u.join("vci").join(bucket))
    };

    if let Some(xdg) = explicit_xdg_dir
        && dirs.first() == Some(&xdg)
    {
        if let Some(def) = default_user_dir
            && def != xdg
        {
            dirs.retain(|d| d != &def);
        }
        return dirs;
    }

    if let Some(def) = default_user_dir
        && let Some(pos) = dirs.iter().position(|d| d == &def)
        && pos > 0
    {
        let user_cache = dirs.remove(pos);
        dirs.insert(0, user_cache);
    }
    dirs
}

/// XDG-first cache directories for portable Go adapter caches:
/// 1. Explicit `$XDG_CACHE_HOME/vci/<bucket>` (when set and outside working tree),
///    OR `$HOME/.cache/vci/<bucket>` (`$LOCALAPPDATA/vci/<bucket>` on Windows)
///    when `XDG_CACHE_HOME` is unset or inside the working tree.
/// 2. `<git-common-dir>/vci/<bucket>` fallback.
#[cfg(test)]
fn go_xdg_cache_dirs(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    env: &ChildEnv,
    bucket: &str,
) -> Vec<Utf8PathBuf> {
    let dirs = probe_cache_dirs(project_dir, raw_project_dir, env, bucket);
    reorder_xdg_first(dirs, env, bucket)
}

fn goflags_sets_modfile(goflags: &str) -> bool {
    goflags.split_whitespace().any(|f| {
        let f = f
            .strip_prefix("--")
            .or_else(|| f.strip_prefix('-'))
            .unwrap_or(f);
        f == "modfile" || f.starts_with("modfile=")
    })
}

fn env_has_clone_path(
    env: &ChildEnv,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    repo_root: &Utf8Path,
) -> bool {
    match env {
        Some(vars) => vars.iter().any(|(k, v)| {
            let ks = k.to_string_lossy();
            go_probe_env_relevant(&ks)
                && contains_clone_path(
                    &v.to_string_lossy(),
                    project_dir,
                    raw_project_dir,
                    repo_root,
                )
        }),
        None => std::env::vars_os().any(|(k, v)| {
            let ks = k.to_string_lossy();
            go_probe_env_relevant(&ks)
                && contains_clone_path(
                    &v.to_string_lossy(),
                    project_dir,
                    raw_project_dir,
                    repo_root,
                )
        }),
    }
}

fn read_optional_non_symlink(path: &Path, portable: &mut bool) -> Option<Option<Vec<u8>>> {
    #[cfg(target_os = "linux")]
    {
        match read_regular_non_symlink_bytes_err(path) {
            Ok(bytes) => Some(Some(bytes)),
            Err(RegularReadErr::NotFound) => Some(None),
            Err(RegularReadErr::NotRegular) => {
                *portable = false;
                let bytes = std::fs::read(path).ok()?;
                Some(Some(bytes))
            }
            Err(RegularReadErr::Io) => None,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    *portable = false;
                }
                let bytes = std::fs::read(path).ok()?;
                Some(Some(bytes))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(None),
            Err(_) => None,
        }
    }
}

fn lex_gomod_line(line: &str) -> Result<Vec<String>, ()> {
    let mut tokens = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            break;
        }
        if bytes[i] == b'(' || bytes[i] == b')' {
            tokens.push((bytes[i] as char).to_string());
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    if i + 1 >= bytes.len() {
                        return Err(());
                    }
                    match bytes[i + 1] {
                        b'"' => s.push('"'),
                        b'\\' => s.push('\\'),
                        _ => return Err(()),
                    }
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                } else {
                    let ch = line[i..].chars().next().ok_or(())?;
                    s.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err(());
            }
            tokens.push(s);
            continue;
        }
        if bytes[i] == b'`' {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'`' {
                i += 1;
            }
            if i >= bytes.len() {
                return Err(());
            }
            tokens.push(line[start..i].to_owned());
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'(' | b')' | b'"' | b'`')
            && !(bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/')
        {
            i += 1;
        }
        tokens.push(line[start..i].to_owned());
    }
    Ok(tokens)
}

fn parse_replace_spec(spec: &[String]) -> Result<Option<String>, ()> {
    let mut arrow_idx = None;
    for (i, tok) in spec.iter().enumerate() {
        if tok == "=>" {
            if arrow_idx.is_some() {
                return Err(());
            }
            arrow_idx = Some(i);
        } else if tok.contains("=>") {
            return Err(());
        }
    }
    let arrow = arrow_idx.ok_or(())?;
    if arrow != 1 && arrow != 2 {
        return Err(());
    }
    let rhs = &spec[arrow + 1..];
    match rhs.len() {
        1 => Ok(Some(rhs[0].clone())),
        2 => {
            if rhs[0].starts_with("./")
                || rhs[0].starts_with("../")
                || rhs[0].starts_with('/')
                || rhs[0].starts_with('\\')
            {
                return Err(());
            }
            Ok(None)
        }
        _ => Err(()),
    }
}

/// Extract all local directory replacement targets from a `go.mod` file.
/// Remote module version replacements (`old [v1] => new v2`) are ignored.
/// Returns `Err(())` on any ambiguous or malformed syntax so callers fail closed.
fn parse_gomod_local_replaces(content: &str) -> Result<Vec<String>, ()> {
    let mut local_targets = Vec::new();
    let mut in_replace_block = false;
    let mut in_other_block = false;

    for line in content.lines() {
        let tokens = lex_gomod_line(line)?;
        if tokens.is_empty() {
            continue;
        }
        if in_other_block {
            if tokens.first().map(String::as_str) == Some(")") {
                in_other_block = false;
            }
            continue;
        }
        if in_replace_block {
            if tokens.first().map(String::as_str) == Some(")") {
                in_replace_block = false;
                continue;
            }
            let (spec, closes) = if tokens.last().map(String::as_str) == Some(")") {
                (&tokens[..tokens.len() - 1], true)
            } else {
                (&tokens[..], false)
            };
            if !spec.is_empty()
                && let Some(target) = parse_replace_spec(spec)?
            {
                local_targets.push(target);
            }
            if closes {
                in_replace_block = false;
            }
            continue;
        }

        if tokens[0] == "replace" {
            if tokens.get(1).map(String::as_str) == Some("(") {
                if tokens.last().map(String::as_str) == Some(")") && tokens.len() >= 3 {
                    let inner = &tokens[2..tokens.len() - 1];
                    if !inner.is_empty()
                        && let Some(target) = parse_replace_spec(inner)?
                    {
                        local_targets.push(target);
                    }
                } else if tokens.len() == 2 {
                    in_replace_block = true;
                } else {
                    return Err(());
                }
            } else if let Some(target) = parse_replace_spec(&tokens[1..])? {
                local_targets.push(target);
            }
        } else if tokens.last().map(String::as_str) == Some("(") {
            in_other_block = true;
        }
    }

    if in_replace_block || in_other_block {
        return Err(());
    }
    Ok(local_targets)
}

/// Resolve a `go.mod` local replace target strictly inside `project_dir` without
/// traversing symlinks or escaping above `project_dir`. Returns `(rel, abs)` on success.
fn resolve_inside_project_rel(
    project_dir: &Utf8Path,
    target: &str,
) -> Option<(Utf8PathBuf, Utf8PathBuf)> {
    if target.is_empty() || target.contains('\\') {
        return None;
    }
    let tp = Utf8Path::new(target);
    if tp.is_absolute() {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for c in tp.components() {
        match c {
            camino::Utf8Component::CurDir => {}
            camino::Utf8Component::Normal(s) => parts.push(s),
            camino::Utf8Component::ParentDir => {
                parts.pop()?;
            }
            _ => return None,
        }
    }
    let mut rel = Utf8PathBuf::new();
    let mut cur = project_dir.to_owned();
    for p in parts {
        rel.push(p);
        cur.push(p);
        let meta = std::fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return None;
        }
    }
    let canon = canonicalize_utf8_cached(&cur).ok()?;
    if canon != cur || !canon.starts_with(project_dir) {
        return None;
    }
    Some((rel, cur))
}

fn is_go_tree_hashed_file(name: &str) -> bool {
    if name == "go.mod" || name == "go.sum" {
        return true;
    }
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext,
        "go" | "c"
            | "cc"
            | "cxx"
            | "cpp"
            | "h"
            | "hh"
            | "hpp"
            | "hxx"
            | "m"
            | "mm"
            | "s"
            | "S"
            | "sx"
            | "f"
            | "F"
            | "for"
            | "f90"
            | "swig"
            | "swigcxx"
    )
}

type TreeDigestWithStamps = (
    String,
    Vec<(String, StatFingerprint)>,
    Vec<(String, StatFingerprint)>,
);

/// Cryptographic digest of the Go module directory tree for `go-list-v2`:
/// hashes every directory's sorted `(name, file_type)` entries (catching any
/// added/removed/renamed file, embed asset, subdir, or nested `go.mod`) and
/// the full SHA-256 of every `.go` / `go.mod` / `go.sum` / build-constrained
/// C/asm source file (catching build tags, `//go:embed` directives, package
/// names, nested module edits, and syntax errors). Returns `None` on symlinks
/// or oversized trees to fall back to live `go list`.
fn go_module_tree_digest_inner(root: &Utf8Path, need_stamps: bool) -> Option<TreeDigestWithStamps> {
    let _dirfd_scope = dirfd_scope::GoDirFdScope::enter_with_stat_elision(!need_stamps);
    let mut h = Sha256::new();
    h.update(b"vci-go-tree-v2\0");
    let mut stack: Vec<Utf8PathBuf> = vec![root.to_owned()];
    let mut dir_stamps: Vec<(String, StatFingerprint)> = Vec::new();
    let mut file_stamps: Vec<(String, StatFingerprint)> = Vec::new();
    let mut dirs_seen = 0usize;
    let mut go_files = 0usize;
    let mut go_bytes = 0u64;

    while let Some(dir) = stack.pop() {
        dirs_seen += 1;
        if dirs_seen > GO_LIST_MAX_DIRS {
            return None;
        }
        let rel = scan_cache::rel_to_root(root, &dir)?;
        hash_str(&mut h, "dir", &rel);

        let raw_entries = if need_stamps {
            let (dir_stat, entries) = wave::probe_shared_readonly_dir_with_stat(&dir).ok()?;
            dir_stamps.push((rel.clone(), dir_stat));
            entries
        } else {
            wave::probe_shared_readonly_dir(&dir).ok()?
        };

        let mut entries: Vec<(String, Utf8PathBuf, u8)> = Vec::with_capacity(raw_entries.len());
        for (name, dk) in raw_entries {
            if name == ".git" {
                continue;
            }
            let kind = match dk {
                DirEntryKind::Symlink => return None,
                DirEntryKind::Dir => b'd',
                DirEntryKind::File => b'f',
                DirEntryKind::Other => b'o',
            };
            let path = dir.join(&name);
            entries.push((name, path, kind));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut subdirs: Vec<Utf8PathBuf> = Vec::new();
        for (name, path, kind) in entries {
            h.update((name.len() as u64).to_le_bytes());
            h.update(name.as_bytes());
            h.update([kind, 0]);
            if kind == b'd' {
                subdirs.push(path);
            } else if kind == b'f' && is_go_tree_hashed_file(&name) {
                go_files += 1;
                if go_files > GO_LIST_MAX_GO_FILES {
                    return None;
                }
                let bytes = if need_stamps {
                    let (file_stat, bytes) =
                        wave::probe_shared_readonly_file_with_stat(path.as_std_path()).ok()?;
                    let file_rel = if rel.is_empty() {
                        name.clone()
                    } else {
                        format!("{rel}/{name}")
                    };
                    if !scan_cache::is_clean_cache_rel_path(&file_rel) {
                        return None;
                    }
                    file_stamps.push((file_rel, file_stat));
                    bytes
                } else {
                    if name.contains('\\') || rel.contains('\\') {
                        return None;
                    }
                    wave::probe_shared_readonly_file_bytes_err(path.as_std_path()).ok()?
                };

                go_bytes = go_bytes.saturating_add(bytes.len() as u64);
                if go_bytes > GO_LIST_MAX_GO_BYTES {
                    return None;
                }
                h.update(b"src:");
                h.update((bytes.len() as u64).to_le_bytes());
                h.update(Sha256::digest(&bytes));
                h.update(b"\0");
            }
        }
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }

    Some((hex::encode(h.finalize()), dir_stamps, file_stamps))
}

#[cfg(test)]
fn go_module_tree_digest_with_stamps(root: &Utf8Path) -> Option<TreeDigestWithStamps> {
    go_module_tree_digest_inner(root, true)
}

#[cfg(test)]
fn go_module_tree_digest(root: &Utf8Path) -> Option<String> {
    go_module_tree_digest_inner(root, false).map(|(d, _, _)| d)
}

/// Fail-closed structural digest of a Go module tree for `go-deps-v2`:
/// hashes every directory's sorted `(name, file_type)` entries (catching any
/// added/removed/renamed file, embed asset, subdir, or nested `go.mod`), full
/// SHA-256 of non-`.go` build files (`go.mod`, `go.sum`, C/asm/SWIG), and for
/// `.go` files hashes strictly the parsed import header (pre-package build
/// constraints, `package` clause, `import` paths). Any `.go` file with
/// `//go:embed` / `import "embed"`, unrecognized `//go:` / `//line` directives,
/// or non-trivial header syntax hashes its full bytes fail-closed; any
/// non-`testdata` `.go` file using `import "C"` / `#cgo`, any symlink, or an
/// oversized tree returns `None` to fall back to live `go list`.
fn go_deps_tree_digest_inner(root: &Utf8Path, need_stamps: bool) -> Option<TreeDigestWithStamps> {
    let _dirfd_scope = dirfd_scope::GoDirFdScope::enter_with_stat_elision(!need_stamps);
    let mut h = Sha256::new();
    h.update(b"vci-go-deps-tree-v2\0");
    let mut stack: Vec<Utf8PathBuf> = vec![root.to_owned()];
    let mut dir_stamps: Vec<(String, StatFingerprint)> = Vec::new();
    let mut file_stamps: Vec<(String, StatFingerprint)> = Vec::new();
    let mut dirs_seen = 0usize;
    let mut go_files = 0usize;
    let mut go_bytes = 0u64;

    while let Some(dir) = stack.pop() {
        dirs_seen += 1;
        if dirs_seen > GO_LIST_MAX_DIRS {
            return None;
        }
        let rel = scan_cache::rel_to_root(root, &dir)?;
        let in_testdata = rel.split('/').any(|seg| seg == "testdata");
        hash_str(&mut h, "dir", &rel);

        let raw_entries = if need_stamps {
            let (dir_stat, entries) = wave::probe_shared_readonly_dir_with_stat(&dir).ok()?;
            dir_stamps.push((rel.clone(), dir_stat));
            entries
        } else {
            wave::probe_shared_readonly_dir(&dir).ok()?
        };

        let mut entries: Vec<(String, Utf8PathBuf, u8)> = Vec::with_capacity(raw_entries.len());
        for (name, dk) in raw_entries {
            if name == ".git" {
                continue;
            }
            let kind = match dk {
                DirEntryKind::Symlink => return None,
                DirEntryKind::Dir => b'd',
                DirEntryKind::File => b'f',
                DirEntryKind::Other => b'o',
            };
            let path = dir.join(&name);
            entries.push((name, path, kind));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut subdirs: Vec<Utf8PathBuf> = Vec::new();
        for (name, path, kind) in entries {
            h.update((name.len() as u64).to_le_bytes());
            h.update(name.as_bytes());
            h.update([kind, 0]);
            if kind == b'd' {
                subdirs.push(path);
            } else if kind == b'f' && is_go_tree_hashed_file(&name) {
                go_files += 1;
                if go_files > GO_LIST_MAX_GO_FILES {
                    return None;
                }
                let bytes = if need_stamps {
                    let (file_stat, bytes) =
                        wave::probe_shared_readonly_file_with_stat(path.as_std_path()).ok()?;
                    let file_rel = if rel.is_empty() {
                        name.clone()
                    } else {
                        format!("{rel}/{name}")
                    };
                    if !scan_cache::is_clean_cache_rel_path(&file_rel) {
                        return None;
                    }
                    file_stamps.push((file_rel, file_stat));
                    bytes
                } else {
                    if name.contains('\\') || rel.contains('\\') {
                        return None;
                    }
                    wave::probe_shared_readonly_file_bytes_err(path.as_std_path()).ok()?
                };

                go_bytes = go_bytes.saturating_add(bytes.len() as u64);
                if go_bytes > GO_LIST_MAX_GO_BYTES {
                    return None;
                }
                if name.ends_with(".go") {
                    match golist::parse_go_deps_header(&bytes) {
                        golist::GoDepsFileKind::Header {
                            build_preamble,
                            package_name,
                            imports,
                        } => {
                            h.update(b"hdr:");
                            h.update((build_preamble.len() as u64).to_le_bytes());
                            h.update(&build_preamble);
                            h.update(b"\0");
                            hash_str(&mut h, "pkg", &package_name);
                            h.update((imports.len() as u64).to_le_bytes());
                            for imp in &imports {
                                hash_str(&mut h, "imp", imp);
                            }
                        }
                        golist::GoDepsFileKind::FullBytes => {
                            h.update(b"full:");
                            h.update((bytes.len() as u64).to_le_bytes());
                            h.update(Sha256::digest(&bytes));
                            h.update(b"\0");
                        }
                        golist::GoDepsFileKind::CgoBailout => {
                            if in_testdata {
                                h.update(b"full:");
                                h.update((bytes.len() as u64).to_le_bytes());
                                h.update(Sha256::digest(&bytes));
                                h.update(b"\0");
                            } else {
                                return None;
                            }
                        }
                    }
                } else {
                    h.update(b"src:");
                    h.update((bytes.len() as u64).to_le_bytes());
                    h.update(Sha256::digest(&bytes));
                    h.update(b"\0");
                }
            }
        }
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }

    Some((hex::encode(h.finalize()), dir_stamps, file_stamps))
}

#[cfg(test)]
fn go_deps_tree_digest_with_stamps(root: &Utf8Path) -> Option<TreeDigestWithStamps> {
    go_deps_tree_digest_inner(root, true)
}

fn go_deps_tree_digest(root: &Utf8Path) -> Option<String> {
    go_deps_tree_digest_inner(root, false).map(|(d, _, _)| d)
}

impl GoAdapter {
    fn cache_dirs_for(&self, env: &ChildEnv, bucket: &str, portable: bool) -> Vec<Utf8PathBuf> {
        let xdg_cache_home = env_var_ref(env, "XDG_CACHE_HOME");
        #[cfg(windows)]
        let user_home = env_var_ref(env, "LOCALAPPDATA");
        #[cfg(not(windows))]
        let user_home = env_var_ref(env, "HOME");
        {
            let guard = self
                .cache_base_dirs
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(cached) = guard.as_ref()
                && cached.xdg_cache_home.as_deref() == xdg_cache_home.as_deref()
                && cached.user_home.as_deref() == user_home.as_deref()
            {
                let bases = if portable {
                    &cached.portable_bases
                } else {
                    &cached.non_portable_bases
                };
                return bases.iter().map(|b| b.join(bucket)).collect();
            }
        }
        let git_repo = self
            .git_repo
            .get_or_init(|| find_git_repo(&self.project_dir));
        let raw_git_repo = if self.raw_project_dir != self.project_dir {
            find_git_repo(&self.raw_project_dir)
        } else {
            None
        };
        let non_portable_bases = probe_cache_dirs_with_git(
            &self.project_dir,
            &self.raw_project_dir,
            git_repo.as_ref(),
            raw_git_repo.as_ref(),
            env,
            "",
        );
        let portable_bases = reorder_xdg_first(non_portable_bases.clone(), env, "");
        let out = if portable {
            portable_bases.iter().map(|b| b.join(bucket)).collect()
        } else {
            non_portable_bases.iter().map(|b| b.join(bucket)).collect()
        };
        let mut guard = self
            .cache_base_dirs
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *guard = Some(CachedCacheBaseDirs {
            xdg_cache_home: xdg_cache_home.map(std::borrow::Cow::into_owned),
            user_home: user_home.map(std::borrow::Cow::into_owned),
            portable_bases,
            non_portable_bases,
        });
        out
    }

    fn go_cache_key(&self, tag: &str, env: &ChildEnv) -> Option<GoCacheKey> {
        self.go_cache_key_parts(env)
            .map(|parts| parts.finish_tagged(self, tag))
    }

    #[cfg(test)]
    fn go_deps_cache_key(&self, env: &ChildEnv, go: &GoEnv) -> Option<GoCacheKey> {
        self.go_cache_key_parts(env)
            .map(|parts| parts.finish_deps(self, go))
    }

    fn go_cache_key_parts(&self, env: &ChildEnv) -> Option<GoCacheParts> {
        self.go_cache_key_parts_with_hints(env, false, false)
    }

    fn go_cache_key_parts_with_hints(
        &self,
        env: &ChildEnv,
        known_no_go_work: bool,
        known_no_vendor: bool,
    ) -> Option<GoCacheParts> {
        if probe_cache_disabled(env, GO_PROBE_CACHE_ENV) {
            return None;
        }
        if let Some(gf) = env_var_ref(env, "GOFLAGS") {
            let s = gf.to_string_lossy();
            if goflags_sets_modfile(&s) {
                return None;
            }
        }
        let go_id = self.resolve_go_bin_id_cached(env)?;
        let repo_root = self.repo_root().to_owned();

        let go_mod_path = self.project_dir.join("go.mod");
        let go_mod_bytes = read_regular_non_symlink_bytes_err(go_mod_path.as_std_path()).ok()?;

        let mut portable = self.project_dir.is_absolute()
            && self.project_dir_is_canonical
            && !is_inside_clone_canonical(
                Path::new(&go_id.canonical_path),
                &self.project_dir,
                &self.raw_project_dir,
                &repo_root,
            )
            && !env_has_clone_path(env, &self.project_dir, &self.raw_project_dir, &repo_root);

        if let Some(gf) = env_var_ref(env, "GOFLAGS")
            && unsupported_goflag(&gf.to_string_lossy()).is_some()
        {
            portable = false;
        }
        if let Some(goenv) = env_var_ref(env, "GOENV") {
            let s = goenv.to_string_lossy();
            if !s.is_empty() && s != "off" && !Path::new(&*goenv).is_absolute() {
                portable = false;
            }
        }

        let mut h = Sha256::new();
        hash_str(&mut h, "os", std::env::consts::OS);
        hash_str(&mut h, "arch", std::env::consts::ARCH);
        h.update(serde_json::to_vec(&go_id).ok()?);
        h.update(b"\0");

        hash_opt_bytes(&mut h, "go.mod", Some(&go_mod_bytes));
        let go_sum_bytes = read_optional_non_symlink(
            self.project_dir.join("go.sum").as_std_path(),
            &mut portable,
        )?;
        hash_opt_bytes(&mut h, "go.sum", go_sum_bytes.as_deref());

        h.update(b"gomod-replaces:\0");
        match std::str::from_utf8(&go_mod_bytes)
            .ok()
            .and_then(|s| parse_gomod_local_replaces(s).ok())
        {
            Some(targets) => {
                for target in targets {
                    if let Some((rel, abs)) = resolve_inside_project_rel(&self.project_dir, &target)
                    {
                        hash_str(&mut h, "replace-rel", rel.as_str());
                        let rmod = read_optional_non_symlink(
                            abs.join("go.mod").as_std_path(),
                            &mut portable,
                        )?;
                        hash_opt_bytes(&mut h, "replace-go.mod", rmod.as_deref());
                        let rsum = read_optional_non_symlink(
                            abs.join("go.sum").as_std_path(),
                            &mut portable,
                        )?;
                        hash_opt_bytes(&mut h, "replace-go.sum", rsum.as_deref());
                    } else {
                        portable = false;
                        hash_str(&mut h, "replace-ext", &target);
                        let abs = if Path::new(&target).is_absolute() {
                            PathBuf::from(&target)
                        } else {
                            self.project_dir.as_std_path().join(&target)
                        };
                        hash_optional_file(&mut h, "replace-ext-go.mod", &abs.join("go.mod"))
                            .ok()?;
                        hash_optional_file(&mut h, "replace-ext-go.sum", &abs.join("go.sum"))
                            .ok()?;
                    }
                }
            }
            None => {
                portable = false;
                h.update(b"parse-err\0");
            }
        }
        h.update(b"end-gomod-replaces\0");

        let mut found_ancestor_work = false;
        let mut has_ancestor_go_work = false;
        let mut has_ancestor_go_work_sum = false;
        let known_no_go_work_sum = self.ancestor_go_work_sum.get() == Some(&false);
        let cached_root_entries = self.root_entries.get().and_then(|o| o.as_deref());
        let use_ancestor_cache =
            !scan_cache::caches_disabled(env) && !wave::go_wave_recheck_active();
        let now_ts = use_ancestor_cache
            .then(scan_cache::now_unix_timespec)
            .flatten();
        h.update(b"ancestor-go-work:\0");
        for ancestor in self.project_dir.ancestors() {
            let is_project_dir = ancestor == self.project_dir;
            let need_work = !known_no_go_work
                && !(is_project_dir
                    && cached_root_entries.is_some_and(|e| !e.iter().any(|(n, _)| n == "go.work")));
            let need_sum = !known_no_go_work_sum
                && !(is_project_dir
                    && cached_root_entries
                        .is_some_and(|e| !e.iter().any(|(n, _)| n == "go.work.sum")));
            if !need_work && !need_sum {
                continue;
            }
            let cached_clean = (!is_project_dir && use_ancestor_cache)
                .then(|| lookup_verified_clean_ancestor(ancestor, now_ts))
                .flatten();
            let mut ancestor_has_work = false;
            let mut ancestor_has_sum = false;
            for (name, needed) in [("go.work", need_work), ("go.work.sum", need_sum)] {
                if !needed {
                    continue;
                }
                if let Some(ref c) = cached_clean
                    && ((name == "go.work" && c.no_go_work)
                        || (name == "go.work.sum" && c.no_go_work_sum))
                {
                    continue;
                }
                let p = ancestor.join(name);
                match wave::wave_lstat_shared(p.as_std_path()) {
                    wave::GoWaveLstat::NotFound => continue,
                    wave::GoWaveLstat::RegularFile { .. }
                    | wave::GoWaveLstat::Dir(_)
                    | wave::GoWaveLstat::Symlink => {
                        found_ancestor_work = true;
                        if name == "go.work" {
                            has_ancestor_go_work = true;
                            ancestor_has_work = true;
                        } else {
                            has_ancestor_go_work_sum = true;
                            ancestor_has_sum = true;
                        }
                        portable = false;
                        hash_str(&mut h, "work-path", p.as_str());
                        hash_optional_file(&mut h, name, p.as_std_path()).ok()?;
                    }
                    wave::GoWaveLstat::Other => return None,
                }
            }
            if !is_project_dir && use_ancestor_cache {
                if ancestor_has_work || ancestor_has_sum {
                    evict_clean_ancestor(ancestor);
                } else if let Some(now) = now_ts {
                    let fp_opt = cached_clean.map(|c| c.fp).or_else(|| {
                        stat_non_symlink_dir(ancestor.as_std_path())
                            .filter(|fp| scan_cache::stat_is_stable_for_cache(fp, now))
                    });
                    if let Some(fp) = fp_opt {
                        record_clean_ancestor(ancestor, fp, need_work, need_sum);
                    }
                }
            }
        }
        if !known_no_go_work {
            let _ = self.ancestor_go_work.set(has_ancestor_go_work);
        }
        if !known_no_go_work_sum {
            let _ = self.ancestor_go_work_sum.set(has_ancestor_go_work_sum);
        }
        if !found_ancestor_work {
            h.update(b"none\0");
        }
        h.update(b"end-ancestor-go-work\0");

        if let Some(gowork) = env_var_ref(env, "GOWORK") {
            let s = gowork.to_string_lossy();
            if !s.is_empty() && s != "off" && s != "auto" {
                portable = false;
                let p = Path::new(&*gowork);
                let resolved = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    self.project_dir.as_std_path().join(p)
                };
                hash_optional_file(&mut h, "explicit-go.work", &resolved).ok()?;
                let mut sum = resolved.into_os_string();
                sum.push(".sum");
                hash_optional_file(&mut h, "explicit-go.work.sum", Path::new(&sum)).ok()?;
            }
        }
        if let Some(goenv_path) = user_go_env_path(env) {
            let env_bytes = match wave::probe_user_go_env_shared(&goenv_path) {
                wave::WaveUserGoEnv::Absent => Ok(None),
                wave::WaveUserGoEnv::EmptyRegular(_) => Ok(Some(Vec::new())),
                wave::WaveUserGoEnv::Invalid => match std::fs::read(&goenv_path) {
                    Ok(bytes) => Ok(Some(bytes)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(_) => Err(()),
                },
            };
            match env_bytes {
                Ok(Some(bytes)) => {
                    if is_inside_clone(
                        &goenv_path,
                        &self.project_dir,
                        &self.raw_project_dir,
                        &repo_root,
                    ) {
                        portable = false;
                    }
                    hash_opt_bytes(&mut h, "user-go-env", Some(&bytes));
                }
                Ok(None) => {
                    if is_inside_clone_canonical(
                        &goenv_path,
                        &self.project_dir,
                        &self.raw_project_dir,
                        &repo_root,
                    ) {
                        portable = false;
                    }
                    hash_opt_bytes(&mut h, "user-go-env", None);
                }
                Err(()) => return None,
            }
        } else {
            h.update(b"user-go-env=off\0");
        }

        let vendor_dir = self.project_dir.join("vendor");
        let vendor_present = if known_no_vendor {
            h.update(b"vendor=no\0");
            false
        } else {
            let vendor_st = if wave::snapshot_wave_is_active()
                && let Some(cached) = wave::get_lstat_if_cached(vendor_dir.as_std_path())
            {
                cached
            } else {
                let live = dirfd_scope::lstat_rel_from_root("vendor")
                    .unwrap_or_else(|| wave::wave_lstat_shared(vendor_dir.as_std_path()));
                wave::record_lstat_if_active(vendor_dir.as_std_path(), &live);
                live
            };
            let present = match vendor_st {
                wave::GoWaveLstat::Dir(_) => {
                    h.update(b"vendor=dir\0");
                    true
                }
                wave::GoWaveLstat::RegularFile { .. } => {
                    h.update(b"vendor=no\0");
                    true
                }
                wave::GoWaveLstat::Symlink => {
                    portable = false;
                    #[cfg(target_os = "linux")]
                    let target_is_dir =
                        crate::cache_util::stat_fingerprint(vendor_dir.as_std_path())
                            .is_some_and(|fp| (fp.mode & libc::S_IFMT) == libc::S_IFDIR);
                    #[cfg(not(target_os = "linux"))]
                    let target_is_dir = vendor_dir.is_dir();
                    h.update(if target_is_dir {
                        b"vendor=dir\0".as_slice()
                    } else {
                        b"vendor=no\0".as_slice()
                    });
                    true
                }
                wave::GoWaveLstat::NotFound => {
                    h.update(b"vendor=no\0");
                    false
                }
                wave::GoWaveLstat::Other => return None,
            };
            let _ = self.vendor_present.set(present);
            present
        };
        let vendor_modules = if vendor_present {
            read_optional_non_symlink(vendor_dir.join("modules.txt").as_std_path(), &mut portable)?
        } else {
            None
        };
        hash_opt_bytes(&mut h, "vendor-modules", vendor_modules.as_deref());

        hash_env_matching(&mut h, env, go_probe_env_relevant);

        Some(GoCacheParts {
            hasher: h,
            portable,
            repo_root,
            go_mod_bytes,
            has_ancestor_go_work,
            vendor_present,
        })
    }

    fn read_probe_cache(&self, key: &GoCacheKey, env: &ChildEnv) -> Option<GoEnv> {
        let dirs = self.cache_dirs_for(env, GO_PROBE_CACHE_BUCKET, key.portable);
        let mut entry = read_checked_cache::<GoProbeCacheEntry>(&dirs, &key.key)?;
        if key.portable {
            if entry.fixed_root.is_some() {
                return None;
            }
            if !entry.go_work.is_empty() && entry.go_work != "off" {
                return None;
            }
            let gomod = self.project_dir.join("go.mod");
            let meta = std::fs::symlink_metadata(&gomod).ok()?;
            if !meta.is_file() || meta.file_type().is_symlink() {
                return None;
            }
            entry.vars.insert("GOMOD".to_owned(), gomod.to_string());
        } else if entry.fixed_root.as_deref() != Some(self.project_dir.as_str()) {
            return None;
        }
        if !self.verify_goroot_check_cached(&entry.goroot) {
            return None;
        }
        Some(GoEnv {
            versions: ToolVersions {
                runner: entry.runner,
                go_env: entry.go_env,
                go_arch_level: entry.go_arch_level,
                go_work: entry.go_work,
                ..Default::default()
            },
            vars: entry.vars,
        })
    }

    fn write_probe_cache(&self, key: &GoCacheKey, env: &ChildEnv, go: &GoEnv) {
        let goroot = go.vars.get("GOROOT").map(String::as_str).unwrap_or("");
        let Some(goroot_check) = self.capture_goroot_check_cached(goroot) else {
            return;
        };
        let mut vars = go.vars.clone();
        let fixed_root = if key.portable {
            let repo_root = self.repo_root();
            if is_inside_clone(
                Path::new(goroot),
                &self.project_dir,
                &self.raw_project_dir,
                repo_root,
            ) {
                return;
            }
            if !go.versions.go_work.is_empty() && go.versions.go_work != "off" {
                return;
            }
            vars.remove("GOMOD");
            if contains_clone_path(
                &go.versions.runner,
                &self.project_dir,
                &self.raw_project_dir,
                repo_root,
            ) || contains_clone_path(
                &go.versions.go_arch_level,
                &self.project_dir,
                &self.raw_project_dir,
                repo_root,
            ) || contains_clone_path(
                &go.versions.go_work,
                &self.project_dir,
                &self.raw_project_dir,
                repo_root,
            ) || go.versions.go_env.iter().any(|s| {
                contains_clone_path(s, &self.project_dir, &self.raw_project_dir, repo_root)
            }) || vars.values().any(|v| {
                contains_clone_path(v, &self.project_dir, &self.raw_project_dir, repo_root)
            }) {
                return;
            }
            None
        } else {
            Some(self.project_dir.to_string())
        };
        let entry = GoProbeCacheEntry {
            fixed_root,
            runner: go.versions.runner.clone(),
            go_env: go.versions.go_env.clone(),
            go_arch_level: go.versions.go_arch_level.clone(),
            go_work: go.versions.go_work.clone(),
            vars,
            goroot: goroot_check,
        };
        let dirs = self.cache_dirs_for(env, GO_PROBE_CACHE_BUCKET, key.portable);
        write_checked_cache(&dirs, &key.key, &entry);
    }

    fn read_modules_cache(&self, key: &GoCacheKey, env: &ChildEnv) -> Option<InstalledExternals> {
        let dirs = self.cache_dirs_for(env, GO_MODULES_CACHE_BUCKET, key.portable);
        let entry = read_checked_cache::<GoModulesCacheEntry>(&dirs, &key.key)?;
        if key.portable {
            if entry.fixed_root.is_some() {
                return None;
            }
        } else if entry.fixed_root.as_deref() != Some(self.project_dir.as_str()) {
            return None;
        }
        if !self.verify_goroot_check_cached(&entry.goroot) {
            return None;
        }
        for check in &entry.local_mods {
            match check {
                LocalModCheck::Rel { rel_path, sha256 } => {
                    let rp = Utf8Path::new(rel_path);
                    if !is_clean_rel_path(rp) {
                        return None;
                    }
                    let full = self.project_dir.join(rp);
                    if key.portable {
                        let meta = std::fs::symlink_metadata(&full).ok()?;
                        if !meta.is_file() || meta.file_type().is_symlink() {
                            return None;
                        }
                    }
                    if sha256_file_hex(full.as_std_path()).as_ref() != Some(sha256) {
                        return None;
                    }
                }
                LocalModCheck::Abs { path, sha256 } => {
                    if sha256_file_hex(Path::new(path)).as_ref() != Some(sha256) {
                        return None;
                    }
                }
            }
        }
        Some(entry.modules)
    }

    fn write_modules_cache(
        &self,
        key: &GoCacheKey,
        env: &ChildEnv,
        modules: &InstalledExternals,
        local_mod_paths: &[String],
        goroot: &str,
        go_work: &str,
    ) {
        let Some(goroot_check) = self.capture_goroot_check_cached(goroot) else {
            return;
        };
        let repo_root = self.repo_root();
        if key.portable {
            if is_inside_clone(
                Path::new(goroot),
                &self.project_dir,
                &self.raw_project_dir,
                repo_root,
            ) {
                return;
            }
            if !go_work.is_empty() && go_work != "off" {
                return;
            }
            if modules.iter().any(|(k, vs)| {
                contains_clone_path(k, &self.project_dir, &self.raw_project_dir, repo_root)
                    || vs.iter().any(|v| {
                        contains_clone_path(v, &self.project_dir, &self.raw_project_dir, repo_root)
                    })
            }) {
                return;
            }
        }
        let mut local_mods = Vec::with_capacity(local_mod_paths.len());
        for p in local_mod_paths {
            let Some(sha) = sha256_file_hex(Path::new(p)) else {
                return;
            };
            let canon = crate::cache_util::canonicalize_path_cached(Path::new(p))
                .ok()
                .and_then(|c| Utf8PathBuf::from_path_buf(c).ok());
            if let Some(ref c) = canon
                && let Ok(rel) = c.strip_prefix(&self.project_dir)
                && is_clean_rel_path(rel)
            {
                local_mods.push(LocalModCheck::Rel {
                    rel_path: rel.to_string(),
                    sha256: sha,
                });
            } else {
                if key.portable
                    && is_inside_clone(
                        Path::new(p),
                        &self.project_dir,
                        &self.raw_project_dir,
                        repo_root,
                    )
                {
                    return;
                }
                local_mods.push(LocalModCheck::Abs {
                    path: p.clone(),
                    sha256: sha,
                });
            }
        }
        let entry = GoModulesCacheEntry {
            fixed_root: if key.portable {
                None
            } else {
                Some(self.project_dir.to_string())
            },
            modules: modules.clone(),
            local_mods,
            goroot: goroot_check,
        };
        let dirs = self.cache_dirs_for(env, GO_MODULES_CACHE_BUCKET, key.portable);
        write_checked_cache(&dirs, &key.key, &entry);
    }

    fn tree_digest_cached(
        &self,
        env: &ChildEnv,
        kind: scan_cache::GoTreeDigestKind,
    ) -> Option<String> {
        if let Some(hit) = scan_cache::read_tree_digest_cache(
            env,
            &self.project_dir,
            &self.raw_project_dir,
            kind,
            || self.cache_dirs_for(env, scan_cache::GO_TREE_DIGEST_CACHE_BUCKET, true),
        ) {
            return Some(hit);
        }
        let need_stamps = !scan_cache::caches_disabled(env);
        let (digest, dir_stamps, file_stamps) = match kind {
            scan_cache::GoTreeDigestKind::ModuleList => {
                go_module_tree_digest_inner(&self.project_dir, need_stamps)?
            }
            scan_cache::GoTreeDigestKind::Deps => {
                go_deps_tree_digest_inner(&self.project_dir, need_stamps)?
            }
        };
        if need_stamps {
            let dirs = self.cache_dirs_for(env, scan_cache::GO_TREE_DIGEST_CACHE_BUCKET, true);
            scan_cache::write_tree_digest_cache(
                &dirs,
                &self.project_dir,
                kind,
                digest.clone(),
                dir_stamps,
                file_stamps,
            );
        }
        Some(digest)
    }

    fn read_list_cache(&self, key: &GoCacheKey, env: &ChildEnv) -> Option<Vec<ListedFile>> {
        let dirs = self.cache_dirs_for(env, GO_LIST_CACHE_BUCKET, key.portable);
        let entry = read_checked_cache::<GoListCacheEntry>(&dirs, &key.key)?;
        if key.portable {
            if entry.fixed_root.is_some() {
                return None;
            }
        } else if entry.fixed_root.as_deref() != Some(self.project_dir.as_str()) {
            return None;
        }
        if !self.verify_goroot_check_cached(&entry.goroot) {
            return None;
        }
        if self.tree_digest_cached(env, scan_cache::GoTreeDigestKind::ModuleList)?
            != entry.tree_digest
        {
            return None;
        }
        let mut out = Vec::with_capacity(entry.rel_files.len());
        for rel in entry.rel_files {
            let abs = if rel.is_empty() {
                self.project_dir.clone()
            } else {
                let rel_path = Utf8Path::new(&rel);
                if !is_clean_rel_path(rel_path) {
                    return None;
                }
                self.project_dir.join(rel_path)
            };
            if !abs.is_dir() {
                return None;
            }
            out.push(ListedFile {
                abs,
                project: String::new(),
            });
        }
        out.sort_by(|a, b| a.abs.cmp(&b.abs));
        out.dedup();
        Some(out)
    }

    fn write_list_cache(
        &self,
        key: &GoCacheKey,
        env: &ChildEnv,
        files: &[ListedFile],
        goroot: &str,
        go_work: &str,
    ) {
        let Some(goroot_check) = self.capture_goroot_check_cached(goroot) else {
            return;
        };
        if key.portable {
            if is_inside_clone(
                Path::new(goroot),
                &self.project_dir,
                &self.raw_project_dir,
                self.repo_root(),
            ) {
                return;
            }
            if !go_work.is_empty() && go_work != "off" {
                return;
            }
        }
        let Some(tree_digest) =
            self.tree_digest_cached(env, scan_cache::GoTreeDigestKind::ModuleList)
        else {
            return;
        };
        let mut rel_files = Vec::with_capacity(files.len());
        for f in files {
            let Ok(rel) = f.abs.strip_prefix(&self.project_dir) else {
                return;
            };
            let rel_str = rel.as_str();
            if !rel_str.is_empty() && !is_clean_rel_path(rel) {
                return;
            }
            rel_files.push(rel_str.to_owned());
        }
        let entry = GoListCacheEntry {
            fixed_root: if key.portable {
                None
            } else {
                Some(self.project_dir.to_string())
            },
            rel_files,
            tree_digest,
            goroot: goroot_check,
        };
        let dirs = self.cache_dirs_for(env, GO_LIST_CACHE_BUCKET, key.portable);
        write_checked_cache(&dirs, &key.key, &entry);
    }

    fn read_deps_cache_partial(
        &self,
        key: &GoCacheKey,
        env: &ChildEnv,
        go: &GoEnv,
        patterns: &[String],
        tree_digest: &str,
    ) -> Option<DepsCacheLookup> {
        let goroot = go.vars.get("GOROOT").map(String::as_str).unwrap_or("");
        let gomodcache = go.vars.get("GOMODCACHE").map(String::as_str).unwrap_or("");
        if goroot.is_empty() || gomodcache.is_empty() {
            return None;
        }
        let dirs = self.cache_dirs_for(env, GO_DEPS_CACHE_BUCKET, key.portable);
        let entry = read_checked_cache::<GoDepsCacheEntry>(&dirs, &key.key)?;
        if key.portable {
            if entry.fixed_root.is_some() {
                return None;
            }
            if !go.versions.go_work.is_empty() && go.versions.go_work != "off" {
                return None;
            }
        } else if entry.fixed_root.as_deref() != Some(self.project_dir.as_str()) {
            return None;
        }
        if entry.go_version != go.versions.runner
            || entry.gomodcache != gomodcache
            || entry.tree_digest != tree_digest
            || entry.goroot.goroot != goroot
        {
            return None;
        }
        if !self.verify_goroot_check_cached(&entry.goroot) {
            return None;
        }
        let gomodcache_canon =
            crate::cache_util::canonicalize_path_cached(Path::new(gomodcache)).ok();
        let mut pkgs = Vec::with_capacity(entry.packages.len());
        for cp in entry.packages {
            pkgs.push(decode_cached_package(
                cp,
                &self.project_dir,
                goroot,
                gomodcache_canon.as_deref(),
            )?);
        }
        let by_path: BTreeMap<&str, &golist::GoPackage> =
            pkgs.iter().map(|p| (p.import_path.as_str(), p)).collect();
        let cached_set: BTreeSet<String> = entry
            .patterns
            .into_iter()
            .filter(|pat| golist::reachable_for_pattern(&pkgs, &by_path, pat).is_some())
            .collect();
        if cached_set.is_empty() {
            return None;
        }
        let canon_patterns = canonical_deps_patterns(patterns);
        let missing: Vec<String> = canon_patterns
            .into_iter()
            .filter(|pat| !cached_set.contains(pat))
            .collect();
        Some(DepsCacheLookup {
            pkgs,
            cached_patterns: cached_set.into_iter().collect(),
            missing,
        })
    }

    #[cfg(test)]
    fn read_deps_cache(
        &self,
        key: &GoCacheKey,
        env: &ChildEnv,
        go: &GoEnv,
        patterns: &[String],
        tree_digest: &str,
    ) -> Option<Vec<golist::GoPackage>> {
        let lookup = self.read_deps_cache_partial(key, env, go, patterns, tree_digest)?;
        if lookup.missing.is_empty() {
            Some(lookup.pkgs)
        } else {
            None
        }
    }

    fn write_deps_cache(
        &self,
        key: &GoCacheKey,
        env: &ChildEnv,
        go: &GoEnv,
        candidate_patterns: &[String],
        pkgs: &[golist::GoPackage],
        tree_digest: &str,
    ) {
        let goroot = go.vars.get("GOROOT").map(String::as_str).unwrap_or("");
        let gomodcache = go.vars.get("GOMODCACHE").map(String::as_str).unwrap_or("");
        if goroot.is_empty() || gomodcache.is_empty() {
            return;
        }
        let Some(goroot_check) = self.capture_goroot_check_cached(goroot) else {
            return;
        };
        let Ok(goroot_canon) = canonicalize_path_cached(Path::new(goroot)) else {
            return;
        };
        let gomodcache_canon = canonicalize_path_cached(Path::new(gomodcache)).ok();
        let repo_root = self.repo_root();
        if key.portable {
            if is_inside_clone(
                Path::new(goroot),
                &self.project_dir,
                &self.raw_project_dir,
                repo_root,
            ) || is_inside_clone(
                Path::new(gomodcache),
                &self.project_dir,
                &self.raw_project_dir,
                repo_root,
            ) {
                return;
            }
            if !go.versions.go_work.is_empty() && go.versions.go_work != "off" {
                return;
            }
        }
        let by_path: BTreeMap<&str, &golist::GoPackage> =
            pkgs.iter().map(|p| (p.import_path.as_str(), p)).collect();
        let canon_candidates = canonical_deps_patterns(candidate_patterns);
        let mut valid_patterns: Vec<String> = Vec::with_capacity(canon_candidates.len());
        let mut encoded_by_path: BTreeMap<String, CachedGoPackage> = BTreeMap::new();
        for pat in &canon_candidates {
            let Some(reach) = golist::reachable_for_pattern(pkgs, &by_path, pat) else {
                continue;
            };
            let mut pat_encoded: Vec<(String, CachedGoPackage)> = Vec::new();
            let mut all_ok = true;
            for p in reach {
                if encoded_by_path.contains_key(&p.import_path) {
                    continue;
                }
                let Some(cp) = encode_cached_package(
                    p,
                    &self.project_dir,
                    goroot,
                    &goroot_canon,
                    gomodcache_canon.as_deref(),
                ) else {
                    all_ok = false;
                    break;
                };
                pat_encoded.push((p.import_path.clone(), cp));
            }
            if all_ok {
                valid_patterns.push(pat.clone());
                for (ip, cp) in pat_encoded {
                    encoded_by_path.insert(ip, cp);
                }
            }
        }
        if valid_patterns.is_empty() {
            return;
        }
        let cached_pkgs: Vec<CachedGoPackage> = encoded_by_path.into_values().collect();
        let entry = GoDepsCacheEntry {
            fixed_root: if key.portable {
                None
            } else {
                Some(self.project_dir.to_string())
            },
            go_version: go.versions.runner.clone(),
            gomodcache: gomodcache.to_owned(),
            patterns: valid_patterns,
            tree_digest: tree_digest.to_owned(),
            goroot: goroot_check,
            packages: cached_pkgs,
        };
        if key.portable {
            let Ok(serialized) = serde_json::to_string(&entry) else {
                return;
            };
            if contains_clone_path(
                &serialized,
                &self.project_dir,
                &self.raw_project_dir,
                repo_root,
            ) {
                return;
            }
        }
        let dirs = self.cache_dirs_for(env, GO_DEPS_CACHE_BUCKET, key.portable);
        write_checked_cache(&dirs, &key.key, &entry);
    }

    fn direct_gomod_precheck(
        &self,
        env: &ChildEnv,
        cache_parts: Option<&GoCacheParts>,
    ) -> Result<golist::DirectGoMod, &'static str> {
        fast_list_env_ok_with_parts(
            &self.go,
            &self.project_dir,
            self.project_dir_is_canonical,
            env,
            cache_parts,
            || self.has_ancestor_go_work(),
        )?;
        let vendor_present = cache_parts
            .map(|p| p.vendor_present)
            .unwrap_or_else(|| self.has_vendor_dir());
        if vendor_present {
            return Err("vendor dir present");
        }
        let owned_go_mod;
        let go_mod_text = match cache_parts {
            Some(p) => std::str::from_utf8(&p.go_mod_bytes).map_err(|_| "non-utf8 go.mod")?,
            None => {
                let go_mod_path = self.project_dir.join("go.mod");
                let bytes = match read_regular_non_symlink_bytes_err(go_mod_path.as_std_path()) {
                    Ok(b) => b,
                    Err(RegularReadErr::NotFound) => return Err("missing go.mod"),
                    Err(RegularReadErr::NotRegular) => return Err("go.mod is not regular file"),
                    Err(RegularReadErr::Io) => return Err("unreadable go.mod"),
                };
                owned_go_mod = String::from_utf8(bytes).map_err(|_| "unreadable go.mod")?;
                owned_go_mod.as_str()
            }
        };
        let parsed = golist::parse_direct_gomod(go_mod_text, false)?;
        if !parsed.requires.is_empty() {
            let root_ver = parsed
                .go_version
                .ok_or("missing go version with requires")?;
            if root_ver < (1, 17, None) {
                return Err("go version < 1.17");
            }
            let sum_path = self.project_dir.join("go.sum");
            let sum_probe = if let Some(fp) = dirfd_scope::get_pre_stat(sum_path.as_std_path())
                .filter(|fp| (fp.mode & libc::S_IFMT) == libc::S_IFREG)
            {
                wave::GoWaveLstat::RegularFile {
                    exec: (fp.mode & 0o111) != 0,
                    fp,
                }
            } else if wave::snapshot_wave_is_active()
                && let Some(cached) = wave::get_lstat_if_cached(sum_path.as_std_path())
            {
                cached
            } else {
                let live = dirfd_scope::lstat_rel_from_root("go.sum")
                    .unwrap_or_else(|| wave::GoWaveLstat::probe_live(sum_path.as_std_path()));
                wave::record_lstat_if_active(sum_path.as_std_path(), &live);
                live
            };
            match sum_probe {
                wave::GoWaveLstat::RegularFile { fp, .. } => {
                    dirfd_scope::record_pre_stat(sum_path.as_std_path(), fp);
                }
                wave::GoWaveLstat::NotFound => return Err("missing go.sum"),
                _ => return Err("go.sum is not regular file"),
            }
        }
        Ok(parsed)
    }

    fn resolve_direct_gomod_with_stamps(
        &self,
        parsed: &golist::DirectGoMod,
        go: &GoEnv,
        preloaded_go_sum: Option<&[u8]>,
    ) -> Result<(InstalledExternals, Vec<scan_cache::DirectModDepStamp>), &'static str> {
        let _s = vci_core::span!(info, "vci.adapter.go_direct_gomod");
        fast_list_probed_ok(go)?;
        let runner_ver =
            golist::parse_runner_go_version(&go.versions.runner).ok_or("non-trivial GOVERSION")?;
        if let Some(root_ver) = parsed.go_version
            && root_ver > runner_ver
        {
            return Err("go.mod requires newer go version");
        }
        if parsed.requires.is_empty() {
            return Ok((BTreeMap::new(), Vec::new()));
        }
        let root_ver = parsed
            .go_version
            .ok_or("missing go version with requires")?;
        let gomodcache = go.vars.get("GOMODCACHE").map(String::as_str).unwrap_or("");
        if gomodcache.is_empty() || !Utf8Path::new(gomodcache).is_absolute() {
            return Err("invalid GOMODCACHE");
        }
        wave::register_wave_gomodcache(&self.project_dir, Path::new(gomodcache));
        let owned_sum;
        let sum_bytes = match preloaded_go_sum {
            Some(bytes) => bytes,
            None => {
                let sum_path = self.project_dir.join("go.sum");
                owned_sum = read_regular_non_symlink_bytes_err(sum_path.as_std_path()).map_err(
                    |e| match e {
                        RegularReadErr::NotFound => "missing go.sum",
                        RegularReadErr::NotRegular => "go.sum is not regular file",
                        RegularReadErr::Io => "unreadable go.sum",
                    },
                )?;
                owned_sum.as_slice()
            }
        };
        let go_sum = golist::parse_go_sum(sum_bytes)?;

        let dl_root = Utf8Path::new(gomodcache).join("cache/download");
        let mut out: InstalledExternals = BTreeMap::new();
        let mut dep_stamps: Vec<scan_cache::DirectModDepStamp> =
            Vec::with_capacity(parsed.requires.len());
        for (mod_path, mod_ver) in &parsed.requires {
            let esc_path = golist::escape_go_module_str(mod_path)?;
            let esc_ver = golist::escape_go_module_str(mod_ver)?;
            let mod_dir = dl_root.join(&esc_path).join("@v");
            let info_file = mod_dir.join(format!("{esc_ver}.info"));
            let info_stat = match wave::wave_lstat_shared(info_file.as_std_path()) {
                wave::GoWaveLstat::RegularFile { fp, .. } => fp,
                wave::GoWaveLstat::NotFound => return Err("cached .info missing"),
                _ => return Err("cached .info not regular file"),
            };
            let mod_file = mod_dir.join(format!("{esc_ver}.mod"));
            let (mod_stat, mod_bytes) = wave::probe_cached_mod_file_shared(mod_file.as_std_path())
                .map_err(|e| match e {
                    RegularReadErr::NotFound => "cached .mod missing",
                    RegularReadErr::NotRegular => "cached .mod not regular file",
                    RegularReadErr::Io => "unreadable cached .mod",
                })?;
            let actual_h1 = golist::gomod_h1_hash(&mod_bytes);
            let sum_key = (mod_path.clone(), format!("{mod_ver}/go.mod"));
            let Some(expected_hashes) = go_sum.get(&sum_key) else {
                return Err("missing go.sum /go.mod entry");
            };
            if expected_hashes.is_empty() || expected_hashes.iter().any(|h| h != &actual_h1) {
                return Err("go.sum /go.mod hash mismatch");
            }
            let mod_text = std::str::from_utf8(&mod_bytes).map_err(|_| "non-utf8 cached .mod")?;
            let dep_mod = golist::parse_direct_gomod(mod_text, true)?;
            if dep_mod.module_path != *mod_path {
                return Err("cached .mod module path mismatch");
            }
            if let Some(dep_go) = dep_mod.go_version
                && dep_go > root_ver
            {
                return Err("dep go version exceeds root go.mod");
            }
            for (req_path, req_ver) in &dep_mod.requires {
                if parsed.requires.get(req_path) != Some(req_ver) {
                    return Err("transitive require not exact match in root go.mod");
                }
            }
            dep_stamps.push(scan_cache::DirectModDepStamp {
                info_path: info_file.into_string(),
                info_stat,
                mod_path: mod_file.into_string(),
                mod_stat,
            });
            out.insert(mod_path.clone(), vec![mod_ver.clone()]);
        }
        Ok((out, dep_stamps))
    }

    #[cfg(test)]
    fn run_live_go_list_modules(&self, env: &ChildEnv) -> Result<InstalledExternals, AdapterError> {
        let mut cmd = self.go_probe_cmd(env);
        cmd.args(["list", "-m", "-json", "all"]);
        let out = self.output(&mut cmd)?;
        parse_modules_with_local_mods(&String::from_utf8_lossy(&out.stdout), "")
            .map(|(mods, _)| mods)
            .map_err(|e| AdapterError::Parse {
                what: "go list -m -json all".into(),
                detail: e,
            })
    }

    fn installed_externals_with_key(
        &self,
        cache_key: Option<GoCacheKey>,
        env: &ChildEnv,
        probe_key: Option<GoCacheKey>,
        skip_disk_read: bool,
        cache_parts: Option<&GoCacheParts>,
    ) -> Result<InstalledExternals, AdapterError> {
        let Some(key) = cache_key else {
            return self.run_installed_externals(None, env, None, cache_parts);
        };
        {
            let guard = self.modules_mem.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((cached_key, cached)) = guard.as_ref()
                && cached_key == &key.key
            {
                return Ok(cached.clone());
            }
        }
        if !skip_disk_read && let Some(cached) = self.read_modules_cache(&key, env) {
            let mut guard = self.modules_mem.lock().unwrap_or_else(|p| p.into_inner());
            *guard = Some((key.key.clone(), cached.clone()));
            return Ok(cached);
        }
        let slot = {
            let mut map = self
                .modules_flight
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            Arc::clone(
                map.entry(key.key.clone())
                    .or_insert_with(|| Arc::new(OnceLock::new())),
            )
        };
        let res = slot
            .get_or_init(|| {
                self.run_installed_externals(Some(&key), env, probe_key, cache_parts)
                    .map_err(|e| e.to_string())
            })
            .clone();
        {
            let mut map = self
                .modules_flight
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if map.get(&key.key).is_some_and(|s| Arc::ptr_eq(s, &slot)) {
                map.remove(&key.key);
            }
        }
        if let Ok(ref mods) = res {
            let mut guard = self.modules_mem.lock().unwrap_or_else(|p| p.into_inner());
            *guard = Some((key.key.clone(), mods.clone()));
        }
        res.map_err(|detail| AdapterError::Parse {
            what: "go list -m -json all".into(),
            detail,
        })
    }

    fn run_installed_externals(
        &self,
        cache_key: Option<&GoCacheKey>,
        env: &ChildEnv,
        probe_key: Option<GoCacheKey>,
        cache_parts: Option<&GoCacheParts>,
    ) -> Result<InstalledExternals, AdapterError> {
        if let Ok(parsed) = self.direct_gomod_precheck(env, cache_parts)
            && let Ok(go) = self.probe_with_key(env, probe_key.clone())
            && let Ok((modules, _)) = self.resolve_direct_gomod_with_stamps(&parsed, &go, None)
        {
            if let Some(key) = cache_key
                && let Some(goroot) = go.vars.get("GOROOT")
            {
                let local_mods = vec![self.project_dir.join("go.mod").to_string()];
                self.write_modules_cache(
                    key,
                    env,
                    &modules,
                    &local_mods,
                    goroot,
                    &go.versions.go_work,
                );
            }
            return Ok(modules);
        }

        let overlap_probe = cache_key.is_some() && self.probe.get().is_none();
        let (out, go_probe) = if overlap_probe {
            let tctx = vci_core::trace::capture();
            std::thread::scope(|sc| {
                let probe_handle = sc.spawn(|| {
                    let _e = tctx.enter();
                    self.probe_with_key(env, probe_key).ok()
                });
                let mut cmd = self.go_probe_cmd(env);
                cmd.args(["list", "-m", "-json", "all"]);
                let out = self.output(&mut cmd);
                let probed = probe_handle
                    .join()
                    .unwrap_or_else(|e| std::panic::resume_unwind(e));
                (out, probed)
            })
        } else {
            let mut cmd = self.go_probe_cmd(env);
            cmd.args(["list", "-m", "-json", "all"]);
            let out = self.output(&mut cmd);
            let probed = cache_key
                .as_ref()
                .and_then(|_| self.probe_with_key(env, probe_key).ok());
            (out, probed)
        };
        let out = out?;
        let gomodcache = go_probe
            .as_ref()
            .and_then(|g| g.vars.get("GOMODCACHE"))
            .map(String::as_str)
            .unwrap_or("");
        let (modules, local_mods) =
            parse_modules_with_local_mods(&String::from_utf8_lossy(&out.stdout), gomodcache)
                .map_err(|e| AdapterError::Parse {
                    what: "go list -m -json all".into(),
                    detail: e,
                })?;
        if let Some(key) = cache_key
            && let Some(go) = &go_probe
            && let Some(goroot) = go.vars.get("GOROOT")
        {
            self.write_modules_cache(
                key,
                env,
                &modules,
                &local_mods,
                goroot,
                &go.versions.go_work,
            );
        }
        Ok(modules)
    }
}

fn canonical_deps_patterns(patterns: &[String]) -> Vec<String> {
    let set: BTreeSet<&str> = patterns.iter().map(String::as_str).collect();
    set.into_iter().map(str::to_owned).collect()
}

fn has_no_dot_components(path: &Utf8Path) -> bool {
    !path.components().any(|c| {
        matches!(
            c,
            camino::Utf8Component::CurDir | camino::Utf8Component::ParentDir
        )
    })
}

fn encode_cached_path(
    raw: &str,
    project_dir: &Utf8Path,
    gomodcache_canon: Option<&Path>,
    expect_dir: bool,
) -> Option<CachedPath> {
    if raw.is_empty() {
        return Some(CachedPath::Empty);
    }
    let p = Utf8Path::new(raw);
    if !p.is_absolute() || !has_no_dot_components(p) {
        return None;
    }
    if p.starts_with(project_dir) {
        let meta = std::fs::symlink_metadata(p).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
        if expect_dir && !meta.is_dir() {
            return None;
        }
        if !expect_dir && !meta.is_file() {
            return None;
        }
        if canonicalize_utf8_cached(p).ok().as_deref() != Some(p) {
            return None;
        }
        let rel = p.strip_prefix(project_dir).ok()?;
        if !rel.as_str().is_empty() && !is_clean_rel_path(rel) {
            return None;
        }
        return Some(CachedPath::ProjectRel(rel.to_string()));
    }
    let gomodcache_canon = gomodcache_canon?;
    let canon = canonicalize_path_cached(p.as_std_path()).ok()?;
    if canon.starts_with(project_dir.as_std_path()) {
        return None;
    }
    if expect_dir && !canon.is_dir() {
        return None;
    }
    if !expect_dir && !canon.is_file() {
        return None;
    }
    if !canon.starts_with(gomodcache_canon) {
        return None;
    }
    Some(CachedPath::Abs(raw.to_owned()))
}

fn decode_cached_path(
    cp: &CachedPath,
    project_dir: &Utf8Path,
    gomodcache_canon: Option<&Path>,
    expect_dir: bool,
) -> Option<String> {
    match cp {
        CachedPath::Empty => Some(String::new()),
        CachedPath::ProjectRel(rel) => {
            let abs = if rel.is_empty() {
                project_dir.to_owned()
            } else {
                let rp = Utf8Path::new(rel);
                if !is_clean_rel_path(rp) {
                    return None;
                }
                project_dir.join(rp)
            };
            let meta = std::fs::symlink_metadata(&abs).ok()?;
            if meta.file_type().is_symlink() {
                return None;
            }
            if expect_dir && !meta.is_dir() {
                return None;
            }
            if !expect_dir && !meta.is_file() {
                return None;
            }
            Some(abs.to_string())
        }
        CachedPath::Abs(raw) => {
            let gomodcache_canon = gomodcache_canon?;
            let p = Utf8Path::new(raw);
            if !p.is_absolute() || !has_no_dot_components(p) {
                return None;
            }
            let canon = crate::cache_util::canonicalize_path_cached(p.as_std_path()).ok()?;
            if expect_dir && !canon.is_dir() {
                return None;
            }
            if !expect_dir && !canon.is_file() {
                return None;
            }
            if !canon.starts_with(gomodcache_canon) {
                return None;
            }
            Some(raw.clone())
        }
    }
}

fn encode_cached_module(
    m: &golist::GoModule,
    project_dir: &Utf8Path,
    gomodcache_canon: Option<&Path>,
) -> Option<CachedGoModule> {
    let dir = encode_cached_path(&m.dir, project_dir, gomodcache_canon, true)?;
    let go_mod = encode_cached_path(&m.go_mod, project_dir, gomodcache_canon, false)?;
    let replace = match &m.replace {
        Some(r) => Some(Box::new(encode_cached_module(
            r,
            project_dir,
            gomodcache_canon,
        )?)),
        None => None,
    };
    Some(CachedGoModule {
        path: m.path.clone(),
        version: m.version.clone(),
        main: m.main,
        dir,
        go_mod,
        sum: m.sum.clone(),
        replace,
    })
}

fn decode_cached_module(
    m: CachedGoModule,
    project_dir: &Utf8Path,
    gomodcache_canon: Option<&Path>,
) -> Option<golist::GoModule> {
    let dir = decode_cached_path(&m.dir, project_dir, gomodcache_canon, true)?;
    let go_mod = decode_cached_path(&m.go_mod, project_dir, gomodcache_canon, false)?;
    let replace = match m.replace {
        Some(r) => Some(Box::new(decode_cached_module(
            *r,
            project_dir,
            gomodcache_canon,
        )?)),
        None => None,
    };
    Some(golist::GoModule {
        path: m.path,
        version: m.version,
        main: m.main,
        dir,
        go_mod,
        sum: m.sum,
        replace,
    })
}

fn encode_cached_package(
    p: &golist::GoPackage,
    project_dir: &Utf8Path,
    goroot: &str,
    goroot_canon: &Path,
    gomodcache_canon: Option<&Path>,
) -> Option<CachedGoPackage> {
    if p.error.is_some() || !p.deps_errors.is_empty() {
        return None;
    }
    let (dir, module) = if p.standard {
        if p.module.is_some() {
            return None;
        }
        let dir = if p.dir.is_empty() {
            CachedPath::Empty
        } else {
            let dp = Utf8Path::new(&p.dir);
            if !dp.is_absolute() || !has_no_dot_components(dp) || !dp.starts_with(goroot) {
                return None;
            }
            let canon = crate::cache_util::canonicalize_path_cached(dp.as_std_path()).ok()?;
            if !canon.is_dir() || !canon.starts_with(goroot_canon) {
                return None;
            }
            CachedPath::Abs(p.dir.clone())
        };
        (dir, None)
    } else {
        if p.dir.is_empty() {
            return None;
        }
        let dir = encode_cached_path(&p.dir, project_dir, gomodcache_canon, true)?;
        if matches!(dir, CachedPath::Abs(_)) {
            let m = p.module.as_ref()?;
            golist::module_id(m)?;
            let src = m.replace.as_deref().unwrap_or(m);
            if src.sum.is_empty() || src.dir.is_empty() {
                return None;
            }
            let pkg_canon = crate::cache_util::canonicalize_path_cached(Path::new(&p.dir)).ok()?;
            let mod_canon =
                crate::cache_util::canonicalize_path_cached(Path::new(&src.dir)).ok()?;
            if !pkg_canon.starts_with(&mod_canon) {
                return None;
            }
        }
        let module = match &p.module {
            Some(m) => Some(encode_cached_module(m, project_dir, gomodcache_canon)?),
            None => None,
        };
        (dir, module)
    };
    Some(CachedGoPackage {
        dir,
        import_path: p.import_path.clone(),
        name: p.name.clone(),
        for_test: p.for_test.clone(),
        standard: p.standard,
        module,
        match_: p.match_.clone(),
        go_files: p.go_files.clone(),
        cgo_files: p.cgo_files.clone(),
        c_files: p.c_files.clone(),
        cxx_files: p.cxx_files.clone(),
        m_files: p.m_files.clone(),
        h_files: p.h_files.clone(),
        f_files: p.f_files.clone(),
        s_files: p.s_files.clone(),
        swig_files: p.swig_files.clone(),
        swig_cxx_files: p.swig_cxx_files.clone(),
        syso_files: p.syso_files.clone(),
        test_go_files: p.test_go_files.clone(),
        x_test_go_files: p.x_test_go_files.clone(),
        ignored_go_files: p.ignored_go_files.clone(),
        ignored_other_files: p.ignored_other_files.clone(),
        embed_patterns: p.embed_patterns.clone(),
        embed_files: p.embed_files.clone(),
        test_embed_patterns: p.test_embed_patterns.clone(),
        test_embed_files: p.test_embed_files.clone(),
        x_test_embed_patterns: p.x_test_embed_patterns.clone(),
        x_test_embed_files: p.x_test_embed_files.clone(),
        imports: p.imports.clone(),
    })
}

fn decode_cached_package(
    p: CachedGoPackage,
    project_dir: &Utf8Path,
    goroot: &str,
    gomodcache_canon: Option<&Path>,
) -> Option<golist::GoPackage> {
    let (dir, module) = if p.standard {
        if p.module.is_some() {
            return None;
        }
        let dir = match p.dir {
            CachedPath::Empty => String::new(),
            CachedPath::Abs(raw) => {
                let dp = Utf8Path::new(&raw);
                if !dp.is_absolute() || !has_no_dot_components(dp) || !dp.starts_with(goroot) {
                    return None;
                }
                raw
            }
            CachedPath::ProjectRel(_) => return None,
        };
        (dir, None)
    } else {
        let is_external = matches!(p.dir, CachedPath::Abs(_));
        if matches!(p.dir, CachedPath::Empty) {
            return None;
        }
        let dir = decode_cached_path(&p.dir, project_dir, gomodcache_canon, true)?;
        let module = match p.module {
            Some(m) => Some(decode_cached_module(m, project_dir, gomodcache_canon)?),
            None => None,
        };
        if is_external {
            let m = module.as_ref()?;
            golist::module_id(m)?;
            let src = m.replace.as_deref().unwrap_or(m);
            if src.sum.is_empty() || src.dir.is_empty() {
                return None;
            }
        }
        (dir, module)
    };
    Some(golist::GoPackage {
        dir,
        import_path: p.import_path,
        name: p.name,
        for_test: p.for_test,
        standard: p.standard,
        module,
        match_: p.match_,
        go_files: p.go_files,
        cgo_files: p.cgo_files,
        c_files: p.c_files,
        cxx_files: p.cxx_files,
        m_files: p.m_files,
        h_files: p.h_files,
        f_files: p.f_files,
        s_files: p.s_files,
        swig_files: p.swig_files,
        swig_cxx_files: p.swig_cxx_files,
        syso_files: p.syso_files,
        test_go_files: p.test_go_files,
        x_test_go_files: p.x_test_go_files,
        ignored_go_files: p.ignored_go_files,
        ignored_other_files: p.ignored_other_files,
        embed_patterns: p.embed_patterns,
        embed_files: p.embed_files,
        test_embed_patterns: p.test_embed_patterns,
        test_embed_files: p.test_embed_files,
        x_test_embed_patterns: p.x_test_embed_patterns,
        x_test_embed_files: p.x_test_embed_files,
        imports: p.imports,
        error: None,
        deps_errors: Vec::new(),
    })
}

#[cfg(test)]
fn fast_list_env_ok(
    go_bin: &OsString,
    project_dir: &Utf8Path,
    env: &ChildEnv,
) -> Result<(), &'static str> {
    fast_list_env_ok_with_parts(go_bin, project_dir, true, env, None, || {
        for ancestor in project_dir.ancestors() {
            match std::fs::symlink_metadata(ancestor.join("go.work")) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                _ => return true,
            }
        }
        false
    })
}

fn fast_list_env_ok_with_parts(
    go_bin: &OsString,
    project_dir: &Utf8Path,
    project_dir_is_canonical: bool,
    env: &ChildEnv,
    parts: Option<&GoCacheParts>,
    check_ancestor_go_work: impl FnOnce() -> bool,
) -> Result<(), &'static str> {
    if parts.is_none() {
        if !project_dir.is_absolute()
            || !project_dir_is_canonical
            || canonicalize_utf8_cached(project_dir).ok().as_deref() != Some(project_dir)
        {
            return Err("non-canonical project_dir");
        }
        if resolve_native_executable(go_bin, env).is_none() {
            return Err("go binary unavailable");
        }
    } else if !project_dir.is_absolute() || !project_dir_is_canonical {
        return Err("non-canonical project_dir");
    }
    if let Some(gf) = env_var_ref(env, "GOFLAGS")
        && !gf.to_string_lossy().trim().is_empty()
    {
        return Err("non-empty GOFLAGS");
    }
    if let Some(ge) = env_var_ref(env, "GOEXPERIMENT")
        && !ge.to_string_lossy().trim().is_empty()
    {
        return Err("non-empty GOEXPERIMENT");
    }
    let gowork_off = match env_var_ref(env, "GOWORK") {
        None => false,
        Some(v) => {
            let s = v.to_string_lossy();
            if s.is_empty() {
                false
            } else if s == "off" {
                true
            } else {
                return Err("non-empty GOWORK");
            }
        }
    };
    if !gowork_off {
        let has_work = match parts {
            Some(p) => p.has_ancestor_go_work,
            None => check_ancestor_go_work(),
        };
        if has_work {
            return Err("ancestor go.work present");
        }
    }
    Ok(())
}

fn fast_list_probed_ok(go: &GoEnv) -> Result<(), &'static str> {
    let get = |k: &str| go.vars.get(k).map(String::as_str).unwrap_or("");
    let gowork = get("GOWORK");
    if !gowork.is_empty() && gowork != "off" {
        return Err("probed GOWORK active");
    }
    if !get("GOFLAGS").trim().is_empty() {
        return Err("probed GOFLAGS non-empty");
    }
    if !get("GOEXPERIMENT").trim().is_empty() {
        return Err("probed GOEXPERIMENT non-empty");
    }
    if get("GOOS") != get("GOHOSTOS") || get("GOARCH") != get("GOHOSTARCH") {
        return Err("cross-compiled GOOS/GOARCH");
    }
    if get("GOROOT").is_empty() {
        return Err("empty GOROOT");
    }
    Ok(())
}

fn testlog_src_sha256() -> &'static [u8; 32] {
    static DIGEST: OnceLock<[u8; 32]> = OnceLock::new();
    DIGEST.get_or_init(|| Sha256::digest(TESTLOG_SRC.as_bytes()).into())
}

fn overlay_cache_key(goroot: &str, goroot_check: &GoRootCheck) -> Option<String> {
    let root = Path::new(goroot);
    let src_root = root.join("src");
    for rel in GO_OVERLAY_ADDED_STDLIB {
        let p = src_root.join(rel);
        #[cfg(target_os = "linux")]
        let exists = crate::cache_util::stat_fingerprint(&p).is_some();
        #[cfg(not(target_os = "linux"))]
        let exists = p.exists();
        if exists {
            return None;
        }
    }
    let mut h = Sha256::new();
    hash_str(&mut h, "fmt", GO_OVERLAY_FORMAT_VERSION);
    hash_str(&mut h, "pkg-ver", env!("CARGO_PKG_VERSION"));
    hash_str(&mut h, "goroot", goroot);
    h.update(serde_json::to_vec(goroot_check).ok()?);
    h.update(b"\0");
    h.update(testlog_src_sha256());
    h.update(b"\0");
    for rel in GO_OVERLAY_PATCHED_STDLIB {
        let p = src_root.join(rel);
        #[cfg(target_os = "linux")]
        let (len, mtime_secs, mtime_nanos) = {
            let fp = crate::cache_util::stat_fingerprint(&p)?;
            if (fp.mode & libc::S_IFMT) != libc::S_IFREG {
                return None;
            }
            let secs = u64::try_from(fp.mtime_sec).ok()?;
            (fp.size, secs, fp.mtime_nsec)
        };
        #[cfg(not(target_os = "linux"))]
        let (len, mtime_secs, mtime_nanos) = {
            let meta = std::fs::metadata(&p).ok()?;
            if !meta.is_file() {
                return None;
            }
            let mtime = meta
                .modified()
                .ok()?
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?;
            (meta.len(), mtime.as_secs(), mtime.subsec_nanos())
        };
        hash_str(&mut h, "std", rel);
        h.update(len.to_le_bytes());
        h.update(mtime_secs.to_le_bytes());
        h.update(mtime_nanos.to_le_bytes());
    }
    let full = hex::encode(h.finalize());
    Some(full[..32].to_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OverlayVerifyOutcome {
    StatHit,
    FullHashHit,
    Miss,
}

fn write_overlay_stat_sidecar(dir: &Utf8Path, key: &str, goroot: &str, file_names: &[&str]) {
    #[cfg(not(unix))]
    {
        let _ = (dir, key, goroot, file_names);
    }
    #[cfg(unix)]
    {
        let Some(meta_stat) = stat_fingerprint_no_follow(dir.join("meta.json").as_std_path())
        else {
            return;
        };
        let Some(overlay_stat) = stat_fingerprint_no_follow(dir.join("overlay.json").as_std_path())
        else {
            return;
        };
        let mut file_stats = Vec::with_capacity(file_names.len());
        for fname in file_names {
            let Some(st) = stat_fingerprint_no_follow(dir.join(fname).as_std_path()) else {
                return;
            };
            file_stats.push(((*fname).to_owned(), st));
        }
        let sidecar = GoOverlayStatSidecar {
            key: key.to_owned(),
            goroot: goroot.to_owned(),
            meta_stat,
            overlay_stat,
            file_stats,
        };
        let Ok(bytes) = serde_json::to_vec(&sidecar) else {
            return;
        };
        let _ = crate::cache_util::write_atomic_temp_file_in(
            dir,
            "tmp-stat",
            &bytes,
            &dir.join(GO_OVERLAY_STAT_FILE),
        );
    }
}

fn verify_cached_overlay_stat(dir: &Utf8Path, key: &str, goroot: &str) -> bool {
    #[cfg(not(unix))]
    {
        let _ = (dir, key, goroot);
        false
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::{AsRawFd as _, FromRawFd as _};
        use std::os::unix::ffi::OsStrExt as _;

        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_DIRECTORY;
        let Some(fd) = with_stack_cstr(dir.as_std_path().as_os_str().as_bytes(), |c_dir| {
            // SAFETY: `c_dir` is NUL-terminated; `O_NOFOLLOW | O_DIRECTORY`
            // rejects symlinks and non-directories atomically.
            unsafe { libc::open(c_dir.as_ptr(), flags) }
        }) else {
            return false;
        };
        if fd < 0 {
            return false;
        }
        // SAFETY: `fd` is a freshly opened owned descriptor.
        let dir_file = unsafe { std::fs::File::from_raw_fd(fd) };
        let dir_fd = dir_file.as_raw_fd();

        let Ok((_, stat_bytes)) =
            read_regular_non_symlink_at_fd_linux(dir_fd, c"stat.json", false, None)
        else {
            return false;
        };
        let Ok(sidecar) = serde_json::from_slice::<GoOverlayStatSidecar>(&stat_bytes) else {
            return false;
        };
        if sidecar.key != key
            || sidecar.goroot != goroot
            || sidecar.file_stats.len() != GO_OVERLAY_EXPECTED_FILES
        {
            return false;
        }
        let check_rel = |c_name: &std::ffi::CStr, expected: &StatFingerprint| -> bool {
            matches!(
                fstatat_nofollow_linux(dir_fd, c_name),
                wave::GoWaveLstat::RegularFile { fp, .. } if fp == *expected
            )
        };
        if !check_rel(c"meta.json", &sidecar.meta_stat)
            || !check_rel(c"overlay.json", &sidecar.overlay_stat)
        {
            return false;
        }
        for (fname, expected_stat) in &sidecar.file_stats {
            let p = Utf8Path::new(fname);
            if !is_clean_rel_path(p) || fname.contains('/') || fname.contains('\\') {
                return false;
            }
            let ok = with_stack_cstr(fname.as_bytes(), |c_name| check_rel(c_name, expected_stat))
                .unwrap_or(false);
            if !ok {
                return false;
            }
        }
        true
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let stat_path = dir.join(GO_OVERLAY_STAT_FILE);
        let Ok(stat_bytes) = read_regular_non_symlink_bytes_err(stat_path.as_std_path()) else {
            return false;
        };
        let Ok(sidecar) = serde_json::from_slice::<GoOverlayStatSidecar>(&stat_bytes) else {
            return false;
        };
        if sidecar.key != key
            || sidecar.goroot != goroot
            || sidecar.file_stats.len() != GO_OVERLAY_EXPECTED_FILES
        {
            return false;
        }
        if stat_fingerprint_no_follow(dir.join("meta.json").as_std_path()).as_ref()
            != Some(&sidecar.meta_stat)
        {
            return false;
        }
        if stat_fingerprint_no_follow(dir.join("overlay.json").as_std_path()).as_ref()
            != Some(&sidecar.overlay_stat)
        {
            return false;
        }
        for (fname, expected_stat) in &sidecar.file_stats {
            let p = Utf8Path::new(fname);
            if !is_clean_rel_path(p) || fname.contains('/') || fname.contains('\\') {
                return false;
            }
            if stat_fingerprint_no_follow(dir.join(p).as_std_path()).as_ref() != Some(expected_stat)
            {
                return false;
            }
        }
        true
    }
}

fn verify_cached_overlay_full(dir: &Utf8Path, key: &str, goroot: &str) -> bool {
    let meta_path = dir.join("meta.json");
    let Ok(meta_bytes) = read_regular_non_symlink_bytes_err(meta_path.as_std_path()) else {
        return false;
    };
    let Ok(manifest) = serde_json::from_slice::<GoOverlayManifest>(&meta_bytes) else {
        return false;
    };
    if manifest.key != key
        || manifest.goroot != goroot
        || manifest.files.len() != GO_OVERLAY_EXPECTED_FILES
    {
        return false;
    }
    if !manifest.file_sha256s.is_empty() && manifest.file_sha256s.len() != manifest.files.len() {
        return false;
    }
    let overlay_path = dir.join("overlay.json");
    let Ok(overlay_bytes) = read_regular_non_symlink_bytes_err(overlay_path.as_std_path()) else {
        return false;
    };
    if hex::encode(Sha256::digest(&overlay_bytes)) != manifest.overlay_sha256 {
        return false;
    }
    let hash_map: BTreeMap<&str, &str> = manifest
        .file_sha256s
        .iter()
        .map(|(n, h)| (n.as_str(), h.as_str()))
        .collect();
    let mut names: Vec<&str> = Vec::with_capacity(manifest.files.len());
    for (fname, expected_len) in &manifest.files {
        let p = Utf8Path::new(fname);
        if !is_clean_rel_path(p) || fname.contains('/') || fname.contains('\\') {
            return false;
        }
        let full = dir.join(p);
        #[cfg(target_os = "linux")]
        {
            let Some(fp) = stat_fingerprint_no_follow(full.as_std_path()) else {
                return false;
            };
            if (fp.mode & libc::S_IFMT) != libc::S_IFREG || fp.size != *expected_len {
                return false;
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let Ok(m) = std::fs::symlink_metadata(&full) else {
                return false;
            };
            if !m.is_file() || m.file_type().is_symlink() || m.len() != *expected_len {
                return false;
            }
        }
        if !manifest.file_sha256s.is_empty() {
            let Some(&expected_sha) = hash_map.get(fname.as_str()) else {
                return false;
            };
            let Ok(bytes) = std::fs::read(&full) else {
                return false;
            };
            if hex::encode(Sha256::digest(&bytes)) != expected_sha {
                return false;
            }
        }
        names.push(fname.as_str());
    }
    write_overlay_stat_sidecar(dir, key, goroot, &names);
    true
}

fn verify_cached_overlay_outcome(dir: &Utf8Path, key: &str, goroot: &str) -> OverlayVerifyOutcome {
    if verify_cached_overlay_stat(dir, key, goroot) {
        OverlayVerifyOutcome::StatHit
    } else if verify_cached_overlay_full(dir, key, goroot) {
        OverlayVerifyOutcome::FullHashHit
    } else {
        OverlayVerifyOutcome::Miss
    }
}

fn verify_cached_overlay(dir: &Utf8Path, key: &str, goroot: &str) -> bool {
    verify_cached_overlay_outcome(dir, key, goroot) != OverlayVerifyOutcome::Miss
}

impl GoAdapter {
    fn overlay_cache_dir(
        &self,
        env: &ChildEnv,
        gomodcache: &str,
        gomodcache_canon: Option<&Path>,
    ) -> Option<Utf8PathBuf> {
        if probe_cache_disabled(env, GO_PROBE_CACHE_ENV) {
            return None;
        }
        let repo_root = self.repo_root();
        let gomodcache_path = (!gomodcache.is_empty()).then(|| Path::new(gomodcache));
        for dir in self.cache_dirs_for(env, GO_OVERLAY_CACHE_BUCKET, true) {
            if is_inside_clone_canonical(
                dir.as_std_path(),
                &self.project_dir,
                &self.raw_project_dir,
                repo_root,
            ) {
                continue;
            }
            if gomodcache_path.is_some_and(|gmc| dir.as_std_path().starts_with(gmc)) {
                continue;
            }
            let canon = match canonicalize_utf8_cached(&dir) {
                Ok(c) => c,
                Err(_) => {
                    if std::fs::create_dir_all(&dir).is_err() {
                        continue;
                    }
                    let Ok(c) = canonicalize_utf8_cached(&dir) else {
                        continue;
                    };
                    c
                }
            };
            if is_inside_clone_canonical(
                canon.as_std_path(),
                &self.project_dir,
                &self.raw_project_dir,
                repo_root,
            ) {
                continue;
            }
            if gomodcache_canon.is_some_and(|gmc_c| canon.as_std_path().starts_with(gmc_c)) {
                continue;
            }
            return Some(canon);
        }
        None
    }

    fn try_cached_overlay(
        &self,
        goroot: &str,
        gomodcache: &str,
        env: &ChildEnv,
        go_id_hint: Option<&NativeBinaryIdentity>,
    ) -> Option<PreparedOverlay> {
        let goroot_check = self.capture_goroot_check_with_hint(goroot, go_id_hint)?;
        let key = overlay_cache_key(goroot, &goroot_check)?;
        let gomodcache_canon = (!gomodcache.is_empty())
            .then(|| canonicalize_path_cached(Path::new(gomodcache)).ok())
            .flatten();
        let cache_dir = self.overlay_cache_dir(env, gomodcache, gomodcache_canon.as_deref())?;
        let final_dir = cache_dir.join(&key);
        if verify_cached_overlay(&final_dir, &key, goroot) {
            return Some(PreparedOverlay {
                _temp: None,
                overlay_json: final_dir.join("overlay.json"),
                hooks: Ok(()),
            });
        }

        let stage = tempfile::Builder::new()
            .prefix(".tmp-overlay-")
            .tempdir_in(&cache_dir)
            .ok()?;
        let stage_dir = utf8_tmp(&stage).ok()?;
        let src_name = "vci_testlog.go";
        let stage_src = stage_dir.join(src_name);
        std::fs::write(&stage_src, TESTLOG_SRC).ok()?;
        let hook_entries = hooks::write_overlay(Utf8Path::new(goroot), &stage_dir).ok()?;

        let target = Utf8Path::new(goroot).join("src/internal/testlog/vci_testlog.go");
        let mut replace = serde_json::Map::new();
        replace.insert(
            target.to_string(),
            final_dir.join(src_name).to_string().into(),
        );
        let mut files: Vec<(String, u64)> = vec![(src_name.to_owned(), TESTLOG_SRC.len() as u64)];
        let mut file_sha256s: Vec<(String, String)> =
            vec![(src_name.to_owned(), hex::encode(testlog_src_sha256()))];
        for (goroot_src, staged_path) in hook_entries {
            let fname = Utf8Path::new(&staged_path).file_name()?.to_owned();
            let bytes = std::fs::read(&staged_path).ok()?;
            let len = bytes.len() as u64;
            let sha = hex::encode(Sha256::digest(&bytes));
            replace.insert(goroot_src, final_dir.join(&fname).to_string().into());
            files.push((fname.clone(), len));
            file_sha256s.push((fname, sha));
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));
        file_sha256s.sort_by(|a, b| a.0.cmp(&b.0));

        let overlay_bytes = serde_json::to_vec(&serde_json::json!({ "Replace": replace })).ok()?;
        let overlay_sha256 = hex::encode(Sha256::digest(&overlay_bytes));
        std::fs::write(stage_dir.join("overlay.json"), &overlay_bytes).ok()?;
        let manifest = GoOverlayManifest {
            key: key.clone(),
            goroot: goroot.to_owned(),
            overlay_sha256,
            files,
            file_sha256s,
        };
        let meta_bytes = serde_json::to_vec(&manifest).ok()?;
        std::fs::write(stage_dir.join("meta.json"), &meta_bytes).ok()?;

        let stage_path = stage.keep();
        let installed = match std::fs::rename(&stage_path, &final_dir) {
            Ok(()) => true,
            Err(_) => {
                if verify_cached_overlay(&final_dir, &key, goroot) {
                    let _ = std::fs::remove_dir_all(&stage_path);
                    false
                } else {
                    let _ = std::fs::remove_dir_all(&final_dir);
                    if std::fs::rename(&stage_path, &final_dir).is_err() {
                        let _ = std::fs::remove_dir_all(&stage_path);
                        if !verify_cached_overlay(&final_dir, &key, goroot) {
                            return None;
                        }
                        false
                    } else {
                        true
                    }
                }
            }
        };
        if installed {
            let names: Vec<&str> = manifest.files.iter().map(|(n, _)| n.as_str()).collect();
            write_overlay_stat_sidecar(&final_dir, &key, goroot, &names);
        }
        Some(PreparedOverlay {
            _temp: None,
            overlay_json: final_dir.join("overlay.json"),
            hooks: Ok(()),
        })
    }

    fn prepare_temp_overlay(&self, goroot: &str) -> Result<PreparedOverlay, AdapterError> {
        let otmp = tempfile::Builder::new().prefix("vci-overlay-").tempdir()?;
        let odir = utf8_tmp(&otmp)?;
        let src = odir.join("vci_testlog.go");
        std::fs::write(&src, TESTLOG_SRC)?;
        let target = Utf8Path::new(goroot).join("src/internal/testlog/vci_testlog.go");
        let mut replace = serde_json::Map::new();
        replace.insert(target.to_string(), src.to_string().into());
        let hooks = hooks::write_overlay(Utf8Path::new(goroot), &odir).map(|entries| {
            for (k, v) in entries {
                replace.insert(k, v.into());
            }
        });
        let overlay = odir.join("overlay.json");
        std::fs::write(
            &overlay,
            serde_json::to_vec(&serde_json::json!({ "Replace": replace })).map_err(|e| {
                AdapterError::Parse {
                    what: "overlay".into(),
                    detail: e.to_string(),
                }
            })?,
        )?;
        Ok(PreparedOverlay {
            _temp: Some(otmp),
            overlay_json: overlay,
            hooks,
        })
    }

    fn prepare_overlay(
        &self,
        goroot: &str,
        gomodcache: &str,
        env: &ChildEnv,
    ) -> Result<PreparedOverlay, AdapterError> {
        self.prepare_overlay_with_hint(goroot, gomodcache, env, None)
    }

    fn prepare_overlay_with_hint(
        &self,
        goroot: &str,
        gomodcache: &str,
        env: &ChildEnv,
        go_id_hint: Option<&NativeBinaryIdentity>,
    ) -> Result<PreparedOverlay, AdapterError> {
        if let Some(cached) = self.try_cached_overlay(goroot, gomodcache, env, go_id_hint) {
            return Ok(cached);
        }
        self.prepare_temp_overlay(goroot)
    }

    #[cfg(test)]
    fn try_fast_list_scan(&self, env: &ChildEnv) -> Result<Vec<Utf8PathBuf>, &'static str> {
        fast_list_env_ok(&self.go, &self.project_dir, env)?;
        golist::scan_module_test_dirs(
            &self.project_dir,
            GO_LIST_MAX_DIRS,
            GO_LIST_MAX_GO_FILES,
            GO_LIST_MAX_GO_BYTES,
        )
    }

    #[cfg(test)]
    fn run_live_go_list(&self, env: &ChildEnv) -> Result<Vec<ListedFile>, AdapterError> {
        self.run_live_go_list_with_buildvcs(env, true)
    }

    fn run_live_go_list_with_buildvcs(
        &self,
        env: &ChildEnv,
        buildvcs_false: bool,
    ) -> Result<Vec<ListedFile>, AdapterError> {
        let mut cmd = self.go_probe_cmd(env);
        cmd.arg("list");
        if buildvcs_false {
            cmd.arg("-buildvcs=false");
        }
        cmd.args([&format!("-json={}", LIST_FIELDS.join(",")), "./..."]);
        let out = self.output(&mut cmd)?;
        let pkgs = golist::parse_packages(&String::from_utf8_lossy(&out.stdout)).map_err(|e| {
            AdapterError::Parse {
                what: "go list -json ./...".into(),
                detail: e,
            }
        })?;
        let mut files = Vec::new();
        for p in pkgs {
            if let Some(e) = &p.error {
                return Err(AdapterError::Parse {
                    what: "go list -json ./...".into(),
                    detail: format!("{}: {}", p.import_path, e.err),
                });
            }
            if !p.has_tests() {
                continue;
            }
            let abs = canonicalize_utf8_cached(Utf8Path::new(&p.dir)).map_err(|e| {
                AdapterError::Parse {
                    what: "go list -json ./...".into(),
                    detail: format!("package dir {}: {e}", p.dir),
                }
            })?;
            if !abs.starts_with(&self.project_dir) {
                return Err(AdapterError::Parse {
                    what: "go list -json ./...".into(),
                    detail: format!(
                        "package dir {abs} is outside the project dir {}",
                        self.project_dir
                    ),
                });
            }
            files.push(ListedFile {
                abs,
                project: String::new(),
            });
        }
        files.sort_by(|a, b| a.abs.cmp(&b.abs));
        files.dedup();
        Ok(files)
    }
}

const DIRECT_GOMOD_NO_CACHE_MAX_REQUIRES: usize = 16;

const ANCESTOR_CLEAN_CACHE_MAX_ENTRIES: usize = 1024;

#[derive(Debug, Clone)]
struct CachedCleanAncestor {
    fp: StatFingerprint,
    no_go_work: bool,
    no_go_work_sum: bool,
}

fn ancestor_clean_cache()
-> &'static RwLock<crate::cache_util::FxHashMap<Utf8PathBuf, CachedCleanAncestor>> {
    static CACHE: OnceLock<RwLock<crate::cache_util::FxHashMap<Utf8PathBuf, CachedCleanAncestor>>> =
        OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(crate::cache_util::FxHashMap::default()))
}

fn stat_non_symlink_dir(path: &Path) -> Option<StatFingerprint> {
    match wave::wave_lstat_shared(path) {
        wave::GoWaveLstat::Dir(fp) => Some(fp),
        _ => None,
    }
}

fn lookup_verified_clean_ancestor(
    anc: &Utf8Path,
    now: Option<(i64, u32)>,
) -> Option<CachedCleanAncestor> {
    let now = now?;
    let entry = {
        let g = ancestor_clean_cache()
            .read()
            .unwrap_or_else(|e| e.into_inner());
        g.get(anc).cloned()
    }?;
    let cur_fp = stat_non_symlink_dir(anc.as_std_path());
    if cur_fp.as_ref() == Some(&entry.fp) && scan_cache::stat_is_stable_for_cache(&entry.fp, now) {
        return Some(entry);
    }
    evict_clean_ancestor(anc);
    None
}

fn record_clean_ancestor(
    anc: &Utf8Path,
    fp: StatFingerprint,
    no_go_work: bool,
    no_go_work_sum: bool,
) {
    let mut g = ancestor_clean_cache()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    if g.len() >= ANCESTOR_CLEAN_CACHE_MAX_ENTRIES && !g.contains_key(anc) {
        g.clear();
    }
    match g.get_mut(anc) {
        Some(prev) if prev.fp == fp => {
            prev.no_go_work |= no_go_work;
            prev.no_go_work_sum |= no_go_work_sum;
        }
        _ => {
            g.insert(
                anc.to_owned(),
                CachedCleanAncestor {
                    fp,
                    no_go_work,
                    no_go_work_sum,
                },
            );
        }
    }
}

fn evict_clean_ancestor(anc: &Utf8Path) {
    let mut g = ancestor_clean_cache()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    g.remove(anc);
}

/// Probe a strict ancestor directory for non-symlink validity, its
/// [`StatFingerprint`], and absence of `go.work`, folding repeat lookups via
/// the stat-validated `ANCESTOR_CLEAN_CACHE` before issuing a live `go.work`
/// `statx` (`ENOENT`). Any directory mtime change, racy timestamp, or recheck
/// wave immediately evicts and falls through to [`wave::probe_ancestor_dir_and_go_work_shared`].
fn probe_ancestor_dir_and_go_work_folded(
    anc: &Utf8Path,
    now: Option<(i64, u32)>,
) -> wave::AncestorProbe {
    let use_cache = !wave::go_wave_recheck_active();
    if use_cache
        && let Some(cached) = lookup_verified_clean_ancestor(anc, now)
        && cached.no_go_work
    {
        return wave::AncestorProbe::Dir {
            fp: cached.fp,
            has_go_work: false,
        };
    }
    let live = wave::probe_ancestor_dir_and_go_work_shared(anc);
    match &live {
        wave::AncestorProbe::Dir {
            fp,
            has_go_work: false,
        } => {
            if use_cache && now.is_some_and(|n| scan_cache::stat_is_stable_for_cache(fp, n)) {
                record_clean_ancestor(anc, fp.clone(), true, false);
            }
        }
        wave::AncestorProbe::Dir {
            has_go_work: true, ..
        }
        | wave::AncestorProbe::Invalid => {
            evict_clean_ancestor(anc);
        }
    }
    live
}

struct DirectPlanCoalesceGuard<'a> {
    adapter: &'a GoAdapter,
    env: &'a ChildEnv,
}

impl<'a> DirectPlanCoalesceGuard<'a> {
    fn enter(adapter: &'a GoAdapter, env: &'a ChildEnv) -> Self {
        adapter.list_in_flight.fetch_add(1, Ordering::AcqRel);
        Self { adapter, env }
    }
}

impl Drop for DirectPlanCoalesceGuard<'_> {
    fn drop(&mut self) {
        if self.adapter.list_in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.adapter.flush_deferred_direct_plan(self.env);
        }
    }
}

impl GoAdapter {
    fn has_ancestor_go_work(&self) -> bool {
        *self.ancestor_go_work.get_or_init(|| {
            let root_info = self.root_entries_with_stat();
            let (root_fp, root_has_go_work) = match root_info {
                Some((st, entries)) => (
                    Some(st),
                    Some(entries.iter().any(|(name, _)| name == "go.work")),
                ),
                None => (None, None),
            };
            if root_has_go_work == Some(true) {
                let _ = self.ancestor_dir_stamps.set(None);
                return true;
            }
            let now = scan_cache::now_unix_timespec();
            let mut dirs = Vec::new();
            for (idx, anc) in self.project_dir.ancestors().enumerate() {
                let fp = if idx == 0
                    && let Some(ref rfp) = root_fp
                    && root_has_go_work == Some(false)
                {
                    rfp.clone()
                } else {
                    match probe_ancestor_dir_and_go_work_folded(anc, now) {
                        wave::AncestorProbe::Dir {
                            fp,
                            has_go_work: false,
                        } => fp,
                        wave::AncestorProbe::Dir {
                            has_go_work: true, ..
                        } => {
                            let _ = self.ancestor_dir_stamps.set(None);
                            return true;
                        }
                        wave::AncestorProbe::Invalid => {
                            let _ = self.ancestor_dir_stamps.set(None);
                            let mut ancestors = self.project_dir.ancestors();
                            if root_has_go_work == Some(false) {
                                let _ = ancestors.next();
                            }
                            for ancestor in ancestors {
                                if !matches!(
                                    wave::wave_lstat_shared(ancestor.join("go.work").as_std_path()),
                                    wave::GoWaveLstat::NotFound
                                ) {
                                    return true;
                                }
                            }
                            return false;
                        }
                    }
                };
                let stable_fp = now
                    .is_some_and(|n| scan_cache::stat_is_stable_for_cache(&fp, n))
                    .then_some(fp);
                dirs.push((anc.as_str().to_owned(), stable_fp));
            }
            let _ = self.ancestor_dir_stamps.set(Some(dirs));
            false
        })
    }

    /// Check for an ancestor `go.work` without capturing directory
    /// `StatFingerprint`s when disk caching is disabled (`VCI_PLAN_RECHECK=1` /
    /// `VCI_GO_PROBE_CACHE=0`), avoiding `statx(ancestor_dir)` on every ancestor.
    fn has_ancestor_go_work_for_env(&self, env: &ChildEnv) -> bool {
        if !scan_cache::caches_disabled(env) {
            return self.has_ancestor_go_work();
        }
        *self.ancestor_go_work.get_or_init(|| {
            let root_has_go_work = self
                .root_entries()
                .map(|entries| entries.iter().any(|(name, _)| name == "go.work"));
            if root_has_go_work == Some(true) {
                return true;
            }
            let mut ancestors = self.project_dir.ancestors();
            if root_has_go_work == Some(false) {
                let _ = ancestors.next();
            }
            for ancestor in ancestors {
                if !matches!(
                    wave::wave_lstat_shared(ancestor.join("go.work").as_std_path()),
                    wave::GoWaveLstat::NotFound
                ) {
                    return true;
                }
            }
            false
        })
    }

    fn has_vendor_dir(&self) -> bool {
        *self.vendor_present.get_or_init(|| {
            if let Some(entries) = self.root_entries() {
                return entries.iter().any(|(name, _)| name == "vendor");
            }
            let vendor_path = self.project_dir.join("vendor");
            let st = if wave::snapshot_wave_is_active()
                && let Some(cached) = wave::get_lstat_if_cached(vendor_path.as_std_path())
            {
                cached
            } else {
                let live = dirfd_scope::lstat_rel_from_root("vendor")
                    .unwrap_or_else(|| wave::wave_lstat_shared(vendor_path.as_std_path()));
                wave::record_lstat_if_active(vendor_path.as_std_path(), &live);
                live
            };
            !matches!(st, wave::GoWaveLstat::NotFound)
        })
    }

    fn direct_go_mod_with_stat(&self) -> Option<(StatFingerprint, Arc<Vec<u8>>)> {
        if dirfd_scope::stat_elided() {
            if let Some(Some((_, bytes))) = self.direct_go_mod_full.get() {
                return Some((ELIDED_STAT_FINGERPRINT, bytes.clone()));
            }
            let bytes = self
                .direct_go_mod_bytes
                .get_or_init(|| {
                    #[cfg(target_os = "linux")]
                    if let Some(res) =
                        dirfd_scope::with_parent_fd(self.project_dir.as_std_path(), |fd_opt| {
                            fd_opt.map(|dir_fd| {
                                read_regular_non_symlink_bytes_at_fd_linux(dir_fd, c"go.mod")
                            })
                        })
                    {
                        return res.ok().map(Arc::new);
                    }
                    let go_mod_path = self.project_dir.join("go.mod");
                    read_regular_non_symlink_bytes_err(go_mod_path.as_std_path())
                        .ok()
                        .map(Arc::new)
                })
                .as_ref()?
                .clone();
            return Some((ELIDED_STAT_FINGERPRINT, bytes));
        }
        let (st, bytes) = self
            .direct_go_mod_full
            .get_or_init(|| {
                if let Some(bytes_opt) = self.direct_go_mod_bytes.get() {
                    let bytes = bytes_opt.as_ref()?.clone();
                    let go_mod_path = self.project_dir.join("go.mod");
                    if let Some(st) = stat_fingerprint_no_follow(go_mod_path.as_std_path())
                        && st.size == bytes.len() as u64
                    {
                        return Some((st, bytes));
                    }
                }
                #[cfg(target_os = "linux")]
                if let Some((had_pre_stat, res)) = {
                    let go_mod_path = self.project_dir.join("go.mod");
                    let pre_stat =
                        dirfd_scope::get_pre_stat_child(self.project_dir.as_std_path(), "go.mod")
                            .filter(|fp| {
                                (fp.mode & libc::S_IFMT) == libc::S_IFREG
                                    && fp.size < SMALL_STACK_CAP as u64
                            })
                            .or_else(|| {
                                match wave::get_lstat_if_cached(go_mod_path.as_std_path()) {
                                    Some(wave::GoWaveLstat::RegularFile { fp, .. })
                                        if fp.size < SMALL_STACK_CAP as u64 =>
                                    {
                                        Some(fp)
                                    }
                                    _ => None,
                                }
                            });
                    let had_pre_stat = pre_stat.is_some();
                    dirfd_scope::with_parent_fd(self.project_dir.as_std_path(), |fd_opt| {
                        fd_opt.map(|dir_fd| {
                            read_regular_non_symlink_at_fd_linux(
                                dir_fd,
                                c"go.mod",
                                true,
                                pre_stat.as_ref(),
                            )
                            .map(|(st, bytes)| (st.unwrap_or(ELIDED_STAT_FINGERPRINT), bytes))
                        })
                    })
                    .map(|res| (had_pre_stat, res))
                } {
                    return match res {
                        Ok((st, bytes)) => {
                            if !had_pre_stat && !dirfd_scope::stat_elided() {
                                let go_mod_path = self.project_dir.join("go.mod");
                                dirfd_scope::record_pre_stat(go_mod_path.as_std_path(), st.clone());
                                wave::record_lstat_if_active(
                                    go_mod_path.as_std_path(),
                                    &wave::GoWaveLstat::RegularFile {
                                        fp: st.clone(),
                                        exec: (st.mode & 0o111) != 0,
                                    },
                                );
                            }
                            let arc = Arc::new(bytes);
                            let _ = self.direct_go_mod_bytes.set(Some(arc.clone()));
                            Some((st, arc))
                        }
                        Err(_) => {
                            let _ = self.direct_go_mod_bytes.set(None);
                            None
                        }
                    };
                }
                let go_mod_path = self.project_dir.join("go.mod");
                match read_regular_non_symlink_with_stat(go_mod_path.as_std_path()) {
                    Ok((st, bytes)) => {
                        let arc = Arc::new(bytes);
                        let _ = self.direct_go_mod_bytes.set(Some(arc.clone()));
                        Some((st, arc))
                    }
                    Err(_) => {
                        let _ = self.direct_go_mod_bytes.set(None);
                        None
                    }
                }
            })
            .as_ref()?;
        Some((st.clone(), bytes.clone()))
    }

    #[cfg(test)]
    fn direct_go_mod_bytes(&self) -> Option<Arc<Vec<u8>>> {
        if let Some(Some((_, bytes))) = self.direct_go_mod_full.get() {
            return Some(bytes.clone());
        }
        self.direct_go_mod_bytes
            .get_or_init(|| {
                let go_mod_path = self.project_dir.join("go.mod");
                read_regular_non_symlink_bytes_err(go_mod_path.as_std_path())
                    .ok()
                    .map(Arc::new)
            })
            .clone()
    }

    fn direct_plan_cache_key_for(&self, env: &ChildEnv) -> Option<String> {
        if !self.project_dir.is_absolute()
            || !self.project_dir_is_canonical
            || scan_cache::caches_disabled(env)
        {
            return None;
        }
        let scanned = direct_env::scan_env_for_direct_probe(env).ok()?;
        let user_go_env = if scanned.goenv_off {
            None
        } else {
            Some(user_go_env_path(env)?)
        };
        Some(scan_cache::direct_plan_cache_key(
            &self.project_dir,
            &self.go,
            &scanned,
            user_go_env.as_deref(),
        ))
    }

    fn try_load_direct_plan_cached(
        &self,
        env: &ChildEnv,
    ) -> Option<scan_cache::ValidatedDirectPlan> {
        let key = self.direct_plan_cache_key_for(env)?;
        {
            let guard = self
                .direct_plan_mem
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some((cached_key, cached)) = guard.as_ref()
                && cached_key == &key
            {
                return cached.clone();
            }
        }
        let _flight = self
            .direct_plan_cache_flight
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        {
            let guard = self
                .direct_plan_mem
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some((cached_key, cached)) = guard.as_ref()
                && cached_key == &key
            {
                return cached.clone();
            }
        }
        let validated = scan_cache::read_direct_plan_cache(
            env,
            &self.project_dir,
            &self.raw_project_dir,
            &key,
            || self.cache_dirs_for(env, scan_cache::GO_DIRECT_PLAN_CACHE_BUCKET, true),
        )
        .and_then(|entry| {
            scan_cache::validate_direct_plan_entry(&self.project_dir, &self.go, entry)
        });
        if let Some(ref v) = validated {
            let _ = self.ancestor_go_work.set(false);
            if v.externals.is_some() || v.scan.is_some() {
                let _ = self.vendor_present.set(false);
            }
            {
                let mut g = self
                    .goroot_env_sha256
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                *g = Some((
                    v.env_section.goroot.clone(),
                    v.env_section.goroot_go_env_sha256.clone(),
                ));
            }
            let _ = self.probe.set(Ok(v.env_section.to_go_env()));
        }
        let mut guard = self
            .direct_plan_mem
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *guard = Some((key, validated.clone()));
        validated
    }

    /// Check whether `dir` (or its symlink-resolved deepest existing parent)
    /// lies inside `project_dir`, `raw_project_dir`, or `repo_root`, querying
    /// `.git` only from the longest common ancestor of `project_dir` and `dir`
    /// upward instead of walking all ancestors of `project_dir`.
    fn is_cache_dir_inside_clone(&self, dir: &Utf8Path) -> bool {
        if dir.starts_with(&self.project_dir) || dir.starts_with(&self.raw_project_dir) {
            return true;
        }
        let resolved = resolve_for_containment(dir);
        if let Some(ref r) = resolved
            && (r.starts_with(&self.project_dir) || r.starts_with(&self.raw_project_dir))
        {
            return true;
        }
        if let Some(root) = self.repo_root.get() {
            return dir.starts_with(root)
                || resolved.as_deref().is_some_and(|r| r.starts_with(root));
        }
        let mut needs_exact_root = false;
        let resolved_diff = resolved.as_deref().filter(|&r| r != dir);
        let mut last_lca: Option<Utf8PathBuf> = None;
        for candidate in std::iter::once(dir).chain(resolved_diff) {
            if let Some(lca) = common_ancestor_utf8(&self.project_dir, candidate) {
                if last_lca.as_deref() == Some(lca.as_path()) {
                    continue;
                }
                if find_git_root_fast(&lca).is_some() {
                    needs_exact_root = true;
                    break;
                }
                last_lca = Some(lca);
            }
        }
        if !needs_exact_root {
            return false;
        }
        let root = self.repo_root();
        dir.starts_with(root) || resolved.as_deref().is_some_and(|r| r.starts_with(root))
    }

    fn resolve_direct_plan_write_dirs(&self, env: &ChildEnv) -> Vec<Utf8PathBuf> {
        if let Some(d) = scan_cache::fast_xdg_cache_dir(
            env,
            scan_cache::GO_DIRECT_PLAN_CACHE_BUCKET,
            &self.project_dir,
            &self.raw_project_dir,
        ) {
            {
                let g = self
                    .direct_plan_write_dirs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some((cached_d, dirs)) = g.as_ref()
                    && cached_d == &d
                {
                    return dirs.clone();
                }
            }
            let dirs = if !self.is_cache_dir_inside_clone(&d) {
                vec![d.clone()]
            } else {
                self.cache_dirs_for(env, scan_cache::GO_DIRECT_PLAN_CACHE_BUCKET, true)
            };
            let mut g = self
                .direct_plan_write_dirs
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *g = Some((d, dirs.clone()));
            return dirs;
        }
        self.cache_dirs_for(env, scan_cache::GO_DIRECT_PLAN_CACHE_BUCKET, true)
    }

    fn flush_deferred_direct_plan(&self, env: &ChildEnv) {
        let Some(key) = self.direct_plan_cache_key_for(env) else {
            return;
        };
        let _flight = self
            .direct_plan_cache_flight
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if self.list_in_flight.load(Ordering::Acquire) > 0 {
            return;
        }
        let plan = {
            let guard = self
                .direct_plan_mem
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            match guard.as_ref() {
                Some((cached_key, Some(plan))) if cached_key == &key => plan.clone(),
                _ => return,
            }
        };
        let merged_has_ext = plan.externals.is_some();
        let merged_has_scan = plan.scan.is_some();
        let already_persisted = {
            let p = self
                .direct_plan_persisted
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            matches!(
                p.as_ref(),
                Some((pk, p_ext, p_scan))
                    if pk == &key
                        && (*p_ext || !merged_has_ext)
                        && (*p_scan || !merged_has_scan)
            )
        };
        if already_persisted {
            return;
        }
        let entry = scan_cache::GoDirectPlanCacheEntry {
            schema: 1,
            project_dir: self.project_dir.as_str().to_owned(),
            env_section: plan.env_section,
            externals_section: plan.externals,
            scan_section: plan.scan,
        };
        let dirs = self.resolve_direct_plan_write_dirs(env);
        scan_cache::write_direct_plan_cache(&dirs, &key, &entry);
        let mut p = self
            .direct_plan_persisted
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *p = Some((key, merged_has_ext, merged_has_scan));
    }

    fn persist_direct_plan(
        &self,
        env: &ChildEnv,
        env_section: scan_cache::DirectEnvSection,
        externals_section: Option<scan_cache::DirectExternalsSection>,
        scan_section: Option<scan_cache::GoPkgScanSection>,
        test_dirs_abs: Option<Vec<Utf8PathBuf>>,
    ) {
        let Some(key) = self.direct_plan_cache_key_for(env) else {
            return;
        };
        let Some(now) = scan_cache::now_unix_timespec() else {
            return;
        };
        if !scan_cache::env_section_is_cacheable(&env_section, now) {
            return;
        }
        let externals_section =
            externals_section.filter(|ext| scan_cache::externals_section_is_cacheable(ext, now));
        let (scan_section, test_dirs_abs) = match scan_section {
            Some(sc) if scan_cache::scan_section_is_cacheable(&sc, now) => {
                (Some(sc), test_dirs_abs)
            }
            _ => (None, None),
        };
        let _flight = self
            .direct_plan_cache_flight
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let has_new_ext = externals_section.is_some();
        let has_new_scan = scan_section.is_some();
        let (merged_ext, merged_scan, merged_dirs) = {
            let guard = self
                .direct_plan_mem
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some((cached_key, Some(prev))) = guard.as_ref()
                && cached_key == &key
            {
                let ext = externals_section.or_else(|| prev.externals.clone());
                let (sc, dirs) = match (scan_section, test_dirs_abs) {
                    (Some(s), d) => (Some(s), d),
                    (None, _) => (prev.scan.clone(), prev.test_dirs_abs.clone()),
                };
                (ext, sc, dirs)
            } else {
                (externals_section, scan_section, test_dirs_abs)
            }
        };
        let merged_has_ext = merged_ext.is_some();
        let merged_has_scan = merged_scan.is_some();
        // While `list_test_files` is in flight on another thread, defer partial
        // (`scan_section == None`) disk writes into `direct_plan_mem` so the
        // complete `(env + externals + scan)` entry is written atomically once
        // instead of 3×. `DirectPlanCoalesceGuard::drop` flushes any deferred
        // write if `list_test_files` exits without persisting.
        let defer_partial_write =
            !merged_has_scan && self.list_in_flight.load(Ordering::Acquire) > 0;
        let already_persisted = {
            let p = self
                .direct_plan_persisted
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            matches!(
                p.as_ref(),
                Some((pk, p_ext, p_scan))
                    if pk == &key
                        && (!has_new_ext || *p_ext)
                        && (!has_new_scan || *p_scan)
                        && (*p_ext || !merged_has_ext)
                        && (*p_scan || !merged_has_scan)
            )
        };
        if !already_persisted && !defer_partial_write {
            let entry = scan_cache::GoDirectPlanCacheEntry {
                schema: 1,
                project_dir: self.project_dir.as_str().to_owned(),
                env_section: env_section.clone(),
                externals_section: merged_ext.clone(),
                scan_section: merged_scan.clone(),
            };
            let dirs = self.resolve_direct_plan_write_dirs(env);
            scan_cache::write_direct_plan_cache(&dirs, &key, &entry);
            let mut p = self
                .direct_plan_persisted
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *p = Some((key.clone(), merged_has_ext, merged_has_scan));
        }
        let mut guard = self
            .direct_plan_mem
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *guard = Some((
            key,
            Some(scan_cache::ValidatedDirectPlan {
                env_section,
                externals: merged_ext,
                scan: merged_scan,
                test_dirs_abs: merged_dirs,
            }),
        ));
    }

    fn fast_list_env_ok_cached(&self, env: &ChildEnv) -> Result<(), &'static str> {
        if !self.project_dir.is_absolute() || !self.project_dir_is_canonical {
            return Err("non-canonical project_dir");
        }
        if let Some(gf) = env_var_ref(env, "GOFLAGS")
            && !gf.to_string_lossy().trim().is_empty()
        {
            return Err("non-empty GOFLAGS");
        }
        if let Some(ge) = env_var_ref(env, "GOEXPERIMENT")
            && !ge.to_string_lossy().trim().is_empty()
        {
            return Err("non-empty GOEXPERIMENT");
        }
        let gowork_off = match env_var_ref(env, "GOWORK") {
            None => false,
            Some(v) => {
                let s = v.to_string_lossy();
                if s.is_empty() {
                    false
                } else if s == "off" {
                    true
                } else {
                    return Err("non-empty GOWORK");
                }
            }
        };
        if !gowork_off && self.has_ancestor_go_work_for_env(env) {
            return Err("ancestor go.work present");
        }
        if self.has_vendor_dir() {
            return Err("vendor dir present");
        }
        Ok(())
    }

    fn try_direct_installed_externals_with_stamps(
        &self,
        go_mod_bytes: &[u8],
        parsed: &golist::DirectGoMod,
        go: &GoEnv,
    ) -> Option<scan_cache::DirectExternalsSection> {
        if parsed.requires.len() > DIRECT_GOMOD_NO_CACHE_MAX_REQUIRES {
            return None;
        }
        let _flight = self
            .direct_modules_flight
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let stat_elided = dirfd_scope::stat_elided();
        let go_mod_sha256: [u8; 32] = Sha256::digest(go_mod_bytes).into();
        let gomodcache = go.vars.get("GOMODCACHE").map(String::as_str).unwrap_or("");
        {
            let guard = self
                .direct_modules_mem
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(cached) = guard.as_ref()
                && (stat_elided || cached.stat_valid)
                && cached.go_mod_sha256 == go_mod_sha256
                && cached.gomodcache == gomodcache
            {
                let sum_matches = if parsed.requires.is_empty() {
                    cached.go_sum_stat.is_none()
                } else if stat_elided && !cached.stat_valid {
                    // Within a single stat-elided `GoAdapter` run (`VCI_PLAN_RECHECK=1`),
                    // deduplicate concurrent `list_test_files` + `installed_externals`
                    // without issuing a second `go.sum` + `.mod` read.
                    true
                } else {
                    let sum_path = self.project_dir.join("go.sum");
                    stat_fingerprint_no_follow(sum_path.as_std_path())
                        .is_some_and(|st| cached.go_sum_stat.as_ref() == Some(&st))
                };
                if sum_matches {
                    return Some(scan_cache::DirectExternalsSection {
                        modules: cached.modules.clone(),
                        go_sum_stat: if stat_elided {
                            (!parsed.requires.is_empty()).then_some(ELIDED_STAT_FINGERPRINT)
                        } else {
                            cached.go_sum_stat.clone()
                        },
                        dep_stamps: cached.dep_stamps.clone(),
                    });
                }
            }
        }
        let (go_sum_stat, sum_bytes) = if parsed.requires.is_empty() {
            (None, None)
        } else {
            let sum_path = self.project_dir.join("go.sum");
            let (st, bytes) = read_regular_non_symlink_with_stat(sum_path.as_std_path()).ok()?;
            (Some(st), Some(bytes))
        };
        let (mods, dep_stamps) = self
            .resolve_direct_gomod_with_stamps(parsed, go, sum_bytes.as_deref())
            .ok()?;
        let mut guard = self
            .direct_modules_mem
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if !stat_elided || guard.as_ref().is_none_or(|c| !c.stat_valid) {
            *guard = Some(DirectModulesCache {
                go_mod_sha256,
                go_sum_stat: go_sum_stat.clone(),
                stat_valid: !stat_elided,
                gomodcache: gomodcache.to_owned(),
                modules: mods.clone(),
                dep_stamps: dep_stamps.clone(),
            });
        }
        Some(scan_cache::DirectExternalsSection {
            modules: mods,
            go_sum_stat,
            dep_stamps,
        })
    }

    fn cached_env_section_in_mem(&self, env: &ChildEnv) -> Option<scan_cache::DirectEnvSection> {
        let key = self.direct_plan_cache_key_for(env)?;
        let guard = self
            .direct_plan_mem
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        guard
            .as_ref()
            .filter(|(k, _)| k == &key)
            .and_then(|(_, opt)| opt.as_ref().map(|v| v.env_section.clone()))
    }

    fn cached_externals_section_in_mem(
        &self,
        env: &ChildEnv,
    ) -> Option<scan_cache::DirectExternalsSection> {
        let key = self.direct_plan_cache_key_for(env)?;
        let guard = self
            .direct_plan_mem
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        guard
            .as_ref()
            .filter(|(k, _)| k == &key)
            .and_then(|(_, opt)| opt.as_ref().and_then(|v| v.externals.clone()))
    }

    fn try_direct_probe_no_spawn_with_section(
        &self,
        env: &ChildEnv,
        preloaded_go_mod: Option<(StatFingerprint, &[u8])>,
        prechecked_ancestor_go_work: Option<bool>,
        persist_now: bool,
    ) -> Option<(GoEnv, Option<scan_cache::DirectEnvSection>)> {
        if let Some(res) = self.probe.get() {
            return res
                .as_ref()
                .ok()
                .cloned()
                .map(|g| (g, self.cached_env_section_in_mem(env)));
        }
        if let Some(cached) = self.try_load_direct_plan_cached(env) {
            let go_env = cached.env_section.to_go_env();
            return Some((go_env, Some(cached.env_section)));
        }
        let _flight = self
            .direct_probe_flight
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(res) = self.probe.get() {
            return res
                .as_ref()
                .ok()
                .cloned()
                .map(|g| (g, self.cached_env_section_in_mem(env)));
        }
        let elide_stats = scan_cache::caches_disabled(env)
            || !self.project_dir.is_absolute()
            || !self.project_dir_is_canonical;
        let _stat_scope = dirfd_scope::GoDirFdScope::enter_with_stat_elision(elide_stats);
        let cached_go_mod = if preloaded_go_mod.is_none() {
            self.direct_go_mod_with_stat()
        } else {
            None
        };
        let go_mod_hint = preloaded_go_mod.or_else(|| {
            cached_go_mod
                .as_ref()
                .map(|(st, bytes)| (st.clone(), bytes.as_slice()))
        });
        let gowork_hint = prechecked_ancestor_go_work.or_else(|| {
            let needs_walk = match env_var_ref(env, "GOWORK") {
                None => true,
                Some(v) => {
                    let s = v.to_string_lossy();
                    s.is_empty() || s == "auto"
                }
            };
            needs_walk.then(|| self.has_ancestor_go_work_for_env(env))
        });
        let (direct, section) =
            self.try_direct_go_env_probe_with_stamps(env, go_mod_hint, gowork_hint)?;
        if persist_now {
            self.persist_direct_plan(env, section.clone(), None, None, None);
        } else if let Some(key) = self.direct_plan_cache_key_for(env) {
            let mut guard = self
                .direct_plan_mem
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if guard
                .as_ref()
                .is_none_or(|(k, opt)| k != &key || opt.is_none())
            {
                *guard = Some((
                    key,
                    Some(scan_cache::ValidatedDirectPlan {
                        env_section: section.clone(),
                        externals: None,
                        scan: None,
                        test_dirs_abs: None,
                    }),
                ));
            }
        }
        let _ = self.probe.set(Ok(direct.clone()));
        Some((direct, Some(section)))
    }

    fn try_direct_probe_no_spawn(
        &self,
        env: &ChildEnv,
        preloaded_go_mod: Option<&[u8]>,
        prechecked_ancestor_go_work: Option<bool>,
    ) -> Option<GoEnv> {
        let preloaded = match preloaded_go_mod {
            Some(bytes) => {
                let st = if scan_cache::caches_disabled(env) {
                    ELIDED_STAT_FINGERPRINT
                } else {
                    self.direct_go_mod_with_stat().map(|(s, _)| s).or_else(|| {
                        stat_fingerprint_no_follow(self.project_dir.join("go.mod").as_std_path())
                    })?
                };
                Some((st, bytes))
            }
            None => None,
        };
        self.try_direct_probe_no_spawn_with_section(
            env,
            preloaded,
            prechecked_ancestor_go_work,
            true,
        )
        .map(|(go, _)| go)
    }

    fn try_direct_externals_no_spawn(&self, env: &ChildEnv) -> Option<InstalledExternals> {
        if let Some(cached) = self.try_load_direct_plan_cached(env)
            && let Some(ext) = cached.externals
        {
            return Some(ext.modules);
        }
        let elide_stats = scan_cache::caches_disabled(env)
            || !self.project_dir.is_absolute()
            || !self.project_dir_is_canonical;
        let _stat_scope = dirfd_scope::GoDirFdScope::enter_with_stat_elision(elide_stats);
        self.fast_list_env_ok_cached(env).ok()?;
        let (go_mod_stat, go_mod_bytes) = self.direct_go_mod_with_stat()?;
        let go_mod_text = std::str::from_utf8(&go_mod_bytes).ok()?;
        let parsed = golist::parse_direct_gomod(go_mod_text, false).ok()?;
        if parsed.requires.len() > DIRECT_GOMOD_NO_CACHE_MAX_REQUIRES {
            return None;
        }
        if !parsed.requires.is_empty() {
            let root_ver = parsed.go_version?;
            if root_ver < (1, 17, None) {
                return None;
            }
        }
        let (go, env_section) = self.try_direct_probe_no_spawn_with_section(
            env,
            Some((go_mod_stat, go_mod_bytes.as_slice())),
            Some(false),
            false,
        )?;
        let ext_section =
            self.try_direct_installed_externals_with_stamps(&go_mod_bytes, &parsed, &go)?;
        let mods = ext_section.modules.clone();
        if let Some(env_sec) = env_section {
            let (existing_scan, existing_dirs) = self
                .try_load_direct_plan_cached(env)
                .map(|c| (c.scan, c.test_dirs_abs))
                .unwrap_or((None, None));
            self.persist_direct_plan(
                env,
                env_sec,
                Some(ext_section),
                existing_scan,
                existing_dirs,
            );
        }
        Some(mods)
    }
}

impl Adapter for GoAdapter {
    fn name(&self) -> &'static str {
        "go"
    }

    fn project_dir(&self) -> &Utf8Path {
        &self.project_dir
    }

    /// Packages under the project dir with test files. Uses a strictly
    /// fail-closed pure-Rust scanner on clean modules (validated against live
    /// `go env` and `go list -m`) and falls back immediately to
    /// `go list -json=... ./...` ([`LIST_FIELDS`]) on any non-trivial
    /// condition. Any error (a broken package, no module) is an error, so
    /// `vci plan` runs everything.
    fn list_test_files(&self, env: &ChildEnv) -> Result<Vec<ListedFile>, AdapterError> {
        let _wave = wave::GoWaveGuard::enter(&self.project_dir, &self.go, env);
        // Hoist a thread-local `GoDirFdScope` across warm cache validation and
        // any partial-hit fallback so already-verified `root_fd` and stable
        // `pre_stat` fingerprints (`go.mod`, `go.sum`, unchanged subdirs/files)
        // hand off directly to `read_regular_non_symlink_at_fd_linux` and
        // `open_dir_entries_fast_linux` with zero extra `fstat` syscalls.
        let _warm_dirfd_scope = dirfd_scope::GoDirFdScope::enter();
        // Fast warm path: stat-validated `go-direct-plan-v1` XDG cache hit
        // eliminates all `.go`/`go.mod`/`go.sum`/`.mod`/`GOROOT` reads,
        // `getdents64` directory scans, ancestor `go.work` ENOENT probes, and
        // Go toolchain ELF reads (`mincore == 0`).
        if let Some(cached) = self.try_load_direct_plan_cached(env) {
            let cached_go_env = cached.env_section.to_go_env();
            if fast_list_probed_ok(&cached_go_env).is_ok() {
                if let (Some(dirs), Some(_ext)) = (&cached.test_dirs_abs, &cached.externals) {
                    return Ok(dirs
                        .iter()
                        .cloned()
                        .map(|abs| ListedFile {
                            abs,
                            project: String::new(),
                        })
                        .collect());
                }
                // Partial hit: `env_section` validated (0 ELF/GOROOT reads), only
                // recompute whichever of `scan_section` or `externals_section`
                // invalidated, then atomically refresh the XDG entry.
                let _coalesce = DirectPlanCoalesceGuard::enter(self, env);
                if self.fast_list_env_ok_cached(env).is_ok()
                    && let Some((_, go_mod_bytes)) = self.direct_go_mod_with_stat()
                {
                    let scan_res = if let (Some(dirs), Some(sec)) =
                        (cached.test_dirs_abs.clone(), cached.scan.clone())
                    {
                        Some((dirs, sec))
                    } else {
                        let _s = vci_core::span!(info, "vci.adapter.go_fast_list");
                        golist::scan_module_test_dirs_with_stamps(
                            &self.project_dir,
                            Some(&go_mod_bytes),
                            Some(false),
                            self.root_entries_with_stat(),
                            GO_LIST_MAX_DIRS,
                            GO_LIST_MAX_GO_FILES,
                            GO_LIST_MAX_GO_BYTES,
                        )
                        .ok()
                    };
                    if let Some((dirs, scan_sec)) = scan_res {
                        let ext_sec = if let Some(ext) = cached
                            .externals
                            .clone()
                            .or_else(|| self.cached_externals_section_in_mem(env))
                        {
                            Some(ext)
                        } else {
                            std::str::from_utf8(&go_mod_bytes)
                                .ok()
                                .and_then(|s| golist::parse_direct_gomod(s, false).ok())
                                .filter(|p| {
                                    p.requires.is_empty()
                                        || p.go_version.is_some_and(|v| v >= (1, 17, None))
                                })
                                .and_then(|p| {
                                    self.try_direct_installed_externals_with_stamps(
                                        &go_mod_bytes,
                                        &p,
                                        &cached_go_env,
                                    )
                                })
                        };
                        if let Some(ext_sec) = ext_sec {
                            self.persist_direct_plan(
                                env,
                                cached.env_section,
                                Some(ext_sec),
                                Some(scan_sec),
                                Some(dirs.clone()),
                            );
                            return Ok(dirs
                                .into_iter()
                                .map(|abs| ListedFile {
                                    abs,
                                    project: String::new(),
                                })
                                .collect());
                        }
                    }
                }
            }
        }

        let _coalesce = DirectPlanCoalesceGuard::enter(self, env);
        let elide_stats = scan_cache::caches_disabled(env)
            || !self.project_dir.is_absolute()
            || !self.project_dir_is_canonical;
        let _dirfd_scope = dirfd_scope::GoDirFdScope::enter_with_stat_elision(elide_stats);
        let mut pre_fast_dirs: Option<Vec<Utf8PathBuf>> = None;
        let fast_env_ok_direct = self.fast_list_env_ok_cached(env).is_ok();
        // Preload `project_dir` entries + open `root_fd` before reading
        // `go.mod` / probing ancestors so `go.mod` & `go.sum` open via
        // `root_fd`, `capture_ancestor_dir_stamps_without_go_work` reuses the
        // root dir snapshot (0 extra `newfstatat` on `project_dir` or
        // `project_dir/go.work`), and `scan_module_test_dirs_with_stamps`
        // reuses the same listing.
        let preloaded_root = fast_env_ok_direct
            .then(|| self.root_entries_with_stat())
            .flatten();
        let root_ok_for_direct = match preloaded_root {
            Some((_, entries)) => {
                let mut has_go_mod = false;
                let mut has_go_work = false;
                let mut has_vendor = false;
                for (name, kind) in entries {
                    match name.as_str() {
                        "go.mod" if *kind == DirEntryKind::File => has_go_mod = true,
                        "go.work" => has_go_work = true,
                        "vendor" => has_vendor = true,
                        _ => {}
                    }
                }
                if !has_vendor {
                    let _ = self.vendor_present.set(false);
                }
                has_go_mod && !has_go_work && !has_vendor
            }
            None => true,
        };
        if fast_env_ok_direct
            && root_ok_for_direct
            && let Some((go_mod_stat, go_mod_bytes)) = self.direct_go_mod_with_stat()
            && let Some((direct_go, env_section)) = self.try_direct_probe_no_spawn_with_section(
                env,
                Some((go_mod_stat, go_mod_bytes.as_slice())),
                Some(false),
                false,
            )
            && fast_list_probed_ok(&direct_go).is_ok()
        {
            let fast_scan = {
                let _s = vci_core::span!(info, "vci.adapter.go_fast_list");
                golist::scan_module_test_dirs_with_stamps(
                    &self.project_dir,
                    Some(&go_mod_bytes),
                    Some(false),
                    preloaded_root.or_else(|| self.root_entries_with_stat()),
                    GO_LIST_MAX_DIRS,
                    GO_LIST_MAX_GO_FILES,
                    GO_LIST_MAX_GO_BYTES,
                )
                .ok()
            };
            if let Some((dirs, scan_sec)) = fast_scan {
                let ext_sec = self.cached_externals_section_in_mem(env).or_else(|| {
                    std::str::from_utf8(&go_mod_bytes)
                        .ok()
                        .and_then(|s| golist::parse_direct_gomod(s, false).ok())
                        .filter(|p| {
                            p.requires.is_empty()
                                || p.go_version.is_some_and(|v| v >= (1, 17, None))
                        })
                        .and_then(|p| {
                            self.try_direct_installed_externals_with_stamps(
                                &go_mod_bytes,
                                &p,
                                &direct_go,
                            )
                        })
                });
                if let Some(ext_sec) = ext_sec {
                    if let Some(env_sec) = env_section {
                        self.persist_direct_plan(
                            env,
                            env_sec,
                            Some(ext_sec),
                            Some(scan_sec),
                            Some(dirs.clone()),
                        );
                    }
                    return Ok(dirs
                        .into_iter()
                        .map(|abs| ListedFile {
                            abs,
                            project: String::new(),
                        })
                        .collect());
                }
                if let Some(env_sec) = env_section {
                    self.persist_direct_plan(
                        env,
                        env_sec,
                        None,
                        Some(scan_sec),
                        Some(dirs.clone()),
                    );
                }
                pre_fast_dirs = Some(dirs);
            } else if let Some(env_sec) = env_section {
                self.persist_direct_plan(env, env_sec, None, None, None);
            }
        }

        let known_no_go_work = self.ancestor_go_work.get() == Some(&false);
        let known_no_vendor = self.vendor_present.get() == Some(&false);
        let cache_parts =
            self.go_cache_key_parts_with_hints(env, known_no_go_work, known_no_vendor);
        let list_key = cache_parts
            .as_ref()
            .map(|p| p.finish_tagged(self, GO_LIST_CACHE_TAG));
        if let Some(key) = &list_key
            && let Some(cached) = self.read_list_cache(key, env)
        {
            return Ok(cached);
        }

        let probe_key = cache_parts
            .as_ref()
            .map(|p| p.finish_tagged(self, GO_PROBE_CACHE_TAG));
        let mod_key = cache_parts
            .as_ref()
            .map(|p| p.finish_tagged(self, GO_MODULES_CACHE_TAG));
        let need_mod_prefetch = mod_key.as_ref().is_some_and(|mk| {
            let mem_hit = {
                let guard = self.modules_mem.lock().unwrap_or_else(|p| p.into_inner());
                guard
                    .as_ref()
                    .is_some_and(|(cached_key, _)| cached_key == &mk.key)
            };
            if mem_hit {
                return false;
            }
            if let Some(cached) = self.read_modules_cache(mk, env) {
                let mut guard = self.modules_mem.lock().unwrap_or_else(|p| p.into_inner());
                *guard = Some((mk.key.clone(), cached));
                false
            } else {
                true
            }
        });
        let env_fast_ok = pre_fast_dirs.is_some()
            || fast_list_env_ok_with_parts(
                &self.go,
                &self.project_dir,
                self.project_dir_is_canonical,
                env,
                cache_parts.as_ref(),
                || self.has_ancestor_go_work_for_env(env),
            )
            .is_ok();

        let tctx = vci_core::trace::capture();
        let (files_res, probed) = std::thread::scope(|sc| {
            let probe_handle = (env_fast_ok || probe_key.is_some()).then(|| {
                let pk = probe_key.clone();
                let tctx = &tctx;
                sc.spawn(move || {
                    let _e = tctx.enter();
                    self.probe_with_key(env, pk).ok()
                })
            });
            let mod_handle = need_mod_prefetch.then(|| {
                let mk = mod_key.clone();
                let pk = probe_key.clone();
                let parts_ref = cache_parts.as_ref();
                let tctx = &tctx;
                sc.spawn(move || {
                    let _e = tctx.enter();
                    self.installed_externals_with_key(mk, env, pk, true, parts_ref)
                        .is_ok()
                })
            });

            let fast_dirs = if let Some(dirs) = pre_fast_dirs {
                Some(dirs)
            } else if env_fast_ok {
                let _s = vci_core::span!(info, "vci.adapter.go_fast_list");
                let _elide = dirfd_scope::GoDirFdScope::enter_stat_elided();
                golist::scan_module_test_dirs_with_gomod(
                    &self.project_dir,
                    cache_parts.as_ref().map(|p| p.go_mod_bytes.as_slice()),
                    Some(
                        cache_parts
                            .as_ref()
                            .map_or_else(|| self.has_vendor_dir(), |p| p.vendor_present),
                    ),
                    self.root_entries(),
                    GO_LIST_MAX_DIRS,
                    GO_LIST_MAX_GO_FILES,
                    GO_LIST_MAX_GO_BYTES,
                )
                .ok()
            } else {
                None
            };

            if let Some(dirs) = fast_dirs {
                let probed = probe_handle
                    .and_then(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
                let mod_ok = mod_handle
                    .map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                    .unwrap_or(true);
                if mod_ok
                    && probed
                        .as_ref()
                        .is_some_and(|go| fast_list_probed_ok(go).is_ok())
                {
                    let files = dirs
                        .into_iter()
                        .map(|abs| ListedFile {
                            abs,
                            project: String::new(),
                        })
                        .collect();
                    (Ok(files), probed)
                } else {
                    let buildvcs_false = probed
                        .as_ref()
                        .is_none_or(|go| go_supports_buildvcs(&go.versions.runner));
                    (
                        self.run_live_go_list_with_buildvcs(env, buildvcs_false),
                        probed,
                    )
                }
            } else {
                // `go list -json=<LIST_FIELDS>` itself requires Go 1.22+, which
                // always supports `-buildvcs=false`.
                let res = self.run_live_go_list_with_buildvcs(env, true);
                let probed = probe_handle
                    .and_then(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
                if let Some(h) = mod_handle {
                    let _ = h.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
                }
                (res, probed)
            }
        });
        let files = files_res?;
        if let Some(key) = &list_key
            && let Some(go) = probed
            && let Some(goroot) = go.vars.get("GOROOT")
        {
            self.write_list_cache(key, env, &files, goroot, &go.versions.go_work);
        }
        Ok(files)
    }

    fn tool_versions(&self) -> Result<ToolVersions, AdapterError> {
        self.tool_versions_with_env(&None)
    }

    fn tool_versions_with_env(&self, env: &ChildEnv) -> Result<ToolVersions, AdapterError> {
        let _wave = wave::GoWaveGuard::enter(&self.project_dir, &self.go, env);
        Ok(self.probe(env)?.versions)
    }

    fn builtin_ignore(&self) -> &'static [&'static str] {
        GO_IGNORE
    }

    fn builtin_hash(&self) -> &'static [&'static str] {
        GO_HASH
    }

    fn loose_hash(&self) -> &'static [&'static str] {
        GO_LOOSE_HASH
    }

    /// Modules of the build list (`go list -m -json all`), as the module
    /// path and the version (or replacement) the build uses.
    fn installed_externals(
        &self,
        env: &ChildEnv,
    ) -> Result<Option<InstalledExternals>, AdapterError> {
        let _wave = wave::GoWaveGuard::enter(&self.project_dir, &self.go, env);
        if let Some(direct) = self.try_direct_externals_no_spawn(env) {
            return Ok(Some(direct));
        }
        let known_no_go_work = self.ancestor_go_work.get() == Some(&false);
        let known_no_vendor = self.vendor_present.get() == Some(&false);
        let cache_parts =
            self.go_cache_key_parts_with_hints(env, known_no_go_work, known_no_vendor);
        let mod_key = cache_parts
            .as_ref()
            .map(|p| p.finish_tagged(self, GO_MODULES_CACHE_TAG));
        let probe_key = cache_parts
            .as_ref()
            .map(|p| p.finish_tagged(self, GO_PROBE_CACHE_TAG));
        self.installed_externals_with_key(mod_key, env, probe_key, false, cache_parts.as_ref())
            .map(Some)
    }

    fn canonical_argv(&self, project_dir_rel_to_repo: &str, project_rel: &str) -> Vec<String> {
        vec![
            "go".into(),
            "test".into(),
            "-C".into(),
            project_dir_rel_to_repo.into(),
            "-count=1".into(),
            "-json".into(),
            pkg_arg(project_rel),
        ]
    }

    fn config_candidates(&self) -> Vec<Utf8PathBuf> {
        ["go.mod", "go.sum", "go.work", "go.work.sum"]
            .iter()
            .map(|n| self.project_dir.join(n))
            .collect()
    }

    fn snapshot_candidates(&self, _test_abs: &Utf8Path) -> Vec<Utf8PathBuf> {
        vec![]
    }

    /// One `go test -count=1 -json -overlay=... <pkgs...>` process covering
    /// all requested packages, with per-package log files under one temp dir
    /// (`VCI_GO_TESTLOG=<dir>/`) and per-package private `TMPDIR` subdirs.
    fn run_collect(&self, files: &[String], env: &ChildEnv) -> Result<RunOutput, AdapterError> {
        let go = self.probe(env)?;
        let goflags = go.vars.get("GOFLAGS").cloned().unwrap_or_default();
        if let Some(why) = unsupported_goflag(&goflags) {
            return Err(AdapterError::NotFound(format!(
                "GOFLAGS ({goflags}): {why}; remove it to attest Go tests"
            )));
        }
        let goroot = go.vars.get("GOROOT").cloned().unwrap_or_default();
        if goroot.is_empty() {
            return Err(AdapterError::NotFound("go env GOROOT is empty".into()));
        }
        if files.is_empty() {
            return Ok(RunOutput {
                exit_code: Some(0),
                files: Vec::new(),
            });
        }
        let gomodcache = go.vars.get("GOMODCACHE").map(String::as_str).unwrap_or("");
        let prepared_overlay = self.prepare_overlay(&goroot, gomodcache, env)?;
        let overlay = &prepared_overlay.overlay_json;
        let hooks = &prepared_overlay.hooks;

        let patterns: Vec<String> = files.iter().map(|f| pkg_arg(f)).collect();
        let mut unique_patterns: Vec<String> = Vec::with_capacity(patterns.len());
        for p in &patterns {
            if !unique_patterns.contains(p) {
                unique_patterns.push(p.clone());
            }
        }

        let _run_tmp = tempfile::Builder::new().prefix("vci-go-").tempdir()?;
        let run_tmp_p = utf8_tmp(&_run_tmp)?;
        let tmp_p = run_tmp_p.join("t");
        let logdir_p = run_tmp_p.join("l");
        std::fs::create_dir(&tmp_p)?;
        std::fs::create_dir(&logdir_p)?;
        let logdir_env = format!("{}/", logdir_p.as_str().trim_end_matches('/'));

        let supports_buildvcs = go_supports_buildvcs(&go.versions.runner);
        let mut cmd = self.go_cmd(env);
        cmd.args(["test", "-count=1", "-json"]);
        if supports_buildvcs && !goflags_sets_buildvcs(&goflags) {
            cmd.arg("-buildvcs=false");
        }
        cmd.arg(format!("-overlay={overlay}"));
        if unique_patterns.len() > 1
            && !goflags_sets_p(&goflags)
            && let Some(jobs) = explicit_vci_jobs()
        {
            cmd.arg(format!("-p={jobs}"));
        }
        cmd.args(&unique_patterns)
            .env("TMPDIR", tmp_p.as_str())
            .env(TESTLOG_ENV, &logdir_env);

        let sorted_patterns = canonical_deps_patterns(&unique_patterns);

        let tctx = vci_core::trace::capture();
        let (out, per_pkg) = std::thread::scope(|sc| {
            let goroot_ref = goroot.as_str();
            let sorted_patterns_ref = &sorted_patterns;
            let patterns_ref = &patterns;
            let go_ref = &go;
            let tctx_ref = &tctx;
            let analysis_handle = sc.spawn(move || {
                let _e = tctx_ref.enter();
                let known_no_go_work = self.ancestor_go_work.get() == Some(&false);
                let known_no_vendor = self.vendor_present.get() == Some(&false);
                let deps_key = self
                    .go_cache_key_parts_with_hints(env, known_no_go_work, known_no_vendor)
                    .map(|p| p.finish_deps(self, go_ref));
                let deps_key_ref = &deps_key;
                let pre_tree_digest = deps_key_ref
                    .as_ref()
                    .and_then(|_| self.tree_digest_cached(env, scan_cache::GoTreeDigestKind::Deps));
                let lookup = match (deps_key_ref, &pre_tree_digest) {
                    (Some(key), Some(digest)) => {
                        self.read_deps_cache_partial(key, env, go_ref, sorted_patterns_ref, digest)
                    }
                    _ => None,
                };
                let list_res = match lookup {
                    Some(hit) if hit.missing.is_empty() => Ok(hit.pkgs),
                    Some(partial) => {
                        match self.list_deps_with_buildvcs(&partial.missing, env, supports_buildvcs)
                        {
                            Ok(live_pkgs) => {
                                let merged = golist::merge_packages(partial.pkgs, live_pkgs);
                                if let (Some(key), Some(pre_digest)) =
                                    (deps_key_ref, &pre_tree_digest)
                                    && go_deps_tree_digest(&self.project_dir).as_deref()
                                        == Some(pre_digest.as_str())
                                {
                                    let mut all_pats = partial.cached_patterns;
                                    all_pats.extend(partial.missing);
                                    self.write_deps_cache(
                                        key, env, go_ref, &all_pats, &merged, pre_digest,
                                    );
                                }
                                Ok(merged)
                            }
                            Err(e) => Err(e),
                        }
                    }
                    None => {
                        let res = self.list_deps_with_buildvcs(
                            sorted_patterns_ref,
                            env,
                            supports_buildvcs,
                        );
                        if let (Ok(pkgs), Some(key), Some(pre_digest)) =
                            (&res, deps_key_ref, &pre_tree_digest)
                            && go_deps_tree_digest(&self.project_dir).as_deref()
                                == Some(pre_digest.as_str())
                        {
                            self.write_deps_cache(
                                key,
                                env,
                                go_ref,
                                sorted_patterns_ref,
                                pkgs,
                                pre_digest,
                            );
                        }
                        res
                    }
                };
                let modcheck = golist::ModuleCheck::default();
                patterns_ref
                    .iter()
                    .map(|pat| match &list_res {
                        Ok(pkgs) => {
                            let ip = pkgs
                                .iter()
                                .find(|p| p.for_test.is_empty() && p.match_.contains(pat))
                                .map(|p| p.import_path.clone())
                                .unwrap_or_default();
                            (
                                ip,
                                Ok(golist::analyse(
                                    pkgs,
                                    pat,
                                    &self.project_dir,
                                    Utf8Path::new(goroot_ref),
                                    &modcheck,
                                )),
                            )
                        }
                        Err(e) => (String::new(), Err(e.clone())),
                    })
                    .collect::<Vec<(String, Result<golist::Analysis, String>)>>()
            });
            let test_res = {
                let _s = vci_core::span!(
                    info,
                    "vci.adapter.tool",
                    tool = "go",
                    args = "test -count=1 -json"
                );
                cmd.output().map_err(|e| self.not_installed(e))
            };
            let per_pkg = analysis_handle
                .join()
                .unwrap_or_else(|e| std::panic::resume_unwind(e));
            (test_res, per_pkg)
        });
        let out = out?;

        let ip_refs: Vec<&str> = per_pkg.iter().map(|(ip, _)| ip.as_str()).collect();
        let multi = testlog::parse_test2json_multi(
            &String::from_utf8_lossy(&out.stdout),
            &ip_refs,
            out.status.code(),
        );

        let mut block = format!(
            "vci: {} (exit {})\n",
            describe(&cmd),
            out.status
                .code()
                .map_or_else(|| "signal".to_owned(), |c| c.to_string())
        )
        .into_bytes();
        block.extend_from_slice(multi.output.as_bytes());
        block.extend_from_slice(&out.stderr);
        let _ = std::io::stderr().write_all(&block);

        let pkg_dirs: Vec<Utf8PathBuf> = files.iter().map(|f| self.pkg_dir_for(f)).collect();
        let expected_dirs: BTreeSet<Utf8PathBuf> = pkg_dirs.iter().cloned().collect();
        let collected = read_testlog_dir(&logdir_p, &expected_dirs, &tmp_p)?;

        let mut observed_files = Vec::with_capacity(files.len());
        for (((rel, pkg_dir), (_, analysis)), run) in
            files.iter().zip(&pkg_dirs).zip(per_pkg).zip(multi.runs)
        {
            let ev = collected.by_dir.get(pkg_dir).cloned().unwrap_or_default();
            let pkg_tmp = ev
                .tmpdirs
                .first()
                .filter(|t| {
                    ev.tmpdirs.len() == 1
                        && t.is_absolute()
                        && normalise(t).starts_with(tmp_p.as_path())
                })
                .cloned()
                .unwrap_or_else(|| tmp_p.clone());
            let mut o = self.observed(rel, analysis, ev, run, &pkg_tmp, &go);
            o.taints.extend(collected.global_taints.iter().cloned());
            if let Err(e) = &hooks {
                o.taints.push(format!(
                    "go: vci's standard library hooks could not be installed for this Go version ({e}); symlink targets, os.Environ and the local time zone would not be observed"
                ));
            }
            observed_files.push(o);
        }

        Ok(RunOutput {
            exit_code: out.status.code(),
            files: observed_files,
        })
    }

    /// `go test -count=1 -json <packages>` (all packages: `./...`) with a
    /// fresh TMPDIR, the same flags and per-package processes the
    /// attestations were made with; the JSON is written to stderr as the text
    /// `go test -v` prints.
    fn run_plain(&self, files: &[String], env: &ChildEnv) -> Result<Option<i32>, AdapterError> {
        let tmp = tempfile::Builder::new().prefix("vci-gotmp-").tempdir()?;
        let tmp_p = utf8_tmp(&tmp)?;
        let probed_go = self.probe.get().and_then(|r| r.as_ref().ok());
        let env_sets_buildvcs = env_var_ref(env, "GOFLAGS")
            .is_some_and(|v| goflags_sets_buildvcs(&v.to_string_lossy()));
        let pass_buildvcs_false = !env_sets_buildvcs
            && probed_go.is_none_or(|go| {
                go_supports_buildvcs(&go.versions.runner)
                    && !goflags_sets_buildvcs(
                        go.vars.get("GOFLAGS").map(String::as_str).unwrap_or(""),
                    )
            });
        let mut cmd = self.go_cmd(env);
        cmd.args(["test", "-count=1", "-json"]);
        if pass_buildvcs_false {
            cmd.arg("-buildvcs=false");
        }
        if files.is_empty() {
            cmd.arg("./...");
        } else {
            cmd.args(files.iter().map(|f| pkg_arg(f)));
        }
        cmd.env("TMPDIR", tmp_p.as_str())
            .stdout(Stdio::piped())
            .stderr(std::io::stderr());
        let _ = writeln!(std::io::stderr(), "vci: {}", describe(&cmd));
        let mut child = cmd.spawn().map_err(|e| self.not_installed(e))?;
        if let Some(out) = child.stdout.take() {
            let mut err = std::io::stderr();
            for line in std::io::BufReader::new(out).lines() {
                let line = line?;
                match serde_json::from_str::<Value>(&line) {
                    Ok(v) => {
                        if let Some(s) = v.get("Output").and_then(Value::as_str) {
                            let _ = err.write_all(s.as_bytes());
                        }
                    }
                    Err(_) => {
                        let _ = writeln!(err, "{line}");
                    }
                }
            }
        }
        Ok(child.wait()?.code())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argv_env_and_paths() {
        let a = GoAdapter::new(Utf8Path::new("/nonexistent/proj"));
        assert_eq!(
            a.canonical_argv("go", "b"),
            ["go", "test", "-C", "go", "-count=1", "-json", "./b"]
        );
        assert_eq!(a.canonical_argv(".", ".").last().unwrap(), ".");
        assert_eq!(pkg_arg("b/c"), "./b/c");
        assert!(a.builtin_ignore().contains(&"GOMODCACHE"));
        assert!(a.builtin_hash().contains(&"GOFLAGS"));
        assert!(a.builtin_hash().contains(&"CGO_*"));
        assert_eq!(
            relative_to(Utf8Path::new("/r/p"), Utf8Path::new("/r/p/go.work")),
            "go.work"
        );
        assert_eq!(
            relative_to(Utf8Path::new("/r/p"), Utf8Path::new("/r/go.work")),
            "../go.work"
        );
        assert_eq!(arch_level_var("amd64"), Some("GOAMD64"));
        assert_eq!(arch_level_var("arm64"), Some("GOARM64"));
        assert!(goflags_sets_p("-p=2"));
        assert!(goflags_sets_p("--p=4 -tags=foo"));
        assert!(goflags_sets_p("-tags=foo -p 2"));
        assert!(!goflags_sets_p("-tags=foo -parallel=2"));
    }

    #[test]
    fn read_testlog_dir_routes_and_fails_closed() {
        let t = tempfile::tempdir().unwrap();
        let root = utf8_tmp(&t).unwrap();
        let tmp_root = root.join("tmp");
        let pkg_a = root.join("proj/a");
        let pkg_b = root.join("proj/b");
        std::fs::create_dir_all(&tmp_root).unwrap();
        std::fs::create_dir_all(&pkg_a).unwrap();
        std::fs::create_dir_all(&pkg_b).unwrap();
        let expected: BTreeSet<Utf8PathBuf> = [pkg_a.clone(), pkg_b.clone()].into_iter().collect();

        // Clean two-package directory.
        let clean = root.join("logs-clean");
        std::fs::create_dir_all(&clean).unwrap();
        std::fs::write(
            clean.join("101.log"),
            format!(
                "pkgdir \"{pkg_a}\"\ntmpdir \"{tmp_root}/p-101\"\nstart \"go1.26.2 linux/amd64\"\n"
            ),
        )
        .unwrap();
        std::fs::write(
            clean.join("102.log"),
            format!(
                "pkgdir \"{pkg_b}\"\ntmpdir \"{tmp_root}/p-102\"\nstart \"go1.26.2 linux/amd64\"\n"
            ),
        )
        .unwrap();
        let c = read_testlog_dir(&clean, &expected, &tmp_root).unwrap();
        assert!(c.global_taints.is_empty(), "{:?}", c.global_taints);
        assert_eq!(c.by_dir.len(), 2);
        assert!(c.by_dir[&pkg_a].taints.is_empty());
        assert!(c.by_dir[&pkg_b].taints.is_empty());

        // Duplicate pkgdir -> package tainted.
        std::fs::write(
            clean.join("103.log"),
            format!("pkgdir \"{pkg_a}\"\nstart \"go1.26.2 linux/amd64\"\n"),
        )
        .unwrap();
        let dup = read_testlog_dir(&clean, &expected, &tmp_root).unwrap();
        assert!(dup.global_taints.is_empty());
        assert!(
            dup.by_dir[&pkg_a]
                .taints
                .iter()
                .any(|s| s.contains("vci:duplicate-testlog"))
        );

        // Corrupt cases: missing pkgdir, non-UTF-8, unexpected pkgdir, non-file, bogus tmpdir.
        let bad = root.join("logs-bad");
        std::fs::create_dir_all(bad.join("subdir")).unwrap();
        std::fs::write(bad.join("01-nopkg.log"), "start \"go1.26.2 linux/amd64\"\n").unwrap();
        std::fs::write(bad.join("02-bin.log"), [0xff, 0xfe, 0xfd]).unwrap();
        std::fs::write(
            bad.join("03-foreign.log"),
            "pkgdir \"/elsewhere\"\nstart \"go1.26.2 linux/amd64\"\n",
        )
        .unwrap();
        std::fs::write(
            bad.join("04-badtmp.log"),
            format!("pkgdir \"{pkg_a}\"\ntmpdir \"/etc\"\nstart \"go1.26.2 linux/amd64\"\n"),
        )
        .unwrap();
        let b = read_testlog_dir(&bad, &expected, &tmp_root).unwrap();
        let gt = b.global_taints.join("\n");
        assert!(gt.contains("missing pkgdir header"), "{gt}");
        assert!(gt.contains("cannot read 02-bin.log"), "{gt}");
        assert!(gt.contains("vci:unexpected-testlog"), "{gt}");
        assert!(gt.contains("unexpected non-file entry subdir"), "{gt}");
        assert!(
            b.by_dir[&pkg_a]
                .taints
                .iter()
                .any(|s| s.contains("outside run temp dir"))
        );
    }

    /// No built-in ignore name is also built-in hash (built-in hash would
    /// win, and the go command's locations would re-run every package).
    #[test]
    fn ignore_and_hash_lists_are_disjoint() {
        for p in GO_IGNORE {
            assert!(!GO_HASH.contains(p), "{p}");
        }
    }

    #[test]
    fn normalise_resolves_dotdot_only_through_real_directories() {
        let t = tempfile::tempdir().unwrap();
        let r = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(r.join("a/b")).unwrap();
        std::fs::create_dir_all(r.join("c/d")).unwrap();
        assert_eq!(normalise(&r.join("a/b/../x")), r.join("a/x"));
        assert_eq!(normalise(&r.join("a/./x")), r.join("a/x"));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(r.join("c/d"), r.join("a/l")).unwrap();
            // a/l/.. is c, not a: left as is (and then refused).
            assert_eq!(normalise(&r.join("a/l/../x")), r.join("a/l/../x"));
        }
    }

    #[test]
    fn goflags_that_name_unhashed_files_are_refused() {
        assert!(unsupported_goflag("").is_none());
        assert!(unsupported_goflag("-tags=integration -count=1 -pgo=auto -pgo=off").is_none());
        assert!(unsupported_goflag("-overlay=/x.json").is_some());
        assert!(unsupported_goflag("--modfile=alt.mod").is_some());
        assert!(unsupported_goflag("-pgo=prof.pgo").is_some());
        // Programs and files named by flags: only the flag text would be
        // compared, not what it names.
        for f in [
            "-toolexec=/x/wrap.sh",
            "--toolexec=wrap",
            "-exec=/x/run.sh",
            "-pkgdir=/x/pkgs",
            "-compiler=gccgo",
            "-asmflags=-I=/x/inc",
            "-asmflags=all=-Iinc",
            "-gcflags=-importcfg=cfg",
            "-gcflags=@args",
            "-ldflags=-linkmode=external",
            "-ldflags=-extld=clang",
        ] {
            assert!(unsupported_goflag(f).is_some(), "{f}");
        }
        for f in [
            "-gcflags=all=-N",
            "-gcflags=-l",
            "-ldflags=-s",
            "-compiler=gc",
        ] {
            assert!(unsupported_goflag(f).is_none(), "{f}");
        }
    }

    #[test]
    fn build_list_parses() {
        let m = parse_modules(
            r#"{"Path":"example.com/m","Main":true}
{"Path":"golang.org/x/sync","Version":"v0.20.0"}
{"Path":"example.com/lib","Version":"v1.0.0","Replace":{"Path":"../lib","Dir":"/r/lib"}}
{"Path":"example.com/f","Version":"v1.0.0","Replace":{"Path":"example.com/fork","Version":"v1.1.0"}}"#,
        )
        .unwrap();
        assert!(!m.contains_key("example.com/m"));
        assert_eq!(m["golang.org/x/sync"], ["v0.20.0"]);
        assert_eq!(m["example.com/lib"], ["local:../lib"]);
        assert_eq!(m["example.com/f"], ["v1.0.0 => example.com/fork@v1.1.0"]);
        assert!(parse_modules("{").is_err());
    }

    /// The overlaid logger is valid for the internal/testlog package it is
    /// compiled into (checked for real by the fixture tests); here: it uses
    /// the names that package defines and the env var the adapter sets.
    #[test]
    fn testlog_source_matches_the_adapter() {
        assert!(TESTLOG_SRC.contains("package testlog"));
        assert!(TESTLOG_SRC.contains(&format!("\"{TESTLOG_ENV}\"")));
        assert!(TESTLOG_SRC.contains("logger.CompareAndSwap(nil, &impl)"));
        assert!(TESTLOG_SRC.contains("\"os.StartProcess\""));
    }

    #[test]
    fn go_probe_modules_and_list_caches_hit_and_invalidate_soundly() {
        if Command::new("go").arg("version").output().is_err() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().to_owned()).unwrap();
        let mod_dir = root.join("mod");
        let cache = root.join("xdg-cache");
        std::fs::create_dir_all(mod_dir.join("a")).unwrap();
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(
            mod_dir.join("go.mod"),
            "module example.com/testmod\n\ngo 1.22\n",
        )
        .unwrap();
        std::fs::write(
            mod_dir.join("a/a_test.go"),
            "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
        )
        .unwrap();

        let mut base_vars: Vec<(OsString, OsString)> =
            vec![("XDG_CACHE_HOME".into(), cache.as_str().into())];
        for k in [
            "PATH",
            "HOME",
            "GOPATH",
            "GOMODCACHE",
            "GOCACHE",
            "GOTOOLCHAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                base_vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(base_vars.clone());

        // Clean module hits direct probe + direct go.mod + fast-path list with 0 spawns even cold.
        let a_direct = GoAdapter::new(&mod_dir);
        let tv_direct = a_direct.tool_versions_with_env(&env).unwrap();
        let ext_direct = a_direct.installed_externals(&env).unwrap();
        let list_direct = a_direct.list_test_files(&env).unwrap();
        assert_eq!(list_direct.len(), 1);
        assert_eq!(a_direct.spawns.load(Ordering::Relaxed), 0);

        // Non-direct portable env (GOFLAGS=-trimpath) exercises all 3 disk caches end-to-end.
        let mut cached_vars = base_vars.clone();
        cached_vars.push(("GOFLAGS".into(), "-trimpath".into()));
        let cached_env: ChildEnv = Some(cached_vars.clone());

        // Cold run populates all 3 Go caches.
        let a1 = GoAdapter::new(&mod_dir);
        let tv1 = a1.tool_versions_with_env(&cached_env).unwrap();
        let ext1 = a1.installed_externals(&cached_env).unwrap();
        let list1 = a1.list_test_files(&cached_env).unwrap();
        assert_eq!(list1.len(), 1);
        assert_eq!(ext1, ext_direct);
        assert_eq!(list1, list_direct);
        assert_eq!(tv1.runner, tv_direct.runner);

        // Warm checks hit all 3 caches with identical results.
        let a2 = GoAdapter::new(&mod_dir);
        let kp = a2.go_cache_key(GO_PROBE_CACHE_TAG, &cached_env).unwrap();
        let km = a2.go_cache_key(GO_MODULES_CACHE_TAG, &cached_env).unwrap();
        let kl = a2.go_cache_key(GO_LIST_CACHE_TAG, &cached_env).unwrap();
        assert!(kp.portable && km.portable && kl.portable);
        assert!(a2.read_probe_cache(&kp, &cached_env).is_some());
        assert!(a2.read_modules_cache(&km, &cached_env).is_some());
        assert!(a2.read_list_cache(&kl, &cached_env).is_some());
        assert_eq!(a2.tool_versions_with_env(&cached_env).unwrap(), tv1);
        assert_eq!(a2.installed_externals(&cached_env).unwrap(), ext1);
        assert_eq!(a2.list_test_files(&cached_env).unwrap(), list1);
        assert_eq!(a2.spawns.load(Ordering::Relaxed), 0);

        // Opt-out disables all 3 caches.
        let mut disabled_vars = cached_vars.clone();
        disabled_vars.push(("VCI_GO_PROBE_CACHE".into(), "0".into()));
        let disabled_env: ChildEnv = Some(disabled_vars);
        assert!(a2.go_cache_key(GO_PROBE_CACHE_TAG, &disabled_env).is_none());

        // Changing GOFLAGS changes the cache key.
        let mut gf_vars = base_vars.clone();
        gf_vars.push(("GOFLAGS".into(), "-tags=extra".into()));
        assert_ne!(
            kp,
            a2.go_cache_key(GO_PROBE_CACHE_TAG, &Some(gf_vars)).unwrap()
        );

        // Adding a new test package invalidates go-list-v2 via tree digest.
        std::fs::create_dir_all(mod_dir.join("b")).unwrap();
        std::fs::write(
            mod_dir.join("b/b_test.go"),
            "package b\n\nimport \"testing\"\n\nfunc TestB(t *testing.T) {}\n",
        )
        .unwrap();
        assert!(a2.read_list_cache(&kl, &cached_env).is_none());
        let list2 = a2.list_test_files(&cached_env).unwrap();
        assert_eq!(list2.len(), 2, "{list2:?}");

        // Editing go.mod invalidates the base key.
        std::fs::write(
            mod_dir.join("go.mod"),
            "module example.com/testmod\n\ngo 1.23\n",
        )
        .unwrap();
        assert_ne!(
            kp,
            a2.go_cache_key(GO_PROBE_CACHE_TAG, &cached_env).unwrap()
        );
    }

    #[test]
    fn go_xdg_cache_dirs_prefers_xdg_and_home_over_git_common_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let base = utf8_tmp(&tmp).unwrap();
        let repo = base.join("repo");
        let home = base.join("home");
        let xdg = base.join("custom-xdg");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();

        let env_home: ChildEnv = Some(vec![("HOME".into(), home.as_str().into())]);
        let dirs_home = go_xdg_cache_dirs(&repo, &repo, &env_home, GO_PROBE_CACHE_BUCKET);
        #[cfg(not(windows))]
        {
            assert_eq!(
                dirs_home.first().unwrap(),
                &home.join(".cache/vci").join(GO_PROBE_CACHE_BUCKET),
                "unset XDG_CACHE_HOME must put $HOME/.cache before .git/vci: {dirs_home:?}"
            );
            assert_eq!(
                dirs_home.get(1).unwrap(),
                &repo.join(".git/vci").join(GO_PROBE_CACHE_BUCKET)
            );
        }

        let env_xdg: ChildEnv = Some(vec![
            ("HOME".into(), home.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
        ]);
        let dirs_xdg = go_xdg_cache_dirs(&repo, &repo, &env_xdg, GO_PROBE_CACHE_BUCKET);
        assert_eq!(
            dirs_xdg.first().unwrap(),
            &xdg.join("vci").join(GO_PROBE_CACHE_BUCKET)
        );
        assert_eq!(
            dirs_xdg.get(1).unwrap(),
            &repo.join(".git/vci").join(GO_PROBE_CACHE_BUCKET)
        );
        assert!(
            !dirs_xdg.contains(&home.join(".cache/vci").join(GO_PROBE_CACHE_BUCKET)),
            "explicit XDG_CACHE_HOME must supersede $HOME/.cache: {dirs_xdg:?}"
        );

        let env_inside: ChildEnv = Some(vec![
            ("HOME".into(), home.as_str().into()),
            (
                "XDG_CACHE_HOME".into(),
                repo.join("inside-xdg").as_str().into(),
            ),
        ]);
        let dirs_inside = go_xdg_cache_dirs(&repo, &repo, &env_inside, GO_PROBE_CACHE_BUCKET);
        assert!(
            !dirs_inside
                .iter()
                .any(|d| d.starts_with(repo.join("inside-xdg"))),
            "in-tree XDG_CACHE_HOME must be rejected: {dirs_inside:?}"
        );
        #[cfg(not(windows))]
        assert_eq!(
            dirs_inside.first().unwrap(),
            &home.join(".cache/vci").join(GO_PROBE_CACHE_BUCKET)
        );
    }

    #[test]
    fn parse_gomod_local_replaces_handles_all_forms_and_fails_closed() {
        let m = r#"
module example.com/app

go 1.25.0

require (
    example.com/a v1.0.0
    example.com/replace v0.1.0 // module named replace inside require block
)

// replace example.com/commented => ../ignored
replace example.com/remote v1.0.0 => example.com/fork v1.1.0
replace example.com/local => ./local
replace (
    example.com/sub v0.1.0 => "./sub dir" // trailing comment
    example.com/ext => `../ext`
    example.com/remote2 => example.com/fork2 v2.0.0
)
replace ( example.com/inline => ./inline )
"#;
        let targets = parse_gomod_local_replaces(m).unwrap();
        assert_eq!(targets, ["./local", "./sub dir", "../ext", "./inline"]);

        // Malformed replace syntax fails closed.
        assert!(parse_gomod_local_replaces("replace example.com/a=>./b\n").is_err());
        assert!(parse_gomod_local_replaces("replace (\n example.com/a => ./b\n").is_err());
        assert!(parse_gomod_local_replaces("replace example.com/a => \"unterminated\n").is_err());
        assert!(parse_gomod_local_replaces("replace example.com/a => ./b v1.0.0\n").is_err());
    }

    #[test]
    fn go_caches_hit_across_fresh_clones_zero_spawns() {
        if Command::new("go").arg("version").output().is_err() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_tmp(&tmp).unwrap();
        let clone_a = root.join("clone-a");
        // Intentionally nested deeper to verify ancestor-depth invariance.
        let clone_b = root.join("deep/nested/clone-b");
        let xdg = root.join("xdg-cache");
        let home = root.join("home");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let make_clone = |dir: &Utf8Path| {
            std::fs::create_dir_all(dir.join(".git")).unwrap();
            std::fs::create_dir_all(dir.join("a")).unwrap();
            std::fs::create_dir_all(dir.join("b/testdata")).unwrap();
            std::fs::create_dir_all(dir.join("internal/text")).unwrap();
            std::fs::write(
                dir.join("go.mod"),
                "module example.com/crossclone\n\ngo 1.22\n",
            )
            .unwrap();
            std::fs::write(
                dir.join("internal/text/text.go"),
                "package text\n\nfunc Hello() string { return \"hi\" }\n",
            )
            .unwrap();
            std::fs::write(
                dir.join("a/a_test.go"),
                "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
            )
            .unwrap();
            std::fs::write(
                dir.join("b/b_test.go"),
                "package b\n\nimport (\n\t\"example.com/crossclone/internal/text\"\n\t\"testing\"\n)\n\nfunc TestB(t *testing.T) { _ = text.Hello() }\n",
            )
            .unwrap();
            std::fs::write(dir.join("b/testdata/x.txt"), "hello\n").unwrap();
        };
        make_clone(&clone_a);
        make_clone(&clone_b);

        let mut base_vars: Vec<(OsString, OsString)> = vec![
            ("HOME".into(), home.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
        ];
        for k in ["PATH", "GOPATH", "GOMODCACHE", "GOCACHE", "GOTOOLCHAIN"] {
            if let Some(v) = std::env::var_os(k) {
                base_vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(base_vars.clone());

        // Clean module hits direct probe + direct go.mod + fast-path list with 0 spawns even cold.
        let direct_a = GoAdapter::new(&clone_a);
        let direct_tv = direct_a.tool_versions_with_env(&env).unwrap();
        let direct_ext = direct_a.installed_externals(&env).unwrap();
        let direct_list = direct_a.list_test_files(&env).unwrap();
        assert_eq!(
            direct_a.spawns.load(Ordering::Relaxed),
            0,
            "clean module resolves env, modules, and test list directly with 0 go spawns"
        );
        assert_eq!(direct_list.len(), 2);

        // Portable non-direct env (GOFLAGS=-trimpath) exercises cross-clone XDG disk caches.
        let mut cached_vars = base_vars.clone();
        cached_vars.push(("GOFLAGS".into(), "-trimpath".into()));
        let env: ChildEnv = Some(cached_vars);

        // Cold run on clone_a populates all 3 portable XDG caches.
        let a = GoAdapter::new(&clone_a);
        let kp_a = a.go_cache_key(GO_PROBE_CACHE_TAG, &env).unwrap();
        let km_a = a.go_cache_key(GO_MODULES_CACHE_TAG, &env).unwrap();
        let kl_a = a.go_cache_key(GO_LIST_CACHE_TAG, &env).unwrap();
        assert!(kp_a.portable && km_a.portable && kl_a.portable);

        let tv_a = a.tool_versions_with_env(&env).unwrap();
        let ext_a = a.installed_externals(&env).unwrap();
        let list_a = a.list_test_files(&env).unwrap();
        assert_eq!(ext_a, direct_ext);
        assert_eq!(list_a, direct_list);
        assert_eq!(tv_a.runner, direct_tv.runner);
        assert_eq!(list_a.len(), 2);

        // Verify portable XDG cache entries exist and contain zero clone_a paths.
        for (bucket, key) in [
            (GO_PROBE_CACHE_BUCKET, &kp_a.key),
            (GO_MODULES_CACHE_BUCKET, &km_a.key),
            (GO_LIST_CACHE_BUCKET, &kl_a.key),
        ] {
            let file = xdg.join("vci").join(bucket).join(format!("{key}.json"));
            let json = std::fs::read_to_string(&file)
                .unwrap_or_else(|e| panic!("missing portable cache {file}: {e}"));
            assert!(
                !json.contains(clone_a.as_str()),
                "portable cache {file} must not embed clone path: {json}"
            );
        }

        // Fresh clone_b at a different depth hits all 3 caches with strictly 0 go spawns.
        let b = GoAdapter::new(&clone_b);
        let kp_b = b.go_cache_key(GO_PROBE_CACHE_TAG, &env).unwrap();
        let km_b = b.go_cache_key(GO_MODULES_CACHE_TAG, &env).unwrap();
        let kl_b = b.go_cache_key(GO_LIST_CACHE_TAG, &env).unwrap();
        assert_eq!(kp_a, kp_b);
        assert_eq!(km_a, km_b);
        assert_eq!(kl_a, kl_b);

        let tv_b = b.tool_versions_with_env(&env).unwrap();
        let ext_b = b.installed_externals(&env).unwrap();
        let list_b = b.list_test_files(&env).unwrap();
        assert_eq!(
            b.spawns.load(Ordering::Relaxed),
            0,
            "2nd clone must hit probe, modules, and list caches with 0 go spawns"
        );
        assert_eq!(tv_a, tv_b);
        assert_eq!(ext_a, ext_b);
        assert_eq!(
            b.probe(&env).unwrap().vars.get("GOMOD").map(String::as_str),
            Some(clone_b.join("go.mod").as_str())
        );
        let rel_a: Vec<String> = list_a
            .iter()
            .map(|f| f.abs.strip_prefix(&clone_a).unwrap().to_string())
            .collect();
        let rel_b: Vec<String> = list_b
            .iter()
            .map(|f| f.abs.strip_prefix(&clone_b).unwrap().to_string())
            .collect();
        assert_eq!(rel_a, rel_b);
        assert!(list_b.iter().all(|f| f.abs.starts_with(&clone_b)));

        // Poisoned native binary (any spawn fails): proves strictly zero spawns on clone_b.
        let poison_dir = root.join("poison-bin");
        let poison_xdg = root.join("poison-xdg");
        std::fs::create_dir_all(&poison_dir).unwrap();
        std::fs::create_dir_all(&poison_xdg).unwrap();
        let self_exe = std::env::current_exe().unwrap();
        let poison_go = poison_dir.join(go_exe_name());
        std::fs::copy(&self_exe, &poison_go).unwrap();
        let poison_env: ChildEnv = Some(vec![
            ("HOME".into(), home.as_str().into()),
            ("XDG_CACHE_HOME".into(), poison_xdg.as_str().into()),
        ]);
        let pa = GoAdapter {
            raw_project_dir: clone_a.clone(),
            project_dir: clone_a.clone(),
            project_dir_is_canonical: true,
            git_repo: OnceLock::new(),
            repo_root: OnceLock::new(),
            go: poison_go.clone().into_os_string(),
            probe: OnceLock::new(),
            direct_probe_flight: Mutex::new(()),
            direct_modules_flight: Mutex::new(()),
            direct_plan_cache_flight: Mutex::new(()),
            direct_plan_mem: Mutex::new(None),
            direct_plan_persisted: Mutex::new(None),
            direct_plan_write_dirs: Mutex::new(None),
            list_in_flight: AtomicUsize::new(0),
            root_entries: OnceLock::new(),
            root_dir_full: OnceLock::new(),
            ancestor_go_work: OnceLock::new(),
            ancestor_dir_stamps: OnceLock::new(),
            ancestor_go_work_sum: OnceLock::new(),
            vendor_present: OnceLock::new(),
            direct_go_mod_bytes: OnceLock::new(),
            direct_go_mod_full: OnceLock::new(),
            goroot_env_sha256: Mutex::new(None),
            go_bin_id_cache: Mutex::new(None),
            cache_base_dirs: Mutex::new(None),
            goroot_check: Mutex::new(None),
            direct_modules_mem: Mutex::new(None),
            modules_mem: Mutex::new(None),
            modules_flight: Mutex::new(BTreeMap::new()),
            spawns: AtomicUsize::new(0),
        };
        let pb = GoAdapter {
            raw_project_dir: clone_b.clone(),
            project_dir: clone_b.clone(),
            project_dir_is_canonical: true,
            git_repo: OnceLock::new(),
            repo_root: OnceLock::new(),
            go: poison_go.into_os_string(),
            probe: OnceLock::new(),
            direct_probe_flight: Mutex::new(()),
            direct_modules_flight: Mutex::new(()),
            direct_plan_cache_flight: Mutex::new(()),
            direct_plan_mem: Mutex::new(None),
            direct_plan_persisted: Mutex::new(None),
            direct_plan_write_dirs: Mutex::new(None),
            list_in_flight: AtomicUsize::new(0),
            root_entries: OnceLock::new(),
            root_dir_full: OnceLock::new(),
            ancestor_go_work: OnceLock::new(),
            ancestor_dir_stamps: OnceLock::new(),
            ancestor_go_work_sum: OnceLock::new(),
            vendor_present: OnceLock::new(),
            direct_go_mod_bytes: OnceLock::new(),
            direct_go_mod_full: OnceLock::new(),
            goroot_env_sha256: Mutex::new(None),
            go_bin_id_cache: Mutex::new(None),
            cache_base_dirs: Mutex::new(None),
            goroot_check: Mutex::new(None),
            direct_modules_mem: Mutex::new(None),
            modules_mem: Mutex::new(None),
            modules_flight: Mutex::new(BTreeMap::new()),
            spawns: AtomicUsize::new(0),
        };
        let probe_a = a.probe(&env).unwrap();
        let goroot = probe_a.vars.get("GOROOT").unwrap();
        let ppk = pa.go_cache_key(GO_PROBE_CACHE_TAG, &poison_env).unwrap();
        let pmk = pa.go_cache_key(GO_MODULES_CACHE_TAG, &poison_env).unwrap();
        let plk = pa.go_cache_key(GO_LIST_CACHE_TAG, &poison_env).unwrap();
        assert!(ppk.portable && pmk.portable && plk.portable);
        pa.write_probe_cache(&ppk, &poison_env, &probe_a);
        pa.write_modules_cache(
            &pmk,
            &poison_env,
            ext_a.as_ref().unwrap(),
            &[clone_a.join("go.mod").to_string()],
            goroot,
            &probe_a.versions.go_work,
        );
        pa.write_list_cache(
            &plk,
            &poison_env,
            &list_a,
            goroot,
            &probe_a.versions.go_work,
        );
        assert_eq!(pb.tool_versions_with_env(&poison_env).unwrap(), tv_a);
        assert_eq!(pb.installed_externals(&poison_env).unwrap(), ext_a);
        let plist_b = pb.list_test_files(&poison_env).unwrap();
        assert_eq!(plist_b.len(), list_a.len());
        assert!(plist_b.iter().all(|f| f.abs.starts_with(&clone_b)));
        assert_eq!(pb.spawns.load(Ordering::Relaxed), 0);

        // Without XDG_CACHE_HOME, $HOME/.cache/vci/ is preferred over .git/vci/ so fresh clones hit.
        let mut no_xdg_vars: Vec<(OsString, OsString)> = base_vars
            .into_iter()
            .filter(|(k, _)| k != "XDG_CACHE_HOME")
            .collect();
        no_xdg_vars.push(("GOFLAGS".into(), "-trimpath".into()));
        let env_no_xdg: ChildEnv = Some(no_xdg_vars);
        let a_home = GoAdapter::new(&clone_a);
        let _ = a_home.tool_versions_with_env(&env_no_xdg).unwrap();
        let _ = a_home.installed_externals(&env_no_xdg).unwrap();
        let _ = a_home.list_test_files(&env_no_xdg).unwrap();
        let b_home = GoAdapter::new(&clone_b);
        assert_eq!(b_home.tool_versions_with_env(&env_no_xdg).unwrap(), tv_a);
        assert_eq!(b_home.installed_externals(&env_no_xdg).unwrap(), ext_a);
        assert_eq!(
            b_home.list_test_files(&env_no_xdg).unwrap().len(),
            list_a.len()
        );
        assert_eq!(
            b_home.spawns.load(Ordering::Relaxed),
            0,
            "unset XDG_CACHE_HOME must share $HOME/.cache across clones with 0 go spawns"
        );
    }

    #[test]
    fn go_caches_fail_closed_invalidation_and_non_portable_fallbacks() {
        if Command::new("go").arg("version").output().is_err() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_tmp(&tmp).unwrap();
        let xdg = root.join("xdg");
        let home = root.join("home");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let clone_a = root.join("c1/proj");
        let clone_b = root.join("c2/proj");
        for dir in [&clone_a, &clone_b] {
            std::fs::create_dir_all(dir.join(".git")).unwrap();
            std::fs::create_dir_all(dir.join("a")).unwrap();
            std::fs::create_dir_all(dir.join("sub")).unwrap();
            std::fs::write(
                dir.join("go.mod"),
                "module example.com/inv\n\ngo 1.22\n\nrequire example.com/sub v0.0.0\n\nreplace example.com/sub => ./sub\n",
            )
            .unwrap();
            std::fs::write(
                dir.join("sub/go.mod"),
                "module example.com/sub\n\ngo 1.22\n",
            )
            .unwrap();
            std::fs::write(
                dir.join("sub/sub.go"),
                "package sub\n\nfunc V() int { return 1 }\n",
            )
            .unwrap();
            std::fs::write(
                dir.join("a/a_test.go"),
                "package a\n\nimport (\n\t\"example.com/sub\"\n\t\"testing\"\n)\n\nfunc TestA(t *testing.T) { _ = sub.V() }\n",
            )
            .unwrap();
        }

        let mut base_vars: Vec<(OsString, OsString)> = vec![
            ("HOME".into(), home.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
        ];
        for k in ["PATH", "GOPATH", "GOMODCACHE", "GOCACHE", "GOTOOLCHAIN"] {
            if let Some(v) = std::env::var_os(k) {
                base_vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(base_vars.clone());

        // Inside-project relative replace (./sub) stays portable across clones!
        let a = GoAdapter::new(&clone_a);
        let b = GoAdapter::new(&clone_b);
        let kp_a = a.go_cache_key(GO_PROBE_CACHE_TAG, &env).unwrap();
        let km_a = a.go_cache_key(GO_MODULES_CACHE_TAG, &env).unwrap();
        let kl_a = a.go_cache_key(GO_LIST_CACHE_TAG, &env).unwrap();
        assert!(kp_a.portable && km_a.portable && kl_a.portable);
        assert_eq!(kp_a, b.go_cache_key(GO_PROBE_CACHE_TAG, &env).unwrap());

        let _ = a.tool_versions_with_env(&env).unwrap();
        let ext_a = a.installed_externals(&env).unwrap();
        let list_a = a.list_test_files(&env).unwrap();
        assert_eq!(b.installed_externals(&env).unwrap(), ext_a);
        assert_eq!(b.list_test_files(&env).unwrap().len(), list_a.len());
        assert_eq!(b.spawns.load(Ordering::Relaxed), 0);

        // Editing replaced ./sub/go.mod invalidates key AND modules cache fail-closed.
        std::fs::write(
            clone_b.join("sub/go.mod"),
            "module example.com/sub\n\ngo 1.23\n",
        )
        .unwrap();
        assert_ne!(km_a, b.go_cache_key(GO_MODULES_CACHE_TAG, &env).unwrap());
        assert!(b.read_modules_cache(&km_a, &env).is_none());
        // Restore sub/go.mod.
        std::fs::write(
            clone_b.join("sub/go.mod"),
            "module example.com/sub\n\ngo 1.22\n",
        )
        .unwrap();

        // Adding/editing/removing go.sum invalidates cache key.
        std::fs::write(clone_b.join("go.sum"), "example.com/x v0.1.0 h1:abc=\n").unwrap();
        let kp_sum1 = b.go_cache_key(GO_PROBE_CACHE_TAG, &env).unwrap();
        assert_ne!(kp_sum1, kp_a);
        std::fs::write(clone_b.join("go.sum"), "example.com/x v0.1.0 h1:def=\n").unwrap();
        let kp_sum2 = b.go_cache_key(GO_PROBE_CACHE_TAG, &env).unwrap();
        assert_ne!(kp_sum2, kp_sum1);
        std::fs::remove_file(clone_b.join("go.sum")).unwrap();
        assert_eq!(b.go_cache_key(GO_PROBE_CACHE_TAG, &env).unwrap(), kp_a);

        // .go file edit, add, remove invalidate go-list-v2.
        std::fs::write(
            clone_b.join("a/a_test.go"),
            "//go:build ignore\n\npackage a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
        )
        .unwrap();
        assert!(b.read_list_cache(&kl_a, &env).is_none());
        std::fs::write(clone_b.join("a/extra.go"), "package a\n\nfunc Extra() {}\n").unwrap();
        assert!(b.read_list_cache(&kl_a, &env).is_none());
        std::fs::remove_file(clone_b.join("a/extra.go")).unwrap();
        std::fs::write(
            clone_b.join("a/a_test.go"),
            "package a\n\nimport (\n\t\"example.com/sub\"\n\t\"testing\"\n)\n\nfunc TestA(t *testing.T) { _ = sub.V() }\n",
        )
        .unwrap();
        assert!(b.read_list_cache(&kl_a, &env).is_some());

        // Env var changes (CGO_ENABLED, GOMODCACHE, GOPATH, GOFLAGS, GOWORK) invalidate key.
        for (k, v) in [
            ("CGO_ENABLED", "0"),
            ("GOMODCACHE", "/tmp/other-gomodcache"),
            ("GOPATH", "/tmp/other-gopath"),
            ("GOFLAGS", "-tags=custom"),
            ("GOWORK", "off"),
        ] {
            let mut vars: Vec<(OsString, OsString)> = base_vars
                .iter()
                .filter(|(ek, _)| ek != k)
                .cloned()
                .collect();
            vars.push((k.into(), v.into()));
            let k_changed = b.go_cache_key(GO_PROBE_CACHE_TAG, &Some(vars)).unwrap();
            assert_ne!(k_changed, kp_a, "env var {k}={v} must change cache key");
        }

        // GOFLAGS=-modfile=... disables caching completely (returns None).
        let mut mf_vars = base_vars.clone();
        mf_vars.push(("GOFLAGS".into(), "-modfile=alt.mod".into()));
        assert!(b.go_cache_key(GO_PROBE_CACHE_TAG, &Some(mf_vars)).is_none());

        // Outside-project relative replace (../ext) falls back to clone-keyed (portable=false).
        std::fs::create_dir_all(root.join("c1/ext")).unwrap();
        std::fs::create_dir_all(root.join("c2/ext")).unwrap();
        std::fs::write(
            root.join("c1/ext/go.mod"),
            "module example.com/ext\n\ngo 1.22\n",
        )
        .unwrap();
        std::fs::write(
            root.join("c2/ext/go.mod"),
            "module example.com/ext\n\ngo 1.22\n",
        )
        .unwrap();
        for dir in [&clone_a, &clone_b] {
            std::fs::write(
                dir.join("go.mod"),
                "module example.com/inv\n\ngo 1.22\n\nrequire example.com/ext v0.0.0\n\nreplace example.com/ext => ../ext\n",
            )
            .unwrap();
        }
        let k_ext_a = a.go_cache_key(GO_PROBE_CACHE_TAG, &env).unwrap();
        let k_ext_b = b.go_cache_key(GO_PROBE_CACHE_TAG, &env).unwrap();
        assert!(!k_ext_a.portable);
        assert!(!k_ext_b.portable);
        assert_ne!(k_ext_a.key, k_ext_b.key);
        // Editing ../ext/go.mod invalidates k_ext_a even on the same clone.
        std::fs::write(
            root.join("c1/ext/go.mod"),
            "module example.com/ext\n\ngo 1.23\n",
        )
        .unwrap();
        assert_ne!(k_ext_a, a.go_cache_key(GO_PROBE_CACHE_TAG, &env).unwrap());

        // Restore clean go.mod, then verify go.work in ancestor falls back to portable=false.
        for dir in [&clone_a, &clone_b] {
            std::fs::write(dir.join("go.mod"), "module example.com/inv\n\ngo 1.22\n").unwrap();
        }
        assert!(a.go_cache_key(GO_PROBE_CACHE_TAG, &env).unwrap().portable);
        std::fs::write(root.join("c1/go.work"), "go 1.22\n\nuse ./proj\n").unwrap();
        let k_work_a = a.go_cache_key(GO_PROBE_CACHE_TAG, &env).unwrap();
        assert!(!k_work_a.portable);
        assert!(b.go_cache_key(GO_PROBE_CACHE_TAG, &env).unwrap().portable);
        std::fs::write(root.join("c1/go.work"), "go 1.23\n\nuse ./proj\n").unwrap();
        assert_ne!(k_work_a, a.go_cache_key(GO_PROBE_CACHE_TAG, &env).unwrap());
        std::fs::remove_file(root.join("c1/go.work")).unwrap();

        // Explicit GOWORK=/path/to/go.work falls back to portable=false.
        let mut gw_vars = base_vars.clone();
        gw_vars.push(("GOWORK".into(), root.join("explicit.work").as_str().into()));
        let k_gw = b.go_cache_key(GO_PROBE_CACHE_TAG, &Some(gw_vars)).unwrap();
        assert!(!k_gw.portable);
    }

    #[test]
    fn go_deps_fields_matches_bare_json_analysis() {
        if Command::new("go").arg("version").output().is_err() {
            return;
        }
        let demo = Utf8Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("demo/go-app");
        if !demo.join("go.mod").is_file() {
            return;
        }
        let adapter = GoAdapter::new(&demo);
        let go = adapter.probe(&None).unwrap();
        let goroot = go.vars.get("GOROOT").unwrap();
        let patterns = vec!["./b".to_owned(), "./c".to_owned(), "./d".to_owned()];

        let bare_out = Command::new("go")
            .current_dir(&demo)
            .args(["list", "-e", "-deps", "-test", "-json"])
            .args(&patterns)
            .output()
            .unwrap();
        assert!(bare_out.status.success());
        let bare_pkgs = golist::parse_packages(&String::from_utf8_lossy(&bare_out.stdout)).unwrap();
        let narrow_pkgs = adapter.list_deps(&patterns, &None).unwrap();

        let mc = golist::ModuleCheck::default();
        for pat in &patterns {
            let a_bare = golist::analyse(
                &bare_pkgs,
                pat,
                &adapter.project_dir,
                Utf8Path::new(goroot),
                &mc,
            );
            let a_narrow = golist::analyse(
                &narrow_pkgs,
                pat,
                &adapter.project_dir,
                Utf8Path::new(goroot),
                &mc,
            );
            assert_eq!(a_bare.files, a_narrow.files, "{pat} files");
            assert_eq!(a_bare.probes, a_narrow.probes, "{pat} probes");
            assert_eq!(a_bare.dirs, a_narrow.dirs, "{pat} dirs");
            assert_eq!(a_bare.externals, a_narrow.externals, "{pat} externals");
            assert_eq!(a_bare.taints, a_narrow.taints, "{pat} taints");
            assert_eq!(
                a_bare.platform_files, a_narrow.platform_files,
                "{pat} platform_files"
            );
            assert_eq!(
                a_bare.arch_specific, a_narrow.arch_specific,
                "{pat} arch_specific"
            );
            assert_eq!(
                a_bare.declared_tests, a_narrow.declared_tests,
                "{pat} declared_tests"
            );
        }
    }

    #[test]
    fn go_deps_cache_hits_and_matches_live_analysis_across_clones() {
        if Command::new("go").arg("version").output().is_err() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_tmp(&tmp).unwrap();
        let clone_a = root.join("clone-a");
        let clone_b = root.join("deep/nested/clone-b");
        let xdg = root.join("xdg");
        let home = root.join("home");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        for dir in [&clone_a, &clone_b] {
            std::fs::create_dir_all(dir.join(".git")).unwrap();
            std::fs::create_dir_all(dir.join("a")).unwrap();
            std::fs::create_dir_all(dir.join("b")).unwrap();
            std::fs::create_dir_all(dir.join("c/data")).unwrap();
            std::fs::create_dir_all(dir.join("internal/text")).unwrap();
            std::fs::create_dir_all(dir.join("sub")).unwrap();
            std::fs::write(
                dir.join("go.mod"),
                "module example.com/depscache\n\ngo 1.25.0\n\nrequire example.com/sub v0.0.0\n\nreplace example.com/sub => ./sub\n",
            )
            .unwrap();
            std::fs::write(
                dir.join("sub/go.mod"),
                "module example.com/sub\n\ngo 1.25.0\n",
            )
            .unwrap();
            std::fs::write(
                dir.join("sub/sub.go"),
                "package sub\n\nfunc V() int { return 42 }\n",
            )
            .unwrap();
            std::fs::write(
                dir.join("internal/text/text.go"),
                "package text\n\nfunc Hi() string { return \"hi\" }\n",
            )
            .unwrap();
            std::fs::write(
                dir.join("a/a.go"),
                "package a\n\nimport \"example.com/sub\"\n\nfunc Val() int { return sub.V() }\n",
            )
            .unwrap();
            std::fs::write(
                dir.join("a/a_test.go"),
                "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) { if Val() != 42 { t.Fatal() } }\n",
            )
            .unwrap();
            std::fs::write(
                dir.join("b/b_test.go"),
                "package b\n\nimport (\n\t\"example.com/depscache/internal/text\"\n\t\"testing\"\n)\n\nfunc TestB(t *testing.T) { if text.Hi() != \"hi\" { t.Fatal() } }\n",
            )
            .unwrap();
            std::fs::write(
                dir.join("c/c.go"),
                "package c\n\nimport _ \"embed\"\n\n//go:embed data/*.txt\nvar data string\n\nfunc Len() int { return len(data) }\n",
            )
            .unwrap();
            std::fs::write(dir.join("c/data/x.txt"), "hello\n").unwrap();
            std::fs::write(
                dir.join("c/c_test.go"),
                "package c\n\nimport \"testing\"\n\nfunc TestC(t *testing.T) { if Len() == 0 { t.Fatal() } }\n",
            )
            .unwrap();
        }

        let mut base_vars: Vec<(OsString, OsString)> = vec![
            ("HOME".into(), home.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
        ];
        for k in [
            "PATH",
            "GOPATH",
            "GOMODCACHE",
            "GOCACHE",
            "GOROOT",
            "GOTOOLCHAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                base_vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(base_vars);
        let units: Vec<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();
        let patterns: Vec<String> = ["./a", "./b", "./c"]
            .iter()
            .map(|s| s.to_string())
            .collect();

        // Cold run on clone_a resolves probe directly (0 go env spawns) and writes go-deps-v1.
        let a1 = GoAdapter::new(&clone_a);
        let out_a1 = a1.run_collect(&units, &env).unwrap();
        assert_eq!(out_a1.exit_code, Some(0));
        assert!(out_a1.files.iter().all(|o| o.taints.is_empty()));
        assert_eq!(a1.spawns.load(Ordering::Relaxed), 1); // only go list -e -deps (0 go env)

        let go_a = a1.probe(&env).unwrap();
        let key_a = a1.go_deps_cache_key(&env, &go_a).unwrap();
        assert!(key_a.portable);
        let cache_file = xdg
            .join("vci")
            .join(GO_DEPS_CACHE_BUCKET)
            .join(format!("{}.json", key_a.key));
        let cache_json = std::fs::read_to_string(&cache_file)
            .unwrap_or_else(|e| panic!("missing portable go-deps-v1 cache {cache_file}: {e}"));
        assert!(
            !cache_json.contains(clone_a.as_str()),
            "portable go-deps-v1 cache must not embed clone path"
        );

        // Warm run on clone_a with LPT-reordered units hits both go-probe-v2 and go-deps-v1
        // with 0 helper spawns (cache key and entry are order-independent).
        let reordered_units: Vec<String> = ["c", "a", "b"].iter().map(|s| s.to_string()).collect();
        let a2 = GoAdapter::new(&clone_a);
        let out_a2 = a2.run_collect(&reordered_units, &env).unwrap();
        assert_eq!(out_a2.exit_code, Some(0));
        assert_eq!(a2.spawns.load(Ordering::Relaxed), 0);
        for o1 in &out_a1.files {
            let o2 = out_a2
                .files
                .iter()
                .find(|o| o.test_id == o1.test_id)
                .unwrap();
            assert_eq!(o1.modules, o2.modules, "{}", o1.test_id);
            assert_eq!(o1.readdirs, o2.readdirs, "{}", o1.test_id);
            assert_eq!(o1.externals, o2.externals, "{}", o1.test_id);
            assert_eq!(o1.taints, o2.taints, "{}", o1.test_id);
            assert_eq!(o1.platform_files, o2.platform_files, "{}", o1.test_id);
            assert_eq!(o1.arch_specific, o2.arch_specific, "{}", o1.test_id);
        }

        // Subset run (1u after 3u) hits go-deps-v1 with strictly 0 helper spawns!
        let a_sub = GoAdapter::new(&clone_a);
        let out_sub = a_sub.run_collect(&["a".into()], &env).unwrap();
        assert_eq!(out_sub.exit_code, Some(0));
        assert_eq!(
            a_sub.spawns.load(Ordering::Relaxed),
            0,
            "1u subset after 3u must hit per-package go-deps-v1 with 0 spawns"
        );
        let orig_a = out_a1.files.iter().find(|o| o.test_id == "a").unwrap();
        assert_eq!(orig_a.modules, out_sub.files[0].modules);
        assert_eq!(orig_a.readdirs, out_sub.files[0].readdirs);
        assert_eq!(orig_a.externals, out_sub.files[0].externals);
        assert_eq!(orig_a.taints, out_sub.files[0].taints);

        // Fresh clone at a different path (moved repo) hits go-deps-v1 with 0 helper spawns
        // and rehydrates every path to clone_b with exact parity against live go list -e -deps.
        let b = GoAdapter::new(&clone_b);
        let out_b = b.run_collect(&units, &env).unwrap();
        assert_eq!(out_b.exit_code, Some(0));
        assert_eq!(b.spawns.load(Ordering::Relaxed), 0);
        for o in &out_b.files {
            assert!(o.taints.is_empty(), "{}: {:?}", o.test_id, o.taints);
            assert!(
                o.modules
                    .iter()
                    .all(|m| m.starts_with(&clone_b) && !m.as_str().contains(clone_a.as_str())),
                "rehydrated module paths must point to clone_b: {:?}",
                o.modules
            );
            assert!(
                o.readdirs
                    .iter()
                    .all(|d| d.starts_with(&clone_b) && !d.as_str().contains(clone_a.as_str())),
                "rehydrated readdirs must point to clone_b: {:?}",
                o.readdirs
            );
        }
        let go_b = b.probe(&env).unwrap();
        let goroot = go_b.vars.get("GOROOT").unwrap();
        let key_b = b.go_deps_cache_key(&env, &go_b).unwrap();
        assert_eq!(key_a, key_b);
        let digest_b = go_deps_tree_digest(&clone_b).unwrap();
        let cached_pkgs = b
            .read_deps_cache(&key_b, &env, &go_b, &patterns, &digest_b)
            .unwrap();
        let live_pkgs = b.list_deps(&patterns, &env).unwrap();
        let mc = golist::ModuleCheck::default();
        for pat in &patterns {
            let a_cached = golist::analyse(&cached_pkgs, pat, &clone_b, Utf8Path::new(goroot), &mc);
            let a_live = golist::analyse(&live_pkgs, pat, &clone_b, Utf8Path::new(goroot), &mc);
            assert_eq!(
                a_cached, a_live,
                "cached vs live analysis mismatch for {pat}"
            );
        }

        // Verify parity on demo/go-app (includes external module golang.org/x/sync in GOMODCACHE).
        let demo = Utf8Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("demo/go-app");
        if demo.join("go.mod").is_file() {
            let da = GoAdapter::new(&demo);
            let dgo = da.probe(&env).unwrap();
            let dgoroot = dgo.vars.get("GOROOT").unwrap();
            let dpats: Vec<String> = ["./a", "./b", "./c", "./d"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            let dkey = da.go_deps_cache_key(&env, &dgo).unwrap();
            let ddigest = go_deps_tree_digest(&demo).unwrap();
            let dlive = da.list_deps(&dpats, &env).unwrap();
            da.write_deps_cache(&dkey, &env, &dgo, &dpats, &dlive, &ddigest);
            let dcached = da
                .read_deps_cache(&dkey, &env, &dgo, &dpats, &ddigest)
                .expect("demo/go-app with external GOMODCACHE module must cache and hit");
            let dmc = golist::ModuleCheck::default();
            for pat in &dpats {
                // Single-package subset lookup after 4u write must also hit with exact parity.
                let single = da
                    .read_deps_cache(&dkey, &env, &dgo, std::slice::from_ref(pat), &ddigest)
                    .expect("subset lookup after 4u write must hit");
                assert_eq!(
                    golist::analyse(&single, pat, &demo, Utf8Path::new(dgoroot), &dmc),
                    golist::analyse(&dlive, pat, &demo, Utf8Path::new(dgoroot), &dmc),
                    "demo/go-app subset mismatch for {pat}"
                );
                assert_eq!(
                    golist::analyse(&dcached, pat, &demo, Utf8Path::new(dgoroot), &dmc),
                    golist::analyse(&dlive, pat, &demo, Utf8Path::new(dgoroot), &dmc),
                    "demo/go-app mismatch for {pat}"
                );
            }
        }
    }

    #[test]
    fn go_deps_cache_fail_closed_invalidations() {
        if Command::new("go").arg("version").output().is_err() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_tmp(&tmp).unwrap();
        let xdg = root.join("xdg");
        let home = root.join("home");
        let proj = root.join("proj");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(proj.join(".git")).unwrap();
        std::fs::create_dir_all(proj.join("a")).unwrap();
        std::fs::create_dir_all(proj.join("c/data")).unwrap();

        let orig_gomod = "module example.com/invdeps\n\ngo 1.25.0\n";
        let orig_a_go = "package a\n\nfunc F() int { return 1 }\n";
        let orig_a_test =
            "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) { _ = F() }\n";
        let orig_c_go =
            "package c\n\nimport _ \"embed\"\n\n//go:embed data/*.txt\nvar s string\n\nvar _ = s\n";
        let orig_c_test = "package c\n\nimport \"testing\"\n\nfunc TestC(t *testing.T) {}\n";
        std::fs::write(proj.join("go.mod"), orig_gomod).unwrap();
        std::fs::write(proj.join("a/a.go"), orig_a_go).unwrap();
        std::fs::write(proj.join("a/a_test.go"), orig_a_test).unwrap();
        std::fs::write(proj.join("c/c.go"), orig_c_go).unwrap();
        std::fs::write(proj.join("c/data/x.txt"), "x").unwrap();
        std::fs::write(proj.join("c/c_test.go"), orig_c_test).unwrap();

        let mut base_vars: Vec<(OsString, OsString)> = vec![
            ("HOME".into(), home.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
        ];
        for k in [
            "PATH",
            "GOPATH",
            "GOMODCACHE",
            "GOCACHE",
            "GOROOT",
            "GOTOOLCHAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                base_vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(base_vars.clone());
        let units: Vec<String> = vec!["a".into(), "c".into()];
        let patterns: Vec<String> = vec!["./a".into(), "./c".into()];

        // Seed go-deps-v1 cache.
        let a = GoAdapter::new(&proj);
        let out0 = a.run_collect(&units, &env).unwrap();
        assert_eq!(out0.exit_code, Some(0));
        let go = a.probe(&env).unwrap();
        let key0 = a.go_deps_cache_key(&env, &go).unwrap();
        let digest0 = go_deps_tree_digest(&proj).unwrap();
        assert!(
            a.read_deps_cache(&key0, &env, &go, &patterns, &digest0)
                .is_some()
        );

        // 1. Editing .go imports invalidates tree digest and forces live go list -e -deps.
        std::fs::write(
            proj.join("a/a.go"),
            "package a\n\nimport \"strings\"\n\nfunc F() int { return len(strings.TrimSpace(\"1\")) }\n",
        )
        .unwrap();
        let digest_edit = go_deps_tree_digest(&proj).unwrap();
        assert_ne!(digest_edit, digest0);
        assert!(
            a.read_deps_cache(&key0, &env, &go, &patterns, &digest_edit)
                .is_none()
        );
        std::fs::write(proj.join("a/a.go"), orig_a_go).unwrap();
        assert!(
            a.read_deps_cache(&key0, &env, &go, &patterns, &digest0)
                .is_some()
        );

        // 2. Adding a new .go file invalidates cache and live run picks up new net taint.
        std::fs::write(
            proj.join("a/net_extra.go"),
            "package a\n\nimport _ \"net\"\n",
        )
        .unwrap();
        let digest_new = go_deps_tree_digest(&proj).unwrap();
        assert_ne!(digest_new, digest0);
        assert!(
            a.read_deps_cache(&key0, &env, &go, &patterns, &digest_new)
                .is_none()
        );
        let a_new = GoAdapter::new(&proj);
        let out_new = a_new.run_collect(&units, &env).unwrap();
        assert_eq!(a_new.spawns.load(Ordering::Relaxed), 1); // live go list -e -deps ran
        let obs_a = out_new.files.iter().find(|o| o.test_id == "a").unwrap();
        assert!(
            obs_a.taints.iter().any(|t| t.starts_with(GO_NET_TAINT)),
            "adding a .go file importing net must invalidate cache and taint: {:?}",
            obs_a.taints
        );
        std::fs::remove_file(proj.join("a/net_extra.go")).unwrap();

        // 3. Adding a new //go:embed asset invalidates tree digest.
        std::fs::write(proj.join("c/data/y.txt"), "y").unwrap();
        let digest_embed = go_deps_tree_digest(&proj).unwrap();
        assert_ne!(digest_embed, digest0);
        assert!(
            a.read_deps_cache(&key0, &env, &go, &patterns, &digest_embed)
                .is_none()
        );
        std::fs::remove_file(proj.join("c/data/y.txt")).unwrap();

        // 4. Changing go.mod invalidates key.
        std::fs::write(
            proj.join("go.mod"),
            "module example.com/invdeps\n\ngo 1.25.1\n",
        )
        .unwrap();
        assert_ne!(a.go_deps_cache_key(&env, &go).unwrap(), key0);
        std::fs::write(proj.join("go.mod"), orig_gomod).unwrap();

        // 5. Changing GOFLAGS, build tags, GOOS, GOARCH, CGO_ENABLED, GOMODCACHE, GOPATH,
        //    GOWORK, GOEXPERIMENT, GODEBUG all change the key.
        for (k, v) in [
            ("GOFLAGS", "-tags=extra"),
            ("GOOS", "darwin"),
            ("GOARCH", "arm64"),
            ("CGO_ENABLED", "0"),
            ("CGO_ENABLED", "1"),
            ("GOMODCACHE", "/tmp/other-modcache"),
            ("GOPATH", "/tmp/other-gopath"),
            ("GOWORK", "off"),
            ("GOEXPERIMENT", "rangefunc"),
            ("GODEBUG", "gctrace=1"),
        ] {
            let mut vars: Vec<(OsString, OsString)> = base_vars
                .iter()
                .filter(|(ek, _)| ek != k)
                .cloned()
                .collect();
            vars.push((k.into(), v.into()));
            let mut go_mod = go.clone();
            go_mod.vars.insert(k.to_owned(), v.to_owned());
            let k_changed = a.go_deps_cache_key(&Some(vars), &go_mod).unwrap();
            assert_ne!(
                k_changed, key0,
                "changing {k}={v} must change go-deps-v1 key"
            );
        }

        // 6. Re-warm clean tree (step 2's run_collect overwrote key0 with digest_new);
        //    then subset hits cached entry while an uncached target reports missing fail-closed.
        assert!(
            a.read_deps_cache(&key0, &env, &go, &patterns, &digest0)
                .is_none()
        );
        assert_eq!(a.run_collect(&units, &env).unwrap().exit_code, Some(0));
        let subset = vec!["./a".to_owned()];
        assert!(
            a.read_deps_cache(&key0, &env, &go, &subset, &digest0)
                .is_some()
        );
        let with_uncached = vec!["./a".to_owned(), "./missing".to_owned()];
        assert!(
            a.read_deps_cache(&key0, &env, &go, &with_uncached, &digest0)
                .is_none()
        );
        let partial = a
            .read_deps_cache_partial(&key0, &env, &go, &with_uncached, &digest0)
            .unwrap();
        assert_eq!(partial.missing, ["./missing"]);

        // 7. Corrupt and truncated cache files fail closed and fall back to live go list.
        let cache_file = xdg
            .join("vci")
            .join(GO_DEPS_CACHE_BUCKET)
            .join(format!("{}.json", key0.key));
        let valid_bytes = std::fs::read(&cache_file).unwrap();
        // Truncated file.
        std::fs::write(&cache_file, &valid_bytes[..valid_bytes.len() / 2]).unwrap();
        assert!(
            a.read_deps_cache(&key0, &env, &go, &patterns, &digest0)
                .is_none()
        );
        // Corrupt JSON / tampered payload.
        std::fs::write(&cache_file, b"{corrupt json").unwrap();
        assert!(
            a.read_deps_cache(&key0, &env, &go, &patterns, &digest0)
                .is_none()
        );
        // Live run recovers cleanly and rewrites valid cache.
        let a_rec = GoAdapter::new(&proj);
        let out_rec = a_rec.run_collect(&units, &env).unwrap();
        assert_eq!(out_rec.exit_code, Some(0));
        assert_eq!(a_rec.spawns.load(Ordering::Relaxed), 1);
        assert!(
            a_rec
                .read_deps_cache(&key0, &env, &go, &patterns, &digest0)
                .is_some()
        );

        // 8. Non-portable repo (go.work in ancestor) moved to a new path misses fail-closed.
        let np1 = root.join("np1/proj");
        let np2 = root.join("np2/proj");
        for dir in [&np1, &np2] {
            std::fs::create_dir_all(dir.join(".git")).unwrap();
            std::fs::create_dir_all(dir.join("a")).unwrap();
            std::fs::write(dir.join("go.mod"), orig_gomod).unwrap();
            std::fs::write(dir.join("a/a.go"), orig_a_go).unwrap();
            std::fs::write(dir.join("a/a_test.go"), orig_a_test).unwrap();
        }
        std::fs::write(root.join("np1/go.work"), "go 1.25.0\n\nuse ./proj\n").unwrap();
        std::fs::write(root.join("np2/go.work"), "go 1.25.0\n\nuse ./proj\n").unwrap();
        let an1 = GoAdapter::new(&np1);
        let an2 = GoAdapter::new(&np2);
        let go_n1 = an1.probe(&env).unwrap();
        let go_n2 = an2.probe(&env).unwrap();
        let pat_a = vec!["./a".to_owned()];
        let kn1 = an1.go_deps_cache_key(&env, &go_n1).unwrap();
        let kn2 = an2.go_deps_cache_key(&env, &go_n2).unwrap();
        assert!(!kn1.portable && !kn2.portable);
        assert_ne!(kn1.key, kn2.key);
        let out_n1 = an1.run_collect(&["a".into()], &env).unwrap();
        assert_eq!(out_n1.exit_code, Some(0));
        // Even if someone manually feeds kn1's key to an2, fixed_root check rejects it.
        let dig_n2 = go_deps_tree_digest(&np2).unwrap();
        assert!(
            an2.read_deps_cache(&kn1, &env, &go_n2, &pat_a, &dig_n2)
                .is_none()
        );

        // 9. Outside-project local replace (../ext) refuses to cache go-deps-v1 so edits to
        //    ../ext/ext.go can never produce a stale hit.
        let ext_root = root.join("with-ext");
        let ext_proj = ext_root.join("proj");
        let ext_dep = ext_root.join("ext");
        std::fs::create_dir_all(ext_proj.join(".git")).unwrap();
        std::fs::create_dir_all(ext_proj.join("a")).unwrap();
        std::fs::create_dir_all(&ext_dep).unwrap();
        std::fs::write(
            ext_dep.join("go.mod"),
            "module example.com/ext\n\ngo 1.25.0\n",
        )
        .unwrap();
        std::fs::write(
            ext_dep.join("ext.go"),
            "package ext\n\nfunc V() int { return 1 }\n",
        )
        .unwrap();
        std::fs::write(
            ext_proj.join("go.mod"),
            "module example.com/app\n\ngo 1.25.0\n\nrequire example.com/ext v0.0.0\n\nreplace example.com/ext => ../ext\n",
        )
        .unwrap();
        std::fs::write(
            ext_proj.join("a/a_test.go"),
            "package a\n\nimport (\n\t\"example.com/ext\"\n\t\"testing\"\n)\n\nfunc TestA(t *testing.T) { _ = ext.V() }\n",
        )
        .unwrap();
        let a_ext = GoAdapter::new(&ext_proj);
        let go_ext = a_ext.probe(&env).unwrap();
        let k_ext = a_ext.go_deps_cache_key(&env, &go_ext).unwrap();
        let d_ext = go_deps_tree_digest(&ext_proj).unwrap();
        let _ = a_ext.run_collect(&["a".into()], &env).unwrap();
        assert!(
            a_ext
                .read_deps_cache(&k_ext, &env, &go_ext, &pat_a, &d_ext)
                .is_none(),
            "outside-project local replace must not be cached in go-deps-v1"
        );

        // 10. Package with error is never cached.
        let err_proj = root.join("err-proj");
        std::fs::create_dir_all(err_proj.join("bad")).unwrap();
        std::fs::write(
            err_proj.join("go.mod"),
            "module example.com/errp\n\ngo 1.25.0\n",
        )
        .unwrap();
        std::fs::write(
            err_proj.join("bad/bad_test.go"),
            "package bad\n\nimport \"example.com/does/not/exist\"\n\nvar _ = exist.X\n",
        )
        .unwrap();
        let a_err = GoAdapter::new(&err_proj);
        let go_err = a_err.probe(&env).unwrap();
        let pat_bad = vec!["./bad".to_owned()];
        let k_err = a_err.go_deps_cache_key(&env, &go_err).unwrap();
        let d_err = go_deps_tree_digest(&err_proj).unwrap();
        let _ = a_err.run_collect(&["bad".into()], &env).unwrap();
        assert!(
            a_err
                .read_deps_cache(&k_err, &env, &go_err, &pat_bad, &d_err)
                .is_none(),
            "packages with go list errors must never be cached"
        );

        // 11. VCI_GO_PROBE_CACHE=0 and GOFLAGS=-modfile=... disable go-deps-v1.
        let mut off_vars = base_vars.clone();
        off_vars.push(("VCI_GO_PROBE_CACHE".into(), "0".into()));
        assert!(a.go_deps_cache_key(&Some(off_vars), &go).is_none());
        let mut mf_vars = base_vars;
        mf_vars.push(("GOFLAGS".into(), "-modfile=alt.mod".into()));
        assert!(a.go_deps_cache_key(&Some(mf_vars), &go).is_none());

        // 12. Symlink in project tree bypasses go-deps-v1 fail-closed.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(proj.join("go.mod"), proj.join("a/link.txt")).unwrap();
            assert!(go_module_tree_digest(&proj).is_none());
            assert!(go_deps_tree_digest(&proj).is_none());
            std::fs::remove_file(proj.join("a/link.txt")).unwrap();
        }
    }

    #[test]
    fn go_cold_list_test_files_overlaps_probe_and_modules_without_extra_spawns() {
        if Command::new("go").arg("version").output().is_err() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_tmp(&tmp).unwrap();
        let proj = root.join("proj");
        let xdg1 = root.join("xdg1");
        let xdg2 = root.join("xdg2");
        let home = root.join("home");
        std::fs::create_dir_all(proj.join(".git")).unwrap();
        std::fs::create_dir_all(proj.join("a")).unwrap();
        std::fs::create_dir_all(&xdg1).unwrap();
        std::fs::create_dir_all(&xdg2).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            proj.join("go.mod"),
            "module example.com/coldprobe\n\ngo 1.22\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("a/a_test.go"),
            "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
        )
        .unwrap();

        let make_env = |xdg: &Utf8Path| -> ChildEnv {
            let mut vars: Vec<(OsString, OsString)> = vec![
                ("HOME".into(), home.as_str().into()),
                ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
            ];
            for k in [
                "PATH",
                "GOPATH",
                "GOMODCACHE",
                "GOCACHE",
                "GOROOT",
                "GOTOOLCHAIN",
            ] {
                if let Some(v) = std::env::var_os(k) {
                    vars.push((k.into(), v));
                }
            }
            Some(vars)
        };

        // Sequential explain-like order: list_test_files first, then tool_versions + installed_externals.
        let env1 = make_env(&xdg1);
        let a1 = GoAdapter::new(&proj);
        let files = a1.list_test_files(&env1).unwrap();
        assert_eq!(files.len(), 1);
        let spawns_after_list = a1.spawns.load(Ordering::Relaxed);
        assert_eq!(
            spawns_after_list, 0,
            "clean module resolves env directly + fast-path list + direct go.mod with 0 go spawns"
        );
        let _tv = a1.tool_versions_with_env(&env1).unwrap();
        let _ext = a1.installed_externals(&env1).unwrap();
        assert_eq!(
            a1.spawns.load(Ordering::Relaxed),
            0,
            "tool_versions and installed_externals must hit prefetched direct probe/modules with 0 spawns"
        );

        // Concurrent plan-like order: list_test_files alongside tool_versions -> installed_externals.
        let env2 = make_env(&xdg2);
        let a2 = GoAdapter::new(&proj);
        std::thread::scope(|sc| {
            let h1 = sc.spawn(|| a2.list_test_files(&env2).unwrap());
            let h2 = sc.spawn(|| {
                let _ = a2.tool_versions_with_env(&env2).unwrap();
                let _ = a2.installed_externals(&env2).unwrap();
            });
            assert_eq!(h1.join().unwrap().len(), 1);
            h2.join().unwrap();
        });
        assert_eq!(
            a2.spawns.load(Ordering::Relaxed),
            0,
            "concurrent list_test_files + resolve must resolve cleanly with 0 go spawns"
        );

        // When direct go.mod bails out (e.g. `exclude` directive), direct probe still avoids
        // `go env` and concurrent `go list -m` single-flights to strictly 1 spawn.
        let xdg3 = root.join("xdg3");
        std::fs::create_dir_all(&xdg3).unwrap();
        std::fs::write(
            proj.join("go.mod"),
            "module example.com/overlap\n\ngo 1.21\n\nexclude example.com/unused v0.0.1\n",
        )
        .unwrap();
        let env3 = make_env(&xdg3);
        let a3 = GoAdapter::new(&proj);
        std::thread::scope(|sc| {
            let h1 = sc.spawn(|| a3.list_test_files(&env3).unwrap());
            let h2 = sc.spawn(|| {
                let _ = a3.tool_versions_with_env(&env3).unwrap();
                let _ = a3.installed_externals(&env3).unwrap();
            });
            assert_eq!(h1.join().unwrap().len(), 1);
            h2.join().unwrap();
        });
        assert_eq!(
            a3.spawns.load(Ordering::Relaxed),
            1,
            "exclude module must resolve direct go env (0 spawns) + single-flight go list -m (1 spawn)"
        );
    }

    #[test]
    fn go_fast_list_matches_live_go_list_on_normal_and_demo_modules() {
        if Command::new("go").arg("version").output().is_err() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_tmp(&tmp).unwrap();
        let proj = root.join("proj");
        let xdg = root.join("xdg");
        let home = root.join("home");
        std::fs::create_dir_all(proj.join(".git")).unwrap();
        std::fs::create_dir_all(proj.join("a/testdata")).unwrap();
        std::fs::create_dir_all(proj.join("b")).unwrap();
        std::fs::create_dir_all(proj.join("c/data")).unwrap();
        std::fs::create_dir_all(proj.join("d")).unwrap();
        std::fs::create_dir_all(proj.join("e")).unwrap();
        std::fs::create_dir_all(proj.join("internal/text")).unwrap();
        std::fs::create_dir_all(proj.join("testdata")).unwrap();
        std::fs::create_dir_all(proj.join(".hidden")).unwrap();
        std::fs::create_dir_all(proj.join("_ignored")).unwrap();
        std::fs::create_dir_all(proj.join("docs")).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        std::fs::write(
            proj.join("go.mod"),
            "module example.com/fastparity\n\ngo 1.22\n",
        )
        .unwrap();
        // Root package with tests.
        std::fs::write(proj.join("main.go"), "package main\n\nfunc main() {}\n").unwrap();
        std::fs::write(
            proj.join("main_test.go"),
            "package main\n\nimport \"testing\"\n\nfunc TestMainPkg(t *testing.T) {}\n",
        )
        .unwrap();
        // Standard package + internal test + ignored dot/underscore files + testdata.
        std::fs::write(
            proj.join("a/a.go"),
            "package a\n\nfunc A() int { return 1 }\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("a/a_test.go"),
            "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
        )
        .unwrap();
        std::fs::write(proj.join("a/_skip_test.go"), "not valid go\n").unwrap();
        std::fs::write(proj.join("a/.dot_test.go"), "not valid go\n").unwrap();
        std::fs::write(proj.join("a/testdata/t_test.go"), "package t\n").unwrap();
        // External test package (package b_test).
        std::fs::write(
            proj.join("b/b.go"),
            "package b\n\nfunc B() int { return 2 }\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("b/b_test.go"),
            "package b_test\n\nimport \"testing\"\n\nfunc TestB(t *testing.T) {}\n",
        )
        .unwrap();
        // Clean simple //go:embed regular file glob with import "embed".
        std::fs::write(
            proj.join("c/c.go"),
            "package c\n\nimport (\n\t\"embed\"\n)\n\n//go:embed data/*.txt\nvar fs embed.FS\n",
        )
        .unwrap();
        std::fs::write(proj.join("c/data/x.txt"), "hello\n").unwrap();
        std::fs::write(
            proj.join("c/c_test.go"),
            "package c\n\nimport \"testing\"\n\nfunc TestC(t *testing.T) {}\n",
        )
        .unwrap();
        // Test-only package with external package name.
        std::fs::write(
            proj.join("d/d_test.go"),
            "package d_test\n\nimport \"testing\"\n\nfunc TestD(t *testing.T) {}\n",
        )
        .unwrap();
        // Test-only package mixing package e and package e_test.
        std::fs::write(
            proj.join("e/e_test.go"),
            "package e\n\nimport \"testing\"\n\nfunc TestE(t *testing.T) {}\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("e/e_ext_test.go"),
            "package e_test\n\nimport \"testing\"\n\nfunc TestEExt(t *testing.T) {}\n",
        )
        .unwrap();
        // Non-test helper package + ignored dirs.
        std::fs::write(
            proj.join("internal/text/text.go"),
            "package text\n\nfunc Hi() string { return \"hi\" }\n",
        )
        .unwrap();
        std::fs::write(proj.join("testdata/t_test.go"), "package t\n").unwrap();
        std::fs::write(proj.join(".hidden/h_test.go"), "package h\n").unwrap();
        std::fs::write(proj.join("_ignored/i_test.go"), "package i\n").unwrap();
        std::fs::write(proj.join("docs/README.md"), "# docs\n").unwrap();

        let mut vars: Vec<(OsString, OsString)> = vec![
            ("HOME".into(), home.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
        ];
        for k in [
            "PATH",
            "GOPATH",
            "GOMODCACHE",
            "GOCACHE",
            "GOROOT",
            "GOTOOLCHAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(vars.clone());

        let adapter = GoAdapter::new(&proj);
        assert!(
            adapter.try_fast_list_scan(&env).is_ok(),
            "normal module must hit fast-path: {:?}",
            adapter.try_fast_list_scan(&env)
        );
        let fast = adapter.list_test_files(&env).unwrap();
        assert_eq!(
            adapter.spawns.load(Ordering::Relaxed),
            0,
            "cold fast-path list on clean module must resolve with 0 go spawns (direct env + direct go.mod + fast list)"
        );
        let live = adapter.run_live_go_list(&env).unwrap();
        assert_eq!(fast, live, "fast-path must match live go list exactly");
        assert_eq!(fast.len(), 6);

        // Editing a .go file invalidates go-list-v2 cache, yet fast-path re-lists with 0 spawns!
        std::fs::write(
            proj.join("a/a.go"),
            "package a\n\nfunc A() int { return 99 }\n",
        )
        .unwrap();
        let adapter_warm = GoAdapter::new(&proj);
        let fast_after_edit = adapter_warm.list_test_files(&env).unwrap();
        assert_eq!(fast_after_edit, live);
        assert_eq!(
            adapter_warm.spawns.load(Ordering::Relaxed),
            0,
            "warm probe+modules + fast-path scan must re-list edited module with 0 spawns"
        );

        // GOWORK=off still uses fast-path cleanly.
        let mut gowork_off_vars = vars.clone();
        gowork_off_vars.push(("GOWORK".into(), "off".into()));
        let gowork_off_env: ChildEnv = Some(gowork_off_vars);
        assert!(adapter.try_fast_list_scan(&gowork_off_env).is_ok());

        // Verify fast-path hit and exact parity on demo/go-app.
        let demo = Utf8Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("demo/go-app");
        if demo.join("go.mod").is_file() {
            let demo_xdg = root.join("demo-xdg");
            std::fs::create_dir_all(&demo_xdg).unwrap();
            let mut dvars: Vec<(OsString, OsString)> = vars
                .into_iter()
                .filter(|(k, _)| k != "XDG_CACHE_HOME")
                .collect();
            dvars.push(("XDG_CACHE_HOME".into(), demo_xdg.as_str().into()));
            let denv: ChildEnv = Some(dvars);
            let da = GoAdapter::new(&demo);
            assert!(
                da.try_fast_list_scan(&denv).is_ok(),
                "demo/go-app must hit fast-path: {:?}",
                da.try_fast_list_scan(&denv)
            );
            // Determine before running whether GOMODCACHE already holds x/sync; if HOME is a fresh
            // temp dir with GOMODCACHE unset, the first run downloads x/sync via `go list -m` (2
            // spawns) and a subsequent cold-XDG adapter resolves via direct go.mod (1 spawn).
            let cached_mod_dir = std::env::var_os("GOMODCACHE")
                .map(std::path::PathBuf::from)
                .or_else(|| {
                    std::env::var_os("GOPATH").map(|g| std::path::PathBuf::from(g).join("pkg/mod"))
                })
                .unwrap_or_else(|| home.as_std_path().join("go/pkg/mod"))
                .join("cache/download/golang.org/x/sync/@v");
            let pre_cached = cached_mod_dir.join("v0.20.0.mod").is_file()
                && cached_mod_dir.join("v0.20.0.info").is_file();
            let dfast = da.list_test_files(&denv).unwrap();
            let expected_spawns = if pre_cached { 0 } else { 1 };
            assert_eq!(da.spawns.load(Ordering::Relaxed), expected_spawns);
            let dlive = da.run_live_go_list(&denv).unwrap();
            assert_eq!(
                dfast, dlive,
                "demo/go-app fast-path must match live go list"
            );
            assert_eq!(dfast.len(), 4);
        }
    }

    #[test]
    fn go_fast_list_bails_out_fail_closed_on_every_nontrivial_condition() {
        if Command::new("go").arg("version").output().is_err() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_tmp(&tmp).unwrap();
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();

        let make_base_vars = |xdg: &Utf8Path| -> Vec<(OsString, OsString)> {
            let mut vars: Vec<(OsString, OsString)> = vec![
                ("HOME".into(), home.as_str().into()),
                ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
            ];
            for k in [
                "PATH",
                "GOPATH",
                "GOMODCACHE",
                "GOCACHE",
                "GOROOT",
                "GOTOOLCHAIN",
            ] {
                if let Some(v) = std::env::var_os(k) {
                    vars.push((k.into(), v));
                }
            }
            vars
        };

        let make_clean_mod = |name: &str| -> (Utf8PathBuf, Utf8PathBuf) {
            let proj = root.join(name).join("proj");
            let xdg = root.join(name).join("xdg");
            std::fs::create_dir_all(proj.join("a")).unwrap();
            std::fs::create_dir_all(&xdg).unwrap();
            std::fs::write(proj.join("go.mod"), "module example.com/bail\n\ngo 1.22\n").unwrap();
            std::fs::write(
                proj.join("a/a.go"),
                "package a\n\nfunc A() int { return 1 }\n",
            )
            .unwrap();
            std::fs::write(
                proj.join("a/a_test.go"),
                "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
            )
            .unwrap();
            (proj, xdg)
        };

        // Helper: verify scan bails out, list_test_files falls back to live go list (>= 2 spawns
        // when valid: go env + go list ./..., plus go list -m if direct go.mod also bails out),
        // and result matches live go list (Ok or Err).
        let assert_fallback_parity =
            |label: &str, proj: &Utf8Path, xdg: &Utf8Path, extra_env: &[(&str, &str)]| {
                let mut vars = make_base_vars(xdg);
                for (k, v) in extra_env {
                    vars.retain(|(ek, _)| ek != *k);
                    vars.push(((*k).into(), (*v).into()));
                }
                let env: ChildEnv = Some(vars);
                let adapter = GoAdapter::new(proj);
                assert!(
                    adapter.try_fast_list_scan(&env).is_err(),
                    "{label}: fast-path scanner must bail out"
                );
                let actual = adapter.list_test_files(&env);
                let spawns = adapter.spawns.load(Ordering::Relaxed);
                let live = adapter.run_live_go_list(&env);
                match (actual, live) {
                    (Ok(a), Ok(b)) => {
                        assert_eq!(a, b, "{label}: fallback result must match live go list");
                        assert!(
                            spawns >= 1,
                            "{label}: expected fallback to spawn live go list (got {spawns} spawns)"
                        );
                    }
                    (Err(_), Err(_)) => {
                        assert!(
                            spawns >= 1,
                            "{label}: error fallback must have invoked live go list"
                        );
                    }
                    (a, b) => panic!("{label}: fallback/live Ok-Err mismatch: {a:?} vs {b:?}"),
                }
            };

        // 1. //go:build directive (excludes file -> different test set).
        {
            let (proj, xdg) = make_clean_mod("go-build");
            std::fs::write(
                proj.join("a/a_test.go"),
                "//go:build never_set_tag\n\npackage a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
            )
            .unwrap();
            assert_fallback_parity("//go:build", &proj, &xdg, &[]);
        }

        // 2. // +build legacy directive.
        {
            let (proj, xdg) = make_clean_mod("plus-build");
            std::fs::write(
                proj.join("a/a_test.go"),
                "// +build never_set_tag\n\npackage a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
            )
            .unwrap();
            assert_fallback_parity("// +build", &proj, &xdg, &[]);
        }

        // 3a. //go:embed broken pattern (must return Err matching go list!).
        {
            let (proj, xdg) = make_clean_mod("embed-broken");
            std::fs::write(
                proj.join("a/a.go"),
                "package a\n\nimport \"embed\"\n\n//go:embed missing/*.txt\nvar f embed.FS\n",
            )
            .unwrap();
            assert_fallback_parity("//go:embed broken", &proj, &xdg, &[]);
        }

        // 3b. //go:embed non-trivial all: directory embed.
        {
            let (proj, xdg) = make_clean_mod("embed-all");
            std::fs::create_dir_all(proj.join("a/data")).unwrap();
            std::fs::write(proj.join("a/data/x.txt"), "hi\n").unwrap();
            std::fs::write(
                proj.join("a/a.go"),
                "package a\n\nimport \"embed\"\n\n//go:embed all:data\nvar f embed.FS\n",
            )
            .unwrap();
            assert_fallback_parity("//go:embed all:", &proj, &xdg, &[]);
        }

        // 3c. //go:embed in _test.go.
        {
            let (proj, xdg) = make_clean_mod("embed-test");
            std::fs::create_dir_all(proj.join("a/data")).unwrap();
            std::fs::write(proj.join("a/data/x.txt"), "hi\n").unwrap();
            std::fs::write(
                proj.join("a/a_test.go"),
                "package a\n\nimport (\n\t\"embed\"\n\t\"testing\"\n)\n\n//go:embed data/*.txt\nvar f embed.FS\n\nfunc TestA(t *testing.T) { _ = f }\n",
            )
            .unwrap();
            assert_fallback_parity("//go:embed in _test.go", &proj, &xdg, &[]);
        }

        // 4. import "C" (cgo).
        {
            let (proj, xdg) = make_clean_mod("cgo");
            std::fs::write(proj.join("a/a.go"), "package a\n\nimport \"C\"\n").unwrap();
            assert_fallback_parity("import C", &proj, &xdg, &[]);
        }

        // 5. GOFLAGS=-tags=... and GOFLAGS=-mod=vendor and GOFLAGS=-overlay=...
        {
            let (proj, xdg) = make_clean_mod("goflags-tags");
            assert_fallback_parity("GOFLAGS=-tags", &proj, &xdg, &[("GOFLAGS", "-tags=extra")]);
        }
        {
            let (proj, xdg) = make_clean_mod("goflags-mod-vendor");
            assert_fallback_parity(
                "GOFLAGS=-mod=vendor",
                &proj,
                &xdg,
                &[("GOFLAGS", "-mod=vendor")],
            );
        }
        {
            let (proj, xdg) = make_clean_mod("goflags-overlay");
            let ov = root.join("goflags-overlay/overlay.json");
            std::fs::write(&ov, r#"{"Replace":{}}"#).unwrap();
            assert_fallback_parity(
                "GOFLAGS=-overlay",
                &proj,
                &xdg,
                &[("GOFLAGS", &format!("-overlay={ov}"))],
            );
        }

        // 6a. Explicit GOWORK=/path/to/go.work.
        {
            let (proj, xdg) = make_clean_mod("gowork-env");
            let gw = root.join("gowork-env/custom.work");
            std::fs::write(&gw, "go 1.22\n\nuse ./proj\n").unwrap();
            assert_fallback_parity("GOWORK env", &proj, &xdg, &[("GOWORK", gw.as_str())]);
        }

        // 6b. Ancestor go.work file.
        {
            let (proj, xdg) = make_clean_mod("gowork-ancestor");
            std::fs::write(
                root.join("gowork-ancestor/go.work"),
                "go 1.22\n\nuse ./proj\n",
            )
            .unwrap();
            assert_fallback_parity("ancestor go.work", &proj, &xdg, &[]);
        }

        // 7. vendor/ directory present.
        {
            let (proj, xdg) = make_clean_mod("vendor-dir");
            std::fs::create_dir_all(proj.join("vendor")).unwrap();
            assert_fallback_parity("vendor/", &proj, &xdg, &[]);
        }

        // 8. Symlinks in module tree.
        #[cfg(unix)]
        {
            let (proj, xdg) = make_clean_mod("symlink");
            std::os::unix::fs::symlink(proj.join("go.mod"), proj.join("a/link.txt")).unwrap();
            assert_fallback_parity("symlink", &proj, &xdg, &[]);
        }

        // 9. OS/arch filename suffixes (*_linux.go, *_windows_test.go, *_amd64.go).
        for (tag, fname) in [
            ("suffix-windows-test", "a_windows_test.go"),
            ("suffix-linux", "a_linux.go"),
            ("suffix-amd64", "a_amd64.go"),
        ] {
            let (proj, xdg) = make_clean_mod(tag);
            std::fs::write(proj.join("a").join(fname), "package a\n").unwrap();
            assert_fallback_parity(tag, &proj, &xdg, &[]);
        }

        // 10. Nested go.mod submodule.
        {
            let (proj, xdg) = make_clean_mod("nested-gomod");
            std::fs::create_dir_all(proj.join("sub/p")).unwrap();
            std::fs::write(
                proj.join("sub/go.mod"),
                "module example.com/sub\n\ngo 1.22\n",
            )
            .unwrap();
            std::fs::write(proj.join("sub/p/p_test.go"), "package p\n").unwrap();
            assert_fallback_parity("nested go.mod", &proj, &xdg, &[]);
        }

        // 11. Syntax errors, mismatched package names, malformed go.mod, native C files.
        {
            let (proj, xdg) = make_clean_mod("syntax-pkg");
            std::fs::write(proj.join("a/a_test.go"), "packge a\n").unwrap();
            assert_fallback_parity("unparseable package header", &proj, &xdg, &[]);
        }
        {
            let (proj, xdg) = make_clean_mod("syntax-import");
            std::fs::write(
                proj.join("a/a_test.go"),
                "package a\n\nimport \"unterminated\n",
            )
            .unwrap();
            assert_fallback_parity("unterminated import", &proj, &xdg, &[]);
        }
        {
            let (proj, xdg) = make_clean_mod("mismatch-pkg");
            std::fs::write(proj.join("a/other.go"), "package b\n").unwrap();
            assert_fallback_parity("mismatched package names", &proj, &xdg, &[]);
        }
        {
            let (proj, xdg) = make_clean_mod("mismatch-xtest");
            std::fs::write(proj.join("a/a_test.go"), "package b_test\n").unwrap();
            assert_fallback_parity("mismatched xtest package", &proj, &xdg, &[]);
        }
        {
            let (proj, xdg) = make_clean_mod("broken-gomod");
            std::fs::write(
                proj.join("go.mod"),
                "module example.com/bail\n\ngo 1.22\nnot a directive\n",
            )
            .unwrap();
            assert_fallback_parity("broken go.mod", &proj, &xdg, &[]);
        }
        {
            let (proj, xdg) = make_clean_mod("native-c-file");
            std::fs::write(proj.join("a/helper.c"), "int x = 1;\n").unwrap();
            assert_fallback_parity("native .c file", &proj, &xdg, &[]);
        }

        // 12. Post-probe bailout when GOFLAGS is set via GOENV file (not process env).
        {
            let (proj, xdg) = make_clean_mod("goenv-goflags");
            let goenv_file = root.join("goenv-goflags/go.env");
            std::fs::write(&goenv_file, "GOFLAGS=-tags=fromfile\n").unwrap();
            let mut vars = make_base_vars(&xdg);
            vars.push(("GOENV".into(), goenv_file.as_str().into()));
            let env: ChildEnv = Some(vars);
            let adapter = GoAdapter::new(&proj);
            // Pre-flight cannot see GOENV file contents, so post-probe must catch it and fall back.
            assert!(adapter.try_fast_list_scan(&env).is_ok());
            let files = adapter.list_test_files(&env).unwrap();
            assert_eq!(
                adapter.spawns.load(Ordering::Relaxed),
                3,
                "GOFLAGS inside GOENV file must trigger post-probe fallback to live go list"
            );
            assert_eq!(files, adapter.run_live_go_list(&env).unwrap());
        }
    }

    #[test]
    fn go_probe_cmd_disables_telemetry_without_affecting_go_cmd() {
        let a = GoAdapter::new(Utf8Path::new("/nonexistent/proj"));
        let env: ChildEnv = Some(vec![("PATH".into(), "/usr/bin".into())]);
        let probe_cmd = a.go_probe_cmd(&env);
        let probe_envs: BTreeMap<String, Option<String>> = probe_cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|s| s.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(
            probe_envs.get("GOTELEMETRY").and_then(|v| v.as_deref()),
            Some("off")
        );
        assert_eq!(
            probe_envs
                .get("GO_TELEMETRY_CHILD")
                .and_then(|v| v.as_deref()),
            Some("2")
        );

        let run_cmd = a.go_cmd(&env);
        let run_envs: BTreeMap<String, Option<String>> = run_cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|s| s.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(!run_envs.contains_key("GOTELEMETRY"));
        assert!(!run_envs.contains_key("GO_TELEMETRY_CHILD"));
    }

    #[test]
    fn go_deps_cache_partial_hit_merges_and_preserves_test_embeds_both_orders() {
        if Command::new("go").arg("version").output().is_err() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_tmp(&tmp).unwrap();
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();

        let make_env = |xdg: &Utf8Path| -> ChildEnv {
            let mut vars: Vec<(OsString, OsString)> = vec![
                ("HOME".into(), home.as_str().into()),
                ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
            ];
            for k in [
                "PATH",
                "GOPATH",
                "GOMODCACHE",
                "GOCACHE",
                "GOROOT",
                "GOTOOLCHAIN",
            ] {
                if let Some(v) = std::env::var_os(k) {
                    vars.push((k.into(), v));
                }
            }
            Some(vars)
        };

        // Package `b` imports package `a`; `a_test.go` uses `//go:embed data/t.txt`.
        // `go list -e -deps -test ./b` lists `a` as a dependency WITHOUT resolving
        // `TestEmbedFiles`, while `go list -e -deps -test ./a` resolves `TestEmbedFiles`.
        // Verify BOTH warm orders (`a` -> `b` -> `a,b`, and `b` -> `a` -> `a,b`, plus
        // `a` -> `a,b,c`) produce exact parity against live `go list -e -deps -test`.
        let proj = root.join("proj");
        std::fs::create_dir_all(proj.join(".git")).unwrap();
        std::fs::create_dir_all(proj.join("a/data")).unwrap();
        std::fs::create_dir_all(proj.join("b")).unwrap();
        std::fs::create_dir_all(proj.join("c")).unwrap();
        std::fs::write(
            proj.join("go.mod"),
            "module example.com/merge\n\ngo 1.25.0\n",
        )
        .unwrap();
        std::fs::write(proj.join("a/data/t.txt"), "embedded-in-test\n").unwrap();
        std::fs::write(
            proj.join("a/a.go"),
            "package a\n\nfunc V() int { return 1 }\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("a/a_test.go"),
            "package a\n\nimport (\n\t_ \"embed\"\n\t\"testing\"\n)\n\n//go:embed data/t.txt\nvar s string\n\nfunc TestA(t *testing.T) { if len(s) == 0 || V() != 1 { t.Fatal() } }\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("b/b_test.go"),
            "package b\n\nimport (\n\t\"example.com/merge/a\"\n\t\"testing\"\n)\n\nfunc TestB(t *testing.T) { if a.V() != 1 { t.Fatal() } }\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("c/c_test.go"),
            "package c\n\nimport \"testing\"\n\nfunc TestC(t *testing.T) {}\n",
        )
        .unwrap();

        let all_pats: Vec<String> = ["./a", "./b", "./c"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let all_units: Vec<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();

        // Order 1: run `a`, then `b` (merges `b` without clobbering `a`'s TestEmbedFiles),
        // then `a,b` (0 spawns!), then `a,b,c` (partial hit: only `c` missed -> 1 spawn),
        // then `a,b,c` and `b` again (0 spawns!).
        let xdg1 = root.join("xdg1");
        std::fs::create_dir_all(&xdg1).unwrap();
        let env1 = make_env(&xdg1);
        let a1 = GoAdapter::new(&proj);
        assert_eq!(
            a1.run_collect(&["a".into()], &env1).unwrap().exit_code,
            Some(0)
        );
        let a2 = GoAdapter::new(&proj);
        assert_eq!(
            a2.run_collect(&["b".into()], &env1).unwrap().exit_code,
            Some(0)
        );
        assert_eq!(a2.spawns.load(Ordering::Relaxed), 1); // only go list ./b (probe hit)
        let a3 = GoAdapter::new(&proj);
        let out_ab = a3.run_collect(&["a".into(), "b".into()], &env1).unwrap();
        assert_eq!(out_ab.exit_code, Some(0));
        assert_eq!(
            a3.spawns.load(Ordering::Relaxed),
            0,
            "disjoint 1u(a) + 1u(b) -> 2u(a,b) must hit merged cache with 0 spawns"
        );
        let obs_a = out_ab.files.iter().find(|o| o.test_id == "a").unwrap();
        assert!(
            obs_a.modules.contains(&proj.join("a/data/t.txt")),
            "a's TestEmbedFiles must survive merge with b: {:?}",
            obs_a.modules
        );
        let a4 = GoAdapter::new(&proj);
        assert_eq!(
            a4.run_collect(&all_units, &env1).unwrap().exit_code,
            Some(0)
        );
        assert_eq!(a4.spawns.load(Ordering::Relaxed), 1); // only missing ./c listed
        let a5 = GoAdapter::new(&proj);
        let out_all = a5.run_collect(&all_units, &env1).unwrap();
        assert_eq!(out_all.exit_code, Some(0));
        assert_eq!(a5.spawns.load(Ordering::Relaxed), 0);

        // Compare cached analysis against live go list -e -deps -test for every package.
        let go1 = a5.probe(&env1).unwrap();
        let goroot = go1.vars.get("GOROOT").unwrap();
        let key1 = a5.go_deps_cache_key(&env1, &go1).unwrap();
        let digest = go_deps_tree_digest(&proj).unwrap();
        let cached1 = a5
            .read_deps_cache(&key1, &env1, &go1, &all_pats, &digest)
            .unwrap();
        let live = a5.list_deps(&all_pats, &env1).unwrap();
        let mc = golist::ModuleCheck::default();
        for pat in &all_pats {
            assert_eq!(
                golist::analyse(&cached1, pat, &proj, Utf8Path::new(goroot), &mc),
                golist::analyse(&live, pat, &proj, Utf8Path::new(goroot), &mc),
                "order 1 mismatch for {pat}"
            );
        }

        // Order 2: run `b` first (caches `a` as dep-only without TestEmbedFiles), then `a`
        // (must miss `a` and upgrade `a` to full target with TestEmbedFiles), then `a,b` (0 spawns!).
        let xdg2 = root.join("xdg2");
        std::fs::create_dir_all(&xdg2).unwrap();
        let env2 = make_env(&xdg2);
        let b1 = GoAdapter::new(&proj);
        assert_eq!(
            b1.run_collect(&["b".into()], &env2).unwrap().exit_code,
            Some(0)
        );
        let go2 = b1.probe(&env2).unwrap();
        let key2 = b1.go_deps_cache_key(&env2, &go2).unwrap();
        assert!(
            b1.read_deps_cache(&key2, &env2, &go2, &["./a".into()], &digest)
                .is_none(),
            "dep-only entry for a must NOT satisfy target lookup ./a"
        );
        let b2 = GoAdapter::new(&proj);
        assert_eq!(
            b2.run_collect(&["a".into()], &env2).unwrap().exit_code,
            Some(0)
        );
        assert_eq!(b2.spawns.load(Ordering::Relaxed), 1); // live go list ./a
        let b3 = GoAdapter::new(&proj);
        let out_ab2 = b3.run_collect(&["a".into(), "b".into()], &env2).unwrap();
        assert_eq!(out_ab2.exit_code, Some(0));
        assert_eq!(b3.spawns.load(Ordering::Relaxed), 0);
        let cached2 = b3
            .read_deps_cache(&key2, &env2, &go2, &["./a".into(), "./b".into()], &digest)
            .unwrap();
        for pat in ["./a", "./b"] {
            assert_eq!(
                golist::analyse(&cached2, pat, &proj, Utf8Path::new(goroot), &mc),
                golist::analyse(&live, pat, &proj, Utf8Path::new(goroot), &mc),
                "order 2 mismatch for {pat}"
            );
        }
    }

    #[test]
    fn go_overlay_cache_reuses_stable_dir_and_falls_back_fail_closed() {
        if Command::new("go").arg("version").output().is_err() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_tmp(&tmp).unwrap();
        let proj = root.join("proj");
        let xdg = root.join("xdg");
        let home = root.join("home");
        std::fs::create_dir_all(proj.join(".git")).unwrap();
        std::fs::create_dir_all(proj.join("a")).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(proj.join("go.mod"), "module example.com/ov\n\ngo 1.25.0\n").unwrap();
        std::fs::write(
            proj.join("a/a_test.go"),
            "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
        )
        .unwrap();

        let mut vars: Vec<(OsString, OsString)> = vec![
            ("HOME".into(), home.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
        ];
        for k in [
            "PATH",
            "GOPATH",
            "GOMODCACHE",
            "GOCACHE",
            "GOROOT",
            "GOTOOLCHAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(vars.clone());
        let adapter = GoAdapter::new(&proj);
        let go = adapter.probe(&env).unwrap();
        let goroot = go.vars.get("GOROOT").unwrap();
        let gomodcache = go.vars.get("GOMODCACHE").map(String::as_str).unwrap_or("");

        // 1. Cold prepare creates persistent cached overlay; warm prepare reuses exact same path.
        let ov1 = adapter.prepare_overlay(goroot, gomodcache, &env).unwrap();
        assert!(ov1._temp.is_none());
        assert!(ov1.hooks.is_ok());
        assert!(
            ov1.overlay_json
                .starts_with(xdg.join("vci").join(GO_OVERLAY_CACHE_BUCKET))
        );
        let ov2 = adapter.prepare_overlay(goroot, gomodcache, &env).unwrap();
        assert!(ov2._temp.is_none());
        assert_eq!(ov1.overlay_json, ov2.overlay_json);

        // 2. Corrupting overlay.json or removing a hook file triggers fail-closed rebuild.
        let ov_dir = ov1.overlay_json.parent().unwrap().to_owned();
        std::fs::write(&ov1.overlay_json, b"{corrupt").unwrap();
        let ov3 = adapter.prepare_overlay(goroot, gomodcache, &env).unwrap();
        assert!(ov3._temp.is_none());
        assert_eq!(ov3.overlay_json, ov1.overlay_json);
        let repaired = std::fs::read_to_string(&ov3.overlay_json).unwrap();
        assert!(repaired.contains("Replace"), "{repaired}");

        std::fs::remove_file(ov_dir.join("vci_testlog.go")).unwrap();
        let ov4 = adapter.prepare_overlay(goroot, gomodcache, &env).unwrap();
        assert!(ov4._temp.is_none());
        assert!(ov_dir.join("vci_testlog.go").is_file());

        // 3. VCI_GO_PROBE_CACHE=0 falls back to a temporary overlay directory.
        let mut off_vars = vars;
        off_vars.push(("VCI_GO_PROBE_CACHE".into(), "0".into()));
        let ov_off = adapter
            .prepare_overlay(goroot, gomodcache, &Some(off_vars))
            .unwrap();
        assert!(ov_off._temp.is_some());
        assert!(ov_off.hooks.is_ok());

        // 4. Broken GOROOT (missing hook anchor) never caches and preserves hooks Err taint.
        let fake_goroot = root.join("fake-goroot");
        std::fs::create_dir_all(fake_goroot.join("bin")).unwrap();
        std::fs::create_dir_all(fake_goroot.join("src/os")).unwrap();
        std::fs::create_dir_all(fake_goroot.join("src/time")).unwrap();
        std::fs::write(fake_goroot.join("bin").join(go_exe_name()), b"fake-go").unwrap();
        for rel in GO_OVERLAY_PATCHED_STDLIB {
            std::fs::write(fake_goroot.join("src").join(rel), "package broken\n").unwrap();
        }
        let ov_bad = adapter
            .prepare_overlay(fake_goroot.as_str(), gomodcache, &env)
            .unwrap();
        assert!(ov_bad._temp.is_some());
        assert!(ov_bad.hooks.is_err());
    }

    #[test]
    fn buildvcs_flag_detection_version_check_and_goflags_policy() {
        assert!(!go_supports_buildvcs(""));
        assert!(!go_supports_buildvcs("devel"));
        assert!(!go_supports_buildvcs("go1.17"));
        assert!(!go_supports_buildvcs("go1.17.13"));
        assert!(go_supports_buildvcs("go1.18"));
        assert!(go_supports_buildvcs("go1.18rc1"));
        assert!(go_supports_buildvcs("go1.22.0"));
        assert!(go_supports_buildvcs("go1.26.11"));
        assert!(go_supports_buildvcs("go2.0"));

        assert!(!goflags_sets_buildvcs(""));
        assert!(!goflags_sets_buildvcs("-tags=foo -race"));
        assert!(goflags_sets_buildvcs("-buildvcs=false"));
        assert!(goflags_sets_buildvcs("--buildvcs=false"));
        assert!(goflags_sets_buildvcs("-tags=foo -buildvcs"));
        assert!(goflags_sets_buildvcs("-buildvcs=auto"));

        assert!(unsupported_goflag("-buildvcs=false").is_none());
        assert!(unsupported_goflag("--buildvcs=false").is_none());
        assert!(unsupported_goflag("-buildvcs=0").is_none());
        assert!(unsupported_goflag("-buildvcs=auto").is_none());
        assert!(unsupported_goflag("-buildvcs").is_some());
        assert!(unsupported_goflag("-buildvcs=true").is_some());
        assert!(unsupported_goflag("--buildvcs=true").is_some());
        assert!(unsupported_goflag("-buildvcs=1").is_some());
        assert!(unsupported_goflag("-buildvcs=TRUE").is_some());
    }

    #[cfg(unix)]
    #[test]
    fn buildvcs_false_passed_on_go_list_and_go_test_and_not_duplicated() {
        use std::os::unix::fs::PermissionsExt as _;

        if Command::new("go").arg("version").output().is_err() {
            return;
        }
        let real_go = resolve_native_executable(&OsString::from("go"), &None)
            .expect("real go on PATH")
            .canonical_path;
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_tmp(&tmp).unwrap();
        let proj = root.join("proj");
        let xdg = root.join("xdg");
        let home = root.join("home");
        let argv_log = root.join("argv.log");
        std::fs::create_dir_all(proj.join(".git")).unwrap();
        std::fs::create_dir_all(proj.join("a")).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            proj.join("go.mod"),
            "module example.com/bvcs\n\ngo 1.25.0\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("a/a_test.go"),
            "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
        )
        .unwrap();

        let wrapper = root.join("go-wrap.sh");
        std::fs::write(
            &wrapper,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
                argv_log.as_str(),
                real_go
            ),
        )
        .unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut base_vars: Vec<(OsString, OsString)> = vec![
            ("HOME".into(), home.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
            ("VCI_GO_PROBE_CACHE".into(), "0".into()),
        ];
        for k in [
            "PATH",
            "GOPATH",
            "GOMODCACHE",
            "GOCACHE",
            "GOROOT",
            "GOTOOLCHAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                base_vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(base_vars.clone());

        let mut adapter = GoAdapter::new(&proj);
        adapter.go = wrapper.as_str().into();

        // 1. run_collect passes -buildvcs=false to both `go test` and `go list -e -deps -test`.
        let out = adapter.run_collect(&["a".into()], &env).unwrap();
        assert_eq!(out.exit_code, Some(0));
        // 2. run_live_go_list passes -buildvcs=false.
        let listed = adapter.run_live_go_list(&env).unwrap();
        assert_eq!(listed.len(), 1);
        // 3. run_plain passes -buildvcs=false.
        assert_eq!(adapter.run_plain(&["a".into()], &env).unwrap(), Some(0));

        let lines: Vec<String> = std::fs::read_to_string(&argv_log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        let test_lines: Vec<&String> = lines.iter().filter(|l| l.starts_with("test ")).collect();
        let list_lines: Vec<&String> = lines.iter().filter(|l| l.starts_with("list ")).collect();
        assert_eq!(
            test_lines.len(),
            2,
            "expected run_collect + run_plain: {lines:?}"
        );
        assert!(
            test_lines.iter().all(|l| l.contains("-buildvcs=false")),
            "go test must pass -buildvcs=false: {test_lines:?}"
        );
        assert_eq!(
            list_lines.len(),
            2,
            "expected list_deps + run_live_go_list: {lines:?}"
        );
        assert!(
            list_lines.iter().all(|l| l.contains("-buildvcs=false")),
            "go list must pass -buildvcs=false: {list_lines:?}"
        );

        // 4. When GOFLAGS already sets -buildvcs=false, go test must not duplicate the flag.
        std::fs::write(&argv_log, "").unwrap();
        let mut gf_vars = base_vars;
        gf_vars.push(("GOFLAGS".into(), "-buildvcs=false".into()));
        let gf_env: ChildEnv = Some(gf_vars);
        let mut adapter2 = GoAdapter::new(&proj);
        adapter2.go = wrapper.as_str().into();
        let out2 = adapter2.run_collect(&["a".into()], &gf_env).unwrap();
        assert_eq!(out2.exit_code, Some(0));
        let lines2: Vec<String> = std::fs::read_to_string(&argv_log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        let test_line = lines2
            .iter()
            .find(|l| l.starts_with("test "))
            .expect("expected go test invocation");
        assert!(
            !test_line.contains("-buildvcs=false"),
            "go test must not duplicate -buildvcs when GOFLAGS already sets it: {test_line}"
        );
    }

    #[test]
    fn go_deps_header_cache_hits_on_body_edits_and_fails_closed_on_directives() {
        if Command::new("go").arg("version").output().is_err() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_tmp(&tmp).unwrap();
        let xdg = root.join("xdg");
        let home = root.join("home");
        let proj = root.join("proj");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(proj.join(".git")).unwrap();
        std::fs::create_dir_all(proj.join("a")).unwrap();
        std::fs::create_dir_all(proj.join("c/data")).unwrap();

        let orig_a = "// Package a docs.\npackage a\n\nfunc F() int { return 1 }\n";
        let orig_a_test = "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) { if F() != 1 { t.Fatal() } }\n";
        let orig_tagged = format!(
            "//go:build {}\n\npackage a\n\nfunc TagVal() int {{ return 10 }}\n",
            std::env::consts::OS
        );
        let orig_c =
            "package c\n\nimport _ \"embed\"\n\n//go:embed data/*.txt\nvar s string\n\nvar _ = s\n";
        let orig_c_test = "package c\n\nimport \"testing\"\n\nfunc TestC(t *testing.T) {}\n";
        std::fs::write(proj.join("go.mod"), "module example.com/hdr\n\ngo 1.25.0\n").unwrap();
        std::fs::write(proj.join("a/a.go"), orig_a).unwrap();
        std::fs::write(proj.join("a/a_test.go"), orig_a_test).unwrap();
        std::fs::write(proj.join("a/tagged.go"), &orig_tagged).unwrap();
        std::fs::write(proj.join("c/c.go"), orig_c).unwrap();
        std::fs::write(proj.join("c/data/x.txt"), "x").unwrap();
        std::fs::write(proj.join("c/c_test.go"), orig_c_test).unwrap();

        let mut vars: Vec<(OsString, OsString)> = vec![
            ("HOME".into(), home.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
        ];
        for k in [
            "PATH",
            "GOPATH",
            "GOMODCACHE",
            "GOCACHE",
            "GOROOT",
            "GOTOOLCHAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(vars);
        let units: Vec<String> = vec!["a".into(), "c".into()];

        // Warm go-deps-v2 cache.
        let a0 = GoAdapter::new(&proj);
        assert_eq!(a0.run_collect(&units, &env).unwrap().exit_code, Some(0));
        let d0 = go_deps_tree_digest(&proj).unwrap();

        // 1. Body edit + comment edit + test body/name edit + floating-point literal in body:
        //    digest stays identical, warm run hits go-deps-v2 with 0 helper spawns, AND
        //    live golist::analyse still detects the new floating-point literal in the body!
        std::fs::write(
            proj.join("a/a.go"),
            "// Updated doc comment.\npackage a\n\nfunc F() int { _ = 1.5; return 2 }\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("a/a_test.go"),
            "package a\n\nimport \"testing\"\n\nfunc TestARenamed(t *testing.T) { if F() != 2 || TagVal() != 10 { t.Fatal() } }\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("a/tagged.go"),
            format!(
                "//go:build {}\n\npackage a\n\nfunc TagVal() int {{ return 10 }}\n// trailing comment\n",
                std::env::consts::OS
            ),
        )
        .unwrap();
        assert_eq!(go_deps_tree_digest(&proj).unwrap(), d0);
        let a1 = GoAdapter::new(&proj);
        let out1 = a1.run_collect(&["a".into()], &env).unwrap();
        assert_eq!(out1.exit_code, Some(0));
        assert_eq!(
            a1.spawns.load(Ordering::Relaxed),
            0,
            "body/comment edits must hit go-deps-v2 with 0 spawns"
        );
        assert!(
            out1.files[0]
                .arch_specific
                .iter()
                .any(|s| s.contains("floating point in a.go")),
            "live body scan must still detect new float literal on cache hit: {:?}",
            out1.files[0].arch_specific
        );

        // Restore baseline files.
        std::fs::write(proj.join("a/a.go"), orig_a).unwrap();
        std::fs::write(proj.join("a/a_test.go"), orig_a_test).unwrap();
        std::fs::write(proj.join("a/tagged.go"), &orig_tagged).unwrap();
        assert_eq!(go_deps_tree_digest(&proj).unwrap(), d0);

        // 2. Changing //go:build constraint invalidates digest fail-closed.
        std::fs::write(
            proj.join("a/tagged.go"),
            "//go:build plan9\n\npackage a\n\nfunc TagVal() int { return 10 }\n",
        )
        .unwrap();
        assert_ne!(go_deps_tree_digest(&proj).unwrap(), d0);
        std::fs::write(proj.join("a/tagged.go"), &orig_tagged).unwrap();

        // 3. Adding // +build constraint invalidates digest fail-closed.
        std::fs::write(
            proj.join("a/a.go"),
            "// +build ignore\n\npackage a\n\nfunc F() int { return 1 }\n",
        )
        .unwrap();
        assert_ne!(go_deps_tree_digest(&proj).unwrap(), d0);
        std::fs::write(proj.join("a/a.go"), orig_a).unwrap();

        // 4. Changing package clause (package a -> package a_test) invalidates digest.
        std::fs::write(
            proj.join("a/a_test.go"),
            "package a_test\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
        )
        .unwrap();
        assert_ne!(go_deps_tree_digest(&proj).unwrap(), d0);
        std::fs::write(proj.join("a/a_test.go"), orig_a_test).unwrap();

        // 5. Adding //go:embed, //go:debug, //go:linkname, or //line in body invalidates digest.
        for extra in [
            "\n//go:embed data/*.txt\nvar _ string\n",
            "\n//go:debug panicnil=1\n",
            "\n//go:linkname foo bar\n",
            "\n//line fake.go:1\n",
        ] {
            std::fs::write(proj.join("a/a.go"), format!("{orig_a}{extra}")).unwrap();
            assert_ne!(
                go_deps_tree_digest(&proj).unwrap(),
                d0,
                "adding directive {extra:?} must invalidate digest"
            );
        }
        std::fs::write(proj.join("a/a.go"), orig_a).unwrap();

        // 6. Editing an existing //go:embed file invalidates digest (full-bytes fallback).
        std::fs::write(
            proj.join("c/c.go"),
            format!("{orig_c}\n// edit embed file\n"),
        )
        .unwrap();
        assert_ne!(go_deps_tree_digest(&proj).unwrap(), d0);
        std::fs::write(proj.join("c/c.go"), orig_c).unwrap();

        // 7. Adding import "C" or #cgo bails out completely (returns None -> live go list).
        std::fs::write(
            proj.join("a/a.go"),
            "package a\n\nimport \"C\"\n\nfunc F() int { return 1 }\n",
        )
        .unwrap();
        assert!(go_deps_tree_digest(&proj).is_none());
        std::fs::write(
            proj.join("a/a.go"),
            "package a\n\n// #cgo LDFLAGS: -lm\nfunc F() int { return 1 }\n",
        )
        .unwrap();
        assert!(go_deps_tree_digest(&proj).is_none());
        std::fs::write(proj.join("a/a.go"), orig_a).unwrap();

        // 8. Corrupted header syntax falls back to FullBytes and invalidates digest.
        std::fs::write(proj.join("a/a.go"), "package ???\n").unwrap();
        assert_ne!(go_deps_tree_digest(&proj).unwrap(), d0);
    }

    #[test]
    fn go_direct_gomod_matches_live_go_list_and_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8Path::from_path(tmp.path()).unwrap();
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();

        let make_env = |xdg: &Utf8Path, extra: &[(&str, &str)]| -> ChildEnv {
            let mut vars: Vec<(OsString, OsString)> = vec![
                ("HOME".into(), home.as_str().into()),
                ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
            ];
            for k in [
                "PATH",
                "GOPATH",
                "GOMODCACHE",
                "GOCACHE",
                "GOROOT",
                "GOTOOLCHAIN",
            ] {
                if let Some(v) = std::env::var_os(k) {
                    vars.push((k.into(), v));
                }
            }
            for (k, v) in extra {
                vars.retain(|(ek, _)| ek != *k);
                vars.push(((*k).into(), (*v).into()));
            }
            Some(vars)
        };

        // Helper: populate a fake GOMODCACHE entry with a valid .mod + .info and return its h1: sum line.
        let write_cached_mod =
            |modcache: &Utf8Path, path: &str, version: &str, body: &str| -> String {
                let ep = golist::escape_go_module_str(path).unwrap();
                let ev = golist::escape_go_module_str(version).unwrap();
                let dir = modcache.join("cache/download").join(ep).join("@v");
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join(format!("{ev}.mod")), body).unwrap();
                std::fs::write(
                    dir.join(format!("{ev}.info")),
                    format!("{{\"Version\":\"{version}\",\"Time\":\"2024-01-01T00:00:00Z\"}}\n"),
                )
                .unwrap();
                let h1 = golist::gomod_h1_hash(body.as_bytes());
                format!("{path} {version}/go.mod {h1}\n")
            };

        // 1. Clean 0-require module (no go.sum needed): hits direct env + direct go.mod with 0 spawns
        //    and matches live `go list -m -json all` byte-for-byte.
        {
            let proj = root.join("zero-req");
            let xdg = root.join("xdg-zero-req");
            std::fs::create_dir_all(proj.join("a")).unwrap();
            std::fs::create_dir_all(&xdg).unwrap();
            std::fs::write(
                proj.join("go.mod"),
                "module example.com/zero\n\ngo 1.22.0\n",
            )
            .unwrap();
            std::fs::write(proj.join("a/a.go"), "package a\n").unwrap();
            let env = make_env(&xdg, &[]);
            let a = GoAdapter::new(&proj);
            let direct = a.installed_externals(&env).unwrap().unwrap();
            assert_eq!(
                a.spawns.load(Ordering::Relaxed),
                0,
                "zero-require module must resolve via direct env + direct go.mod with 0 go spawns"
            );
            let live = a.run_live_go_list_modules(&env).unwrap();
            assert_eq!(direct, live);
        }

        // 2. Real demo/go-app (with `require golang.org/x/sync v0.20.0` + `go.sum`):
        //    prime GOMODCACHE via live `go list -m`, then verify a fresh cold-XDG adapter
        //    resolves directly with strictly 0 spawns and matches live byte-for-byte.
        {
            let demo = Utf8Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("demo/go-app");
            let xdg_prime = root.join("xdg-demo-prime");
            let xdg_cold = root.join("xdg-demo-cold");
            std::fs::create_dir_all(&xdg_prime).unwrap();
            std::fs::create_dir_all(&xdg_cold).unwrap();
            let env_prime = make_env(&xdg_prime, &[]);
            let live = GoAdapter::new(&demo)
                .run_live_go_list_modules(&env_prime)
                .unwrap();

            let env_cold = make_env(&xdg_cold, &[]);
            let a = GoAdapter::new(&demo);
            let direct = a.installed_externals(&env_cold).unwrap().unwrap();
            assert_eq!(direct, live, "demo/go-app direct go.mod must match live");
            assert_eq!(
                a.spawns.load(Ordering::Relaxed),
                0,
                "demo/go-app with primed GOMODCACHE must resolve via direct env + direct go.mod in 0 spawns"
            );
        }

        // 3. Synthetic multi-dep transitive graph with uppercase module path escaping + indirect dep:
        //    matches live `go list -m -json all` with strictly 0 spawns.
        {
            let proj = root.join("multi-dep");
            let xdg = root.join("xdg-multi-dep");
            let modcache = root.join("modcache-multi");
            std::fs::create_dir_all(proj.join("p")).unwrap();
            std::fs::create_dir_all(&xdg).unwrap();
            std::fs::create_dir_all(&modcache).unwrap();

            let sum_a = write_cached_mod(
                &modcache,
                "example.com/UpperMod/pkgA",
                "v1.2.3",
                "module example.com/UpperMod/pkgA\n\ngo 1.21\n\nrequire example.com/leaf v0.4.0\n",
            );
            let sum_b = write_cached_mod(
                &modcache,
                "example.com/leaf",
                "v0.4.0",
                "module example.com/leaf\n\ngo 1.20.0\n",
            );
            std::fs::write(
                proj.join("go.mod"),
                "module example.com/multi\n\ngo 1.22.0\n\nrequire (\n\texample.com/UpperMod/pkgA v1.2.3\n\texample.com/leaf v0.4.0 // indirect\n)\n",
            )
            .unwrap();
            std::fs::write(proj.join("go.sum"), format!("{sum_a}{sum_b}")).unwrap();
            std::fs::write(proj.join("p/p.go"), "package p\n").unwrap();

            let env = make_env(
                &xdg,
                &[
                    ("GOMODCACHE", modcache.as_str()),
                    ("GOPROXY", "off"),
                    ("GOSUMDB", "off"),
                ],
            );
            let a = GoAdapter::new(&proj);
            let direct = a.installed_externals(&env).unwrap().unwrap();
            assert_eq!(
                a.spawns.load(Ordering::Relaxed),
                0,
                "transitive clean module with uppercase escaping must hit direct env + direct go.mod in 0 spawns"
            );
            let live = a.run_live_go_list_modules(&env).unwrap();
            assert_eq!(direct, live);
        }

        // Helper: verify direct go.mod bails out fail-closed and `installed_externals` matches live
        // (either Ok == Ok with >= 1 spawn, or Err == Err).
        let assert_bailout = |label: &str,
                              proj: &Utf8Path,
                              xdg: &Utf8Path,
                              extra: &[(&str, &str)]| {
            let env = make_env(xdg, extra);
            let a = GoAdapter::new(proj);
            let actual = a.installed_externals(&env);
            let spawns = a.spawns.load(Ordering::Relaxed);
            let live = a.run_live_go_list_modules(&env);
            match (actual, live) {
                (Ok(Some(ext)), Ok(live_ext)) => {
                    assert_eq!(ext, live_ext, "{label}: fallback must match live");
                    assert!(
                        spawns >= 1,
                        "{label}: expected direct go.mod bailout to spawn go list -m (got {spawns} spawns)"
                    );
                }
                (Err(_), Err(_)) => {
                    assert!(
                        spawns >= 1,
                        "{label}: expected error bailout to spawn go list -m (got {spawns} spawns)"
                    );
                }
                (a, b) => panic!("{label}: Ok/Err mismatch: direct/fallback={a:?} vs live={b:?}"),
            }
        };

        // 4. Fail-closed bailout matrix:
        //    a) replace directive
        {
            let proj = root.join("bail-replace");
            let xdg = root.join("xdg-bail-replace");
            std::fs::create_dir_all(proj.join("localdep")).unwrap();
            std::fs::create_dir_all(&xdg).unwrap();
            std::fs::write(
                proj.join("localdep/go.mod"),
                "module example.com/localdep\n\ngo 1.21\n",
            )
            .unwrap();
            std::fs::write(
                proj.join("go.mod"),
                "module example.com/root\n\ngo 1.21\n\nrequire example.com/localdep v0.0.0\n\nreplace example.com/localdep => ./localdep\n",
            )
            .unwrap();
            assert_bailout("replace", &proj, &xdg, &[]);
        }

        //    b) exclude directive
        {
            let proj = root.join("bail-exclude");
            let xdg = root.join("xdg-bail-exclude");
            std::fs::create_dir_all(&proj).unwrap();
            std::fs::create_dir_all(&xdg).unwrap();
            std::fs::write(
                proj.join("go.mod"),
                "module example.com/root\n\ngo 1.21\n\nexclude example.com/old v0.1.0\n",
            )
            .unwrap();
            assert_bailout("exclude", &proj, &xdg, &[]);
        }

        //    c) retract directive
        {
            let proj = root.join("bail-retract");
            let xdg = root.join("xdg-bail-retract");
            std::fs::create_dir_all(&proj).unwrap();
            std::fs::create_dir_all(&xdg).unwrap();
            std::fs::write(
                proj.join("go.mod"),
                "module example.com/root\n\ngo 1.21\n\nretract v0.0.1\n",
            )
            .unwrap();
            assert_bailout("retract", &proj, &xdg, &[]);
        }

        //    d) toolchain directive
        {
            let proj = root.join("bail-toolchain");
            let xdg = root.join("xdg-bail-toolchain");
            std::fs::create_dir_all(&proj).unwrap();
            std::fs::create_dir_all(&xdg).unwrap();
            std::fs::write(
                proj.join("go.mod"),
                "module example.com/root\n\ngo 1.21\n\ntoolchain go1.21.0\n",
            )
            .unwrap();
            assert_bailout("toolchain", &proj, &xdg, &[("GOTOOLCHAIN", "local")]);
        }

        //    e) vendor/ directory present
        {
            let proj = root.join("bail-vendor");
            let xdg = root.join("xdg-bail-vendor");
            std::fs::create_dir_all(proj.join("vendor")).unwrap();
            std::fs::create_dir_all(&xdg).unwrap();
            std::fs::write(proj.join("go.mod"), "module example.com/root\n\ngo 1.21\n").unwrap();
            std::fs::write(proj.join("vendor/modules.txt"), "## explicit; go 1.21\n").unwrap();
            assert_bailout("vendor", &proj, &xdg, &[]);
        }

        //    f) go.work present in parent directory
        {
            let ws = root.join("bail-gowork");
            let proj = ws.join("mod");
            let xdg = root.join("xdg-bail-gowork");
            std::fs::create_dir_all(&proj).unwrap();
            std::fs::create_dir_all(&xdg).unwrap();
            std::fs::write(ws.join("go.work"), "go 1.21\n\nuse ./mod\n").unwrap();
            std::fs::write(proj.join("go.mod"), "module example.com/root\n\ngo 1.21\n").unwrap();
            assert_bailout("go.work", &proj, &xdg, &[]);
        }

        //    g) GOFLAGS set
        {
            let proj = root.join("bail-goflags");
            let xdg = root.join("xdg-bail-goflags");
            std::fs::create_dir_all(&proj).unwrap();
            std::fs::create_dir_all(&xdg).unwrap();
            std::fs::write(proj.join("go.mod"), "module example.com/root\n\ngo 1.21\n").unwrap();
            assert_bailout("GOFLAGS", &proj, &xdg, &[("GOFLAGS", "-mod=readonly")]);
        }

        //    h) GOENV file setting GOFLAGS
        {
            let proj = root.join("bail-goenv");
            let xdg = root.join("xdg-bail-goenv");
            let goenv = root.join("goenv-file");
            std::fs::create_dir_all(&proj).unwrap();
            std::fs::create_dir_all(&xdg).unwrap();
            std::fs::write(proj.join("go.mod"), "module example.com/root\n\ngo 1.21\n").unwrap();
            std::fs::write(&goenv, "GOFLAGS=-mod=readonly\n").unwrap();
            assert_bailout("GOENV-GOFLAGS", &proj, &xdg, &[("GOENV", goenv.as_str())]);
        }

        //    i) Missing go.sum when require is non-empty -> both error
        {
            let proj = root.join("bail-missing-gosum");
            let xdg = root.join("xdg-bail-missing-gosum");
            let modcache = root.join("modcache-missing-gosum");
            std::fs::create_dir_all(&proj).unwrap();
            std::fs::create_dir_all(&xdg).unwrap();
            let _ = write_cached_mod(
                &modcache,
                "example.com/dep",
                "v1.0.0",
                "module example.com/dep\n\ngo 1.21\n",
            );
            std::fs::write(
                proj.join("go.mod"),
                "module example.com/root\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
            )
            .unwrap();
            assert_bailout(
                "missing-gosum",
                &proj,
                &xdg,
                &[
                    ("GOMODCACHE", modcache.as_str()),
                    ("GOPROXY", "off"),
                    ("GOSUMDB", "off"),
                ],
            );
        }

        //    j) Tampered go.sum hash -> both error
        {
            let proj = root.join("bail-tampered-gosum");
            let xdg = root.join("xdg-bail-tampered-gosum");
            let modcache = root.join("modcache-tampered-gosum");
            std::fs::create_dir_all(&proj).unwrap();
            std::fs::create_dir_all(&xdg).unwrap();
            let _ = write_cached_mod(
                &modcache,
                "example.com/dep",
                "v1.0.0",
                "module example.com/dep\n\ngo 1.21\n",
            );
            std::fs::write(
                proj.join("go.mod"),
                "module example.com/root\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
            )
            .unwrap();
            std::fs::write(
                proj.join("go.sum"),
                "example.com/dep v1.0.0/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
            )
            .unwrap();
            assert_bailout(
                "tampered-gosum",
                &proj,
                &xdg,
                &[
                    ("GOMODCACHE", modcache.as_str()),
                    ("GOPROXY", "off"),
                    ("GOSUMDB", "off"),
                ],
            );
        }

        //    k) Dep go version > root go version (including 1.25.0 > 1.25) -> both error
        {
            let proj = root.join("bail-dep-gover");
            let xdg = root.join("xdg-bail-dep-gover");
            let modcache = root.join("modcache-dep-gover");
            std::fs::create_dir_all(&proj).unwrap();
            std::fs::create_dir_all(&xdg).unwrap();
            let sum = write_cached_mod(
                &modcache,
                "example.com/dep",
                "v1.0.0",
                "module example.com/dep\n\ngo 1.25.0\n",
            );
            std::fs::write(
                proj.join("go.mod"),
                "module example.com/root\n\ngo 1.25\n\nrequire example.com/dep v1.0.0\n",
            )
            .unwrap();
            std::fs::write(proj.join("go.sum"), sum).unwrap();
            assert_bailout(
                "dep-gover-gt-root",
                &proj,
                &xdg,
                &[
                    ("GOMODCACHE", modcache.as_str()),
                    ("GOPROXY", "off"),
                    ("GOSUMDB", "off"),
                ],
            );
        }

        //    l) Root go version > runner version with GOTOOLCHAIN=local -> both error
        {
            let proj = root.join("bail-root-gover");
            let xdg = root.join("xdg-bail-root-gover");
            std::fs::create_dir_all(&proj).unwrap();
            std::fs::create_dir_all(&xdg).unwrap();
            std::fs::write(
                proj.join("go.mod"),
                "module example.com/root\n\ngo 1.99.0\n",
            )
            .unwrap();
            assert_bailout(
                "root-gover-gt-runner",
                &proj,
                &xdg,
                &[("GOTOOLCHAIN", "local")],
            );
        }

        //    m) Transitive dep missing from root go.mod -> bails out and both error under -mod=readonly
        {
            let proj = root.join("bail-missing-trans");
            let xdg = root.join("xdg-bail-missing-trans");
            let modcache = root.join("modcache-missing-trans");
            std::fs::create_dir_all(&proj).unwrap();
            std::fs::create_dir_all(&xdg).unwrap();
            let sum_a = write_cached_mod(
                &modcache,
                "example.com/depA",
                "v1.0.0",
                "module example.com/depA\n\ngo 1.21\n\nrequire example.com/depB v0.1.0\n",
            );
            let sum_b = write_cached_mod(
                &modcache,
                "example.com/depB",
                "v0.1.0",
                "module example.com/depB\n\ngo 1.21\n",
            );
            std::fs::write(
                proj.join("go.mod"),
                "module example.com/root\n\ngo 1.22.0\n\nrequire example.com/depA v1.0.0\n",
            )
            .unwrap();
            std::fs::write(proj.join("go.sum"), format!("{sum_a}{sum_b}")).unwrap();
            assert_bailout(
                "missing-transitive-dep",
                &proj,
                &xdg,
                &[
                    ("GOMODCACHE", modcache.as_str()),
                    ("GOPROXY", "off"),
                    ("GOSUMDB", "off"),
                ],
            );
        }
    }

    #[test]
    fn go_overlay_stat_cache_hits_and_fails_closed_on_tamper() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8Path::from_path(tmp.path()).unwrap();
        let proj = root.join("proj");
        let home = root.join("home");
        let xdg = root.join("xdg");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::write(
            proj.join("go.mod"),
            "module example.com/ovstat\n\ngo 1.21\n",
        )
        .unwrap();

        let mut vars: Vec<(OsString, OsString)> = vec![
            ("HOME".into(), home.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
        ];
        for k in [
            "PATH",
            "GOPATH",
            "GOMODCACHE",
            "GOCACHE",
            "GOROOT",
            "GOTOOLCHAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(vars);

        let a = GoAdapter::new(&proj);
        let probe = a.probe(&env).unwrap();
        let goroot = probe.vars.get("GOROOT").unwrap().as_str();
        let gomodcache = probe
            .vars
            .get("GOMODCACHE")
            .map(String::as_str)
            .unwrap_or("");
        let go_id = a.resolve_go_bin_id_cached(&env).unwrap();
        let goroot_check = a
            .capture_goroot_check_with_hint(goroot, Some(&go_id))
            .unwrap();
        let expected_key = overlay_cache_key(goroot, &goroot_check).unwrap();

        // Cold build creates cache dir with overlay.json, manifest.json, and stat.json.
        let p1 = a
            .prepare_overlay_with_hint(goroot, gomodcache, &env, Some(&go_id))
            .unwrap();
        assert!(p1._temp.is_none(), "expected cached overlay");
        let entry_dir = p1.overlay_json.parent().unwrap().to_owned();
        let stat_path = entry_dir.join(GO_OVERLAY_STAT_FILE);
        assert!(stat_path.is_file(), "cold build must write stat.json");

        // Warm verification hits the Unix stat fast path without full SHA-256 re-hashing.
        #[cfg(unix)]
        assert!(
            matches!(
                verify_cached_overlay_outcome(&entry_dir, &expected_key, goroot),
                OverlayVerifyOutcome::StatHit
            ),
            "warm overlay verification must hit stat.json fast path"
        );

        // Deleting stat.json falls back fail-closed to FullHashHit and refreshes stat.json!
        std::fs::remove_file(&stat_path).unwrap();
        assert!(
            matches!(
                verify_cached_overlay_outcome(&entry_dir, &expected_key, goroot),
                OverlayVerifyOutcome::FullHashHit
            ),
            "missing stat.json must fall back to full SHA-256 verification"
        );
        assert!(
            stat_path.is_file(),
            "FullHashHit must refresh stat.json for subsequent warm runs"
        );
        #[cfg(unix)]
        assert!(matches!(
            verify_cached_overlay_outcome(&entry_dir, &expected_key, goroot),
            OverlayVerifyOutcome::StatHit
        ));

        // Corrupting stat.json falls back fail-closed to FullHashHit and rewrites stat.json.
        std::fs::write(&stat_path, "{corrupt").unwrap();
        assert!(matches!(
            verify_cached_overlay_outcome(&entry_dir, &expected_key, goroot),
            OverlayVerifyOutcome::FullHashHit
        ));
        #[cfg(unix)]
        assert!(matches!(
            verify_cached_overlay_outcome(&entry_dir, &expected_key, goroot),
            OverlayVerifyOutcome::StatHit
        ));

        // Tampering with a cached hook file with an identical byte length (mtime/ctime changes):
        // stat fast path MUST miss, full SHA-256 check MUST fail, and prepare_overlay rebuilds cleanly.
        let hooked_file = std::fs::read_dir(&entry_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| Utf8PathBuf::from_path_buf(e.path()).unwrap())
            .find(|p| p.extension() == Some("go"))
            .expect("cached overlay dir must contain hooked .go files");
        let orig_bytes = std::fs::read(&hooked_file).unwrap();
        let mut tampered = orig_bytes.clone();
        tampered[0] = if tampered[0] == b'/' { b' ' } else { b'/' };
        assert_eq!(tampered.len(), orig_bytes.len());
        // Bump mtime explicitly by +2s if needed so even same-tick writes change stat.
        std::fs::write(&hooked_file, &tampered).unwrap();
        assert!(
            matches!(
                verify_cached_overlay_outcome(&entry_dir, &expected_key, goroot),
                OverlayVerifyOutcome::Miss
            ),
            "same-length tampered hook file must fail verification (Miss)"
        );
        let p2 = a
            .prepare_overlay_with_hint(goroot, gomodcache, &env, Some(&go_id))
            .unwrap();
        assert_eq!(p2.overlay_json, p1.overlay_json);
        assert_eq!(
            std::fs::read(&hooked_file).unwrap(),
            orig_bytes,
            "prepare_overlay must atomically rebuild tampered cache entry"
        );

        // Symlinked stat.json is rejected by stat_fingerprint_no_follow (falls back to FullHashHit
        // and atomically replaces the symlink with a regular file).
        #[cfg(unix)]
        {
            let target = root.join("symlink-stat.json");
            std::fs::copy(&stat_path, &target).unwrap();
            std::fs::remove_file(&stat_path).unwrap();
            std::os::unix::fs::symlink(&target, &stat_path).unwrap();
            assert!(
                matches!(
                    verify_cached_overlay_outcome(&entry_dir, &expected_key, goroot),
                    OverlayVerifyOutcome::FullHashHit
                ),
                "symlinked stat.json must not stat-hit"
            );
            assert!(
                !std::fs::symlink_metadata(&stat_path)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "refreshed stat.json must be a regular file, not a symlink"
            );
        }

        // Symlinked overlay.json is rejected completely (Miss).
        #[cfg(unix)]
        {
            let target = root.join("symlink-overlay.json");
            std::fs::copy(&p1.overlay_json, &target).unwrap();
            std::fs::remove_file(&p1.overlay_json).unwrap();
            std::os::unix::fs::symlink(&target, &p1.overlay_json).unwrap();
            assert!(
                matches!(
                    verify_cached_overlay_outcome(&entry_dir, &expected_key, goroot),
                    OverlayVerifyOutcome::Miss
                ),
                "symlinked overlay.json must fail verification"
            );
        }
    }

    #[test]
    fn go_direct_env_matches_live_go_env_field_for_field_and_fails_closed() {
        if Command::new("go").arg("version").output().is_err() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_tmp(&tmp).unwrap();
        let proj = root.join("proj");
        let home = root.join("home");
        let xdg_cache = root.join("xdg-cache");
        let xdg_cfg = root.join("xdg-cfg");
        std::fs::create_dir_all(proj.join("a")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&xdg_cache).unwrap();
        std::fs::create_dir_all(&xdg_cfg).unwrap();
        std::fs::write(
            proj.join("go.mod"),
            "module example.com/directenv\n\ngo 1.22\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("a/a_test.go"),
            "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
        )
        .unwrap();

        let make_env = |extra: &[(&str, &str)]| -> ChildEnv {
            let mut vars: Vec<(OsString, OsString)> = vec![
                ("HOME".into(), home.as_str().into()),
                ("XDG_CACHE_HOME".into(), xdg_cache.as_str().into()),
                ("XDG_CONFIG_HOME".into(), xdg_cfg.as_str().into()),
            ];
            for k in ["PATH", "GOCACHE"] {
                if let Some(v) = std::env::var_os(k) {
                    vars.push((k.into(), v));
                }
            }
            for (k, v) in extra {
                vars.retain(|(ek, _)| ek != *k);
                vars.push(((*k).into(), (*v).into()));
            }
            Some(vars)
        };

        let live_go_env = |dir: &Utf8Path, env: &ChildEnv| -> Result<GoEnv, AdapterError> {
            let a = GoAdapter::new(dir);
            let mut cmd = a.go_probe_cmd(env);
            cmd.args(["env", "-json"]).args(GO_ENV_VARS);
            let out = a.output(&mut cmd)?;
            let v: BTreeMap<String, String> =
                serde_json::from_slice(&out.stdout).expect("live go env -json");
            a.build_go_env_from_vars(v, false)
        };

        // 1. Exact field-for-field identity across all 23 GO_ENV_VARS + ToolVersions
        //    under default $HOME/go/pkg/mod, explicit GOPATH, explicit GOMODCACHE,
        //    GOENV=off, GOTOOLCHAIN=auto/local, GO111MODULE=on, and empty default go/env.
        let custom_gopath = root.join("custom-gopath");
        let custom_modcache = root.join("custom-modcache");
        let empty_default_goenv = xdg_cfg.join("go/env");
        std::fs::create_dir_all(empty_default_goenv.parent().unwrap()).unwrap();
        std::fs::write(&empty_default_goenv, "").unwrap();

        let direct_cases: &[(&str, &[(&str, &str)])] = &[
            ("default_home_empty_goenv", &[]),
            ("explicit_gopath", &[("GOPATH", custom_gopath.as_str())]),
            (
                "explicit_gopath_trailing_slash",
                &[("GOPATH", &format!("{custom_gopath}/"))],
            ),
            (
                "explicit_gomodcache",
                &[("GOMODCACHE", custom_modcache.as_str())],
            ),
            ("goenv_off", &[("GOENV", "off")]),
            ("gotoolchain_auto", &[("GOTOOLCHAIN", "auto")]),
            ("gotoolchain_local", &[("GOTOOLCHAIN", "local")]),
            ("go111module_on", &[("GO111MODULE", "on")]),
            ("cgo_enabled_0", &[("CGO_ENABLED", "0")]),
            ("cgo_enabled_1", &[("CGO_ENABLED", "1")]),
        ];

        for (label, extra) in direct_cases {
            let env = make_env(extra);
            let a = GoAdapter::new(&proj);
            let direct_raw = direct_env::try_direct_go_env(
                &a.go,
                &a.project_dir,
                a.project_dir_is_canonical,
                &env,
                None,
                None,
            );
            assert!(
                direct_raw.is_ok(),
                "{label}: expected try_direct_go_env Ok, got {direct_raw:?}"
            );
            let probed = a.probe(&env).unwrap();
            assert_eq!(
                a.spawns.load(Ordering::Relaxed),
                0,
                "{label}: direct probe must incur 0 go spawns"
            );
            let live = live_go_env(&proj, &env).unwrap();
            assert_eq!(
                probed.vars, live.vars,
                "{label}: GO_ENV_VARS must match live go env -json field-for-field"
            );
            assert_eq!(
                probed.versions, live.versions,
                "{label}: ToolVersions must match live go env -json exactly"
            );
        }

        // Remove empty default go/env so remaining tests start clean.
        std::fs::remove_file(&empty_default_goenv).unwrap();

        // 2. Real demo/go-app exact field-for-field identity (when host Go >= demo go.mod version).
        let demo = Utf8Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("demo/go-app");
        if demo.join("go.mod").is_file() {
            let env = make_env(&[]);
            let a = GoAdapter::new(&demo);
            let live = live_go_env(&demo, &env).unwrap();
            let probed = a.probe(&env).unwrap();
            assert_eq!(probed.vars, live.vars, "demo/go-app vars mismatch");
            assert_eq!(
                probed.versions, live.versions,
                "demo/go-app versions mismatch"
            );
            if direct_env::try_direct_go_env(
                &a.go,
                &a.project_dir,
                a.project_dir_is_canonical,
                &env,
                None,
                None,
            )
            .is_ok()
            {
                assert_eq!(a.spawns.load(Ordering::Relaxed), 0);
            }
        }

        // 3. Fail-closed bailout on override env vars (matching live go env on fallback).
        let goroot = live_go_env(&proj, &make_env(&[]))
            .unwrap()
            .vars
            .get("GOROOT")
            .cloned()
            .unwrap();
        let explicit_goenv_file = root.join("explicit.goenv");
        std::fs::write(&explicit_goenv_file, "GOFLAGS=-trimpath\n").unwrap();
        let nonexistent_goenv = root.join("nonexistent.goenv");

        type EnvBailoutCase<'a> = (&'a str, &'a [(&'a str, &'a str)], bool);
        let env_bailout_cases: &[EnvBailoutCase<'_>] = &[
            (
                "explicit_goenv_nonempty",
                &[("GOENV", explicit_goenv_file.as_str())],
                true,
            ),
            (
                "explicit_goenv_missing",
                &[("GOENV", nonexistent_goenv.as_str())],
                true,
            ),
            ("goflags", &[("GOFLAGS", "-trimpath")], true),
            ("gowork_off", &[("GOWORK", "off")], true),
            ("goroot", &[("GOROOT", goroot.as_str())], true),
            ("cgo_enabled_nonbinary", &[("CGO_ENABLED", "true")], true),
            ("cgo_cflags", &[("CGO_CFLAGS", "-O2")], true),
            ("cgo_cppflags", &[("CGO_CPPFLAGS", "-DFOO=1")], true),
            ("cgo_cxxflags", &[("CGO_CXXFLAGS", "-O2")], true),
            ("cgo_fflags", &[("CGO_FFLAGS", "-O2")], true),
            ("cgo_ldflags", &[("CGO_LDFLAGS", "-lm")], true),
            ("cc", &[("CC", "gcc")], true),
            ("cxx", &[("CXX", "g++")], true),
            ("goexperiment", &[("GOEXPERIMENT", "fieldtrack")], true),
            ("gofips140", &[("GOFIPS140", "off")], true),
            ("godebug", &[("GODEBUG", "http2debug=1")], true),
            ("goprivate", &[("GOPRIVATE", "example.com/*")], true),
            ("goamd64", &[("GOAMD64", "v2")], true),
            ("go111module_off", &[("GO111MODULE", "off")], false),
            ("goos_cross", &[("GOOS", "plan9")], false),
            ("goarch_cross", &[("GOARCH", "wasm")], false),
            ("gotoolchain_pinned", &[("GOTOOLCHAIN", "go1.99.0")], false),
        ];

        for (label, extra, expect_probe_ok) in env_bailout_cases {
            let env = make_env(extra);
            let a = GoAdapter::new(&proj);
            assert!(
                direct_env::try_direct_go_env(
                    &a.go,
                    &a.project_dir,
                    a.project_dir_is_canonical,
                    &env,
                    None,
                    None,
                )
                .is_err(),
                "{label}: try_direct_go_env must bail out fail-closed"
            );
            if *expect_probe_ok {
                let mut disabled_env = env.clone().unwrap();
                disabled_env.push(("VCI_GO_PROBE_CACHE".into(), "0".into()));
                let fallback_env = Some(disabled_env);
                let probed = a.probe(&fallback_env).unwrap();
                assert_eq!(
                    a.spawns.load(Ordering::Relaxed),
                    1,
                    "{label}: fallback must spawn live go env -json"
                );
                let live = live_go_env(&proj, &fallback_env).unwrap();
                assert_eq!(probed.vars, live.vars, "{label}: fallback vars mismatch");
                assert_eq!(
                    probed.versions, live.versions,
                    "{label}: fallback versions mismatch"
                );
            }
        }

        // 4. Non-empty default user go/env file bails out fail-closed.
        {
            std::fs::write(&empty_default_goenv, "GOFLAGS=-trimpath\n").unwrap();
            let env = make_env(&[("VCI_GO_PROBE_CACHE", "0")]);
            let a = GoAdapter::new(&proj);
            assert!(
                direct_env::try_direct_go_env(
                    &a.go,
                    &a.project_dir,
                    a.project_dir_is_canonical,
                    &env,
                    None,
                    None,
                )
                .is_err(),
                "non-empty default user go/env must bail out"
            );
            let probed = a.probe(&env).unwrap();
            assert_eq!(a.spawns.load(Ordering::Relaxed), 1);
            let live = live_go_env(&proj, &env).unwrap();
            assert_eq!(probed.vars, live.vars);
            assert_eq!(probed.versions, live.versions);
            std::fs::remove_file(&empty_default_goenv).unwrap();
        }

        // 5. go.work file in project dir and ancestor dir bails out fail-closed.
        {
            let ws_root = root.join("ws");
            let ws_mod = ws_root.join("sub");
            std::fs::create_dir_all(ws_mod.join("a")).unwrap();
            std::fs::write(ws_root.join("go.work"), "go 1.22\n\nuse ./sub\n").unwrap();
            std::fs::write(ws_mod.join("go.mod"), "module example.com/sub\n\ngo 1.22\n").unwrap();
            std::fs::write(ws_mod.join("a/a.go"), "package a\n").unwrap();
            let env = make_env(&[("VCI_GO_PROBE_CACHE", "0")]);
            let a = GoAdapter::new(&ws_mod);
            assert!(
                direct_env::try_direct_go_env(
                    &a.go,
                    &a.project_dir,
                    a.project_dir_is_canonical,
                    &env,
                    None,
                    None,
                )
                .is_err(),
                "ancestor go.work must bail out"
            );
            let probed = a.probe(&env).unwrap();
            assert_eq!(a.spawns.load(Ordering::Relaxed), 1);
            let live = live_go_env(&ws_mod, &env).unwrap();
            assert_eq!(probed.vars, live.vars);
            assert_eq!(probed.versions, live.versions);
        }

        // 6. go.mod with toolchain directive or newer go version bails out fail-closed.
        for (label, gomod) in [
            (
                "toolchain_directive",
                "module example.com/tc\n\ngo 1.22\n\ntoolchain go1.99.0\n",
            ),
            (
                "newer_go_version",
                "module example.com/newer\n\ngo 1.99.0\n",
            ),
        ] {
            let dir = root.join(label);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("go.mod"), gomod).unwrap();
            let a = GoAdapter::new(&dir);
            let env = make_env(&[]);
            assert!(
                direct_env::try_direct_go_env(
                    &a.go,
                    &a.project_dir,
                    a.project_dir_is_canonical,
                    &env,
                    None,
                    None,
                )
                .is_err(),
                "{label}: try_direct_go_env must bail out"
            );
        }

        // 7. Missing go.mod bails out fail-closed.
        {
            let nomod = root.join("nomod");
            std::fs::create_dir_all(&nomod).unwrap();
            let a = GoAdapter::new(&nomod);
            let env = make_env(&[]);
            assert!(
                direct_env::try_direct_go_env(
                    &a.go,
                    &a.project_dir,
                    a.project_dir_is_canonical,
                    &env,
                    None,
                    None,
                )
                .is_err()
            );
        }

        // 8. Wrapper script around `go` (non-ELF shim) and missing GOROOT/VERSION bail out fail-closed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let wrap_dir = root.join("wrap/bin");
            std::fs::create_dir_all(&wrap_dir).unwrap();
            let real_go = Path::new(&goroot).join("bin/go");
            let wrap = wrap_dir.join("go");
            std::fs::write(
                &wrap,
                format!("#!/bin/sh\nexec {} \"$@\"\n", real_go.display()),
            )
            .unwrap();
            let mut perms = std::fs::metadata(&wrap).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&wrap, perms).unwrap();
            let env = make_env(&[("VCI_GO_PROBE_CACHE", "0")]);
            assert!(
                direct_env::try_direct_go_env(wrap.as_os_str(), &proj, true, &env, None, None,)
                    .is_err(),
                "shell script wrapper must fail closed"
            );

            // Fake GOROOT with real go binary copied into bin/go but missing VERSION.
            let fake_goroot = root.join("fake-goroot");
            std::fs::create_dir_all(fake_goroot.join("bin")).unwrap();
            std::fs::create_dir_all(fake_goroot.join("pkg/tool").join(format!(
                "{}_{}",
                std::env::consts::OS,
                match std::env::consts::ARCH {
                    "x86_64" => "amd64",
                    "aarch64" => "arm64",
                    other => other,
                }
            )))
            .unwrap();
            let fake_go = fake_goroot.join("bin/go");
            std::fs::copy(&real_go, &fake_go).unwrap();
            assert!(
                direct_env::try_direct_go_env(fake_go.as_os_str(), &proj, true, &env, None, None,)
                    .is_err(),
                "missing GOROOT/VERSION must fail closed"
            );
            std::fs::write(fake_goroot.join("VERSION"), "not-a-go-version\n").unwrap();
            assert!(
                direct_env::try_direct_go_env(fake_go.as_os_str(), &proj, true, &env, None, None,)
                    .is_err(),
                "unexpected GOROOT/VERSION must fail closed"
            );
        }
    }

    #[test]
    fn go_ancestor_cache_fails_closed_on_symlinks_and_single_flights_concurrent_probe() {
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_tmp(&tmp).unwrap();
        let xdg = root.join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();

        // 1. Clean module: concurrent list_test_files + tool_versions + installed_externals
        //    shares cached ancestor/vendor/go.mod scan & single-flight probe with 0 spawns.
        let clean = root.join("clean");
        std::fs::create_dir_all(clean.join("a")).unwrap();
        std::fs::write(
            clean.join("go.mod"),
            "module example.com/clean\n\ngo 1.22\n",
        )
        .unwrap();
        std::fs::write(
            clean.join("a/a_test.go"),
            "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
        )
        .unwrap();
        let mut vars: Vec<(OsString, OsString)> = Vec::new();
        for k in ["PATH", "HOME", "GOPATH", "GOMODCACHE", "GOROOT"] {
            if let Some(v) = std::env::var_os(k) {
                vars.push((k.into(), v));
            }
        }
        vars.push(("XDG_CACHE_HOME".into(), xdg.as_str().into()));
        let env: ChildEnv = Some(vars);

        let a = GoAdapter::new(&clean);
        std::thread::scope(|sc| {
            let h1 = sc.spawn(|| a.list_test_files(&env).unwrap());
            let h2 = sc.spawn(|| {
                let tv = a.tool_versions_with_env(&env).unwrap();
                let ext = a.installed_externals(&env).unwrap().unwrap();
                (tv, ext)
            });
            let files = h1.join().unwrap();
            let (tv, ext) = h2.join().unwrap();
            assert_eq!(files.len(), 1);
            assert!(!tv.runner.is_empty());
            assert!(ext.is_empty());
        });
        assert_eq!(
            a.spawns.load(Ordering::Relaxed),
            0,
            "concurrent direct GoAdapter pass must complete with 0 go spawns"
        );
        assert!(!a.has_ancestor_go_work());
        assert!(!a.has_vendor_dir());
        assert!(a.direct_go_mod_bytes().is_some());

        // 2. Symlinked ancestor go.work, symlinked vendor, and symlinked go.mod all fail closed.
        #[cfg(unix)]
        {
            let target_file = root.join("target.txt");
            std::fs::write(&target_file, "go 1.22\n").unwrap();

            let ws_sym = root.join("sym-work/proj");
            std::fs::create_dir_all(&ws_sym).unwrap();
            std::fs::write(ws_sym.join("go.mod"), "module example.com/sw\n\ngo 1.22\n").unwrap();
            std::os::unix::fs::symlink(&target_file, root.join("sym-work/go.work")).unwrap();
            let a_sw = GoAdapter::new(&ws_sym);
            assert!(
                a_sw.has_ancestor_go_work(),
                "symlinked ancestor go.work must fail closed"
            );
            assert!(a_sw.fast_list_env_ok_cached(&env).is_err());

            let v_sym = root.join("sym-vendor");
            std::fs::create_dir_all(&v_sym).unwrap();
            std::fs::write(v_sym.join("go.mod"), "module example.com/sv\n\ngo 1.22\n").unwrap();
            std::os::unix::fs::symlink(&target_file, v_sym.join("vendor")).unwrap();
            let a_sv = GoAdapter::new(&v_sym);
            assert!(
                a_sv.has_vendor_dir(),
                "symlinked vendor entry must fail closed"
            );
            assert!(a_sv.fast_list_env_ok_cached(&env).is_err());

            let m_sym = root.join("sym-mod");
            std::fs::create_dir_all(&m_sym).unwrap();
            std::os::unix::fs::symlink(clean.join("go.mod"), m_sym.join("go.mod")).unwrap();
            let a_sm = GoAdapter::new(&m_sym);
            assert!(
                a_sm.direct_go_mod_bytes().is_none(),
                "symlinked go.mod must fail closed to None"
            );
        }
    }

    #[test]
    fn go_vendor_gowork_and_git_repo_dedup_parity() {
        if Command::new("go").arg("version").output().is_err() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_tmp(&tmp).unwrap();
        let repo = root.join("repo");
        let proj = repo.join("demo/go-app");
        let xdg = root.join("xdg");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(proj.join("a")).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::write(proj.join("go.mod"), "module example.com/dedup\n\ngo 1.22\n").unwrap();
        std::fs::write(
            proj.join("a/a_test.go"),
            "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
        )
        .unwrap();

        let mut vars: Vec<(OsString, OsString)> = Vec::new();
        for k in ["PATH", "HOME", "GOPATH", "GOMODCACHE", "GOROOT"] {
            if let Some(v) = std::env::var_os(k) {
                vars.push((k.into(), v));
            }
        }
        vars.push(("XDG_CACHE_HOME".into(), xdg.as_str().into()));
        let env: ChildEnv = Some(vars);

        let a = GoAdapter::new(&proj);
        // `repo_root` and `git_repo` stay lazy until a cache/fallback path needs them.
        assert!(a.repo_root.get().is_none());
        assert_eq!(a.repo_root(), repo);
        // `git_repo` stays lazy until `cache_dirs_for` needs it.
        assert!(a.git_repo.get().is_none());

        // `go_cache_key_parts_with_hints` must produce byte-identical cache keys
        // whether hints are pre-populated or probed live, and populate OnceLocks.
        assert!(a.ancestor_go_work.get().is_none());
        assert!(a.vendor_present.get().is_none());
        let live_key = a
            .go_cache_key_parts(&env)
            .unwrap()
            .finish_tagged(&a, GO_PROBE_CACHE_TAG);
        assert_eq!(a.ancestor_go_work.get(), Some(&false));
        assert_eq!(a.vendor_present.get(), Some(&false));

        let hinted_key = a
            .go_cache_key_parts_with_hints(&env, true, true)
            .unwrap()
            .finish_tagged(&a, GO_PROBE_CACHE_TAG);
        assert_eq!(live_key, hinted_key);

        // `direct_gomod_precheck` succeeds with `cache_parts = None` using cached
        // `has_ancestor_go_work` / `has_vendor_dir`.
        assert!(a.direct_gomod_precheck(&env, None).is_ok());

        // `cache_dirs_for` lazily populates `self.git_repo` and matches `probe_cache_dirs`.
        let dirs = a.cache_dirs_for(&env, "bkt", false);
        assert_eq!(dirs, probe_cache_dirs(&proj, &proj, &env, "bkt"));
        assert_eq!(
            a.git_repo
                .get()
                .and_then(|g| g.as_ref())
                .map(|g| &g.common_dir),
            Some(&repo.join(".git"))
        );

        // Verify vendor/go.work presence still fails closed on a fresh adapter.
        std::fs::create_dir_all(proj.join("vendor")).unwrap();
        let a_vendor = GoAdapter::new(&proj);
        assert!(a_vendor.direct_gomod_precheck(&env, None).is_err());
        assert_eq!(a_vendor.vendor_present.get(), Some(&true));
        std::fs::remove_dir_all(proj.join("vendor")).unwrap();

        std::fs::write(repo.join("go.work"), "go 1.22\n\nuse ./demo/go-app\n").unwrap();
        let a_work = GoAdapter::new(&proj);
        assert!(a_work.direct_gomod_precheck(&env, None).is_err());
        assert_eq!(a_work.ancestor_go_work.get(), Some(&true));

        // GOWORK=off bypasses ancestor go.work check without failing.
        let mut gowork_off_vars = env.clone().unwrap();
        gowork_off_vars.push(("GOWORK".into(), "off".into()));
        let env_off: ChildEnv = Some(gowork_off_vars);
        let a_off = GoAdapter::new(&proj);
        assert!(a_off.direct_gomod_precheck(&env_off, None).is_ok());
        assert!(
            a_off.ancestor_go_work.get().is_none(),
            "GOWORK=off should not unnecessarily walk ancestors for go.work"
        );
    }

    #[test]
    fn memoizes_root_entries_repo_root_go_work_sum_and_embed_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo = root.join("repo");
        let proj = repo.join("demo/go-app");
        let xdg = root.join("xdg");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(proj.join("c/data")).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::write(proj.join("go.mod"), "module example.com/memo\n\ngo 1.22\n").unwrap();
        std::fs::write(proj.join("c/data/msg.txt"), "hello\n").unwrap();
        std::fs::write(
            proj.join("c/c.go"),
            "package c\n\nimport _ \"embed\"\n\n//go:embed data/*.txt\nvar msg string\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("c/c_test.go"),
            "package c\n\nimport \"testing\"\n\nfunc TestC(t *testing.T) { _ = msg }\n",
        )
        .unwrap();

        let mut vars: Vec<(OsString, OsString)> = Vec::new();
        for k in ["PATH", "HOME", "GOPATH", "GOMODCACHE", "GOROOT"] {
            if let Some(v) = std::env::var_os(k) {
                vars.push((k.into(), v));
            }
        }
        vars.push(("XDG_CACHE_HOME".into(), xdg.as_str().into()));
        let env: ChildEnv = Some(vars);

        let a = GoAdapter::new(&proj);
        assert!(a.repo_root.get().is_none());
        assert!(a.root_entries.get().is_none());
        assert!(a.ancestor_go_work.get().is_none());
        assert!(a.ancestor_go_work_sum.get().is_none());
        assert!(a.vendor_present.get().is_none());

        // Fast-list precheck populates root_entries + vendor_present + ancestor_go_work
        // while keeping repo_root and git_repo untouched.
        assert!(!a.has_vendor_dir());
        assert!(!a.has_ancestor_go_work());
        assert!(a.root_entries.get().is_some());
        assert!(a.repo_root.get().is_none());
        assert!(a.git_repo.get().is_none());

        // Embed dir cache matches live scan_module_test_dirs.
        let go_mod_bytes = a.direct_go_mod_bytes().unwrap();
        let preloaded = golist::scan_module_test_dirs_with_gomod(
            &proj,
            Some(&go_mod_bytes),
            Some(false),
            a.root_entries(),
            GO_LIST_MAX_DIRS,
            GO_LIST_MAX_GO_FILES,
            GO_LIST_MAX_GO_BYTES,
        )
        .unwrap();
        let live = golist::scan_module_test_dirs(
            &proj,
            GO_LIST_MAX_DIRS,
            GO_LIST_MAX_GO_FILES,
            GO_LIST_MAX_GO_BYTES,
        )
        .unwrap();
        assert_eq!(preloaded, live);
        assert_eq!(preloaded, vec![proj.join("c")]);

        // Nested go.mod inside embed dir fails closed even via dir_cache.
        std::fs::write(proj.join("c/data/go.mod"), "module example.com/nested\n").unwrap();
        assert!(
            golist::scan_module_test_dirs_with_gomod(
                &proj,
                Some(&go_mod_bytes),
                Some(false),
                a.root_entries(),
                GO_LIST_MAX_DIRS,
                GO_LIST_MAX_GO_FILES,
                GO_LIST_MAX_GO_BYTES,
            )
            .is_err()
        );
        std::fs::remove_file(proj.join("c/data/go.mod")).unwrap();

        // go_cache_key_parts_with_hints memoizes ancestor_go_work_sum and changes
        // the key when go.work.sum is added in an ancestor on a fresh adapter.
        let key_no_sum = a
            .go_cache_key_parts(&env)
            .unwrap()
            .finish_tagged(&a, GO_PROBE_CACHE_TAG);
        assert_eq!(a.ancestor_go_work_sum.get(), Some(&false));
        let key_hinted = a
            .go_cache_key_parts_with_hints(&env, true, true)
            .unwrap()
            .finish_tagged(&a, GO_PROBE_CACHE_TAG);
        assert_eq!(key_no_sum, key_hinted);

        std::fs::write(repo.join("go.work.sum"), "example.com/x v1.0.0 h1:abc=\n").unwrap();
        let a_sum = GoAdapter::new(&proj);
        let key_with_sum = a_sum
            .go_cache_key_parts(&env)
            .unwrap()
            .finish_tagged(&a_sum, GO_PROBE_CACHE_TAG);
        assert_eq!(a_sum.ancestor_go_work_sum.get(), Some(&true));
        assert_ne!(key_no_sum, key_with_sum);
    }

    #[cfg(unix)]
    #[test]
    fn fstat_dir_and_file_readers_match_metadata_and_reject_symlinks_and_racy_stamps() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let reg = sub.join("hello.go");
        std::fs::write(&reg, "package sub\n").unwrap();

        // 1. fstat-captured file/dir stamps must fail the racy-mtime guard fail-closed
        //    whenever `now` is within the racy window of mtime/ctime.
        let (fresh_file_fp, fresh_bytes) =
            read_regular_non_symlink_with_stat(reg.as_std_path()).unwrap();
        assert_eq!(fresh_bytes, b"package sub\n");
        let (fresh_dir_fp, fresh_entries) = read_dir_entries_fast_with_stat(&sub).unwrap();
        assert!(
            fresh_entries
                .iter()
                .any(|(name, kind)| name == "hello.go" && *kind == DirEntryKind::File)
        );
        assert!(
            !scan_cache::stat_is_stable_for_cache(
                &fresh_file_fp,
                (fresh_file_fp.mtime_sec, fresh_file_fp.mtime_nsec),
            ),
            "racy file fstat stamp must fail closed"
        );
        assert!(
            !scan_cache::stat_is_stable_for_cache(
                &fresh_dir_fp,
                (fresh_dir_fp.mtime_sec, fresh_dir_fp.mtime_nsec),
            ),
            "racy dir fstat stamp must fail closed"
        );

        // 2. Exact StatFingerprint parity with std::fs::symlink_metadata.
        let meta_file = std::fs::symlink_metadata(reg.as_std_path()).unwrap();
        let meta_dir = std::fs::symlink_metadata(sub.as_std_path()).unwrap();
        assert_eq!(fresh_file_fp, stat_fingerprint_from_meta(&meta_file));
        assert_eq!(fresh_dir_fp, stat_fingerprint_from_meta(&meta_dir));

        // 3. Symlinks and wrong file types fail closed atomically via O_NOFOLLOW | O_DIRECTORY + fstat.
        let link_file = root.join("link.go");
        let link_dir = root.join("link_sub");
        symlink(reg.as_std_path(), link_file.as_std_path()).unwrap();
        symlink(sub.as_std_path(), link_dir.as_std_path()).unwrap();

        assert_eq!(
            read_regular_non_symlink_with_stat(link_file.as_std_path()).unwrap_err(),
            RegularReadErr::NotRegular,
            "symlinked regular file must fail closed"
        );
        assert_eq!(
            read_regular_non_symlink_with_stat(sub.as_std_path()).unwrap_err(),
            RegularReadErr::NotRegular,
            "directory opened via regular reader must fail closed"
        );
        assert_eq!(
            read_regular_non_symlink_with_stat(root.join("missing.go").as_std_path()).unwrap_err(),
            RegularReadErr::NotFound
        );
        assert!(
            read_dir_entries_fast_with_stat(&link_dir).is_err(),
            "symlinked directory must fail closed via O_NOFOLLOW | O_DIRECTORY"
        );
        assert!(
            read_dir_entries_fast_with_stat(&reg).is_err(),
            "regular file opened via dir reader must fail closed"
        );

        // Symlink inside directory is reported as DirEntryKind::Symlink.
        let inner_link = sub.join("alias.go");
        symlink(reg.as_std_path(), inner_link.as_std_path()).unwrap();
        let (_, entries_with_link) = read_dir_entries_fast_with_stat(&sub).unwrap();
        assert!(
            entries_with_link
                .iter()
                .any(|(name, kind)| name == "alias.go" && *kind == DirEntryKind::Symlink)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dirfd_scope_openat_and_16k_getdents64_soundness() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let pkg = root.join("pkg");
        std::fs::create_dir(&pkg).unwrap();

        // Populate enough entries to span > 16 KiB of dirents and verify
        // multi-call 16 KiB getdents64 pagination + openat(pkg_dir_fd, ...).
        let mut expected_names = Vec::new();
        for i in 0..600usize {
            let name = format!("generated_go_source_entry_{i:04}.go");
            let body = format!("package pkg\n// entry {i}\n");
            std::fs::write(pkg.join(&name), body).unwrap();
            expected_names.push(name);
        }
        let link = pkg.join("link_inside.go");
        symlink(
            pkg.join(&expected_names[0]).as_std_path(),
            link.as_std_path(),
        )
        .unwrap();

        // Also verify files in the 8 KiB..32 KiB range read cleanly via openat.
        let mid_file = pkg.join("mid_20k.go");
        let mid_bytes = vec![b'x'; 20 * 1024];
        std::fs::write(&mid_file, &mid_bytes).unwrap();

        {
            let _scope = dirfd_scope::GoDirFdScope::enter();
            let (_root_fp, root_entries) = read_dir_entries_fast_with_stat(&root).unwrap();
            assert!(
                root_entries
                    .iter()
                    .any(|(n, k)| n == "pkg" && *k == DirEntryKind::Dir)
            );
            assert!(dirfd_scope::has_cached_dir(root.as_std_path()));

            let (_pkg_fp, pkg_entries) = read_dir_entries_fast_with_stat(&pkg).unwrap();
            assert!(dirfd_scope::has_cached_dir(pkg.as_std_path()));
            assert_eq!(pkg_entries.len(), 602);
            assert!(
                pkg_entries
                    .iter()
                    .any(|(n, k)| n == "link_inside.go" && *k == DirEntryKind::Symlink)
            );

            // Regular reads under `pkg` go through openat(pkg_dir_fd, ...).
            let (fp0, bytes0) =
                read_regular_non_symlink_with_stat(pkg.join(&expected_names[0]).as_std_path())
                    .unwrap();
            let meta0 = std::fs::symlink_metadata(pkg.join(&expected_names[0])).unwrap();
            assert_eq!(fp0, stat_fingerprint_from_meta(&meta0));
            assert_eq!(bytes0, b"package pkg\n// entry 0\n");

            let (_mid_fp, read_mid) =
                read_regular_non_symlink_with_stat(mid_file.as_std_path()).unwrap();
            assert_eq!(read_mid, mid_bytes);

            // Symlinks still fail closed with NotRegular via openat(O_NOFOLLOW).
            assert_eq!(
                read_regular_non_symlink_with_stat(link.as_std_path()).unwrap_err(),
                RegularReadErr::NotRegular
            );
            assert_eq!(
                read_regular_non_symlink_with_stat(pkg.join("absent.go").as_std_path())
                    .unwrap_err(),
                RegularReadErr::NotFound
            );
        }

        // Scope drop must immediately release cached directory fds.
        assert!(!dirfd_scope::has_cached_dir(root.as_std_path()));
        assert!(!dirfd_scope::has_cached_dir(pkg.as_std_path()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stat_free_regular_reader_handles_sizes_symlinks_dirs_fifos_and_special_devices() {
        use std::ffi::CString;
        use std::io::Write as _;
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();

        let empty = root.join("empty.go");
        std::fs::write(&empty, b"").unwrap();
        assert_eq!(
            read_regular_non_symlink_bytes_err(empty.as_std_path()).unwrap(),
            b""
        );

        let small = root.join("small.go");
        std::fs::write(&small, b"package small\n").unwrap();
        assert_eq!(
            read_regular_non_symlink_bytes_err(small.as_std_path()).unwrap(),
            b"package small\n"
        );

        // Boundary sizes around SMALL_STACK_CAP (32 KiB): 32 KiB - 1, exact
        // 32 KiB, and > 32 KiB with non-repeating byte pattern so a missing
        // `lseek` after `pread` would fail immediately.
        for size in [
            SMALL_STACK_CAP - 1,
            SMALL_STACK_CAP,
            SMALL_STACK_CAP * 2 + 137,
        ] {
            let p = root.join(format!("file_{size}.go"));
            let expected: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
            std::fs::write(&p, &expected).unwrap();
            let got = read_regular_non_symlink_bytes_err(p.as_std_path()).unwrap();
            assert_eq!(got.len(), expected.len(), "size mismatch for {size}");
            assert_eq!(got, expected, "content mismatch for {size}");
            let got_str = read_regular_non_symlink_bytes(p.as_std_path()).unwrap();
            assert_eq!(got_str, expected);
        }

        // Symlink, directory, and missing file.
        let link = root.join("link.go");
        symlink(small.as_std_path(), link.as_std_path()).unwrap();
        assert_eq!(
            read_regular_non_symlink_bytes_err(link.as_std_path()).unwrap_err(),
            RegularReadErr::NotRegular
        );
        let sub = root.join("subdir");
        std::fs::create_dir(&sub).unwrap();
        assert_eq!(
            read_regular_non_symlink_bytes_err(sub.as_std_path()).unwrap_err(),
            RegularReadErr::NotRegular
        );
        assert_eq!(
            read_regular_non_symlink_bytes_err(root.join("missing.go").as_std_path()).unwrap_err(),
            RegularReadErr::NotFound
        );

        // FIFO with no writer must not block (O_NONBLOCK) and must reject via ESPIPE.
        let fifo = root.join("pipe.go");
        let c_fifo = CString::new(fifo.as_std_path().as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(
            read_regular_non_symlink_bytes_err(fifo.as_std_path()).unwrap_err(),
            RegularReadErr::NotRegular,
            "FIFO without writer must not block and must reject as NotRegular"
        );

        // FIFO with an active writer and buffered bytes must still reject as
        // NotRegular via `pread` -> ESPIPE without draining or blocking.
        let rd_fd = unsafe {
            libc::open(
                c_fifo.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        assert!(rd_fd >= 0);
        let mut wr = std::fs::OpenOptions::new().write(true).open(&fifo).unwrap();
        wr.write_all(b"buffered fifo payload\n").unwrap();
        assert_eq!(
            read_regular_non_symlink_bytes_err(fifo.as_std_path()).unwrap_err(),
            RegularReadErr::NotRegular,
            "FIFO with open writer and buffered bytes must reject via ESPIPE"
        );
        drop(wr);
        unsafe { libc::close(rd_fd) };

        // Special character devices hit the `fstat` fallback (0 B for /dev/null,
        // 32 KiB for /dev/zero) and fail closed with NotRegular.
        for dev in ["/dev/null", "/dev/zero"] {
            assert_eq!(
                read_regular_non_symlink_bytes_err(Path::new(dev)).unwrap_err(),
                RegularReadErr::NotRegular,
                "{dev} must reject as NotRegular"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stat_elided_readers_fail_closed_for_cache_and_preserve_4_slot_dirfd_mru() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        for rel in ["a", "b", "c/data"] {
            std::fs::create_dir_all(root.join(rel)).unwrap();
        }
        let c_dir = root.join("c");
        let c_data = root.join("c/data");
        let c_test = c_dir.join("c_test.go");
        std::fs::write(&c_test, b"package c\n").unwrap();

        // Entries-only `read_dir_entries_fast` matches `_with_stat` and rejects
        // symlinked dirs and regular files.
        let (_, expected) = read_dir_entries_fast_with_stat(&c_dir).unwrap();
        let fast = read_dir_entries_fast(&c_dir).unwrap();
        assert_eq!(fast, expected);
        let link_dir = root.join("link_c");
        symlink(c_dir.as_std_path(), link_dir.as_std_path()).unwrap();
        assert!(read_dir_entries_fast(&link_dir).is_err());
        assert!(read_dir_entries_fast(&c_test).is_err());

        // Inside a stat-elided scope, both readers return ELIDED_STAT_FINGERPRINT
        // which must always fail `stat_is_stable_for_cache`, and 4-slot MRU keeps
        // `c` cached across `c/data`.
        {
            let _scope = dirfd_scope::GoDirFdScope::enter_stat_elided();
            assert!(dirfd_scope::stat_elided());
            let (root_fp, _) = read_dir_entries_fast_with_stat(&root).unwrap();
            assert_eq!(root_fp, ELIDED_STAT_FINGERPRINT);
            let now = scan_cache::now_unix_timespec().unwrap();
            assert!(!scan_cache::stat_is_stable_for_cache(&root_fp, now));

            let _ = read_dir_entries_fast_with_stat(&root.join("a")).unwrap();
            let _ = read_dir_entries_fast_with_stat(&root.join("b")).unwrap();
            let _ = read_dir_entries_fast_with_stat(&c_dir).unwrap();
            let _ = read_dir_entries_fast_with_stat(&c_data).unwrap();
            // `root` stays pinned; `c_data`, `c`, and `b` occupy the 3 MRU slots,
            // so `c` is NOT evicted when `c/data` is scanned for //go:embed.
            assert!(dirfd_scope::has_cached_dir(root.as_std_path()));
            assert!(dirfd_scope::has_cached_dir(c_dir.as_std_path()));
            assert!(dirfd_scope::has_cached_dir(c_data.as_std_path()));

            let (file_fp, bytes) =
                read_regular_non_symlink_with_stat(c_test.as_std_path()).unwrap();
            assert_eq!(file_fp, ELIDED_STAT_FINGERPRINT);
            assert!(!scan_cache::stat_is_stable_for_cache(&file_fp, now));
            assert_eq!(bytes, b"package c\n");
        }
        assert!(!dirfd_scope::stat_elided());
        assert!(!dirfd_scope::has_cached_dir(c_dir.as_std_path()));
    }

    #[cfg(unix)]
    #[test]
    fn ancestor_clean_cache_folds_stable_dirs_and_invalidates_on_appearing_go_work() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo = root.join("repo");
        let sub = repo.join("sub");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("go.mod"), "module example.com/sub\n\ngo 1.22\n").unwrap();

        // Backdate `repo`'s mtime by 10s so it is genuinely non-racy against
        // real wall-clock `now`, then verify the cache hits while clean and
        // immediately invalidates when `go.work` is created (advancing mtime).
        let now = scan_cache::now_unix_timespec().unwrap();
        let old_sec = now.0.saturating_sub(10) as libc::time_t;
        let times = [
            libc::timespec {
                tv_sec: old_sec,
                tv_nsec: 0,
            },
            libc::timespec {
                tv_sec: old_sec,
                tv_nsec: 0,
            },
        ];
        let c_repo = std::ffi::CString::new(repo.as_str()).unwrap();
        assert_eq!(
            unsafe { libc::utimensat(libc::AT_FDCWD, c_repo.as_ptr(), times.as_ptr(), 0) },
            0
        );
        // Note: `utimensat` updates `ctime` to `now`, so pass a synthetic `now`
        // 10s ahead of `ctime` for the first probe, then create `go.work` and
        // advance `repo`'s mtime by +1s so both `mtime` and `ctime` differ.
        let repo_fp = stat_non_symlink_dir(repo.as_std_path()).unwrap();
        let stable_now = Some((repo_fp.ctime_sec.saturating_add(10), 0));

        evict_clean_ancestor(&repo);
        let first = probe_ancestor_dir_and_go_work_folded(&repo, stable_now);
        assert!(matches!(
            first,
            wave::AncestorProbe::Dir {
                has_go_work: false,
                ..
            }
        ));
        assert!(
            lookup_verified_clean_ancestor(&repo, stable_now)
                .is_some_and(|c| c.no_go_work && c.fp == repo_fp),
            "stable clean ancestor must populate ANCESTOR_CLEAN_CACHE"
        );

        // Creating `go.work` advances `repo`'s mtime from `now - 10s` to `now`,
        // so `cur_fp != repo_fp` and the folded probe immediately sees `go.work`.
        std::fs::write(repo.join("go.work"), "go 1.22\n\nuse ./sub\n").unwrap();
        let after_create_fp = stat_non_symlink_dir(repo.as_std_path()).unwrap();
        assert_ne!(after_create_fp.mtime_sec, repo_fp.mtime_sec);
        let later_now = Some((after_create_fp.ctime_sec.saturating_add(10), 0));
        let second = probe_ancestor_dir_and_go_work_folded(&repo, later_now);
        assert!(
            matches!(
                second,
                wave::AncestorProbe::Dir {
                    has_go_work: true,
                    ..
                }
            ),
            "appearing go.work must invalidate cached clean ancestor immediately"
        );
        assert!(lookup_verified_clean_ancestor(&repo, later_now).is_none());

        // Also verify `is_cache_dir_inside_clone` rejects a non-existent leaf
        // under a symlink into `repo` while accepting an external XDG dir without
        // forcing `self.repo_root` initialization.
        let a = GoAdapter::new(&sub);
        let ext_xdg = root.join("ext-xdg/vci/go-direct-plan-v1");
        std::fs::create_dir_all(root.join("ext-xdg/vci")).unwrap();
        assert!(!a.is_cache_dir_inside_clone(&ext_xdg));
        assert!(
            a.repo_root.get().is_none(),
            "external XDG containment check must not walk project_dir/.git"
        );

        let sym_xdg = root.join("sym-xdg");
        symlink(repo.as_std_path(), sym_xdg.as_std_path()).unwrap();
        assert!(
            a.is_cache_dir_inside_clone(&sym_xdg.join("vci/go-direct-plan-v1")),
            "non-existent cache dir behind symlink into repo must be rejected"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pread64_with_stat_and_bytes_cover_all_size_boundaries_and_non_regular_edges() {
        use std::io::Write as _;
        use std::os::fd::FromRawFd as _;
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();

        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("zero.go", Vec::new()),
            ("small.go", b"package small\n".to_vec()),
            ("just_under_32k.go", vec![b'a'; SMALL_STACK_CAP - 1]),
            ("exact_32k.go", vec![b'b'; SMALL_STACK_CAP]),
            ("just_over_32k.go", vec![b'c'; SMALL_STACK_CAP + 1]),
            ("multi_chunk.go", vec![b'd'; SMALL_STACK_CAP * 2 + 137]),
            ("over_1mib.go", vec![b'e'; 1024 * 1024 + 4096]),
        ];

        for (name, expected) in &cases {
            let p = root.join(name);
            std::fs::write(&p, expected).unwrap();
            let meta_fp = stat_fingerprint_from_meta(&std::fs::symlink_metadata(&p).unwrap());

            let (st, got) = read_regular_non_symlink_with_stat(p.as_std_path()).unwrap();
            assert_eq!(st, meta_fp, "AT_FDCWD stat mismatch for {name}");
            assert_eq!(&got, expected, "AT_FDCWD bytes mismatch for {name}");

            let bytes_only = read_regular_non_symlink_bytes_err(p.as_std_path()).unwrap();
            assert_eq!(&bytes_only, expected, "bytes-only mismatch for {name}");

            // Repeat inside a cached parent `GoDirFdScope` (`openat(dirfd, ...)`).
            let _scope = dirfd_scope::GoDirFdScope::enter();
            let _ = read_dir_entries_fast_with_stat(&root).unwrap();
            let (st2, got2) = read_regular_non_symlink_with_stat(p.as_std_path()).unwrap();
            assert_eq!(st2, meta_fp, "dirfd stat mismatch for {name}");
            assert_eq!(&got2, expected, "dirfd bytes mismatch for {name}");
            let bytes_only2 = read_regular_non_symlink_bytes_err(p.as_std_path()).unwrap();
            assert_eq!(
                &bytes_only2, expected,
                "dirfd bytes-only mismatch for {name}"
            );
        }

        // Missing file -> NotFound.
        let missing = root.join("does_not_exist.go");
        assert_eq!(
            read_regular_non_symlink_with_stat(missing.as_std_path()).unwrap_err(),
            RegularReadErr::NotFound
        );
        assert_eq!(
            read_regular_non_symlink_bytes_err(missing.as_std_path()).unwrap_err(),
            RegularReadErr::NotFound
        );

        // Symlink -> NotRegular.
        let link = root.join("sym.go");
        symlink(root.join("small.go").as_std_path(), link.as_std_path()).unwrap();
        assert_eq!(
            read_regular_non_symlink_with_stat(link.as_std_path()).unwrap_err(),
            RegularReadErr::NotRegular
        );

        // Directory -> NotRegular.
        let sub = root.join("subdir");
        std::fs::create_dir(&sub).unwrap();
        assert_eq!(
            read_regular_non_symlink_with_stat(sub.as_std_path()).unwrap_err(),
            RegularReadErr::NotRegular
        );

        // FIFO with open writer and buffered bytes -> NotRegular via ESPIPE.
        let fifo = root.join("pipe.go");
        let c_fifo = std::ffi::CString::new(fifo.as_str()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let rd_fd = unsafe {
            libc::open(
                c_fifo.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        assert!(rd_fd >= 0);
        let wr_fd = unsafe {
            libc::open(
                c_fifo.as_ptr(),
                libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        assert!(wr_fd >= 0);
        let mut wr = unsafe { std::fs::File::from_raw_fd(wr_fd) };
        wr.write_all(b"package pipe\n").unwrap();
        assert_eq!(
            read_regular_non_symlink_with_stat(fifo.as_std_path()).unwrap_err(),
            RegularReadErr::NotRegular
        );
        drop(wr);
        unsafe { libc::close(rd_fd) };

        // Special character devices -> NotRegular.
        for dev in ["/dev/null", "/dev/zero"] {
            assert_eq!(
                read_regular_non_symlink_with_stat(Path::new(dev)).unwrap_err(),
                RegularReadErr::NotRegular
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn stat_elided_tree_digests_match_stamped_digests_and_reject_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("pkg")).unwrap();
        std::fs::write(root.join("go.mod"), "module example.com/m\n\ngo 1.25.0\n").unwrap();
        std::fs::write(root.join("go.sum"), "").unwrap();
        std::fs::write(
            root.join("pkg/a_test.go"),
            "package pkg\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
        )
        .unwrap();
        let mut big = String::from("package pkg\n\n// ");
        big.push_str(&"x".repeat(SMALL_STACK_CAP + 256));
        big.push('\n');
        std::fs::write(root.join("pkg/big.go"), &big).unwrap();

        let (stamped_mod, dir_stamps, file_stamps) =
            go_module_tree_digest_with_stamps(&root).unwrap();
        assert!(!dir_stamps.is_empty());
        assert!(!file_stamps.is_empty());
        assert_eq!(
            go_module_tree_digest(&root).as_deref(),
            Some(stamped_mod.as_str())
        );

        let (stamped_deps, deps_dirs, deps_files) = go_deps_tree_digest_with_stamps(&root).unwrap();
        assert!(!deps_dirs.is_empty());
        assert!(!deps_files.is_empty());
        assert_eq!(
            go_deps_tree_digest(&root).as_deref(),
            Some(stamped_deps.as_str())
        );

        // Symlink anywhere in the tree must fail closed in both modes.
        symlink(
            root.join("go.mod").as_std_path(),
            root.join("pkg/link.go").as_std_path(),
        )
        .unwrap();
        assert!(go_module_tree_digest(&root).is_none());
        assert!(go_module_tree_digest_with_stamps(&root).is_none());
        assert!(go_deps_tree_digest(&root).is_none());
        assert!(go_deps_tree_digest_with_stamps(&root).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pre_statted_small_file_pread_elides_fstat_and_falls_back_on_mismatch_or_large() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let small = root.join("go.mod");
        let empty = root.join("empty.go");
        let large = root.join("large.go");
        let small_bytes = b"module example.com/prestat\n\ngo 1.25.0\n";
        let mut large_bytes = b"package p\n// ".to_vec();
        large_bytes.resize(SMALL_STACK_CAP + 512, b'z');
        large_bytes.push(b'\n');

        std::fs::write(&small, small_bytes).unwrap();
        std::fs::write(&empty, b"").unwrap();
        std::fs::write(&large, &large_bytes).unwrap();

        let _wave_test_lock = wave::lock_wave_test();
        let env: ChildEnv = Some(Vec::new());
        let _wg = wave::GoWaveGuard::enter(&root, std::ffi::OsStr::new("go"), &env);
        wave::register_wave_gomodcache(&root, root.as_std_path());
        let _scope = dirfd_scope::GoDirFdScope::enter();
        assert!(dirfd_scope::open_and_store_root_dir(root.as_std_path()).is_some());

        // Seed wave lstat for `small`, then read via `read_regular_non_symlink_with_stat`.
        let seeded_small = match wave::wave_lstat_shared(small.as_std_path()) {
            wave::GoWaveLstat::RegularFile { fp, .. } => fp,
            other => panic!("expected RegularFile, got {other:?}"),
        };
        let (got_st, got_bytes) = read_regular_non_symlink_with_stat(small.as_std_path()).unwrap();
        assert_eq!(got_st, seeded_small);
        assert_eq!(got_bytes, small_bytes);

        // Mutate `small` to a different length while the stale `seeded_small` is
        // still in the wave: size mismatch must fall through to live `fstat` and
        // return the fresh `StatFingerprint` and new contents.
        let mutated = b"module example.com/prestat/longer\n\ngo 1.25.0\n";
        std::fs::write(&small, mutated).unwrap();
        let (mut_st, mut_bytes) = read_regular_non_symlink_with_stat(small.as_std_path()).unwrap();
        assert_eq!(mut_bytes, mutated);
        assert_eq!(mut_st.size, mutated.len() as u64);
        assert_ne!(mut_st.size, seeded_small.size);

        // Empty (0 B) and `>= 32 KiB` files always fall through to live `fstat` + tail drain.
        let _ = wave::wave_lstat_shared(empty.as_std_path());
        let (empty_st, empty_bytes) =
            read_regular_non_symlink_with_stat(empty.as_std_path()).unwrap();
        assert_eq!(empty_st.size, 0);
        assert!(empty_bytes.is_empty());

        let _ = wave::wave_lstat_shared(large.as_std_path());
        let (large_st, got_large) =
            read_regular_non_symlink_with_stat(large.as_std_path()).unwrap();
        assert_eq!(large_st.size, large_bytes.len() as u64);
        assert_eq!(got_large, large_bytes);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn overlay_stat_sidecar_atomic_dirfd_verify_invalidates_mutations_and_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let dir = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let key = "test-overlay-key";
        let goroot = "/fake/goroot";

        std::fs::write(dir.join("meta.json"), b"{\"ok\":true}").unwrap();
        std::fs::write(dir.join("overlay.json"), b"{\"Replace\":{}}").unwrap();
        let mut names = Vec::with_capacity(GO_OVERLAY_EXPECTED_FILES);
        for i in 0..GO_OVERLAY_EXPECTED_FILES {
            let fname = format!("file_{i}.go");
            std::fs::write(dir.join(&fname), format!("package p\n// {i}\n")).unwrap();
            names.push(fname);
        }

        let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
        write_overlay_stat_sidecar(&dir, key, goroot, &name_refs);
        assert!(verify_cached_overlay_stat(&dir, key, goroot));
        // Zero leftover `.tmp-stat-*` files.
        assert!(
            !std::fs::read_dir(&dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .any(|e| e.file_name().to_string_lossy().starts_with(".tmp-stat-"))
        );

        // Mutating an overlay file invalidates immediately.
        let target_file = dir.join(&names[0]);
        std::fs::write(&target_file, b"package p\n// tampered\n").unwrap();
        assert!(!verify_cached_overlay_stat(&dir, key, goroot));

        // Refreshing sidecar validates again; replacing stat.json with symlink fails closed.
        write_overlay_stat_sidecar(&dir, key, goroot, &name_refs);
        assert!(verify_cached_overlay_stat(&dir, key, goroot));
        let real_stat = dir.join("real_stat.json");
        std::fs::rename(dir.join(GO_OVERLAY_STAT_FILE), &real_stat).unwrap();
        symlink(&real_stat, dir.join(GO_OVERLAY_STAT_FILE)).unwrap();
        assert!(!verify_cached_overlay_stat(&dir, key, goroot));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_dir_entries_fast_linux_64kib_large_dir_and_stat_elision() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let dir = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();

        // Populate >450 entries (exceeds old 16 KiB `getdents64` scratch buffer,
        // fits cleanly in the widened 64 KiB buffer in a single kernel round-trip).
        let mut expected: BTreeMap<String, DirEntryKind> = BTreeMap::new();
        for i in 0..460 {
            let name = format!("pkg_source_file_{i:04}.go");
            std::fs::write(dir.join(&name), b"package p\n").unwrap();
            expected.insert(name, DirEntryKind::File);
        }
        std::fs::create_dir(dir.join("subdir_alpha")).unwrap();
        expected.insert("subdir_alpha".into(), DirEntryKind::Dir);
        symlink(dir.join("subdir_alpha"), dir.join("sym_beta")).unwrap();
        expected.insert("sym_beta".into(), DirEntryKind::Symlink);

        let (dir_fp, entries) = read_dir_entries_fast_with_stat(&dir).unwrap();
        let got: BTreeMap<String, DirEntryKind> = entries.into_iter().collect();
        assert_eq!(got, expected);
        assert_ne!(dir_fp, ELIDED_STAT_FINGERPRINT);
        assert_eq!(dir_fp.mode & libc::S_IFMT, libc::S_IFDIR);

        // Stat-elided scope returns `ELIDED_STAT_FINGERPRINT` and identical entries.
        {
            let _scope = dirfd_scope::GoDirFdScope::enter_stat_elided();
            let (elided_fp, elided_entries) = read_dir_entries_fast_with_stat(&dir).unwrap();
            assert_eq!(elided_fp, ELIDED_STAT_FINGERPRINT);
            let got_elided: BTreeMap<String, DirEntryKind> = elided_entries.into_iter().collect();
            assert_eq!(got_elided, expected);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn go_sibling_lstat_invalidation_and_recheck_ancestor_go_work_sync() {
        use std::os::unix::fs::symlink;

        let _wave_lock = wave::lock_wave_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let mod_a = root.join("mod-a");
        let mod_b = root.join("mod-b");
        for m in [&mod_a, &mod_b] {
            std::fs::create_dir_all(m.join("pkg")).unwrap();
            std::fs::write(m.join("go.mod"), "module example.com/m\n\ngo 1.24\n").unwrap();
            std::fs::write(m.join("pkg/p.go"), "package pkg\n").unwrap();
        }

        let recheck_env: ChildEnv = Some(vec![("VCI_PLAN_RECHECK".into(), "1".into())]);

        // 1. Concurrent `has_ancestor_go_work_for_env` on the same adapter under
        //    `VCI_PLAN_RECHECK=1` synchronizes via `OnceLock::get_or_init`.
        let adapter_a = GoAdapter::new(&mod_a);
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for _ in 0..4 {
                let a = &adapter_a;
                let e = &recheck_env;
                handles.push(s.spawn(move || a.has_ancestor_go_work_for_env(e)));
            }
            for h in handles {
                assert!(!h.join().unwrap());
            }
        });

        // 2. Sibling lstat invalidation: after `go.work` appears in the shared parent,
        //    a new wave and fresh adapters observe it immediately.
        std::fs::write(
            root.join("go.work"),
            "go 1.24\n\nuse (\n\t./mod-a\n\t./mod-b\n)\n",
        )
        .unwrap();
        let adapter_a2 = GoAdapter::new(&mod_a);
        let adapter_b2 = GoAdapter::new(&mod_b);
        assert!(adapter_a2.has_ancestor_go_work_for_env(&recheck_env));
        assert!(adapter_b2.has_ancestor_go_work());

        // 3. `dirfd_scope::record_pre_stat` forwards `go.mod` `StatFingerprint` into
        //    `read_regular_non_symlink_with_stat`, and still rejects symlinks fail-closed.
        let go_mod = mod_a.join("go.mod");
        let expected_fp = stat_fingerprint_no_follow(go_mod.as_std_path()).unwrap();
        {
            let _scope = dirfd_scope::GoDirFdScope::enter();
            dirfd_scope::record_pre_stat(go_mod.as_std_path(), expected_fp.clone());
            let (fp, bytes) = read_regular_non_symlink_with_stat(go_mod.as_std_path()).unwrap();
            assert_eq!(fp, expected_fp);
            assert!(bytes.starts_with(b"module example.com/m"));
        }

        // Swap `go.mod` to a symlink: even if a stale `pre_stat` were seeded,
        // `O_NOFOLLOW` MUST reject the symlink fail-closed (`RegularReadErr::NotRegular`).
        let real_mod = mod_a.join("real.mod");
        std::fs::rename(&go_mod, &real_mod).unwrap();
        symlink(&real_mod, &go_mod).unwrap();
        {
            let _scope = dirfd_scope::GoDirFdScope::enter();
            dirfd_scope::record_pre_stat(go_mod.as_std_path(), expected_fp);
            assert!(matches!(
                read_regular_non_symlink_with_stat(go_mod.as_std_path()),
                Err(RegularReadErr::NotRegular)
            ));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_go_mod_with_stat_uses_dirfd_and_pre_stat_and_rejects_symlink() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let go_mod = root.join("go.mod");
        let content = b"module example.com/dirfd\n\ngo 1.24.0\n";
        std::fs::write(&go_mod, content).unwrap();
        let expected_fp = stat_fingerprint_no_follow(go_mod.as_std_path()).unwrap();

        // Non-elided read via `dirfd_scope` root_fd + `get_pre_stat_child`.
        {
            let adapter = GoAdapter::new(&root);
            let _scope = dirfd_scope::GoDirFdScope::enter();
            assert!(dirfd_scope::open_and_store_root_dir(root.as_std_path()).is_some());
            dirfd_scope::record_pre_stat(go_mod.as_std_path(), expected_fp.clone());
            assert_eq!(
                dirfd_scope::get_pre_stat_child(root.as_std_path(), "go.mod"),
                Some(expected_fp.clone())
            );
            let (fp, bytes) = adapter.direct_go_mod_with_stat().unwrap();
            assert_eq!(fp, expected_fp);
            assert_eq!(&*bytes, content);
        }

        // Stat-elided read via `dirfd_scope` root_fd returns bytes with elided fp.
        {
            let adapter = GoAdapter::new(&root);
            let _scope = dirfd_scope::GoDirFdScope::enter_stat_elided();
            assert!(dirfd_scope::open_and_store_root_dir(root.as_std_path()).is_some());
            let (fp, bytes) = adapter.direct_go_mod_with_stat().unwrap();
            assert_eq!(fp, ELIDED_STAT_FINGERPRINT);
            assert_eq!(&*bytes, content);
        }

        // Symlinked `go.mod` must be rejected fail-closed even with root_fd + pre_stat.
        let real_mod = root.join("real.mod");
        std::fs::rename(&go_mod, &real_mod).unwrap();
        symlink(&real_mod, &go_mod).unwrap();
        {
            let adapter = GoAdapter::new(&root);
            let _scope = dirfd_scope::GoDirFdScope::enter();
            assert!(dirfd_scope::open_and_store_root_dir(root.as_std_path()).is_some());
            dirfd_scope::record_pre_stat(go_mod.as_std_path(), expected_fp);
            assert!(adapter.direct_go_mod_with_stat().is_none());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_go_mod_with_stat_forwards_wave_lstat_pre_stat_and_invalidates_on_live_edit() {
        let _wave_lock = wave::lock_wave_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let go_mod = root.join("go.mod");
        let content_v1 = b"module example.com/waveprestat\n\ngo 1.24.0\n";
        std::fs::write(&go_mod, content_v1).unwrap();
        let fp_v1 = stat_fingerprint_no_follow(go_mod.as_std_path()).unwrap();

        // Seed only `wave` (not `dirfd_scope`) and confirm `direct_go_mod_with_stat`
        // forwards the `wave::get_lstat_if_cached` pre_stat and backfills `dirfd_scope`.
        {
            let _wave = wave::GoWaveGuard::enter(&root, std::ffi::OsStr::new("go"), &None);
            wave::record_lstat_if_active(
                go_mod.as_std_path(),
                &wave::GoWaveLstat::RegularFile {
                    fp: fp_v1.clone(),
                    exec: false,
                },
            );
            let _scope = dirfd_scope::GoDirFdScope::enter();
            assert!(dirfd_scope::open_and_store_root_dir(root.as_std_path()).is_some());
            assert!(dirfd_scope::get_pre_stat_child(root.as_std_path(), "go.mod").is_none());

            let adapter = GoAdapter::new(&root);
            let (fp, bytes) = adapter.direct_go_mod_with_stat().unwrap();
            assert_eq!(fp, fp_v1);
            assert_eq!(&*bytes, content_v1);
            assert_eq!(
                dirfd_scope::get_pre_stat_child(root.as_std_path(), "go.mod"),
                Some(fp_v1.clone())
            );
        }

        // Live edit of `go.mod` (size change) in a new wave must observe the new bytes
        // and fresh `StatFingerprint` even if a stale `pre_stat` was present.
        let content_v2 = b"module example.com/waveprestat\n\ngo 1.25.0\n// edited\n";
        std::fs::write(&go_mod, content_v2).unwrap();
        let fp_v2 = stat_fingerprint_no_follow(go_mod.as_std_path()).unwrap();
        assert_ne!(fp_v2.size, fp_v1.size);
        {
            let _wave = wave::GoWaveGuard::enter(&root, std::ffi::OsStr::new("go"), &None);
            wave::record_lstat_if_active(
                go_mod.as_std_path(),
                &wave::GoWaveLstat::RegularFile {
                    fp: fp_v1,
                    exec: false,
                },
            );
            let _scope = dirfd_scope::GoDirFdScope::enter();
            assert!(dirfd_scope::open_and_store_root_dir(root.as_std_path()).is_some());

            let adapter = GoAdapter::new(&root);
            let (fp, bytes) = adapter.direct_go_mod_with_stat().unwrap();
            assert_eq!(fp, fp_v2);
            assert_eq!(&*bytes, content_v2);
        }
    }
}
