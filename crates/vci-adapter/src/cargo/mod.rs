//! Cargo adapter: the unit is a cargo test target, run with `cargo test`.
//!
//! Units (test ids are `<package dir>#<target>`, the package dir relative to
//! the repository root, `.` for a package at the root):
//!
//! * `#lib`: the library's unit tests (`cargo test --lib`);
//! * `#doc`: the library's doctests (`cargo test --doc`);
//! * `#bin:<name>`, `#test:<name>`, `#example:<name>`, `#bench:<name>`: that
//!   target's tests (`cargo test --bin <name>`, ...).
//!
//! Every target `cargo test --workspace` would run is a unit (targets with
//! `test = true` and, for doctests, `doctest = true`, whose
//! `required-features` are enabled by default).
//!
//! Rust has no hook for what a test does at run time, so the inputs of a
//! unit are decided conservatively, from `cargo test --no-run
//! --message-format=json` of that unit alone (which reports every crate the
//! unit builds):
//!
//! * every file and directory listing in the package directory of every
//!   crate of the repository the unit builds (the package under test and its
//!   path dependencies), `.gitignore` notwithstanding, except the target dir;
//! * every file in rustc's dep-info for those crates (sources,
//!   `include_str!` targets, `#[path]` files, also outside the package dirs)
//!   and the `env!`/`option_env!` variables it lists;
//! * each build script's `rerun-if-changed` paths and `rerun-if-env-changed`
//!   variables;
//! * external crates as `name` + `version source checksum` (Cargo.lock);
//! * files and variables declared in vci.toml (`[[inputs]]`), handled by
//!   the CLI.
//!
//! and static checks of the repository sources refuse what cannot be
//! observed (processes, sockets, native code, environment enumeration,
//! reads outside the recorded inputs; see [`scan`]).
//!
//! How a run goes (see [`lane`]): a warm-up build groups requested packages
//! with identical Cargo invocation settings and compatible feature unification
//! into one parallel `cargo test --locked --no-run --message-format=json -p ...`
//! build (splitting packages whose feature unification would differ into
//! separate warm-up builds), and `prepare()` reuses each unit's sliced
//! compiler artifacts and build-script metadata directly to hand its test
//! executable to the execution pool (`exec`; `VCI_CARGO_JOBS` at a time),
//! falling back to a per-unit `cargo test <unit> --no-run` build when a unit
//! is missing from the warm-up output or its warm-up build failed. Once every
//! test has run, the units are analysed (in parallel, with run-wide caches).
//! Doctests cannot be built without running them: `#doc` units run `cargo
//! test --doc` in the lane.

pub(crate) mod cfgexpr;
pub(crate) mod config;
pub(crate) mod depinfo;
pub(crate) mod exec;
mod lane;
mod receipt;
pub(crate) mod scan;
pub(crate) mod sources;
mod toolchain;
mod workspace;

use std::borrow::Borrow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::hash::Hash;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, RwLock};

use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::cache_util::{
    CanonWaveGuard, FxHashMap, FxHashSet, GitRepo, PROBE_CACHE_ENVELOPE_VERSION,
    canonicalize_path_cached, canonicalize_utf8_cached, find_git_repo,
    find_git_repo_from_canonical, find_git_root_fast, looks_like_shim_path,
    stat_fingerprint_from_meta, write_checked_cache_returning_path,
};
use crate::golang::normalise;
use crate::pytest::{
    NativeBinaryIdentity, StatFingerprint, env_var_pub, hash_env_matching,
    native_binary_identity_at, probe_cache_dirs, probe_cache_disabled, stat_fingerprint,
};
#[cfg(test)]
use crate::pytest::{read_checked_cache, write_checked_cache};
use crate::vitest::{apply_env, describe};
use crate::{
    Adapter, AdapterError, ChildEnv, InstalledExternals, ListedFile, Observed, RunOutput,
    ToolVersions,
};

/// Env var naming the `cargo` binary (default: `cargo` on PATH).
pub const CARGO_BIN_ENV: &str = "VCI_CARGO";

/// Taint prefix for units whose source suggests reads outside the package
/// directory that no recorded input covers. Declaring inputs for the unit in
/// vci.toml (`[[inputs]]`) waives it.
pub const CARGO_UNDECLARED_TAINT: &str = "cargo:undeclared-reads";

/// Built-in ignore for Cargo (docs/ENV.md): where toolchains, the registry
/// and the build cache live, how crates are fetched, and wrappers that cache
/// compilation (any wrapper other than sccache refuses the unit).
/// `RUST_BACKTRACE`, `RUST_LIB_BACKTRACE` and `RUST_LOG` are not here: std
/// (`Backtrace::capture`) and dependency crates (`env_logger`, `tracing`'s
/// `EnvFilter`) read them where the source scan cannot see the read, and a
/// test can depend on them, so they are removed unless vci.toml lists them.
pub const CARGO_IGNORE: &[&str] = &[
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "RUSTUP_DIST_SERVER",
    "RUSTUP_UPDATE_ROOT",
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_TARGET_DIR",
    "CARGO_BUILD_BUILD_DIR",
    "CARGO_BUILD_JOBS",
    "CARGO_NET_*",
    "CARGO_HTTP_*",
    "CARGO_REGISTRIES_*",
    "CARGO_REGISTRY_*",
    "CARGO_TERM_*",
    "CARGO_LOG",
    "CARGO_CACHE_RUSTC_INFO",
    "CARGO_INCREMENTAL",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "SCCACHE_*",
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
pub const CARGO_LOOSE_HASH: &[&str] = &[
    "RUST*",
    "CARGO*",
    "CC",
    "CXX",
    "AR",
    "CFLAGS",
    "CXXFLAGS",
    "CPPFLAGS",
    "LDFLAGS",
    "CC_*",
    "CXX_*",
    "AR_*",
    "CFLAGS_*",
    "CXXFLAGS_*",
    "TARGET_CC",
    "TARGET_CXX",
    "TARGET_AR",
    "TARGET_CFLAGS",
    "TARGET_CXXFLAGS",
    "HOST_CC",
    "HOST_CXX",
    "HOST_CFLAGS",
    "PKG_CONFIG*",
    "MACOSX_DEPLOYMENT_TARGET",
    "SDKROOT",
    "!CARGO_HOME",
    "!RUSTUP_*",
    "!CARGO_TARGET_DIR",
    "!CARGO_BUILD_TARGET_DIR",
    "!CARGO_BUILD_BUILD_DIR",
    "!CARGO_BUILD_JOBS",
    "!CARGO_NET_*",
    "!CARGO_HTTP_*",
    "!CARGO_REGISTRIES_*",
    "!CARGO_REGISTRY_*",
    "!CARGO_TERM_*",
    "!CARGO_LOG",
    "!CARGO_CACHE_RUSTC_INFO",
    "!CARGO_INCREMENTAL",
    "!RUSTC_WRAPPER",
    "!RUSTC_WORKSPACE_WRAPPER",
    "!CARGO_BUILD_RUSTC_WRAPPER",
    "!CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
];

/// Built-in hash for Cargo (docs/ENV.md): what changes what is built (the
/// compiler and its flags, profiles, the target, the C toolchain build
/// scripts use) or how the test harness runs, read by cargo, rustc, build
/// scripts or the harness where nothing observes it. Every other `RUST*` and
/// `CARGO*` variable is removed unless vci.toml lists it.
pub const CARGO_HASH: &[&str] = &[
    "RUSTFLAGS",
    "RUSTDOCFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_ENCODED_RUSTDOCFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_BUILD_RUSTDOCFLAGS",
    "CARGO_BUILD_TARGET",
    "CARGO_TARGET_*_RUSTFLAGS",
    "CARGO_PROFILE_*",
    "RUSTC",
    "RUSTDOC",
    "RUSTC_BOOTSTRAP",
    "RUST_TEST_THREADS",
    "RUST_MIN_STACK",
    "CC",
    "CXX",
    "AR",
    "CFLAGS",
    "CXXFLAGS",
    "CPPFLAGS",
    "LDFLAGS",
    "CC_*",
    "CXX_*",
    "AR_*",
    "CFLAGS_*",
    "CXXFLAGS_*",
    "TARGET_CC",
    "TARGET_CXX",
    "TARGET_AR",
    "TARGET_CFLAGS",
    "TARGET_CXXFLAGS",
    "HOST_CC",
    "HOST_CXX",
    "HOST_CFLAGS",
    "PKG_CONFIG*",
    "MACOSX_DEPLOYMENT_TARGET",
    "SDKROOT",
];

/// External crates whose purpose is network I/O or child processes (the
/// unit's tests could use them where nothing observes it), and crates that
/// do so only with some features.
const NET_PROCESS_CRATES: &[&str] = &[
    "reqwest",
    "hyper",
    "hyper-util",
    "h2",
    "ureq",
    "curl",
    "curl-sys",
    "isahc",
    "surf",
    "attohttpc",
    "minreq",
    "awc",
    "actix-web",
    "actix-http",
    "axum",
    "warp",
    "rocket",
    "tide",
    "tonic",
    "tungstenite",
    "tokio-tungstenite",
    "async-tungstenite",
    "socket2",
    "async-std",
    "async-net",
    "async-process",
    "async-io",
    "smol",
    "trust-dns-resolver",
    "hickory-resolver",
    "native-tls",
    "openssl",
    "lettre",
    "redis",
    "postgres",
    "tokio-postgres",
    "sqlx",
    "sqlx-core",
    "mysql",
    "mysql_async",
    "mongodb",
    "rdkafka",
    "assert_cmd",
    "escargot",
    "duct",
    "subprocess",
    "xshell",
    "cmd_lib",
    "portpicker",
    "wiremock",
    "mockito",
    "httpmock",
    "testcontainers",
    "git2",
    "gix",
    "ssh2",
    "pnet",
];

/// Crates that open sockets or start processes only with these features.
const FEATURE_GATED: &[(&str, &[&str])] = &[
    ("tokio", &["net", "process", "full"]),
    ("mio", &["net"]),
    ("rustix", &["net"]),
    ("nix", &["process", "socket", "net"]),
];

/// Directory names vci never walks (the tree snapshot skips them too): a
/// package dir containing one cannot be hashed completely.
const UNWALKED: &[&str] = &["node_modules", ".venv"];

/// Top-level keys a cargo config file outside the repository may set: they
/// change where crates come from (every external crate a unit builds is
/// checked against Cargo.lock when it is attested: see [`sources`]; a
/// directory source replacement outside the repository cannot be and
/// refuses the unit), how output looks, or parallelism, not what is built.
/// `build.rustc-wrapper` is checked separately (only `sccache` is accepted).
const HARMLESS_CONFIG_KEYS: &[&str] = &[
    "net",
    "http",
    "registries",
    "registry",
    "source",
    "credential-alias",
    "term",
    "cargo-new",
    "alias",
    "install",
    "future-incompat-report",
    "cache",
    "gc",
    "resolver",
];

/// `[build]` keys allowed outside the repository.
const HARMLESS_BUILD_KEYS: &[&str] = &[
    "jobs",
    "rustc-wrapper",
    "rustc-workspace-wrapper",
    "target-dir",
    "build-dir",
    "incremental",
    "dep-info-basedir",
    "pipelining",
];

/// Where vci's own builds go, inside cargo's target directory: builds made
/// by vci always use the strict environment, so a build script whose output
/// depends on an undeclared variable is not reused from a build made with
/// another value.
const VCI_TARGET_SUBDIR: &str = "vci";

/// Does `pred` (an attested cfg predicate) evaluate differently on the host
/// whose `rustc --print cfg` is `current` than on the attesting host
/// (`attested`)? `Err` when it cannot be decided (treat as "differs").
pub fn cfg_predicate_differs(
    pred: &str,
    attested: &[String],
    current: &[String],
) -> Result<bool, String> {
    cfgexpr::differs(pred, attested, current)
}

/// The package directory of a unit given as `<package dir>#<target>`.
pub fn unit_package_dir(unit: &Utf8Path) -> Utf8PathBuf {
    match unit.as_str().rsplit_once('#') {
        Some((dir, _)) => Utf8PathBuf::from(dir),
        None => unit.to_owned(),
    }
}

/// The target part of a unit id.
#[derive(Debug, Clone, PartialEq, Eq)]
enum UnitKind {
    Lib,
    Doc,
    Bin(String),
    Test(String),
    Example(String),
    Bench(String),
}

impl UnitKind {
    fn parse(s: &str) -> Option<Self> {
        let named = |p: &str| {
            s.strip_prefix(p)
                .filter(|n| !n.is_empty())
                .map(str::to_owned)
        };
        Some(match s {
            "lib" => Self::Lib,
            "doc" => Self::Doc,
            _ => {
                if let Some(n) = named("bin:") {
                    Self::Bin(n)
                } else if let Some(n) = named("test:") {
                    Self::Test(n)
                } else if let Some(n) = named("example:") {
                    Self::Example(n)
                } else {
                    Self::Bench(named("bench:")?)
                }
            }
        })
    }

    fn id(&self) -> String {
        match self {
            Self::Lib => "lib".into(),
            Self::Doc => "doc".into(),
            Self::Bin(n) => format!("bin:{n}"),
            Self::Test(n) => format!("test:{n}"),
            Self::Example(n) => format!("example:{n}"),
            Self::Bench(n) => format!("bench:{n}"),
        }
    }

    /// `cargo test` target selection flags.
    fn selector(&self) -> Vec<String> {
        match self {
            Self::Lib => vec!["--lib".into()],
            Self::Doc => vec!["--doc".into()],
            Self::Bin(n) => vec!["--bin".into(), n.clone()],
            Self::Test(n) => vec!["--test".into(), n.clone()],
            Self::Example(n) => vec!["--example".into(), n.clone()],
            Self::Bench(n) => vec!["--bench".into(), n.clone()],
        }
    }
}

/// A unit id relative to the project dir: `crates/a#lib` -> (`crates/a`,
/// Lib); `.#lib` for the package at the project dir.
fn parse_unit(project_rel: &str) -> Option<(String, UnitKind)> {
    let (dir, kind) = project_rel.rsplit_once('#')?;
    let dir = if dir.is_empty() { "." } else { dir };
    Some((dir.to_owned(), UnitKind::parse(kind)?))
}

/// `--manifest-path` value (relative to the project dir) of a package dir.
fn manifest_arg(pkg_rel: &str) -> String {
    if pkg_rel == "." {
        "Cargo.toml".into()
    } else {
        format!("{pkg_rel}/Cargo.toml")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Target {
    name: String,
    kind: Vec<String>,
    #[serde(default)]
    test: bool,
    #[serde(default)]
    doctest: bool,
    #[serde(default, rename = "required-features")]
    required_features: Vec<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Dependency {
    name: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    rename: Option<String>,
    #[serde(default)]
    optional: bool,
    #[serde(default = "default_true")]
    uses_default_features: bool,
    #[serde(default)]
    features: Vec<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Package {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
    manifest_path: String,
    #[serde(default)]
    targets: Vec<Target>,
    #[serde(default)]
    features: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    dependencies: Vec<Dependency>,
    /// The fields `cargo test` exports to test processes (`CARGO_PKG_*`).
    #[serde(default)]
    authors: Vec<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    homepage: Option<String>,
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    license: Option<String>,
    #[serde(default)]
    license_file: Option<String>,
    #[serde(default)]
    rust_version: Option<String>,
    #[serde(default)]
    readme: Option<String>,
}

impl Package {
    /// What a test process of this package is told about it.
    fn fields(&self) -> exec::PkgFields {
        exec::PkgFields {
            name: self.name.clone(),
            version: self.version.clone(),
            authors: self.authors.clone(),
            description: self.description.clone(),
            homepage: self.homepage.clone(),
            repository: self.repository.clone(),
            license: self.license.clone(),
            license_file: self.license_file.clone(),
            rust_version: self.rust_version.clone(),
            readme: self.readme.clone(),
            manifest_path: Utf8PathBuf::from(&self.manifest_path),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Metadata {
    packages: Vec<Package>,
    workspace_members: Vec<String>,
    workspace_root: String,
    target_directory: String,
}

/// The workspace as `cargo metadata --no-deps` describes it.
#[derive(Debug, Clone)]
struct Workspace {
    meta: Metadata,
    root: Utf8PathBuf,
    target_dir: Utf8PathBuf,
    /// Raw bytes of `<root>/Cargo.toml` when loaded directly by [`workspace`],
    /// reused by [`receipt`] and [`RunCtx`] to avoid re-reading the root manifest.
    root_manifest_bytes: Option<Arc<Vec<u8>>>,
    /// Raw bytes of each workspace member's `Cargo.toml` when loaded directly
    /// by [`workspace`], seeded into `RunCtx::caches.file_bytes` to avoid
    /// re-reading manifests during `manifest_scan`.
    member_manifest_bytes: BTreeMap<Utf8PathBuf, Arc<Vec<u8>>>,
    /// Whether every workspace member's manifest parent directory is already
    /// canonical with no symlink components (guaranteed by [`workspace`]).
    members_canonical: bool,
}

#[derive(Debug, Clone)]
struct Probe {
    versions: ToolVersions,
    sysroot: Utf8PathBuf,
    /// The flags cargo passes to rustc (see `config::effective_rustflags`).
    rustflags: Vec<String>,
}

/// A `Cargo.lock` package entry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Locked {
    name: String,
    version: String,
    source: String,
    checksum: String,
    dependencies: Vec<String>,
}

fn parse_lock(text: &str) -> Result<Vec<Locked>, String> {
    let v: toml::Table = toml::from_str(text).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let Some(pkgs) = v.get("package") else {
        return Ok(out);
    };
    for p in pkgs.as_array().ok_or("`package` is not an array")? {
        let s = |k: &str| {
            p.get(k)
                .and_then(toml::Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        if s("name").is_empty() || s("version").is_empty() {
            return Err("package without name or version".into());
        }
        let dependencies = p
            .get("dependencies")
            .and_then(toml::Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        out.push(Locked {
            name: s("name"),
            version: s("version"),
            source: s("source"),
            checksum: s("checksum"),
            dependencies,
        });
    }
    Ok(out)
}

/// How an external crate is recorded: `version source checksum` (git
/// sources carry the commit in `source`).
fn external_id(version: &str, source: &str, checksum: &str) -> String {
    format!(
        "{version} {source} {}",
        if checksum.is_empty() { "-" } else { checksum }
    )
}

/// Features a package has on by default (the closure of `default`).
fn default_features(p: &Package) -> BTreeSet<String> {
    let mut on: BTreeSet<String> = BTreeSet::new();
    let mut todo = vec!["default".to_owned()];
    while let Some(f) = todo.pop() {
        if !on.insert(f.clone()) {
            continue;
        }
        for item in p.features.get(&f).into_iter().flatten() {
            if item.contains('/') {
                continue;
            }
            todo.push(item.trim_start_matches("dep:").to_owned());
        }
    }
    on
}

/// Target kinds of a library (its `#lib` and `#doc` units).
const LIB_KINDS: &[&str] = &["lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"];

/// Units of the workspace members (what `cargo test --workspace` runs), as
/// (package dir, unit kind).
fn units(meta: &Metadata) -> Vec<(Utf8PathBuf, UnitKind)> {
    let members: BTreeSet<&str> = meta.workspace_members.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    for p in meta
        .packages
        .iter()
        .filter(|p| members.contains(p.id.as_str()))
    {
        let Some(dir) = Utf8Path::new(&p.manifest_path).parent() else {
            continue;
        };
        let defaults = default_features(p);
        for t in &p.targets {
            if !t.required_features.iter().all(|f| defaults.contains(f)) {
                // `cargo test` skips it (its features are off by default).
                continue;
            }
            let is = |k: &str| t.kind.iter().any(|x| x == k);
            let lib_like = LIB_KINDS.iter().any(|k| is(k));
            if lib_like {
                if t.test {
                    out.push((dir.to_owned(), UnitKind::Lib));
                }
                if t.doctest {
                    out.push((dir.to_owned(), UnitKind::Doc));
                }
            } else if t.test {
                let k = if is("bin") {
                    UnitKind::Bin(t.name.clone())
                } else if is("test") {
                    UnitKind::Test(t.name.clone())
                } else if is("example") {
                    UnitKind::Example(t.name.clone())
                } else if is("bench") {
                    UnitKind::Bench(t.name.clone())
                } else {
                    continue;
                };
                out.push((dir.to_owned(), k));
            }
        }
    }
    out
}

/// One `libtest` summary line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Summary {
    ok: bool,
    passed: u32,
    failed: u32,
    ignored: u32,
    filtered: u32,
}

/// `test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; ...`
fn parse_summary(line: &str) -> Option<Summary> {
    let rest = line.trim().strip_prefix("test result: ")?;
    let (status, counts) = rest.split_once(". ")?;
    let mut s = Summary {
        ok: status == "ok",
        ..Default::default()
    };
    if status != "ok" && status != "FAILED" {
        return None;
    }
    let mut seen = 0;
    for part in counts.split(';') {
        let part = part.trim();
        let (n, what) = part.split_once(' ')?;
        let Ok(n) = n.parse::<u32>() else {
            continue;
        };
        match what {
            "passed" => s.passed = n,
            "failed" => s.failed = n,
            "ignored" => s.ignored = n,
            "filtered out" => s.filtered = n,
            _ => {}
        }
        seen += 1;
    }
    (seen >= 5).then_some(s)
}
/// The result of one unit from its harness output. libtest's summaries
/// decide it: a failure anywhere fails; a summary with nothing passed and
/// nothing failed or filtered (`0 passed; 0 failed; ... 0 filtered out`:
/// a target with no tests, or no doctests) is a pass with 0 tests, since
/// cargo filters nothing here and a target without tests passes wherever
/// the same sources build; no summary at all (a custom harness) is
/// `no-tests`, which refuses the unit, as is a target whose every test is
/// `#[ignore]`d (counted, but none ran). `#[ignore]`d tests next to tests
/// that ran do not prevent a pass (they are fixed at compile time; see the
/// README).
fn unit_result(stdout_text: &str, exit_ok: bool, duration_ms: u64) -> vci_core::TestResult {
    let sums: Vec<Summary> = stdout_text.lines().filter_map(parse_summary).collect();
    let passed: u32 = sums.iter().map(|s| s.passed).sum();
    let failed: u32 = sums.iter().map(|s| s.failed).sum();
    let ignored: u32 = sums.iter().map(|s| s.ignored).sum();
    let filtered: u32 = sums.iter().map(|s| s.filtered).sum();
    let state = if !exit_ok || failed > 0 || sums.iter().any(|s| !s.ok) {
        "failed"
    } else if sums.is_empty() || (passed == 0 && ignored > 0) {
        // No libtest summary (a custom harness), or only ignored tests:
        // nothing is known. (No tests at all is a pass with 0 tests.)
        "no-tests"
    } else if filtered > 0 {
        "filtered"
    } else {
        "passed"
    };
    vci_core::TestResult {
        state: state.into(),
        tests: passed + failed + ignored,
        failed: if state == "failed" {
            failed.max(1)
        } else {
            failed
        },
        skipped: 0,
        duration_ms,
    }
}

/// A package as its package id spec describes it
/// (`path+file:///w/a#0.1.0`, `registry+https://...#hex@0.4.3`,
/// `git+https://...?branch=main#name@0.2.0`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct PkgId {
    name: String,
    version: String,
    /// `None` for a path package; else the source URL as Cargo.lock spells
    /// it before any `#<commit>`.
    source: Option<String>,
}

fn parse_pkgid(id: &str) -> Option<PkgId> {
    let (url, frag) = id.rsplit_once('#')?;
    let (name, version) = match frag.split_once('@') {
        Some((n, v)) => (n.to_owned(), v.to_owned()),
        None => {
            let path = url.split('?').next().unwrap_or(url);
            (path.rsplit('/').next()?.to_owned(), frag.to_owned())
        }
    };
    if name.is_empty() || version.is_empty() {
        return None;
    }
    let source = if url.starts_with("path+") {
        None
    } else {
        Some(url.to_owned())
    };
    Some(PkgId {
        name,
        version,
        source,
    })
}

/// A `compiler-artifact` message.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Artifact {
    package_id: String,
    manifest_path: Utf8PathBuf,
    kind: Vec<String>,
    filenames: Vec<Utf8PathBuf>,
    features: Vec<String>,
    /// Cargo reused it from an earlier build (its mtime-based fingerprint
    /// said so). Absent in the message: treated as reused.
    fresh: bool,
    /// `target.name`.
    target_name: String,
    /// `profile.test`: built as a test harness (`--test`).
    test_profile: bool,
    /// The executable (test harnesses and bins), if any.
    executable: Option<Utf8PathBuf>,
}

/// A `build-script-executed` message.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct BuildRun {
    package_id: String,
    linked_libs: Vec<String>,
    linked_paths: Vec<String>,
    out_dir: Utf8PathBuf,
    /// `cargo::rustc-env` variables (also set for the package's tests).
    env: Vec<(String, String)>,
}

/// Locate the captured stdout file of a build script next to its `OUT_DIR`:
/// `<parent>/output` in classic Cargo target layouts, or `<parent>/run/stdout`
/// in Cargo 1.100+ build-dir layouts.
fn build_script_output(out_dir: &Utf8Path) -> Option<Utf8PathBuf> {
    let parent = out_dir.parent()?;
    let classic = parent.join("output");
    if classic.is_file() {
        return Some(classic);
    }
    let new_layout = parent.join("run/stdout");
    if new_layout.is_file() {
        return Some(new_layout);
    }
    Some(classic)
}

/// Extra `target` metadata from a `compiler-artifact` JSON message used to
/// verify eligibility for overlapping cold `#doc` execution during warm-up.
struct ArtifactDocMeta {
    src_path: Option<Utf8PathBuf>,
    edition: Option<String>,
    doctest: bool,
    crate_types: Vec<String>,
}

enum ParsedMessage {
    Artifact(Artifact, ArtifactDocMeta),
    BuildRun(BuildRun),
    OtherJson,
    Text,
}

fn parse_message_line(line: &str) -> ParsedMessage {
    let msg = line
        .starts_with('{')
        .then(|| serde_json::from_str::<Value>(line).ok())
        .flatten()
        .filter(|v| v.get("reason").is_some());
    let Some(v) = msg else {
        return ParsedMessage::Text;
    };
    let strs = |k: &str| -> Vec<String> {
        v.get(k)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    let pointer_strs = |ptr: &str| -> Vec<String> {
        v.pointer(ptr)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    let pid = v
        .get("package_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    match v.get("reason").and_then(Value::as_str) {
        Some("compiler-artifact") => {
            let art = Artifact {
                package_id: pid,
                manifest_path: Utf8PathBuf::from(
                    v.get("manifest_path")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                ),
                kind: pointer_strs("/target/kind"),
                filenames: strs("filenames")
                    .into_iter()
                    .map(Utf8PathBuf::from)
                    .collect(),
                features: strs("features"),
                fresh: v.get("fresh").and_then(Value::as_bool).unwrap_or(true),
                target_name: v
                    .pointer("/target/name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                test_profile: v
                    .pointer("/profile/test")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                executable: v
                    .get("executable")
                    .and_then(Value::as_str)
                    .map(Utf8PathBuf::from),
            };
            let meta = ArtifactDocMeta {
                src_path: v
                    .pointer("/target/src_path")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(Utf8PathBuf::from),
                edition: v
                    .pointer("/target/edition")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                doctest: v
                    .pointer("/target/doctest")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                crate_types: pointer_strs("/target/crate_types"),
            };
            ParsedMessage::Artifact(art, meta)
        }
        Some("build-script-executed") => ParsedMessage::BuildRun(BuildRun {
            package_id: pid,
            linked_libs: strs("linked_libs"),
            linked_paths: strs("linked_paths"),
            out_dir: Utf8PathBuf::from(
                v.get("out_dir").and_then(Value::as_str).unwrap_or_default(),
            ),
            env: v
                .get("env")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|kv| {
                            let kv = kv.as_array()?;
                            Some((
                                kv.first()?.as_str()?.to_owned(),
                                kv.get(1)?.as_str()?.to_owned(),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default(),
        }),
        _ => ParsedMessage::OtherJson,
    }
}

/// Split cargo's stdout into JSON messages and everything else (the test
/// harness's output).
fn split_messages(stdout: &str) -> (Vec<Artifact>, Vec<BuildRun>, String) {
    let mut arts = Vec::new();
    let mut runs = Vec::new();
    let mut text = String::new();
    for line in stdout.lines() {
        match parse_message_line(line) {
            ParsedMessage::Artifact(a, _) => arts.push(a),
            ParsedMessage::BuildRun(r) => runs.push(r),
            ParsedMessage::OtherJson => {}
            ParsedMessage::Text => {
                text.push_str(line);
                text.push('\n');
            }
        }
    }
    (arts, runs, text)
}

/// `<release> <commit-hash> LLVM <version>` from `rustc -vV` output.
fn rustc_id(vv: &str) -> Option<String> {
    let m: BTreeMap<&str, &str> = vv
        .lines()
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.trim(), v.trim()))
        .collect();
    let release = m.get("release").filter(|r| !r.is_empty())?;
    Some(format!(
        "{release} {} LLVM {}",
        m.get("commit-hash").copied().unwrap_or_default(),
        m.get("LLVM version").copied().unwrap_or_default()
    ))
}

#[derive(Deserialize)]
struct RustcInfoFile {
    outputs: BTreeMap<String, RustcInfoEntry>,
}

#[derive(Deserialize)]
struct RustcInfoEntry {
    stdout: Option<String>,
}

/// Parse `.rustc_info.json` once and return `(raw_bytes, rustc_used, rustc_sysroot)`.
/// When `known_sysroot` is provided (already canonical with a `lib/rustlib` dir),
/// an exact line match avoids redundant `stat` + `canonicalize` syscalls.
fn rustc_info_with_bytes(
    target_dir: &Utf8Path,
    known_sysroot: Option<&Utf8Path>,
) -> (Option<Vec<u8>>, Option<String>, Option<Utf8PathBuf>) {
    let Ok(bytes) = std::fs::read(target_dir.join(".rustc_info.json")) else {
        return (None, None, None);
    };
    let Ok(v) = serde_json::from_slice::<RustcInfoFile>(&bytes) else {
        return (Some(bytes), None, None);
    };
    let used = v
        .outputs
        .values()
        .filter_map(|o| o.stdout.as_deref())
        .find(|out| out.contains("\nrelease: "))
        .and_then(rustc_id);
    let mut seen_raw: BTreeSet<&str> = BTreeSet::new();
    let mut found: BTreeSet<Utf8PathBuf> = BTreeSet::new();
    for out in v.outputs.values().filter_map(|o| o.stdout.as_deref()) {
        for line in out.lines() {
            if !seen_raw.insert(line) {
                continue;
            }
            if let Some(known) = known_sysroot
                && known.as_str() == line
            {
                found.insert(known.to_owned());
                continue;
            }
            let p = Utf8Path::new(line);
            if p.is_absolute() && p.join("lib/rustlib").is_dir() {
                found.insert(canonical(p));
            }
        }
    }
    let mut it = found.into_iter();
    let sysroot = match (it.next(), it.next()) {
        (Some(s), None) => Some(s),
        _ => None,
    };
    (Some(bytes), used, sysroot)
}

/// Parse `.rustc_info.json` once and extract both `(rustc_used, rustc_sysroot)`.
fn rustc_info(
    target_dir: &Utf8Path,
    known_sysroot: Option<&Utf8Path>,
) -> (Option<String>, Option<Utf8PathBuf>) {
    let (_, used, sysroot) = rustc_info_with_bytes(target_dir, known_sysroot);
    (used, sysroot)
}

/// The rustc cargo used for builds in `target_dir`, from the `rustc -vV`
/// output it caches in `.rustc_info.json` (rewritten whenever the rustc
/// binary changes). `None` when the cache is absent or unreadable
/// (`CARGO_CACHE_RUSTC_INFO=0`).
#[cfg(test)]
fn rustc_used(target_dir: &Utf8Path) -> Option<String> {
    rustc_info(target_dir, None).0
}

/// The sysroot of the rustc cargo used for builds in `target_dir`, from the
/// `--print=sysroot` output it caches in `.rustc_info.json`: the one
/// absolute line naming a directory with a `lib/rustlib`. `None` when the
/// cache is absent or unreadable, or names several.
fn rustc_sysroot(target_dir: &Utf8Path, known_sysroot: Option<&Utf8Path>) -> Option<Utf8PathBuf> {
    rustc_info(target_dir, known_sysroot).1
}

fn canonical(p: &Utf8Path) -> Utf8PathBuf {
    canonicalize_utf8_cached(p).unwrap_or_else(|_| normalise(p))
}

/// `path` (inside `repo_root`) with every symlinked directory on the way
/// resolved: the symlinks met, in order, and the path through their targets.
/// Unchanged when a link leads outside the repository (the caller's checks
/// then apply to the path as spelled).
fn through_links(path: &Utf8Path, repo_root: &Utf8Path) -> (Vec<Utf8PathBuf>, Utf8PathBuf) {
    let mut links = Vec::new();
    let Ok(rel) = path.strip_prefix(repo_root) else {
        return (links, path.to_owned());
    };
    let comps: Vec<&str> = rel.components().map(|c| c.as_str()).collect();
    let mut cur = repo_root.to_owned();
    for (i, c) in comps.iter().enumerate() {
        cur.push(c);
        if i + 1 == comps.len() {
            break;
        }
        if std::fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
            let target = canonical(&cur);
            if !target.starts_with(repo_root) {
                return (links, path.to_owned());
            }
            links.push(cur.clone());
            cur = target;
        }
    }
    (links, cur)
}

/// `$CARGO_HOME` (the child's variable, else `~/.cargo`), canonical, when it
/// lies inside `repo_root`; `None` otherwise.
fn cargo_home_inside(
    repo_root: &Utf8Path,
    var: &dyn Fn(&str) -> Option<String>,
) -> Option<Utf8PathBuf> {
    let home = var("CARGO_HOME")
        .filter(|v| !v.is_empty())
        .map(Utf8PathBuf::from)
        .or_else(|| var("HOME").map(|h| Utf8PathBuf::from(h).join(".cargo")))?;
    let home = canonical(&home);
    (home != *repo_root && home.starts_with(repo_root)).then_some(home)
}

type ReceiptSharedEntry = (Utf8PathBuf, EnvKey, Arc<SharedEnvCtx>);

thread_local! {
    static RECEIPT_SHARED: RefCell<Option<ReceiptSharedEntry>> = const { RefCell::new(None) };
}

/// Scoped reuse of `RunCtx::shared_ctx` inside `receipt::plan_receipts` and
/// `receipt::write_fresh_receipts` so `build_env_key_with_sysroot` does not
/// repeat ancestor walks and TOML parses for `RustupCtx` / `CargoConfigsCtx` /
/// `repo_root_of` when `project_dir == raw_project_dir`.
struct ReceiptSharedGuard(Option<ReceiptSharedEntry>);

impl ReceiptSharedGuard {
    fn enter(project_dir: &Utf8Path, env: &ChildEnv, ctx: &Arc<SharedEnvCtx>) -> Self {
        let next =
            (ctx.project_dir == ctx.raw_project_dir && ctx.project_dir == project_dir).then(|| {
                (
                    project_dir.to_owned(),
                    EnvKey::from_child_env(env),
                    Arc::clone(ctx),
                )
            });
        let prev = RECEIPT_SHARED.with(|slot| slot.replace(next));
        Self(prev)
    }

    #[cfg(test)]
    fn current_for(project_dir: &Utf8Path, env: &ChildEnv) -> Option<Arc<SharedEnvCtx>> {
        RECEIPT_SHARED.with(|slot| {
            let borrow = slot.borrow();
            let (pdir, env_key, ctx) = borrow.as_ref()?;
            if pdir == project_dir && *env_key == EnvKey::from_child_env(env) {
                Some(Arc::clone(ctx))
            } else {
                None
            }
        })
    }

    fn current_repo_root(dir: &Utf8Path) -> Option<Utf8PathBuf> {
        RECEIPT_SHARED.with(|slot| {
            let borrow = slot.borrow();
            let (pdir, _, ctx) = borrow.as_ref()?;
            (pdir == dir).then(|| ctx.repo_root().to_owned())
        })
    }
}

impl Drop for ReceiptSharedGuard {
    fn drop(&mut self) {
        let prev = self.0.take();
        RECEIPT_SHARED.with(|slot| {
            let _ = slot.replace(prev);
        });
    }
}

/// The directory holding `.git` above (or at) `dir`; `dir` itself if none.
fn repo_root_of(dir: &Utf8Path) -> Utf8PathBuf {
    if let Some(root) = ReceiptSharedGuard::current_repo_root(dir) {
        return root;
    }
    find_git_root_fast(dir).unwrap_or_else(|| dir.to_owned())
}

/// Every variable of the child environment.
fn child_vars(env: &ChildEnv) -> Vec<(String, String)> {
    match env {
        Some(vars) => vars
            .iter()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            })
            .collect(),
        None => std::env::vars_os()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            })
            .collect(),
    }
}

/// Walks package directories: every file is a read, every directory a
/// listing. Build output and bookkeeping (`excluded`: the target dir, the
/// repository's `.git` and `.vci/out`) are recorded as excluded, not walked
/// and left out of their parent's listing. A symlink to a directory in the
/// repository is walked at its target (the link itself is recorded too, so
/// retargeting it is noticed); one that leaves the repository, a nested
/// `.git` directory (another repository, whose working tree state vci does
/// not track) and [`UNWALKED`] directories are problems.
struct Walker<'a> {
    repo_root: &'a Utf8Path,
    excluded: &'a [Utf8PathBuf],
    /// Canonical directories already walked (symlink cycles, a directory
    /// reached twice).
    visited: BTreeSet<Utf8PathBuf>,
}

impl<'a> Walker<'a> {
    fn new(repo_root: &'a Utf8Path, excluded: &'a [Utf8PathBuf]) -> Self {
        Self {
            repo_root,
            excluded,
            visited: BTreeSet::new(),
        }
    }

    fn walk(
        &mut self,
        dir: &Utf8Path,
        o: &mut Observed,
        problems: &mut BTreeSet<String>,
        has_symlinks: &mut bool,
    ) {
        let mut stack = vec![(dir.to_owned(), false)];
        while let Some((d, is_canon)) = stack.pop() {
            let (canon, d_is_canon) = if is_canon {
                (d.clone(), true)
            } else {
                let c = canonical(&d);
                let eq = c == d;
                (c, eq)
            };
            if !self.visited.insert(canon) {
                continue;
            }
            o.readdirs.insert(d.clone());
            // Present or not (a fresh checkout has no target/, a later
            // `vci ci` may create .vci/out), left out of this listing.
            for x in self.excluded {
                if x.parent() == Some(d.as_path()) {
                    o.excluded.insert(x.clone());
                }
            }
            let rd = match d.read_dir_utf8() {
                Ok(rd) => rd,
                Err(e) => {
                    problems.insert(format!("cargo: cannot list {d}: {e}"));
                    continue;
                }
            };
            for ent in rd.flatten() {
                let p = ent.path().to_owned();
                if self.excluded.contains(&p) {
                    o.excluded.insert(p);
                    continue;
                }
                let Ok(ft) = ent.file_type() else {
                    problems.insert(format!("cargo: cannot inspect {p}"));
                    continue;
                };
                if ft.is_dir() {
                    if ent.file_name() == ".git" {
                        problems.insert(format!(
                            "cargo: {p} is a git repository inside a package directory (its state is not an input vci can hash)"
                        ));
                        continue;
                    }
                    if UNWALKED.contains(&ent.file_name()) {
                        problems.insert(format!(
                            "cargo: {p} is in a package directory, and vci does not hash {} directories (a test could read it)",
                            ent.file_name()
                        ));
                        continue;
                    }
                    stack.push((p, d_is_canon));
                    continue;
                }
                // Files, and symlinks (their chain and target are recorded).
                o.modules.insert(p.clone());
                if ft.is_symlink() {
                    *has_symlinks = true;
                    if std::fs::metadata(&p).is_ok_and(|m| m.is_dir()) {
                        let target = canonical(&p);
                        if !target.starts_with(self.repo_root) {
                            problems.insert(format!(
                                "cargo: symlink {p} leads to {target}, a directory outside the repository"
                            ));
                        } else if self.excluded.iter().any(|x| target.starts_with(x)) {
                            problems.insert(format!(
                                "cargo: symlink {p} leads into build output ({target}), which is not an input"
                            ));
                        } else {
                            stack.push((target, true));
                        }
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum SharedCtxKey {
    Ancestors,
    Env(EnvKey),
}

#[derive(Debug, Clone)]
enum SharedCtxSlot {
    Ancestors(Arc<AncestorProbeCache>),
    Env(Arc<SharedEnvCtx>),
}

type CargoBgWriteJob = Box<dyn FnOnce() + Send + 'static>;

#[derive(Default)]
struct SharedCargoBgWorkerState {
    queue: VecDeque<(Arc<CargoBgScopeState>, CargoBgWriteJob)>,
    worker_active: bool,
    #[cfg(test)]
    total_spawns: usize,
}

#[derive(Default)]
struct SharedCargoBgWorker {
    state: Mutex<SharedCargoBgWorkerState>,
}

fn shared_cargo_bg_worker() -> &'static SharedCargoBgWorker {
    static WORKER: OnceLock<SharedCargoBgWorker> = OnceLock::new();
    WORKER.get_or_init(SharedCargoBgWorker::default)
}

#[derive(Default)]
struct CargoBgScopeInner {
    pending: usize,
    waiters: usize,
    enqueued_any: bool,
    peers: Vec<Arc<CargoBgScopeState>>,
}

#[derive(Default)]
struct CargoBgScopeState {
    inner: Mutex<CargoBgScopeInner>,
    done: Condvar,
}

impl std::fmt::Debug for CargoBgScopeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let pending = self.inner.lock().map(|g| g.pending).unwrap_or(0);
        f.debug_struct("CargoBgScopeState")
            .field("pending", &pending)
            .finish()
    }
}

/// Process-shared lazy single-thread background writer with per-adapter
/// completion scopes for cold-miss XDG probe and workspace caches. Warm hits
/// enqueue nothing and spawn zero threads; concurrent cold misses across
/// multiple workspaces share one OS thread instead of spawning one per
/// adapter, self-exit once the shared queue drains, and deterministically
/// wait for every job owned by (or wave-claimed for) this adapter on `Drop`
/// so no `.tmp*` files are ever left behind and warm-after-cold callers never
/// race.
#[derive(Default)]
struct CargoBgCacheWriter {
    scope: Arc<CargoBgScopeState>,
}

impl std::fmt::Debug for CargoBgCacheWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let pending = self.scope.inner.lock().map(|g| g.pending).unwrap_or(0);
        f.debug_struct("CargoBgCacheWriter")
            .field("pending", &pending)
            .finish()
    }
}

impl CargoBgCacheWriter {
    const WORKER_STACK_BYTES: usize = 128 * 1024;

    fn scope(&self) -> &Arc<CargoBgScopeState> {
        &self.scope
    }

    fn attach_peer_scope(&self, peer: Arc<CargoBgScopeState>) {
        if Arc::ptr_eq(&self.scope, &peer) {
            return;
        }
        let mut guard = self.scope.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.peers.iter().any(|p| Arc::ptr_eq(p, &peer)) {
            guard.peers.push(peer);
        }
    }

    fn enqueue(&self, work: impl FnOnce() + Send + 'static) {
        let job: CargoBgWriteJob = Box::new(work);
        {
            let mut sg = self.scope.inner.lock().unwrap_or_else(|e| e.into_inner());
            sg.pending += 1;
            sg.enqueued_any = true;
        }
        let shared = shared_cargo_bg_worker();
        let mut guard = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.queue.push_back((Arc::clone(&self.scope), job));
        if !guard.worker_active {
            match std::thread::Builder::new()
                .name("vci-cargo-cache".into())
                .stack_size(Self::WORKER_STACK_BYTES)
                .spawn(move || Self::worker_loop(shared))
            {
                Ok(_) => {
                    guard.worker_active = true;
                    #[cfg(test)]
                    {
                        guard.total_spawns += 1;
                    }
                }
                Err(_) => {
                    // Thread spawn failed (e.g. OS thread limit): drop the
                    // best-effort write and release the pending count so
                    // `Drop`/`flush` never blocks.
                    let _ = guard.queue.pop_back();
                    drop(guard);
                    Self::finish_scope_job(&self.scope);
                }
            }
        }
    }

    fn finish_scope_job(scope: &CargoBgScopeState) {
        let mut sg = scope.inner.lock().unwrap_or_else(|e| e.into_inner());
        sg.pending = sg.pending.saturating_sub(1);
        if sg.pending == 0 && sg.waiters > 0 {
            scope.done.notify_all();
        }
    }

    fn worker_loop(shared: &'static SharedCargoBgWorker) {
        struct WorkerPanicCleanup(&'static SharedCargoBgWorker);
        impl Drop for WorkerPanicCleanup {
            fn drop(&mut self) {
                let mut guard = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.worker_active = false;
            }
        }
        struct JobDoneGuard(Arc<CargoBgScopeState>);
        impl Drop for JobDoneGuard {
            fn drop(&mut self) {
                CargoBgCacheWriter::finish_scope_job(&self.0);
            }
        }
        let _worker_cleanup = WorkerPanicCleanup(shared);
        loop {
            let item = {
                let mut guard = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(item) = guard.queue.pop_front() {
                    Some(item)
                } else {
                    guard.worker_active = false;
                    None
                }
            };
            let Some((scope, job)) = item else {
                break;
            };
            let _done = JobDoneGuard(scope);
            job();
        }
    }

    fn wait_scope(scope: &CargoBgScopeState) {
        let mut guard = scope.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.pending == 0 {
            return;
        }
        guard.waiters += 1;
        while guard.pending > 0 {
            guard = scope.done.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        guard.waiters = guard.waiters.saturating_sub(1);
    }

    fn flush_all(&self) {
        Self::wait_scope(&self.scope);
        let peers = {
            let mut guard = self.scope.inner.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut guard.peers)
        };
        for peer in peers {
            Self::wait_scope(&peer);
        }
    }

    #[cfg(test)]
    fn flush(&self) {
        self.flush_all();
    }

    #[cfg(test)]
    fn has_spawned_worker(&self) -> bool {
        self.scope
            .inner
            .lock()
            .map(|g| g.enqueued_any)
            .unwrap_or(false)
    }

    #[cfg(test)]
    fn shared_worker_spawn_count() -> usize {
        shared_cargo_bg_worker()
            .state
            .lock()
            .map(|g| g.total_spawns)
            .unwrap_or(0)
    }
}

impl Drop for CargoBgCacheWriter {
    fn drop(&mut self) {
        self.flush_all();
    }
}

/// The adapter.
type LockBytesEntry = (Arc<Vec<u8>>, Option<StatFingerprint>);

#[derive(Debug)]
pub struct CargoAdapter {
    raw_project_dir: Utf8PathBuf,
    project_dir: Utf8PathBuf,
    cargo: OsString,
    probe: OnceLock<Result<Probe, String>>,
    workspace: OnceLock<Result<Workspace, String>>,
    warmed: OnceLock<Option<String>>,
    lock_bytes: OnceLock<Result<LockBytesEntry, String>>,
    lock_parsed: OnceLock<Result<Vec<Locked>, String>>,
    shared_ctx: Memo<SharedCtxKey, SharedCtxSlot>,
    /// Lazily-spawned single-thread background writer drained on `Drop` so
    /// cold cache writes never block the foreground thread or leak `.tmp*`.
    bg_cache_writer: CargoBgCacheWriter,
}

impl CargoAdapter {
    /// `project_dir` must be absolute (it is canonicalised if possible). It
    /// is the workspace root (where `Cargo.lock` lives).
    pub fn new(project_dir: &Utf8Path) -> Self {
        let raw_project_dir = project_dir.to_owned();
        let project_dir =
            canonicalize_utf8_cached(project_dir).unwrap_or_else(|_| project_dir.to_owned());
        let cargo = std::env::var_os(CARGO_BIN_ENV)
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "cargo".into());
        Self {
            raw_project_dir,
            project_dir,
            cargo,
            probe: OnceLock::new(),
            workspace: OnceLock::new(),
            warmed: OnceLock::new(),
            lock_bytes: OnceLock::new(),
            lock_parsed: OnceLock::new(),
            shared_ctx: Memo::default(),
            bg_cache_writer: CargoBgCacheWriter::default(),
        }
    }

    fn ancestor_cache(&self) -> Arc<AncestorProbeCache> {
        match self.shared_ctx.get(&SharedCtxKey::Ancestors, || {
            SharedCtxSlot::Ancestors(Arc::new(AncestorProbeCache::new(
                &self.project_dir,
                &self.raw_project_dir,
            )))
        }) {
            SharedCtxSlot::Ancestors(a) => a,
            SharedCtxSlot::Env(_) => unreachable!(),
        }
    }

    fn detached_cache_writer(&self) -> Self {
        let shared_ctx = Memo::default();
        let ancestors = self.ancestor_cache();
        let _ = shared_ctx.get(&SharedCtxKey::Ancestors, || {
            SharedCtxSlot::Ancestors(ancestors)
        });
        Self {
            raw_project_dir: self.raw_project_dir.clone(),
            project_dir: self.project_dir.clone(),
            cargo: self.cargo.clone(),
            probe: OnceLock::new(),
            workspace: OnceLock::new(),
            warmed: OnceLock::new(),
            lock_bytes: OnceLock::new(),
            lock_parsed: OnceLock::new(),
            shared_ctx,
            bg_cache_writer: CargoBgCacheWriter::default(),
        }
    }

    pub(super) fn spawn_cache_write(&self, work: impl FnOnce() + Send + 'static) {
        self.bg_cache_writer.enqueue(work);
    }

    #[cfg(test)]
    pub(crate) fn flush_pending_cache_writes(&self) {
        self.bg_cache_writer.flush();
    }

    fn shared_ctx(&self, env: &ChildEnv) -> Arc<SharedEnvCtx> {
        let key = SharedCtxKey::Env(EnvKey::from_child_env(env));
        match self.shared_ctx.get(&key, || {
            SharedCtxSlot::Env(Arc::new(SharedEnvCtx::compute_with_ancestors(
                &self.project_dir,
                &self.raw_project_dir,
                &self.cargo,
                env,
                self.ancestor_cache(),
            )))
        }) {
            SharedCtxSlot::Env(ctx) => ctx,
            SharedCtxSlot::Ancestors(_) => unreachable!(),
        }
    }

    /// Run `cargo -vV` once before anything else. Through rustup's proxy the
    /// first cargo of a project whose `rust-toolchain.toml` names a toolchain
    /// that is not installed installs it (seconds to a minute), and two
    /// cargos started together (the plan lists the workspace while it
    /// resolves the toolchain) install it twice: rustup's downloads collide
    /// and one of them fails ("could not rename 'downloaded' file"), which
    /// failed the listing and made the plan run every unit. The second
    /// caller waits here for the first, then finds the toolchain installed.
    /// The probe reads the `cargo -vV` output this ran (the toolchain it
    /// names), so cargo starts once for both. A failed run is not kept:
    /// each caller reports its own errors.
    fn warm(&self, env: &ChildEnv) -> Option<&str> {
        self.warmed
            .get_or_init(|| {
                let _s = vci_core::span!(info, "vci.adapter.cargo_warm");
                let ctx = self.shared_ctx(env);
                let native = ctx.cargo_id().filter(|id| !is_rustup_proxy(id)).cloned();
                let native_bin = native.as_ref().map(|id| OsString::from(&id.canonical_path));
                self.cargo_vv_with_id(&self.cargo, native_bin.as_deref(), native.as_ref(), env)
                    .ok()
            })
            .as_deref()
    }

    /// Run `cargo -vV` to read `release` and `commit-hash`.
    ///
    /// On Unix, when `direct_native_bin` names a verified absolute non-rustup
    /// native `cargo` executable, set `PATH=/dev/null` so Cargo's
    /// `os_info::get()` cannot spawn `lsb_release` / `getconf` child
    /// processes (`PATH` unset still falls back to `/bin:/usr/bin` in glibc,
    /// while `/dev/null` is a character device on every POSIX system). Falls
    /// back fail-closed to `cargo_bin` with the full `env` if the stripped
    /// invocation fails or omits `release` / `commit-hash`.
    #[cfg(test)]
    fn cargo_vv(
        &self,
        cargo_bin: &OsStr,
        direct_native_bin: Option<&OsStr>,
        env: &ChildEnv,
    ) -> Result<String, AdapterError> {
        let direct_id = direct_native_bin.and_then(|bin| {
            let p = Path::new(bin);
            p.is_absolute()
                .then(|| native_binary_identity_from_canonical(p, p))
                .flatten()
                .filter(|id| !is_rustup_proxy(id))
        });
        self.cargo_vv_with_id(cargo_bin, direct_native_bin, direct_id.as_ref(), env)
    }

    fn cargo_vv_with_id(
        &self,
        cargo_bin: &OsStr,
        direct_native_bin: Option<&OsStr>,
        direct_native_id: Option<&NativeBinaryIdentity>,
        env: &ChildEnv,
    ) -> Result<String, AdapterError> {
        let bin_key = WaveBinKey::new(&self.cargo, env);
        let args = [OsString::from("-vV")];
        #[cfg(unix)]
        if let Some(abs_bin) = direct_native_bin
            && Path::new(abs_bin).is_absolute()
        {
            let verified_id = direct_native_id
                .filter(|id| !is_rustup_proxy(id) && OsStr::new(&id.canonical_path) == abs_bin);
            let wave_key = self.wave_tool_probe_key(
                verified_id,
                "cargo",
                &args,
                env,
                &[("PATH", Some("/dev/null"))],
            );
            let mut c = self.direct_cmd(abs_bin, env);
            c.arg("-vV").env("PATH", "/dev/null");
            if let Ok(out) = self.output_wave_probe(&mut c, "cargo", wave_key, &bin_key, env) {
                let text = String::from_utf8_lossy(&out.stdout).into_owned();
                if cargo_vv_has_identity(&text) {
                    return Ok(text);
                }
            }
        }
        #[cfg(not(unix))]
        let _ = direct_native_bin;

        let fallback_key = direct_native_id
            .filter(|id| !is_rustup_proxy(id))
            .and_then(|id| self.wave_tool_probe_key(Some(id), "cargo", &args, env, &[]));
        let mut c = self.cmd(cargo_bin, env);
        c.arg("-vV");
        self.output_wave_probe(&mut c, "cargo", fallback_key, &bin_key, env)
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
    }

    fn cmd(&self, program: &OsStr, env: &ChildEnv) -> Command {
        let mut c = Command::new(program);
        c.current_dir(&self.project_dir).stdin(Stdio::null());
        apply_env(&mut c, env);
        c
    }

    /// Command for direct non-rustup `<sysroot>/bin/{rustc,cargo}` probe
    /// invocations (`-vV`, `--print sysroot --print cfg`), which never inspect
    /// the working directory. Omitting `current_dir` lets `std::process` stay
    /// on the fast `posix_spawn` path on Unix.
    fn direct_cmd(&self, program: &OsStr, env: &ChildEnv) -> Command {
        let mut c = Command::new(program);
        c.stdin(Stdio::null());
        apply_env(&mut c, env);
        c
    }

    fn cargo_cmd(&self, env: &ChildEnv) -> Command {
        self.cmd(&self.cargo, env)
    }

    /// Build a `cargo` command that bypasses the `rustup` proxy when the
    /// verified sysroot `<sysroot>/bin/cargo` and exact `proxy_env` (including
    /// `RUSTUP_TOOLCHAIN`) are available. Preserves `rustup`'s exact
    /// environment (`proxy_env` + `LD_LIBRARY_PATH` /
    /// `DYLD_FALLBACK_LIBRARY_PATH`, without touching `PATH` or `RUSTC`) so
    /// Cargo's `.rustc_info.json` fingerprint matches `rustup` byte for byte.
    fn direct_cargo_cmd(&self, env: &ChildEnv, ctx: &RunCtx) -> Command {
        #[cfg(unix)]
        if ctx.cargo_exe.1 && Path::new(&ctx.cargo_exe.0).is_file() {
            let proxy = self.resolve_proxy_env(env, ctx);
            if proxy.iter().any(|(k, _)| k == "RUSTUP_TOOLCHAIN") {
                let mut c = self.cmd(OsStr::new(&ctx.cargo_exe.0), env);
                for (k, v) in proxy {
                    c.env(k, v);
                }
                let lib_var = if cfg!(target_os = "macos") {
                    "DYLD_FALLBACK_LIBRARY_PATH"
                } else {
                    "LD_LIBRARY_PATH"
                };
                let sysroot_lib = ctx.probe.sysroot.join("lib");
                let existing = Self::child_var_raw(env, lib_var);
                let val = match existing.filter(|v| !v.is_empty()) {
                    Some(prev) => format!("{sysroot_lib}:{prev}"),
                    None if cfg!(target_os = "macos") => {
                        let mut d = vec![sysroot_lib.into_string()];
                        if let Some(h) = Self::child_var(env, "HOME") {
                            d.push(Utf8Path::new(&h).join("lib").into_string());
                        }
                        d.push("/usr/local/lib".into());
                        d.push("/usr/lib".into());
                        d.join(":")
                    }
                    None => sysroot_lib.into_string(),
                };
                c.env(lib_var, val);
                return c;
            }
        }
        let _ = ctx;
        self.cargo_cmd(env)
    }

    fn not_installed(&self, what: &str, e: std::io::Error) -> AdapterError {
        if e.kind() == std::io::ErrorKind::NotFound {
            AdapterError::NotFound(format!(
                "`{what}` was not found: the cargo adapter needs the Rust toolchain (cargo and rustc) on PATH, or {CARGO_BIN_ENV} naming cargo"
            ))
        } else {
            AdapterError::Io(e)
        }
    }

    fn output(&self, cmd: &mut Command, what: &str) -> Result<std::process::Output, AdapterError> {
        let _s = vci_core::span!(info, "vci.adapter.tool", tool = what.to_owned());
        let out = cmd.output().map_err(|e| self.not_installed(what, e))?;
        if !out.status.success() {
            return Err(AdapterError::Command {
                cmd: describe(cmd),
                status: out.status.to_string(),
                stderr: String::from_utf8_lossy(&out.stderr).trim_end().to_owned(),
            });
        }
        Ok(out)
    }

    fn wave_tool_probe_key(
        &self,
        bin_id: Option<&NativeBinaryIdentity>,
        what: &str,
        args: &[OsString],
        env: &ChildEnv,
        env_overrides: &[(&str, Option<&str>)],
    ) -> Option<WaveToolProbeKey> {
        if workspace::plan_recheck_enabled(env) || cargo_wave_recheck_active() {
            return None;
        }
        let id = bin_id?;
        if is_rustup_proxy(id) {
            return None;
        }
        if !tool_probe_args_cwd_independent(what, args) {
            return None;
        }
        Some(WaveToolProbeKey {
            canonical_bin: PathBuf::from(&id.canonical_path),
            bin_stat: WaveStatKey::from(&id.stat),
            args: args.to_vec(),
            env_digest: tool_probe_env_digest(env, env_overrides),
        })
    }

    fn output_wave_probe(
        &self,
        cmd: &mut Command,
        what: &str,
        wave_key: Option<WaveToolProbeKey>,
        bin_key: &WaveBinKey,
        env: &ChildEnv,
    ) -> Result<std::process::Output, AdapterError> {
        run_wave_tool_probe_with(wave_key, bin_key, env, || self.output(cmd, what))
    }

    /// The rustc cargo will use: `$RUSTC` when set, else the `rustc` next to
    /// the cargo binary (rustup's proxies and distribution packages install
    /// them side by side; a different `rustc` earlier on PATH is not what
    /// cargo runs), else `rustc` on PATH.
    #[cfg(test)]
    fn rustc_for(&self, env: &ChildEnv) -> OsString {
        if let Some(SharedCtxSlot::Env(ctx)) = self
            .shared_ctx
            .get_if_present(&SharedCtxKey::Env(EnvKey::from_child_env(env)))
        {
            return ctx.rustc().to_os_string();
        }
        if let Some(r) = Self::child_var(env, "RUSTC") {
            return r.into();
        }
        let cargo = Utf8PathBuf::from(self.cargo.to_string_lossy().into_owned());
        let cargo_path = if cargo.components().count() > 1 {
            Some(cargo)
        } else {
            Self::child_var(env, "PATH")
                .and_then(|path| {
                    cargo_bin_cache().resolve_with_path(&self.cargo, Some(&path), false)
                })
                .and_then(|entry| Utf8PathBuf::from_path_buf(entry.resolved).ok())
        };
        cargo_path
            .and_then(|c| {
                let r = c.with_file_name(if c.extension() == Some("exe") {
                    "rustc.exe"
                } else {
                    "rustc"
                });
                r.is_file().then(|| OsString::from(r.as_str()))
            })
            .unwrap_or_else(|| "rustc".into())
    }

    /// A variable as the child sees it, empty values included.
    fn child_var_raw(env: &ChildEnv, k: &str) -> Option<String> {
        match env {
            Some(vars) => vars
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.to_string_lossy().into_owned()),
            None => std::env::var(k).ok(),
        }
    }

    /// A variable as the child sees it.
    fn child_var(env: &ChildEnv, k: &str) -> Option<String> {
        match env {
            Some(vars) => vars
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.to_string_lossy().into_owned()),
            None => std::env::var(k).ok(),
        }
        .filter(|v| !v.is_empty())
    }

    fn metadata_cmd(&self, cargo_bin: &OsStr, env: &ChildEnv) -> Command {
        let mut cmd = self.cmd(cargo_bin, env);
        // The members only (`--no-deps`): no dependency is resolved, so
        // nothing needs the network (`--offline`).
        cmd.args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--no-deps",
            "--offline",
        ]);
        cmd
    }

    fn metadata_with(&self, cargo_bin: &OsStr, env: &ChildEnv) -> Result<Metadata, AdapterError> {
        let mut cmd = self.metadata_cmd(cargo_bin, env);
        let out = self.output(&mut cmd, "cargo")?;
        serde_json::from_slice(&out.stdout).map_err(|e| AdapterError::Parse {
            what: "cargo metadata".into(),
            detail: e.to_string(),
        })
    }

    fn wait_child_output(
        &self,
        child: Child,
        desc: String,
        what: &str,
    ) -> Result<std::process::Output, AdapterError> {
        let _s = vci_core::span!(info, "vci.adapter.tool", tool = what.to_owned());
        let out = child
            .wait_with_output()
            .map_err(|e| self.not_installed(what, e))?;
        if !out.status.success() {
            return Err(AdapterError::Command {
                cmd: desc,
                status: out.status.to_string(),
                stderr: String::from_utf8_lossy(&out.stderr).trim_end().to_owned(),
            });
        }
        Ok(out)
    }

    /// Whether `direct` is eligible to reuse the stat-validated
    /// `cargo-direct-versions-v1` XDG cache (which stores `(cargo_vv, rustc_vv,
    /// sysroot, plain_cfg)` independent of `RUSTFLAGS`; `run_probe` still
    /// executes `rustc --print cfg <flags>` whenever effective `rustflags` is
    /// non-empty).
    fn direct_versions_cache_host(
        &self,
        direct: &DirectToolchain,
        env: &ChildEnv,
        ctx: &SharedEnvCtx,
    ) -> Option<&'static str> {
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            return None;
        }
        if ctx.is_canon_inside_clone_lazy(direct.sysroot.as_std_path()) {
            return None;
        }
        let host = compile_host_triple()?;
        if !direct.toolchain_name.ends_with(&format!("-{host}")) {
            return None;
        }
        for k in [
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "CARGO_BUILD_RUSTC",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
            "RUSTC_BOOTSTRAP",
            "CARGO_BUILD_TARGET",
            "LD_LIBRARY_PATH",
            "LD_PRELOAD",
            "DYLD_LIBRARY_PATH",
            "DYLD_FALLBACK_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
        ] {
            if Self::child_var(env, k).is_some() {
                return None;
            }
        }
        for c in &ctx.cargo_configs(env).files {
            let Ok(table) = c.table.as_ref() else {
                return None;
            };
            if let Some(build) = table.get("build").and_then(toml::Value::as_table)
                && [
                    "rustc",
                    "rustc-wrapper",
                    "rustc-workspace-wrapper",
                    "target",
                ]
                .iter()
                .any(|k| build.contains_key(*k))
            {
                return None;
            }
        }
        Some(host)
    }

    /// Whether `direct` is eligible for fail-closed Linux x86_64 direct
    /// rustup manifest + ELF inspection instead of spawning `cargo -vV` and
    /// `rustc -vV`. Returns the verified host triple when eligible.
    fn direct_version_inspection_eligible(
        &self,
        direct: &DirectToolchain,
        env: &ChildEnv,
        ctx: &SharedEnvCtx,
    ) -> Option<&'static str> {
        let host = self.direct_versions_cache_host(direct, env, ctx)?;
        for k in [
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_BUILD_RUSTFLAGS",
        ] {
            if Self::child_var(env, k).is_some() {
                return None;
            }
        }
        let has_target_rustflags_env = match env {
            Some(vars) => vars.iter().any(|(k, v)| {
                !v.is_empty()
                    && k.to_str().is_some_and(|s| {
                        s.starts_with("CARGO_TARGET_") && s.ends_with("_RUSTFLAGS")
                    })
            }),
            None => std::env::vars_os().any(|(k, v)| {
                !v.is_empty()
                    && k.to_str().is_some_and(|s| {
                        s.starts_with("CARGO_TARGET_") && s.ends_with("_RUSTFLAGS")
                    })
            }),
        };
        if has_target_rustflags_env {
            return None;
        }
        for c in &ctx.cargo_configs(env).files {
            let Ok(table) = c.table.as_ref() else {
                return None;
            };
            if let Some(build) = table.get("build").and_then(toml::Value::as_table)
                && build.contains_key("rustflags")
            {
                return None;
            }
            if let Some(target) = table.get("target").and_then(toml::Value::as_table)
                && target
                    .values()
                    .any(|v| v.as_table().is_some_and(|t| t.contains_key("rustflags")))
            {
                return None;
            }
        }
        Some(host)
    }

    fn spawn_direct_probe(
        &self,
        direct: &DirectToolchain,
        env: &ChildEnv,
        ctx: &SharedEnvCtx,
        check_cache: bool,
        try_inspect: bool,
    ) -> SpawnedDirectProbe {
        let _s = vci_core::span!(info, "vci.cargo.early_probe_spawn");
        let spawn_one = |mut cmd: Command| -> Option<(Child, String)> {
            let desc = describe(&cmd);
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
            cmd.spawn().ok().map(|c| (c, desc))
        };
        let make_sys_cmd = || {
            let mut sys_cmd = self.direct_cmd(&direct.rustc_bin, env);
            sys_cmd.args(["--print", "sysroot", "--print", "cfg"]);
            sys_cmd
        };
        if try_inspect && let Some(host) = self.direct_version_inspection_eligible(direct, env, ctx)
        {
            if check_cache
                && let Some(cached) = self.read_direct_versions_cache(env, direct, host, ctx)
            {
                if cached.plain_cfg.is_some() {
                    return SpawnedDirectProbe {
                        cargo_vv: None,
                        rustc_vv: None,
                        sysroot_cfg: None,
                        inspected: Some(cached),
                        inspected_cache_entry: None,
                    };
                }
                return SpawnedDirectProbe {
                    cargo_vv: None,
                    rustc_vv: None,
                    sysroot_cfg: spawn_one(make_sys_cmd()),
                    inspected: Some(cached),
                    inspected_cache_entry: None,
                };
            }
            if let Some(entry) = toolchain::inspect_direct_toolchain_versions_with_proof_and_stats(
                &direct.sysroot,
                &direct.toolchain_name,
                host,
                direct.dir_stats.as_ref(),
            ) {
                let inspected = entry.versions.clone();
                if inspected.plain_cfg.is_some() {
                    // Zero-spawn fast path: verified rustup manifest + ELF
                    // inspection covers `cargo -vV`, `rustc -vV`, and plain
                    // `rustc --print sysroot --print cfg` byte-for-byte.
                    return SpawnedDirectProbe {
                        cargo_vv: None,
                        rustc_vv: None,
                        sysroot_cfg: None,
                        inspected: Some(inspected),
                        inspected_cache_entry: Some(entry),
                    };
                }
                // Verified `-vV` only (e.g. a newer Rust release whose plain cfg
                // table is not yet pinned): fail closed for `--print cfg` by
                // spawning only `rustc --print sysroot --print cfg`.
                return SpawnedDirectProbe {
                    cargo_vv: None,
                    rustc_vv: None,
                    sysroot_cfg: spawn_one(make_sys_cmd()),
                    inspected: Some(inspected),
                    inspected_cache_entry: Some(entry),
                };
            }
        }
        let bin_key = WaveBinKey::new(&self.cargo, env);
        let probe_covered_in_wave =
            |bin: &OsStr, what: &str, args: &[&str], overrides: &[(&str, Option<&str>)]| -> bool {
                if workspace::plan_recheck_enabled(env) || cargo_wave_recheck_active() {
                    return false;
                }
                let Some(Some(id)) = cargo_probe_wave().get_native_binary_id(Path::new(bin)) else {
                    return false;
                };
                let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
                let Some(key) = self.wave_tool_probe_key(Some(&id), what, &os_args, env, overrides)
                else {
                    return false;
                };
                cargo_probe_wave().get_tool_probe_output(&key).is_some()
                    || tool_probe_single_flight().is_inflight(&key)
            };
        let _ = &bin_key;
        let mut cvv_cmd = self.direct_cmd(&direct.cargo_bin, env);
        cvv_cmd.arg("-vV");
        #[cfg(unix)]
        let cvv_overrides: &[(&str, Option<&str>)] = if Path::new(&direct.cargo_bin).is_absolute() {
            cvv_cmd.env("PATH", "/dev/null");
            &[("PATH", Some("/dev/null"))]
        } else {
            &[]
        };
        #[cfg(not(unix))]
        let cvv_overrides: &[(&str, Option<&str>)] = &[];
        let mut rvv_cmd = self.direct_cmd(&direct.rustc_bin, env);
        rvv_cmd.arg("-vV");
        // Spawn slowest child (`cargo -vV`) first so all three execute in
        // parallel immediately via `posix_spawn` before any thread creation.
        // Skip spawning duplicates when a sibling in the active wave has
        // already cached or started the exact same probe.
        let cargo_vv = if probe_covered_in_wave(&direct.cargo_bin, "cargo", &["-vV"], cvv_overrides)
        {
            None
        } else {
            spawn_one(cvv_cmd)
        };
        let rustc_vv = if probe_covered_in_wave(&direct.rustc_bin, "rustc", &["-vV"], &[]) {
            None
        } else {
            spawn_one(rvv_cmd)
        };
        let sysroot_cfg = if probe_covered_in_wave(
            &direct.rustc_bin,
            "rustc",
            &["--print", "sysroot", "--print", "cfg"],
            &[],
        ) {
            None
        } else {
            spawn_one(make_sys_cmd())
        };
        SpawnedDirectProbe {
            sysroot_cfg,
            rustc_vv,
            cargo_vv,
            inspected: None,
            inspected_cache_entry: None,
        }
    }

    fn workspace(&self, env: &ChildEnv) -> Result<Workspace, AdapterError> {
        self.workspace
            .get_or_init(|| self.load_workspace(env).map_err(|e| e.to_string()))
            .clone()
            .map_err(|e| AdapterError::Parse {
                what: "cargo workspace".into(),
                detail: e,
            })
    }

    fn load_workspace(&self, env: &ChildEnv) -> Result<Workspace, AdapterError> {
        let _wave = CargoWaveGuard::enter(&self.project_dir, &self.cargo, env);
        let ctx = self.shared_ctx(env);
        if let Some(ws) = workspace::try_load_direct_workspace(self, env, &ctx) {
            return Ok(ws);
        }
        let mut cache_key =
            if self.cache_bucket_has_dir_with_ctx(env, &ctx, CARGO_WORKSPACE_CACHE_BUCKET, false) {
                let key = self.workspace_cache_key_with_ctx(env, &ctx);
                if let Some(k) = &key
                    && let Some(ws) = self.read_workspace_cache(k, env)
                {
                    return Ok(ws);
                }
                Some(key)
            } else {
                None
            };

        let direct = ctx.direct_toolchain(env);
        let cargo_bin: &OsStr = if let Some(d) = direct {
            &d.cargo_bin
        } else {
            self.warm(env);
            &self.cargo
        };
        let meta = if let Some(d) = direct {
            let mut cmd = self.metadata_cmd(cargo_bin, env);
            let desc = describe(&cmd);
            let _s = vci_core::span!(info, "vci.adapter.tool", tool = "cargo".to_owned());
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
            let child = cmd.spawn().map_err(|e| self.not_installed("cargo", e))?;
            if self.probe.get().is_none() && !ctx.early_probe_claimed.swap(true, Ordering::AcqRel) {
                let dv_cached = self
                    .direct_version_inspection_eligible(d, env, &ctx)
                    .and_then(|host| self.read_direct_versions_cache(env, d, host, &ctx))
                    .is_some_and(|v| v.plain_cfg.is_some());
                let probe_cached = dv_cached
                    || (self.cache_bucket_has_dir_with_ctx(
                        env,
                        &ctx,
                        CARGO_PROBE_CACHE_BUCKET,
                        false,
                    ) && self
                        .probe_cache_key_with_ctx(env, &ctx)
                        .is_some_and(|k| self.read_probe_cache_with_ctx(&k, env, &ctx).is_some()))
                    || ((self.cache_bucket_has_dir_with_ctx(
                        env,
                        &ctx,
                        CARGO_DIRECT_TC_CACHE_BUCKET,
                        true,
                    ) || self.in_target_tc_dir(env, &ctx).is_some_and(|p| p.is_dir()))
                        && self.read_direct_tc_cache(env, d, &ctx).is_some());
                let spawned =
                    (!probe_cached).then(|| self.spawn_direct_probe(d, env, &ctx, false, true));
                let _ = ctx.early_probe.set(Mutex::new(spawned));
            }
            // Overlap workspace cache-key hashing (Cargo.toml, Cargo.lock, configs)
            // with the already-running `cargo metadata` (+ early probe) children.
            if cache_key.is_none() {
                cache_key = Some(self.workspace_cache_key_with_ctx(env, &ctx));
            }
            let out = child
                .wait_with_output()
                .map_err(|e| self.not_installed("cargo", e))?;
            if !out.status.success() {
                return Err(AdapterError::Command {
                    cmd: desc,
                    status: out.status.to_string(),
                    stderr: String::from_utf8_lossy(&out.stderr).trim_end().to_owned(),
                });
            }
            serde_json::from_slice(&out.stdout).map_err(|e| AdapterError::Parse {
                what: "cargo metadata".into(),
                detail: e.to_string(),
            })?
        } else {
            self.metadata_with(cargo_bin, env)?
        };
        let root = canonical(Utf8Path::new(&meta.workspace_root));
        if root != self.project_dir {
            return Err(AdapterError::Parse {
                what: "cargo metadata".into(),
                detail: format!(
                    "the project dir {} is not the workspace root ({root}); set `project` to the directory holding the workspace's Cargo.toml and Cargo.lock",
                    self.project_dir
                ),
            });
        }
        if !self.has_lock_file() {
            return Err(AdapterError::NotFound(format!(
                "{root}/Cargo.lock is missing: the cargo adapter needs a committed Cargo.lock (tests run with --locked)"
            )));
        }
        let target_dir = canonical(Utf8Path::new(&meta.target_directory));
        let ws = Workspace {
            meta,
            root,
            target_dir,
            root_manifest_bytes: None,
            member_manifest_bytes: BTreeMap::new(),
            members_canonical: false,
        };
        if !probe_cache_disabled(env, CARGO_PROBE_CACHE_ENV) {
            let writer = self.detached_cache_writer();
            let env_owned = env.clone();
            let ctx_owned = Arc::clone(&ctx);
            let ws_owned = ws.clone();
            let lock_bytes_owned = self.lock_bytes_with_stat().ok();
            self.spawn_cache_write(move || {
                if let Some(lb) = lock_bytes_owned {
                    let _ = writer.lock_bytes.set(Ok(lb));
                }
                let key = cache_key
                    .unwrap_or_else(|| writer.workspace_cache_key_with_ctx(&env_owned, &ctx_owned));
                if let Some(k) = &key {
                    writer.write_workspace_cache_with_ctx(k, &env_owned, &ws_owned, &ctx_owned);
                }
            });
        }
        Ok(ws)
    }

    fn probe(&self, env: &ChildEnv) -> Result<Probe, AdapterError> {
        self.probe
            .get_or_init(|| self.run_probe(env).map_err(|e| e.to_string()))
            .clone()
            .map_err(|e| AdapterError::Parse {
                what: "rust toolchain".into(),
                detail: e,
            })
    }

    fn run_probe(&self, env: &ChildEnv) -> Result<Probe, AdapterError> {
        let _wave = CargoWaveGuard::enter(&self.project_dir, &self.cargo, env);
        let ctx = self.shared_ctx(env);
        if self.workspace.get().is_none() {
            workspace::preload_direct_workspace_cache_primary_only(self, env, &ctx);
        }
        let direct = ctx.direct_toolchain(env);

        // Fast path 0: stat-validated `cargo-direct-versions-v1` XDG cache for
        // eligible Linux x86_64 direct rustup toolchains. Pure stat validation
        // avoids hashing `rustup`/`rustc`/`cargo` binary edges and skips all
        // ELF/manifest reads so warm-XDG cold-target probes complete in < 1 ms.
        let mut from_direct_versions_cache = false;
        let direct_cache_host = direct.and_then(|d| self.direct_versions_cache_host(d, env, &ctx));
        let cached_direct_versions = if let (Some(d), Some(host)) = (direct, direct_cache_host)
            && let Some(hit) = self.read_direct_versions_cache(env, d, host, &ctx)
            && let Some(plain) = hit.plain_cfg
        {
            from_direct_versions_cache = true;
            Some((hit.cargo_vv, hit.rustc_vv, (d.sysroot.clone(), plain)))
        } else {
            None
        };

        // Fast path 0.5: on a cold `cargo-direct-versions-v1` miss for an
        // eligible Linux x86_64 direct rustup toolchain, try zero-spawn
        // manifest+ELF inspection BEFORE probing fallback `cargo-probe-v2` /
        // `cargo-direct-tc-v1` buckets. The inspection is singleflighted and
        // memory-cached across workspaces sharing one toolchain, so a complete
        // hit skips all fallback bucket probes on both single- and multi-
        // workspace cold runs.
        let mut pre_inspected_full: Option<(
            Utf8PathBuf,
            Vec<String>,
            toolchain::DirectVersionsCacheEntry,
        )> = None;
        let mut pre_inspected_partial: Option<toolchain::DirectVersionsCacheEntry> = None;
        let mut pre_inspect_attempted = false;
        if cached_direct_versions.is_none()
            && !ctx.early_probe_claimed.load(Ordering::Acquire)
            && let Some(d) = direct
            && let Some(host) = self.direct_version_inspection_eligible(d, env, &ctx)
        {
            pre_inspect_attempted = true;
            if let Some(entry) = toolchain::inspect_direct_toolchain_versions_with_proof_and_stats(
                &d.sysroot,
                &d.toolchain_name,
                host,
                d.dir_stats.as_ref(),
            ) {
                if let Some(plain) = entry.versions.plain_cfg.clone() {
                    if !ctx.early_probe_claimed.swap(true, Ordering::AcqRel) {
                        let _ = ctx.early_probe.set(Mutex::new(None));
                    }
                    pre_inspected_full = Some((d.sysroot.clone(), plain, entry));
                } else {
                    pre_inspected_partial = Some(entry);
                }
            }
        }

        let mut cache_key = if cached_direct_versions.is_none()
            && pre_inspected_full.is_none()
            && self.cache_bucket_has_dir_with_ctx(
                env,
                &ctx,
                CARGO_PROBE_CACHE_BUCKET,
                direct_cache_host.is_some(),
            ) {
            let key = self.probe_cache_key_with_ctx(env, &ctx);
            if let Some(k) = &key
                && let Some(probe) = self.read_probe_cache_with_ctx(k, env, &ctx)
            {
                return Ok(probe);
            }
            Some(key)
        } else {
            None
        };

        let (cargo_bin, rustc_bin): (&OsStr, &OsStr) = match direct {
            Some(d) => (&d.cargo_bin, &d.rustc_bin),
            None => {
                self.warm(env);
                (&self.cargo, ctx.rustc())
            }
        };
        let bin_key = WaveBinKey::new(&self.cargo, env);
        let verified_rustc_id = || -> Option<&NativeBinaryIdentity> {
            match direct {
                Some(d) => d.rustc_id().filter(|id| !is_rustup_proxy(id)),
                None => ctx.rustc_id().filter(|id| !is_rustup_proxy(id)),
            }
        };
        let verified_cargo_id = || -> Option<&NativeBinaryIdentity> {
            match direct {
                Some(d) => d.cargo_id().filter(|id| !is_rustup_proxy(id)),
                None => ctx.cargo_id().filter(|id| !is_rustup_proxy(id)),
            }
        };
        let print_cfg = |flags: &[String]| -> Result<Vec<String>, AdapterError> {
            let mut args = Vec::with_capacity(2 + flags.len());
            args.push(OsString::from("--print"));
            args.push(OsString::from("cfg"));
            args.extend(flags.iter().map(OsString::from));
            let rustc_id = verified_rustc_id();
            let wave_key = self.wave_tool_probe_key(rustc_id, "rustc", &args, env, &[]);
            let mut c = if let Some(id) = rustc_id
                && wave_key.is_some()
            {
                self.direct_cmd(OsStr::new(&id.canonical_path), env)
            } else if direct.is_some() {
                self.direct_cmd(rustc_bin, env)
            } else {
                self.cmd(rustc_bin, env)
            };
            c.args(["--print", "cfg"]).args(flags);
            let mut v: Vec<String> = String::from_utf8_lossy(
                &self
                    .output_wave_probe(&mut c, "rustc", wave_key, &bin_key, env)?
                    .stdout,
            )
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect();
            v.sort();
            Ok(v)
        };
        let probe_sysroot_and_cfg = |early: Option<(Child, String)>,
                                     on_spawned: &mut dyn FnMut()|
         -> Result<(Utf8PathBuf, Vec<String>), AdapterError> {
            let syscfg_args = [
                OsString::from("--print"),
                OsString::from("sysroot"),
                OsString::from("--print"),
                OsString::from("cfg"),
            ];
            let first = match early {
                Some((child, desc)) => {
                    on_spawned();
                    let res = self.wait_child_output(child, desc, "rustc");
                    if let Ok(ref out) = res
                        && let Some(key) = self.wave_tool_probe_key(
                            verified_rustc_id(),
                            "rustc",
                            &syscfg_args,
                            env,
                            &[],
                        )
                    {
                        cargo_probe_wave().insert_tool_probe_output(key, out, &bin_key);
                    }
                    res
                }
                None => {
                    let rustc_id = verified_rustc_id();
                    let wave_key =
                        self.wave_tool_probe_key(rustc_id, "rustc", &syscfg_args, env, &[]);
                    let mut prep_called = false;
                    let res = run_wave_tool_probe_with(wave_key, &bin_key, env, || {
                        let mut combined = if let Some(id) = rustc_id {
                            self.direct_cmd(OsStr::new(&id.canonical_path), env)
                        } else if direct.is_some() {
                            self.direct_cmd(rustc_bin, env)
                        } else {
                            self.cmd(rustc_bin, env)
                        };
                        combined.args(["--print", "sysroot", "--print", "cfg"]);
                        let desc = describe(&combined);
                        combined.stdout(Stdio::piped()).stderr(Stdio::piped());
                        let spawned = combined.spawn().map_err(|e| self.not_installed("rustc", e));
                        on_spawned();
                        prep_called = true;
                        match spawned {
                            Ok(child) => self.wait_child_output(child, desc, "rustc"),
                            Err(e) => Err(e),
                        }
                    });
                    if !prep_called {
                        on_spawned();
                    }
                    res
                }
            };
            match first {
                Ok(out) => {
                    let text = String::from_utf8_lossy(&out.stdout);
                    if let Some(parsed) = parse_sysroot_and_cfg_with_wave(&text, Some(&bin_key)) {
                        return Ok(parsed);
                    }
                }
                Err(e @ (AdapterError::NotFound(_) | AdapterError::Io(_))) => return Err(e),
                Err(AdapterError::Command { .. } | AdapterError::Parse { .. }) => {}
            }
            std::thread::scope(|sc| {
                let sys = sc.spawn(|| {
                    let sys_args = [OsString::from("--print"), OsString::from("sysroot")];
                    let rustc_id = verified_rustc_id();
                    let wave_key = self.wave_tool_probe_key(rustc_id, "rustc", &sys_args, env, &[]);
                    let mut c = if let Some(id) = rustc_id {
                        self.direct_cmd(OsStr::new(&id.canonical_path), env)
                    } else if direct.is_some() {
                        self.direct_cmd(rustc_bin, env)
                    } else {
                        self.cmd(rustc_bin, env)
                    };
                    c.args(["--print", "sysroot"]);
                    self.output_wave_probe(&mut c, "rustc", wave_key, &bin_key, env)
                        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                });
                let plain = print_cfg(&[]);
                let sysroot_out = sys
                    .join()
                    .unwrap_or_else(|e| std::panic::resume_unwind(e))?;
                Ok((canonical(Utf8Path::new(sysroot_out.trim())), plain?))
            })
        };

        let mut direct_versions_to_cache: Option<toolchain::DirectVersionsCacheEntry> = None;
        let mut direct_tc_to_cache: Option<(String, String, Utf8PathBuf, Vec<String>)> = None;

        let (cargo_text, rustc_out, (sysroot, plain)) = if let Some(hit) = cached_direct_versions {
            let _ = ctx.direct_tc_hit.set(DirectTcHit {
                cargo_vv: hit.0.clone(),
                rustc_vv: hit.1.clone(),
                sysroot: hit.2.0.clone(),
                plain_cfg: hit.2.1.clone(),
            });
            hit
        } else if let Some((sysroot, plain, entry)) = pre_inspected_full {
            let cargo_vv = entry.versions.cargo_vv.clone();
            let rustc_vv = entry.versions.rustc_vv.clone();
            let _ = ctx.direct_tc_hit.set(DirectTcHit {
                cargo_vv: cargo_vv.clone(),
                rustc_vv: rustc_vv.clone(),
                sysroot: sysroot.clone(),
                plain_cfg: plain.clone(),
            });
            direct_versions_to_cache = Some(entry);
            (cargo_vv, rustc_vv, (sysroot, plain))
        } else {
            let cached_direct = direct.and_then(|d| {
                let has_dir = self.cache_bucket_has_dir_with_ctx(
                    env,
                    &ctx,
                    CARGO_DIRECT_TC_CACHE_BUCKET,
                    true,
                ) || self.in_target_tc_dir_existing(env, &ctx).is_some();
                has_dir
                    .then(|| self.read_direct_tc_cache(env, d, &ctx))
                    .flatten()
            });
            if let Some(hit) = cached_direct {
                let _ = ctx.direct_tc_hit.set(hit.clone());
                (hit.cargo_vv, hit.rustc_vv, (hit.sysroot, hit.plain_cfg))
            } else {
                let mut early = if let Some(d) = direct {
                    if !ctx.early_probe_claimed.swap(true, Ordering::AcqRel) {
                        // `run_probe` won the race against `load_workspace`:
                        // reuse any partial pre-inspection or spawn direct-
                        // toolchain probe child(ren) right now via `direct_cmd`
                        // (no `current_dir` -> `posix_spawn`) before creating
                        // worker threads or computing cache keys.
                        let spawned = if let Some(entry) = pre_inspected_partial.take() {
                            let inspected = entry.versions.clone();
                            let mut sys_cmd = self.direct_cmd(&d.rustc_bin, env);
                            sys_cmd.args(["--print", "sysroot", "--print", "cfg"]);
                            let desc = describe(&sys_cmd);
                            sys_cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
                            let sysroot_cfg = sys_cmd.spawn().ok().map(|c| (c, desc));
                            SpawnedDirectProbe {
                                cargo_vv: None,
                                rustc_vv: None,
                                sysroot_cfg,
                                inspected: Some(inspected),
                                inspected_cache_entry: Some(entry),
                            }
                        } else {
                            self.spawn_direct_probe(d, env, &ctx, false, !pre_inspect_attempted)
                        };
                        let _ = ctx.early_probe.set(Mutex::new(None));
                        Some(spawned)
                    } else {
                        lock(ctx.early_probe.wait()).take()
                    }
                } else {
                    None
                };
                let early_cargo = early.as_mut().and_then(|e| e.cargo_vv.take());
                let early_rustc = early.as_mut().and_then(|e| e.rustc_vv.take());
                let early_syscfg = early.as_mut().and_then(|e| e.sysroot_cfg.take());
                let early_inspected = early.as_mut().and_then(|e| e.inspected.take());
                let early_cache_entry = early.as_mut().and_then(|e| e.inspected_cache_entry.take());

                let mut deferred_key: Option<Option<CargoCacheKey>> = cache_key.take();
                let raw = if let (Some(d), Some(v)) = (direct, early_inspected) {
                    if early_syscfg.is_none()
                        && let Some(plain) = v.plain_cfg
                    {
                        direct_versions_to_cache = early_cache_entry;
                        (v.cargo_vv, v.rustc_vv, (d.sysroot.clone(), plain))
                    } else {
                        let mut overlap_prep = || {
                            if deferred_key.is_none() {
                                deferred_key = Some(self.probe_cache_key_with_ctx(env, &ctx));
                            }
                            let _ = d.rustc_id();
                            let _ = d.cargo_id();
                        };
                        let (sysroot, plain) =
                            probe_sysroot_and_cfg(early_syscfg, &mut overlap_prep)?;
                        if sysroot == d.sysroot {
                            direct_versions_to_cache = early_cache_entry.map(|mut entry| {
                                if entry.versions.plain_cfg.is_none() {
                                    entry.versions.plain_cfg = Some(plain.clone());
                                }
                                entry
                            });
                            (v.cargo_vv, v.rustc_vv, (sysroot, plain))
                        } else {
                            // Fail closed: fall back to live `cargo -vV` and `rustc -vV`.
                            let direct_cargo_bin = Some(d.cargo_bin.as_os_str());
                            let direct_cargo_id = verified_cargo_id();
                            let direct_rustc_id = verified_rustc_id();
                            let rvv_args = [OsString::from("-vV")];
                            let rvv_key = self.wave_tool_probe_key(
                                direct_rustc_id,
                                "rustc",
                                &rvv_args,
                                env,
                                &[],
                            );
                            let (cargo_text, vv) = std::thread::scope(|sc| {
                                let bin_key_ref = &bin_key;
                                let cargo_spawn = sc.spawn(|| {
                                    self.cargo_vv_with_id(
                                        cargo_bin,
                                        direct_cargo_bin,
                                        direct_cargo_id,
                                        env,
                                    )
                                });
                                let mut c = self.direct_cmd(rustc_bin, env);
                                c.arg("-vV");
                                let vv = self
                                    .output_wave_probe(&mut c, "rustc", rvv_key, bin_key_ref, env)
                                    .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
                                let cargo_text = cargo_spawn
                                    .join()
                                    .unwrap_or_else(|e| std::panic::resume_unwind(e))?;
                                Ok::<_, AdapterError>((cargo_text, vv?))
                            })?;
                            (cargo_text, vv, (sysroot, plain))
                        }
                    }
                } else {
                    // Run `cargo -vV`, `rustc -vV`, and combined `rustc --print sysroot
                    // --print cfg` in one parallel scope (reaping early children spawned
                    // by `load_workspace` whenever available). On the fallback path,
                    // reuse `warm()`'s `cargo -vV` stdout if it already succeeded.
                    let warm_cargo = if direct.is_none() {
                        self.warm(env).map(str::to_owned)
                    } else {
                        None
                    };
                    let direct_cargo_bin = direct.map(|d| d.cargo_bin.as_os_str());
                    let direct_cargo_id = verified_cargo_id();
                    let direct_rustc_id = verified_rustc_id();
                    let rvv_args = [OsString::from("-vV")];
                    let rvv_key =
                        self.wave_tool_probe_key(direct_rustc_id, "rustc", &rvv_args, env, &[]);
                    let cached_vv = if early_rustc.is_none() {
                        rvv_key
                            .as_ref()
                            .and_then(|k| cargo_probe_wave().get_tool_probe_output(k))
                            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                    } else {
                        None
                    };
                    std::thread::scope(|sc| {
                        let ctx_ref = &ctx;
                        let bin_key_ref = &bin_key;
                        let cargo_spawn = warm_cargo.is_none().then(|| {
                            sc.spawn(move || {
                                if let Some((child, desc)) = early_cargo
                                    && let Ok(out) = self.wait_child_output(child, desc, "cargo")
                                {
                                    let text = String::from_utf8_lossy(&out.stdout).into_owned();
                                    if cargo_vv_has_identity(&text) {
                                        #[cfg(unix)]
                                        let cvv_overrides: &[(&str, Option<&str>)] =
                                            if direct_cargo_bin
                                                .is_some_and(|p| Path::new(p).is_absolute())
                                            {
                                                &[("PATH", Some("/dev/null"))]
                                            } else {
                                                &[]
                                            };
                                        #[cfg(not(unix))]
                                        let cvv_overrides: &[(&str, Option<&str>)] = &[];
                                        if let Some(key) = self.wave_tool_probe_key(
                                            direct_cargo_id,
                                            "cargo",
                                            &[OsString::from("-vV")],
                                            env,
                                            cvv_overrides,
                                        ) {
                                            cargo_probe_wave().insert_tool_probe_output(
                                                key,
                                                &out,
                                                bin_key_ref,
                                            );
                                        }
                                        return Ok(text);
                                    }
                                }
                                let fallback_id = direct_cargo_id.or_else(|| {
                                    ctx_ref.cargo_id().filter(|id| !is_rustup_proxy(id))
                                });
                                let fallback_native = direct_cargo_bin.is_none().then(|| {
                                    fallback_id.map(|id| OsString::from(&id.canonical_path))
                                });
                                let native_ref = direct_cargo_bin.or_else(|| {
                                    fallback_native.as_ref().and_then(|o| o.as_deref())
                                });
                                self.cargo_vv_with_id(cargo_bin, native_ref, fallback_id, env)
                            })
                        });
                        let vv_spawn = cached_vv.is_none().then(|| {
                            sc.spawn(move || {
                                if let Some((child, desc)) = early_rustc {
                                    let res = self.wait_child_output(child, desc, "rustc");
                                    if let Ok(ref out) = res
                                        && let Some(key) = rvv_key
                                    {
                                        cargo_probe_wave().insert_tool_probe_output(
                                            key,
                                            out,
                                            bin_key_ref,
                                        );
                                    }
                                    return res
                                        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
                                }
                                let mut c = if let Some(id) = direct_rustc_id {
                                    self.direct_cmd(OsStr::new(&id.canonical_path), env)
                                } else if direct.is_some() {
                                    self.direct_cmd(rustc_bin, env)
                                } else {
                                    self.cmd(rustc_bin, env)
                                };
                                c.arg("-vV");
                                self.output_wave_probe(&mut c, "rustc", rvv_key, bin_key_ref, env)
                                    .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                            })
                        });
                        let mut overlap_prep = || {
                            // While `cargo -vV`, `rustc -vV`, and `rustc --print sysroot --print cfg`
                            // run in parallel in the OS kernel, compute the probe cache key and
                            // direct binary identities for free off the critical path.
                            if deferred_key.is_none() {
                                deferred_key = Some(self.probe_cache_key_with_ctx(env, &ctx));
                            }
                            if let Some(d) = direct {
                                let _ = d.rustc_id();
                                let _ = d.cargo_id();
                            }
                        };
                        let sys_cfg = probe_sysroot_and_cfg(early_syscfg, &mut overlap_prep);
                        let cargo_text = match (warm_cargo, cargo_spawn) {
                            (Some(t), _) => t,
                            (None, Some(h)) => {
                                h.join().unwrap_or_else(|e| std::panic::resume_unwind(e))?
                            }
                            (None, None) => unreachable!(),
                        };
                        let vv = match (cached_vv, vv_spawn) {
                            (Some(t), _) => t,
                            (None, Some(h)) => {
                                h.join().unwrap_or_else(|e| std::panic::resume_unwind(e))?
                            }
                            (None, None) => unreachable!(),
                        };
                        Ok::<_, AdapterError>((cargo_text, vv, sys_cfg?))
                    })?
                };
                cache_key = deferred_key;
                if direct.is_some() {
                    let _ = ctx.direct_tc_hit.set(DirectTcHit {
                        cargo_vv: raw.0.clone(),
                        rustc_vv: raw.1.clone(),
                        sysroot: raw.2.0.clone(),
                        plain_cfg: raw.2.1.clone(),
                    });
                    direct_tc_to_cache = Some((
                        raw.0.clone(),
                        raw.1.clone(),
                        raw.2.0.clone(),
                        raw.2.1.clone(),
                    ));
                }
                raw
            }
        };
        let cargo_v = parse_vv_kv(&cargo_text);
        let rustc_v = parse_vv_kv(&rustc_out);
        let runner = rustc_id(&rustc_out);
        let get = |m: &BTreeMap<String, String>, k: &str| m.get(k).cloned().unwrap_or_default();
        if get(&rustc_v, "release").is_empty() || get(&rustc_v, "host").is_empty() {
            return Err(AdapterError::Parse {
                what: "rustc -vV".into(),
                detail: format!("no release/host in {rustc_v:?}"),
            });
        }
        if let Some(t) = Self::child_var(env, "CARGO_BUILD_TARGET") {
            return Err(AdapterError::NotFound(format!(
                "CARGO_BUILD_TARGET={t}: cross-compiled test runs are not supported by the cargo adapter"
            )));
        }
        // The flags cargo passes to rustc change the cfg set (target
        // features, --cfg): from the environment, else the config files'
        // target tables (a `cfg(..)` table matched against the plain cfg
        // set), else `build.rustflags`.
        // Unfiltered: an empty RUSTFLAGS is set (no flags), which cargo lets
        // override the config's.
        let cfg_files = &ctx.cargo_configs(env).files;
        let var = |k: &str| Self::child_var_raw(env, k);
        let flags = config::effective_rustflags(&var, cfg_files, &get(&rustc_v, "host"), &plain);
        let rust_cfg = if flags.is_empty() {
            plain
        } else {
            print_cfg(&flags)?
        };
        let rustflags = flags;
        let problems = config_problems_for(cfg_files);
        if !problems.is_empty() {
            return Err(AdapterError::NotFound(problems.join("; ")));
        }
        let probe = Probe {
            versions: ToolVersions {
                runner: runner.unwrap_or_default(),
                cargo: format!(
                    "{} {}",
                    get(&cargo_v, "release"),
                    get(&cargo_v, "commit-hash")
                ),
                rust_host: get(&rustc_v, "host"),
                rust_cfg,
                ..Default::default()
            },
            sysroot,
            rustflags,
        };

        if !from_direct_versions_cache && !probe_cache_disabled(env, CARGO_PROBE_CACHE_ENV) {
            // Fast path: when we have a complete `cargo-direct-versions-v1`
            // entry (single ~1.8 KiB JSON write that supersedes both
            // `cargo-direct-tc-v1` and `cargo-probe-v2`), write it inline
            // (~80 us) instead of spawning an ephemeral `vci-cargo-cache` OS
            // thread (~330 us `clone3` + TLS init + `Drop::join`).
            let wrote_full_inline = direct_versions_to_cache.as_ref().is_some_and(|entry| {
                entry.versions.plain_cfg.is_some()
                    && self.write_direct_versions_cache(env, &ctx, entry)
            });
            if !wrote_full_inline {
                let mut claimed_probe_key: Option<CargoCacheKey> = None;
                let mut skip_enqueue = false;
                if direct_versions_to_cache.is_none() && direct_tc_to_cache.is_none() {
                    let key = cache_key
                        .take()
                        .unwrap_or_else(|| self.probe_cache_key_with_ctx(env, &ctx));
                    if let Some(k) = key {
                        let primary_root = if k.portable {
                            ctx.primary_xdg_cache_root(env)
                        } else {
                            ctx.explicit_xdg_cache_root(env)
                        };
                        if let Some(root) = primary_root {
                            let bucket_dir = root.join(CARGO_PROBE_CACHE_BUCKET);
                            match cargo_probe_wave().claim_probe_cache_write(
                                &bucket_dir,
                                &k.key,
                                self.bg_cache_writer.scope(),
                            ) {
                                ProbeWriteClaim::AlreadyWritten(peer) => {
                                    if let Some(peer_scope) = peer {
                                        self.bg_cache_writer.attach_peer_scope(peer_scope);
                                    }
                                    skip_enqueue = true;
                                }
                                ProbeWriteClaim::Claimed => {
                                    claimed_probe_key = Some(k);
                                }
                            }
                        } else {
                            claimed_probe_key = Some(k);
                        }
                    } else {
                        skip_enqueue = true;
                    }
                }
                if !skip_enqueue {
                    let writer = self.detached_cache_writer();
                    let env_owned = env.clone();
                    let ctx_owned = Arc::clone(&ctx);
                    let probe_owned = probe.clone();
                    let already_claimed = claimed_probe_key.is_some();
                    self.spawn_cache_write(move || {
                        let wrote_full_direct_versions =
                            direct_versions_to_cache.as_ref().is_some_and(|entry| {
                                writer.write_direct_versions_cache(&env_owned, &ctx_owned, entry)
                                    && entry.versions.plain_cfg.is_some()
                            });
                        if wrote_full_direct_versions {
                            return;
                        }
                        let direct_ref = ctx_owned.direct_toolchain(&env_owned);
                        if let (Some(d), Some((cvv, rvv, sr, pcfg))) =
                            (direct_ref, direct_tc_to_cache)
                        {
                            writer.write_direct_tc_cache(
                                &env_owned, d, &ctx_owned, &cvv, &rvv, &sr, &pcfg,
                            );
                        }
                        let key = claimed_probe_key.or_else(|| {
                            cache_key.unwrap_or_else(|| {
                                writer.probe_cache_key_with_ctx(&env_owned, &ctx_owned)
                            })
                        });
                        if let Some(k) = &key {
                            writer.write_probe_cache_with_ctx(
                                k,
                                &env_owned,
                                &probe_owned,
                                &ctx_owned,
                                direct_ref,
                                already_claimed,
                            );
                        }
                    });
                }
            }
        }
        Ok(probe)
    }

    /// The cargo config files cargo reads for builds started in the project
    /// dir, highest precedence first: `.cargo/config.toml` and `.cargo/config`
    /// from the project dir up to the filesystem root, then
    /// `$CARGO_HOME/config.toml` (and `config`). Each with whether it is
    /// inside the repository.
    #[cfg(test)]
    fn config_files(&self, env: &ChildEnv) -> Vec<config::ConfigFile> {
        let repo = repo_root_of(&self.project_dir);
        CargoConfigsCtx::compute(&self.project_dir, &self.raw_project_dir, &repo, env).files
    }

    /// Cargo config files that change the build but cannot be hashed (outside
    /// the repository), or that make vci's toolchain probe wrong.
    #[cfg(test)]
    fn config_problems(&self, env: &ChildEnv) -> Vec<String> {
        config_problems_for(&self.config_files(env))
    }

    fn lock_bytes(&self) -> Result<Arc<Vec<u8>>, String> {
        self.lock_bytes_opt_stat(!cargo_wave_recheck_active())
            .map(|(bytes, _)| bytes)
    }

    pub(super) fn lock_bytes_with_stat(
        &self,
    ) -> Result<(Arc<Vec<u8>>, Option<StatFingerprint>), String> {
        self.lock_bytes_opt_stat(true)
    }

    fn lock_bytes_opt_stat(
        &self,
        need_stat: bool,
    ) -> Result<(Arc<Vec<u8>>, Option<StatFingerprint>), String> {
        self.lock_bytes
            .get_or_init(|| {
                let p = self.project_dir.join("Cargo.lock");
                let (bytes, stat) = read_file_fast_opt_stat(p.as_std_path(), need_stat)
                    .map_err(|e| format!("reading {p}: {e}"))?;
                Ok((Arc::new(bytes), stat))
            })
            .clone()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn load_lock_bytes_from_root_fd(
        &self,
        root_fd: std::os::unix::io::RawFd,
        need_stat: bool,
        known_regular: bool,
    ) -> bool {
        if self.lock_bytes.get().is_some() {
            return self.lock_bytes.get().is_some_and(Result::is_ok);
        }
        let lock_path = self.project_dir.join("Cargo.lock");
        let pre_stat = lookup_wave_stamp_regular_file(lock_path.as_std_path());
        let had_pre_stat = pre_stat.is_some();
        if let Ok((bytes, stat)) = if had_pre_stat {
            read_file_at_no_symlink_with_prestat(root_fd, c"Cargo.lock", need_stat, pre_stat)
        } else {
            read_file_at_no_symlink_with_stat(root_fd, c"Cargo.lock", need_stat, known_regular)
        } {
            if !had_pre_stat && let Some(ref fp) = stat {
                seed_wave_stamp_lstat(
                    lock_path.as_std_path(),
                    WaveStampLstat::RegularFile(fp.clone()),
                );
            }
            let _ = self.lock_bytes.set(Ok((Arc::new(bytes), stat)));
            return true;
        }
        false
    }

    pub(super) fn seed_lock_bytes(&self, bytes: Vec<u8>, stat: StatFingerprint) {
        let _ = self.lock_bytes.set(Ok((Arc::new(bytes), Some(stat))));
    }

    pub(super) fn lock_bytes_is_loaded(&self) -> bool {
        self.lock_bytes.get().is_some()
    }

    pub(super) fn has_lock_file(&self) -> bool {
        self.lock_bytes().is_ok()
    }

    fn lock_with_bytes(&self) -> Result<(Vec<Locked>, Arc<Vec<u8>>), String> {
        let bytes = self.lock_bytes()?;
        let locked = self
            .lock_parsed
            .get_or_init(|| {
                let p = self.project_dir.join("Cargo.lock");
                let text = std::str::from_utf8(&bytes).map_err(|e| format!("reading {p}: {e}"))?;
                parse_lock(text).map_err(|e| format!("parsing {p}: {e}"))
            })
            .clone()?;
        Ok((locked, bytes))
    }

    fn lock(&self) -> Result<Vec<Locked>, String> {
        self.lock_with_bytes().map(|(l, _)| l)
    }

    fn vci_target_dir(&self, env: &ChildEnv) -> Result<Utf8PathBuf, AdapterError> {
        Ok(self.workspace(env)?.target_dir.join(VCI_TARGET_SUBDIR))
    }

    /// `cargo clean -p <name>@<version>...` in vci's target dir: the next
    /// build of these packages starts from their sources. Cargo decides
    /// whether an artifact is fresh by file modification times and by the
    /// inputs a build script declares, while vci hashes contents (a file
    /// restored with an older mtime, a build script reading a file or a
    /// variable it does not declare, a proc macro reading a variable), so
    /// the repository's crates are never reused from a build made before this
    /// `vci run`. External crates stay cached (their sources are verified
    /// against Cargo.lock instead).
    fn clean(
        &self,
        pkgs: &BTreeSet<(String, String)>,
        env: &ChildEnv,
        ctx: &RunCtx,
        force: bool,
    ) -> Result<Vec<u8>, AdapterError> {
        if pkgs.is_empty() {
            return Ok(vec![]);
        }
        if !force && !target_dir_needs_clean(&ctx.target_dir, ctx.has_build_dir) {
            lock(&ctx.cleaned).extend(pkgs.iter().cloned());
            return Ok(vec![]);
        }
        let _s = vci_core::span!(info, "vci.cargo.clean", packages = pkgs.len());
        if !force && let Some(block) = self.try_fast_clean(pkgs, env, ctx) {
            lock(&ctx.cleaned).extend(pkgs.iter().cloned());
            return Ok(block);
        }
        let mut cmd = self.direct_cargo_cmd(env, ctx);
        cmd.args(["clean", "--locked", "--target-dir"])
            .arg(ctx.target_dir.as_str());
        // By name: cargo ignores a version qualifier here and cleans every
        // version of the name (an external crate of the same name is only
        // rebuilt).
        let names: BTreeSet<&str> = pkgs.iter().map(|(n, _)| n.as_str()).collect();
        for n in names {
            cmd.arg("-p").arg(n);
        }
        let out = self.output(&mut cmd, "cargo")?;
        lock(&ctx.cleaned).extend(pkgs.iter().cloned());
        let mut block = format!("vci: {}\n", describe(&cmd)).into_bytes();
        block.extend_from_slice(&out.stderr);
        Ok(block)
    }

    /// Fail-closed in-process equivalent of `cargo clean --locked --target-dir <dir> -p <pkg>...`
    /// for standard host debug builds of simple workspace library/test packages.
    ///
    /// Returns `None` (falling back to spawning `cargo clean -p`) on any
    /// ambiguity: custom `VCI_CARGO`, `has_build_dir`, cross-target build,
    /// non-workspace or ambiguous lockfile package name, build script,
    /// proc-macro, bin/example/bench/cdylib/dylib/staticlib target, unexpected
    /// file/dir/symlink under `target_dir` or `target_dir/debug`, contended
    /// `.cargo-lock`, or any I/O error. Two-phase scan-then-delete ensures no
    /// partial mutation if any check fails.
    fn try_fast_clean(
        &self,
        pkgs: &BTreeSet<(String, String)>,
        env: &ChildEnv,
        ctx: &RunCtx,
    ) -> Option<Vec<u8>> {
        if ctx.has_build_dir || self.cargo != "cargo" {
            return None;
        }
        if Self::child_var(env, "CARGO_BUILD_TARGET").is_some_and(|v| !v.is_empty()) {
            return None;
        }
        let mut fp_stems: BTreeSet<String> = BTreeSet::new();
        let mut crate_stems: BTreeSet<String> = BTreeSet::new();
        let mut clean_names: BTreeSet<&str> = BTreeSet::new();
        for (name, ver) in pkgs {
            clean_names.insert(name.as_str());
            // Fail closed if any non-workspace package in Cargo.lock shares this
            // package name (its target crate name could differ from its package name).
            if ctx
                .lock
                .iter()
                .any(|l| l.name == *name && !l.source.is_empty())
            {
                return None;
            }
            let mut matched_pkg: Option<&Package> = None;
            for &idx in ctx.members.values() {
                let pkg = &ctx.ws.meta.packages[idx];
                if pkg.name == *name && pkg.version == *ver {
                    if matched_pkg.is_some() {
                        return None;
                    }
                    matched_pkg = Some(pkg);
                }
            }
            let pkg = matched_pkg?;
            if pkg.targets.is_empty() {
                return None;
            }
            fp_stems.insert(pkg.name.clone());
            fp_stems.insert(pkg.name.replace('-', "_"));
            crate_stems.insert(pkg.name.clone());
            crate_stems.insert(pkg.name.replace('-', "_"));
            for t in &pkg.targets {
                if t.kind.is_empty()
                    || t.kind
                        .iter()
                        .any(|k| !matches!(k.as_str(), "lib" | "rlib" | "test"))
                {
                    return None;
                }
                crate_stems.insert(t.name.clone());
                crate_stems.insert(t.name.replace('-', "_"));
            }
        }

        let td = ctx.target_dir.as_std_path();
        let td_meta = std::fs::symlink_metadata(td).ok()?;
        if td_meta.file_type().is_symlink() || !td_meta.is_dir() {
            return None;
        }
        let mut has_debug = false;
        for entry in std::fs::read_dir(td).ok()? {
            let entry = entry.ok()?;
            let ft = entry.file_type().ok()?;
            if ft.is_symlink() {
                return None;
            }
            let name = entry.file_name();
            match name.to_str()? {
                ".cargo-lock" | ".rustc_info.json" | "CACHEDIR.TAG" | ".vci-receipts" => {}
                "debug" => {
                    if !ft.is_dir() {
                        return None;
                    }
                    has_debug = true;
                }
                "tmp" => {
                    if !ft.is_dir() || std::fs::read_dir(entry.path()).ok()?.next().is_some() {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        if !has_debug {
            return Some(Vec::new());
        }

        let debug_dir = td.join("debug");
        let mut has_fp = false;
        let mut has_deps = false;
        let mut has_inc = false;
        let mut has_build = false;
        let mut has_build_lock = false;
        let mut has_artifact_lock = false;
        for entry in std::fs::read_dir(&debug_dir).ok()? {
            let entry = entry.ok()?;
            let ft = entry.file_type().ok()?;
            if ft.is_symlink() {
                return None;
            }
            let name = entry.file_name();
            match name.to_str()? {
                ".cargo-lock" => {
                    if !ft.is_file() {
                        return None;
                    }
                }
                ".cargo-build-lock" => {
                    if !ft.is_file() {
                        return None;
                    }
                    has_build_lock = true;
                }
                ".cargo-artifact-lock" => {
                    if !ft.is_file() {
                        return None;
                    }
                    has_artifact_lock = true;
                }
                ".fingerprint" => {
                    if !ft.is_dir() {
                        return None;
                    }
                    has_fp = true;
                }
                "deps" => {
                    if !ft.is_dir() {
                        return None;
                    }
                    has_deps = true;
                }
                "incremental" => {
                    if !ft.is_dir() {
                        return None;
                    }
                    has_inc = true;
                }
                "build" => {
                    if !ft.is_dir() {
                        return None;
                    }
                    has_build = true;
                }
                "examples" => {
                    if !ft.is_dir() || std::fs::read_dir(entry.path()).ok()?.next().is_some() {
                        return None;
                    }
                }
                _ => return None,
            }
        }

        let mut locks: Vec<std::fs::File> = Vec::new();
        for lock_name in [
            Some(".cargo-lock"),
            has_build_lock.then_some(".cargo-build-lock"),
            has_artifact_lock.then_some(".cargo-artifact-lock"),
        ]
        .into_iter()
        .flatten()
        {
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(debug_dir.join(lock_name))
                .ok()?;
            if f.try_lock().is_err() {
                return None;
            }
            locks.push(f);
        }

        let mut dirs_to_remove: Vec<PathBuf> = Vec::new();
        let mut files_to_remove: Vec<PathBuf> = Vec::new();

        if has_build {
            let new_build_layout = has_build_lock && !has_fp && !has_deps;
            for entry in std::fs::read_dir(debug_dir.join("build")).ok()? {
                let entry = entry.ok()?;
                let ft = entry.file_type().ok()?;
                if ft.is_symlink() {
                    return None;
                }
                let fname = entry.file_name();
                let s = fname.to_str()?;
                if matches_stem_prefix(s, &fp_stems) {
                    // Classic build-script output dir `<pkg>-<16hex>`: fail closed.
                    return None;
                }
                if clean_names.contains(s) {
                    if !new_build_layout || !ft.is_dir() {
                        return None;
                    }
                    dirs_to_remove.push(entry.path());
                }
            }
        }

        if has_fp {
            for entry in std::fs::read_dir(debug_dir.join(".fingerprint")).ok()? {
                let entry = entry.ok()?;
                let ft = entry.file_type().ok()?;
                if ft.is_symlink() {
                    return None;
                }
                let fname = entry.file_name();
                let s = fname.to_str()?;
                if matches_stem_hex16_exact(s, &fp_stems) {
                    if !ft.is_dir() {
                        return None;
                    }
                    dirs_to_remove.push(entry.path());
                }
            }
        }

        if has_deps {
            for entry in std::fs::read_dir(debug_dir.join("deps")).ok()? {
                let entry = entry.ok()?;
                let ft = entry.file_type().ok()?;
                if ft.is_symlink() {
                    return None;
                }
                let fname = entry.file_name();
                let s = fname.to_str()?;
                let matched = matches_stem_hex16_or_ext(s, &crate_stems)
                    || s.strip_prefix("lib")
                        .is_some_and(|rest| matches_stem_hex16_or_ext(rest, &crate_stems));
                if matched {
                    if ft.is_dir() {
                        dirs_to_remove.push(entry.path());
                    } else if ft.is_file() {
                        files_to_remove.push(entry.path());
                    } else {
                        return None;
                    }
                }
            }
        }

        if has_inc {
            for entry in std::fs::read_dir(debug_dir.join("incremental")).ok()? {
                let entry = entry.ok()?;
                let ft = entry.file_type().ok()?;
                if ft.is_symlink() {
                    return None;
                }
                let fname = entry.file_name();
                let s = fname.to_str()?;
                if matches_stem_alnum(s, &crate_stems) {
                    if !ft.is_dir() {
                        return None;
                    }
                    dirs_to_remove.push(entry.path());
                }
            }
        }

        for dir in &dirs_to_remove {
            if let Err(e) = std::fs::remove_dir_all(dir)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return None;
            }
        }
        for file in &files_to_remove {
            if let Err(e) = std::fs::remove_file(file)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return None;
            }
        }
        drop(locks);

        let mut desc = format!(
            "vci: clean (in-process) --target-dir {}",
            ctx.target_dir.as_str()
        );
        for n in clean_names {
            desc.push_str(" -p ");
            desc.push_str(n);
        }
        desc.push('\n');
        Some(desc.into_bytes())
    }

    /// What every unit of a run shares: the toolchain probe, the workspace,
    /// Cargo.lock, the repository's cargo config, the caches.
    fn run_ctx(&self, env: &ChildEnv) -> Result<RunCtx, AdapterError> {
        let _s = vci_core::span!(info, "vci.cargo.run_ctx");
        let _wave = CargoWaveGuard::enter(&self.project_dir, &self.cargo, env);
        let shared = self.shared_ctx(env);
        // Run workspace resolution before toolchain probe inline: the direct
        // workspace and version paths spawn zero subprocesses, so avoiding an
        // unconditional `std::thread::scope` eliminates a short-lived OS thread
        // (`clone3` + `getrandom` + `madvise`) per workspace while keeping one
        // live `CargoWaveGuard` across workspace, probe, and `cargo_configs`.
        // On the fallback `cargo metadata` path, `load_workspace` still spawns
        // `early_probe` concurrently with the subprocess.
        let ws = self.workspace(env)?;
        let probe = self.probe(env)?;
        let (lock, lock_bytes) = self.lock_with_bytes().map_err(|e| AdapterError::Parse {
            what: "Cargo.lock".into(),
            detail: e,
        })?;
        let shared_repo_root = shared.repo_root();
        let repo_root = if self.project_dir.starts_with(shared_repo_root) {
            shared_repo_root.to_owned()
        } else {
            canonical(shared_repo_root)
        };
        let cfg_files = &shared.cargo_configs(env).files;
        let has_bdir = has_build_dir(env, cfg_files);
        let mut config = config::repo_facts(cfg_files);
        let var = |k: &str| Self::child_var(env, k);
        config
            .taints
            .extend(config::wrapper_problems(&var, cfg_files));
        // `-C linker=<program>` in the flags: a program vci does not hash.
        if let Some(f) = probe.rustflags.iter().find(|f| f.contains("linker=")) {
            config.taints.insert(format!(
                "cargo:config: the rustflags set {f:?}, a linker that is not an input vci hashes (custom linkers are not supported)"
            ));
        }
        for (k, _) in child_vars(env) {
            if k.starts_with("CARGO_TARGET_") && (k.ends_with("_RUNNER") || k.ends_with("_LINKER"))
            {
                config.taints.insert(format!(
                    "cargo:config: ${k} names a program that is not an input vci hashes (custom test runners and linkers are not supported)"
                ));
            }
        }
        let member_ids: BTreeSet<&str> = ws
            .meta
            .workspace_members
            .iter()
            .map(String::as_str)
            .collect();
        let members: BTreeMap<Utf8PathBuf, usize> = ws
            .meta
            .packages
            .iter()
            .enumerate()
            .filter(|(_, p)| member_ids.contains(p.id.as_str()))
            .filter_map(|(i, p)| {
                let parent = Utf8Path::new(&p.manifest_path).parent()?;
                let dir = if ws.members_canonical {
                    parent.to_owned()
                } else {
                    canonical(parent)
                };
                Some((dir, i))
            })
            .collect();
        let raw = |k: &str| Self::child_var_raw(env, k);
        let cargo_exe = exec::cargo_exe_with_canon(
            &self.cargo,
            &probe.sysroot,
            shared.cargo_canon_if_resolved(),
            &raw,
        );
        let proxy_env = OnceLock::new();
        if !cargo_exe.1 {
            let _ = proxy_env.set(vec![]);
        }
        let cargo_home = cargo_home_inside(&repo_root, &raw);
        let mut excluded = vec![
            ws.target_dir.clone(),
            repo_root.join(".git"),
            repo_root.join(".vci/out"),
        ];
        excluded.extend(cargo_home.clone());
        let target_dir = ws.target_dir.join(VCI_TARGET_SUBDIR);
        let crate_tree_cache_spec =
            (!probe_cache_disabled(env, CARGO_PROBE_CACHE_ENV)).then(|| CrateTreeCacheSpec {
                project_dir: self.project_dir.clone(),
                raw_project_dir: self.raw_project_dir.clone(),
                env: env.clone(),
                in_target_dir: (!receipt::build_cache_disabled(env))
                    .then(|| target_dir.join(receipt::RECEIPT_CRATES_DIR_REL)),
            });
        let caches = Caches::default();
        for dir in members.keys() {
            caches.canonical.insert(dir.clone(), dir.clone());
        }
        caches.canonical.insert(ws.root.clone(), ws.root.clone());
        caches
            .canonical
            .insert(repo_root.clone(), repo_root.clone());
        if let Some(root_bytes) = &ws.root_manifest_bytes {
            caches
                .file_bytes
                .insert(ws.root.join("Cargo.toml"), Arc::clone(root_bytes));
        }
        for (manifest_path, bytes) in &ws.member_manifest_bytes {
            caches
                .file_bytes
                .insert(manifest_path.clone(), Arc::clone(bytes));
        }
        caches
            .file_bytes
            .insert(ws.root.join("Cargo.lock"), Arc::clone(&lock_bytes));
        Ok(RunCtx {
            target_dir,
            has_build_dir: has_bdir,
            crate_tree_cache_dirs: OnceLock::new(),
            crate_tree_cache_spec,
            excluded,
            cargo_home,
            repo_root,
            config,
            config_env: exec::config_env(cfg_files),
            cargo_exe,
            proxy_env,
            shared_ctx: shared,
            members,
            cleaned: Mutex::new(BTreeSet::new()),
            caches,
            probe,
            lock,
            lock_bytes,
            ws,
        })
    }

    /// `cargo test --locked --manifest-path <pkg>/Cargo.toml <target>` for
    /// each unit, one at a time; without units, `cargo test --locked
    /// --workspace`. Output goes to stderr.
    fn run_plain_serial(
        &self,
        files: &[String],
        env: &ChildEnv,
    ) -> Result<Option<i32>, AdapterError> {
        let target = self.vci_target_dir(env)?;
        let mut invocations: Vec<Vec<String>> = Vec::new();
        if files.is_empty() {
            invocations.push(vec!["test".into(), "--locked".into(), "--workspace".into()]);
        } else {
            for f in files {
                let argv = self.canonical_argv("", f);
                if parse_unit(f).is_none() {
                    return Err(AdapterError::NotFound(format!("{f:?} is not a cargo unit")));
                }
                invocations.push(argv[1..].to_vec());
            }
        }
        let mut codes = Vec::new();
        for args in invocations {
            let tmp = tempfile::Builder::new().prefix("vci-cargotmp-").tempdir()?;
            let mut cmd = self.cargo_cmd(env);
            cmd.args(&args)
                .arg("--target-dir")
                .arg(target.as_str())
                .env("TMPDIR", tmp.path())
                .stdout(std::io::stderr())
                .stderr(std::io::stderr());
            let _ = writeln!(std::io::stderr(), "vci: {}", describe(&cmd));
            codes.push(
                cmd.status()
                    .map_err(|e| self.not_installed("cargo", e))?
                    .code(),
            );
        }
        Ok(fold_exit(codes))
    }

    /// Artifacts of crates inside the repository that cargo reused (fresh)
    /// although vci has not built them since it cleaned them in this run:
    /// (name, version) of each.
    fn reused_repo_packages(&self, arts: &[Artifact], ctx: &RunCtx) -> BTreeSet<(String, String)> {
        let cleaned = lock(&ctx.cleaned).clone();
        arts.iter()
            .filter(|a| a.fresh)
            .filter(|a| {
                a.manifest_path
                    .parent()
                    .is_some_and(|d| ctx.in_repo(&ctx.canon(d)))
            })
            .filter_map(|a| parse_pkgid(&a.package_id))
            .map(|p| (p.name, p.version))
            .filter(|k| !cleaned.contains(k))
            .collect()
    }

    /// Pre-verify an external (non-in-repo) crate referenced by `art` into
    /// `ctx.caches.verified` so subsequent [`Self::analyse`] hits the in-run
    /// cache with zero wait. Runs the exact same verification logic as
    /// [`Self::analyse`] so soundness and results are identical.
    fn preverify_external_artifact(&self, art: &Artifact, ctx: &RunCtx) {
        let Some(p) = parse_pkgid(&art.package_id) else {
            return;
        };
        let Some(src) = p.source.as_deref() else {
            return;
        };
        let Some(dir) = art.manifest_path.parent() else {
            return;
        };
        let dir = ctx.canon(dir);
        if ctx.in_repo(&dir) {
            return;
        }
        let Some(l) = ctx.lock.iter().find(|l| {
            l.name == p.name
                && l.version == p.version
                && l.source.split('#').next() == Some(src.split('#').next().unwrap_or(src))
        }) else {
            return;
        };
        let _ = ctx.verified(&dir, || {
            if src.starts_with("git+") {
                sources::verify_git(&dir, &p.name, &l.source)
            } else if src.starts_with("registry+") || src.starts_with("sparse+") {
                let res = sources::verify_registry_cached(
                    &dir,
                    &p.name,
                    &p.version,
                    &l.checksum,
                    ctx.crate_tree_cache_dirs(),
                );
                if res.is_ok() && !l.checksum.is_empty() {
                    lock(&ctx.caches.verified_crate_checksums).insert(l.checksum.clone());
                }
                res
            } else {
                Err(format!(
                    "{} {}: source {src} cannot be verified against Cargo.lock",
                    p.name, p.version
                ))
            }
        });
    }

    /// Collect unique external artifact directories and pre-verify them into
    /// `ctx.caches.verified`.
    fn preverify_external_artifacts(&self, arts: &[Artifact], ctx: &RunCtx) {
        let mut seen = BTreeSet::new();
        for art in arts {
            if seen.insert(art.manifest_path.as_str()) {
                self.preverify_external_artifact(art, ctx);
            }
        }
    }

    /// Everything the unit's build reports -> inputs, externals, taints.
    /// Runs in the execution pool's threads: what does not depend on the
    /// unit (package directory walks, dep-info, source and manifest scans,
    /// external source checks) comes from the run-wide caches in `ctx`.
    fn analyse(&self, o: &mut Observed, arts: &[Artifact], runs: &[BuildRun], ctx: &RunCtx) {
        let mut problems: BTreeSet<String> = BTreeSet::new();
        if arts.is_empty() {
            problems.insert("cargo: the build reported no artifacts".into());
        }
        for (n, v) in self.reused_repo_packages(arts, ctx) {
            problems.insert(format!(
                "cargo: {n}@{v} (in the repository) was reused from a build vci did not make in this run, so it may not match its sources"
            ));
        }
        let target_dir = ctx.ws.target_dir.as_path();
        let mut ids: BTreeSet<&str> = arts.iter().map(|a| a.package_id.as_str()).collect();
        ids.extend(runs.iter().map(|r| r.package_id.as_str()));
        let mut in_repo: BTreeMap<&str, Utf8PathBuf> = BTreeMap::new();
        let mut external_dirs: Vec<Utf8PathBuf> = Vec::new();
        let mut vendored: Vec<Utf8PathBuf> = Vec::new();
        for id in &ids {
            let Some(p) = parse_pkgid(id) else {
                problems.insert(format!("cargo: cannot read package id {id}"));
                continue;
            };
            let Some(manifest) = arts
                .iter()
                .find(|a| a.package_id == *id && !a.manifest_path.as_str().is_empty())
                .map(|a| a.manifest_path.clone())
            else {
                problems.insert(format!("cargo: no manifest path for package {id}"));
                continue;
            };
            let dir = ctx.canon(manifest.parent().unwrap_or(Utf8Path::new("/")));
            match &p.source {
                None => {
                    if ctx.in_repo(&dir) {
                        in_repo.insert(id, dir);
                    } else {
                        problems.insert(format!(
                            "cargo: path dependency {} at {dir} is outside the repository",
                            p.name
                        ));
                    }
                }
                Some(src) => {
                    // Cargo.lock spells a git source with `#<commit>`.
                    let locked = ctx.lock.iter().find(|l| {
                        l.name == p.name
                            && l.version == p.version
                            && l.source.split('#').next()
                                == Some(src.split('#').next().unwrap_or(src))
                    });
                    if src.starts_with("git+") && !locked.is_some_and(|l| l.source.contains('#')) {
                        problems.insert(format!(
                            "cargo: git dependency {} has no locked revision ({src})",
                            p.name
                        ));
                    }
                    match locked {
                        Some(l) => {
                            o.externals.insert((
                                p.name.clone(),
                                external_id(&l.version, &l.source, &l.checksum),
                            ));
                        }
                        None => {
                            problems.insert(format!(
                                "cargo: {} {} ({src}) is not pinned in Cargo.lock",
                                p.name, p.version
                            ));
                        }
                    }
                    let feats: BTreeSet<&str> = arts
                        .iter()
                        .filter(|a| a.package_id == **id)
                        .flat_map(|a| a.features.iter().map(String::as_str))
                        .collect();
                    if NET_PROCESS_CRATES.contains(&p.name.as_str()) {
                        problems.insert(format!(
                            "cargo:crate: the unit builds {} (network I/O or child processes are not observed)",
                            p.name
                        ));
                    }
                    for (name, bad) in FEATURE_GATED {
                        if p.name == *name
                            && let Some(f) = bad.iter().find(|f| feats.contains(*f))
                        {
                            problems.insert(format!(
                                "cargo:crate: the unit builds {} with feature {f:?} (network I/O or child processes are not observed)",
                                p.name
                            ));
                        }
                    }
                    if ctx.in_repo(&dir) {
                        // Vendored into the repository (source replacement):
                        // its files are hashed, since the Cargo.lock
                        // checksum does not cover edits there.
                        vendored.push(dir.clone());
                    } else if let Some(l) = locked {
                        // In $CARGO_HOME: what cargo compiles must be what
                        // Cargo.lock pins (an extracted crate or a checkout
                        // edited in place is not noticed by cargo).
                        let verdict = ctx.verified(&dir, || {
                            if src.starts_with("git+") {
                                sources::verify_git(&dir, &p.name, &l.source)
                            } else if src.starts_with("registry+") || src.starts_with("sparse+") {
                                let res = sources::verify_registry_cached(
                                    &dir,
                                    &p.name,
                                    &p.version,
                                    &l.checksum,
                                    ctx.crate_tree_cache_dirs(),
                                );
                                if res.is_ok() && !l.checksum.is_empty() {
                                    lock(&ctx.caches.verified_crate_checksums)
                                        .insert(l.checksum.clone());
                                }
                                res
                            } else {
                                Err(format!(
                                    "{} {}: source {src} cannot be verified against Cargo.lock",
                                    p.name, p.version
                                ))
                            }
                        });
                        if let Err(e) = verdict {
                            problems.insert(format!("cargo:source: {e}"));
                        }
                    }
                    external_dirs.push(dir);
                }
            }
        }
        // Package directories of the repository's crates: every file and
        // listing. A nested package inside another's directory is included
        // in both (harmless).
        let mut findings = scan::Findings::default();
        for dir in &vendored {
            ctx.walk(dir).merge_into(o, &mut problems);
        }
        let mut walked_in_repo: Vec<(&Utf8PathBuf, Arc<Walked>)> =
            Vec::with_capacity(in_repo.len());
        for dir in in_repo.values() {
            let walked = ctx.walk(dir);
            walked.merge_into(o, &mut problems);
            walked_in_repo.push((dir, walked));
            let manifest = dir.join("Cargo.toml");
            match &*ctx.manifest_scan(&manifest) {
                Ok(f) => merge_findings(&mut findings, f),
                Err(e) => {
                    problems.insert(e.clone());
                }
            }
        }
        // Dep-info of every artifact built from the repository: every file
        // rustc read for it. Files in the repository are inputs; all of them
        // (sources, `include!`d code of any extension, `#[doc =
        // include_str!("../README.md")]` doctests, data) and the code build
        // scripts generate into OUT_DIR are scanned with the roles of the
        // crate that includes them.
        let mut roles: BTreeMap<Utf8PathBuf, (scan::Roles, Utf8PathBuf)> = BTreeMap::new();
        for a in arts {
            let Some(pkg) = in_repo.get(a.package_id.as_str()) else {
                continue;
            };
            let Some(d) = ctx.dep_info_for(&a.filenames) else {
                problems.insert(format!(
                    "cargo: no dep-info file for {} (artifacts {:?})",
                    a.package_id, a.filenames
                ));
                continue;
            };
            let info = ctx.dep_info(&d);
            let info = match &*info {
                Ok(i) => i,
                Err(e) => {
                    problems.insert(e.clone());
                    continue;
                }
            };
            for k in &info.env {
                if !scan::is_cargo_set_env(k) {
                    o.env_keys.insert(k.clone());
                }
            }
            let is = |k: &str| a.kind.iter().any(|x| x == k);
            for f in &info.files {
                let f = normalise(f);
                if f.starts_with(&ctx.probe.sysroot) {
                    continue;
                }
                let in_clean_walked_pkg = !f.starts_with(target_dir)
                    && walked_in_repo.iter().any(|(w_dir, w)| {
                        !w.has_symlinks
                            && f.starts_with(w_dir.as_path())
                            && w.o.modules.contains(&f)
                    });
                if !in_clean_walked_pkg {
                    let generated =
                        f.starts_with(target_dir) || ctx.canon(&f).starts_with(target_dir);
                    if !generated && !ctx.in_repo(&f) {
                        let real = ctx.canon(&f);
                        if real.starts_with(&ctx.probe.sysroot)
                            || external_dirs.iter().any(|e| real.starts_with(e))
                        {
                            continue;
                        }
                        problems.insert(format!(
                            "cargo: compile-time input outside the repository: {f}"
                        ));
                        continue;
                    }
                    if !generated {
                        // Reached through a symlinked directory (`jj/cli/docs ->
                        // ../docs`): the links and the file at its real path are
                        // the inputs, not the spelling through the link (which
                        // the pre-run snapshot does not hold).
                        let (links, real) = through_links(&f, &ctx.repo_root);
                        o.modules.extend(links);
                        o.modules.insert(real);
                    }
                }
                let e = roles
                    .entry(f)
                    .or_insert_with(|| (scan::Roles::default(), pkg.clone()));
                if is("custom-build") {
                    e.0.build_script = true;
                } else if is("proc-macro") {
                    e.0.proc_macro = true;
                } else {
                    e.0.runtime = true;
                }
            }
        }
        let mut scanned_from: BTreeMap<Utf8PathBuf, Utf8PathBuf> = BTreeMap::new();
        for (f, (r, pkg)) in &roles {
            // Generated code (OUT_DIR) can be rewritten when a package is
            // rebuilt during the run: scanned every time.
            let cacheable = !f.starts_with(target_dir);
            match &*ctx.source_scan(f, *r, pkg, cacheable) {
                Err(e) => {
                    problems.insert(e.clone());
                    continue;
                }
                // Not UTF-8: only `include_bytes!` can have read it (data).
                Ok(None) => continue,
                Ok(Some(found)) => merge_findings(&mut findings, found),
            }
            scanned_from.insert(f.clone(), pkg.clone());
        }
        // Build scripts: declared inputs, and native libraries.
        for r in runs {
            let output = ctx.build_script_output(&r.out_dir).unwrap_or_default();
            let decl = if let Some(bytes) = ctx.caches.file_bytes.get_if_present(&output) {
                match std::str::from_utf8(bytes.as_slice()) {
                    Ok(t) => depinfo::parse_build_output(t),
                    Err(e) => {
                        problems
                            .insert(format!("cargo: reading build script output {output}: {e}"));
                        continue;
                    }
                }
            } else {
                match std::fs::read_to_string(&output) {
                    Ok(t) => depinfo::parse_build_output(&t),
                    Err(e) => {
                        problems
                            .insert(format!("cargo: reading build script output {output}: {e}"));
                        continue;
                    }
                }
            };
            for k in decl.rerun_if_env_changed {
                if !scan::is_cargo_set_env(&k) {
                    o.env_keys.insert(k);
                }
            }
            if let Some(pkg) = in_repo.get(r.package_id.as_str()) {
                for p in decl.rerun_if_changed {
                    let abs = normalise(&pkg.join(&p));
                    if abs.starts_with(target_dir) {
                        continue;
                    }
                    if !ctx.in_repo(&abs) {
                        problems.insert(format!(
                            "cargo: build script of {} declares an input outside the repository: {abs}",
                            pkg
                        ));
                        continue;
                    }
                    match std::fs::symlink_metadata(&abs) {
                        Ok(m) if m.is_dir() => ctx.walk(&abs).merge_into(o, &mut problems),
                        Ok(_) => {
                            o.modules.insert(abs);
                        }
                        Err(_) => {
                            o.probes.insert(abs);
                        }
                    }
                }
            }
            if !r.linked_libs.is_empty() {
                let outside: Vec<&str> = r
                    .linked_paths
                    .iter()
                    .map(|p| p.split_once('=').map_or(p.as_str(), |(_, v)| v))
                    .filter(|p| !ctx.canon(Utf8Path::new(p)).starts_with(target_dir))
                    .collect();
                if r.linked_paths.is_empty() || !outside.is_empty() {
                    problems.insert(format!(
                        "cargo:native-lib: {} links {} from outside the build ({}): system libraries are not hashed",
                        r.package_id,
                        r.linked_libs.join(", "),
                        if outside.is_empty() {
                            "the system search path".to_owned()
                        } else {
                            outside.join(", ")
                        }
                    ));
                }
            }
        }
        // Paths the source names inside a package directory must name the
        // file in its exact letter case (macOS opens `Data/B.json` for
        // `data/b.json`; Linux does not).
        for (p, seen) in findings.local_refs.iter().chain(findings.path_refs.iter()) {
            if let Some(actual) = case_mismatch_cached(&ctx.repo_root, p, &ctx.caches.dir_entries) {
                problems.insert(format!(
                    "cargo:path-case: {seen} names {p}, but the file on disk is {actual}: this filesystem ignores letter case, and Linux's does not"
                ));
            }
        }
        // Repository config that does not apply the same everywhere, and
        // programs around rustc vci does not hash.
        problems.extend(ctx.config.taints.iter().cloned());
        findings
            .cfg_predicates
            .extend(ctx.config.cfg_predicates.iter().cloned());
        findings
            .platform_files
            .extend(ctx.config.platform_files.iter().cloned());
        // Generated code (OUT_DIR) is not in the repository: its platform
        // dependence is recorded on its package's manifest.
        let platform_files: BTreeSet<Utf8PathBuf> = findings
            .platform_files
            .into_iter()
            .map(|f| {
                if ctx.in_repo(&f) {
                    f
                } else {
                    scanned_from
                        .get(&f)
                        .map_or(f.clone(), |pkg| pkg.join("Cargo.toml"))
                }
            })
            .collect();
        // Repository paths in messages are shown relative to the root.
        let prefix = format!("{}/", ctx.repo_root);
        o.taints.extend(
            findings
                .taints
                .into_iter()
                .chain(problems)
                .map(|t| t.replace(&prefix, "")),
        );
        o.env_keys.extend(findings.env_names);
        o.env_keys.retain(|k| !scan::is_cargo_set_env(k));
        o.cfg_predicates = findings.cfg_predicates;
        o.platform_files = platform_files;
        o.path_refs = findings.path_refs;
    }
}

/// Add one file's (or manifest's) findings to a unit's, as scanning it into
/// the unit's findings would have: sets are joined, and a path already
/// recorded keeps where it was seen first (files are merged in path order).
fn merge_findings(into: &mut scan::Findings, from: &scan::Findings) {
    into.taints.extend(from.taints.iter().cloned());
    into.env_names.extend(from.env_names.iter().cloned());
    into.cfg_predicates
        .extend(from.cfg_predicates.iter().cloned());
    into.platform_files
        .extend(from.platform_files.iter().cloned());
    for (k, v) in &from.path_refs {
        into.path_refs.entry(k.clone()).or_insert_with(|| v.clone());
    }
    for (k, v) in &from.local_refs {
        into.local_refs
            .entry(k.clone())
            .or_insert_with(|| v.clone());
    }
    into.build_script_dynamic_env |= from.build_script_dynamic_env;
}

/// The run's exit code from the units': `None` when one was killed by a
/// signal, else the first non-zero one.
fn fold_exit(codes: impl IntoIterator<Item = Option<i32>>) -> Option<i32> {
    let mut exit = Some(0);
    for code in codes {
        match code {
            Some(0) => {}
            None => exit = None,
            Some(c) => {
                if exit == Some(0) {
                    exit = Some(c);
                }
            }
        }
    }
    exit
}

/// When `path` (inside `repo_root`) does not exist with exactly these
/// letters but a case-insensitive filesystem finds it anyway, the path as it
/// is on disk.
fn case_mismatch_cached(
    repo_root: &Utf8Path,
    path: &Utf8Path,
    dir_entries: &Memo<Utf8PathBuf, Option<Vec<String>>>,
) -> Option<Utf8PathBuf> {
    let rel = path.strip_prefix(repo_root).ok()?;
    let mut dir = repo_root.to_owned();
    let mut wrong = false;
    for c in rel.components() {
        let name = c.as_str();
        let entries = dir_entries.get(&dir, || {
            Some(
                dir.read_dir_utf8()
                    .ok()?
                    .flatten()
                    .map(|e| e.file_name().to_owned())
                    .collect(),
            )
        })?;
        if entries.iter().any(|e| e == name) {
            dir.push(name);
            continue;
        }
        let folded = name.to_lowercase();
        let actual = entries.iter().find(|e| e.to_lowercase() == folded)?;
        wrong = true;
        dir.push(actual);
    }
    wrong.then_some(dir)
}

/// Lock a mutex, also after a thread panicked holding it (the data is
/// caches and sets that stay consistent).
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What walking one directory recorded ([`Walker`] from that directory
/// alone).
#[derive(Debug, Default)]
struct Walked {
    o: Observed,
    problems: BTreeSet<String>,
    has_symlinks: bool,
}

impl Walked {
    /// Add the walk to a unit's observations. A unit that walks several
    /// directories records the union of their walks: the paths a walk
    /// records are canonical below its start, so a directory reached by two
    /// walks is recorded the same way by both.
    fn merge_into(&self, o: &mut Observed, problems: &mut BTreeSet<String>) {
        o.readdirs.extend(self.o.readdirs.iter().cloned());
        o.excluded.extend(self.o.excluded.iter().cloned());
        o.modules.extend(self.o.modules.iter().cloned());
        problems.extend(self.problems.iter().cloned());
    }
}

/// A scan of one source file: its findings, `None` when it is not UTF-8
/// (data), or why it could not be read.
type SourceScan = Result<Option<scan::Findings>, String>;

/// A run-wide memo: each key's value is computed once, by the first thread
/// that asks for it (others asking meanwhile wait for that value).
struct Memo<K, V>(Mutex<FxHashMap<K, Arc<OnceLock<V>>>>);

impl<K, V> std::fmt::Debug for Memo<K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Memo(..)")
    }
}

impl<K, V> Default for Memo<K, V> {
    fn default() -> Self {
        Self(Mutex::new(FxHashMap::default()))
    }
}

impl<K: Eq + Hash, V: Clone> Memo<K, V> {
    /// Return a previously computed value for `key` without triggering
    /// initialization if absent.
    fn get_if_present<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: ?Sized + Eq + Hash,
    {
        let cell = lock(&self.0).get(key).cloned()?;
        cell.get().cloned()
    }

    /// The value of `key`, computed with `f` if nobody has yet.
    fn get<Q>(&self, key: &Q, f: impl FnOnce() -> V) -> V
    where
        K: Borrow<Q>,
        Q: ?Sized + Eq + Hash + ToOwned<Owned = K>,
    {
        let cell = {
            let mut m = lock(&self.0);
            match m.get(key) {
                Some(c) => c.clone(),
                None => {
                    let c = Arc::new(OnceLock::new());
                    m.insert(key.to_owned(), c.clone());
                    c
                }
            }
        };
        cell.get_or_init(f).clone()
    }

    /// Seed `key` with `val` if nobody has initialized it yet.
    fn insert(&self, key: K, val: V) {
        let cell = {
            let mut m = lock(&self.0);
            m.entry(key)
                .or_insert_with(|| Arc::new(OnceLock::new()))
                .clone()
        };
        let _ = cell.set(val);
    }
}

/// Run-wide caches of what does not depend on the unit. Repository files do
/// not change during a run (`vci run` refuses the run when they do), so
/// each is read, walked and scanned once.
#[derive(Default)]
struct Caches {
    canonical: Memo<Utf8PathBuf, Utf8PathBuf>,
    dir_entries: Memo<Utf8PathBuf, Option<Vec<String>>>,
    walks: Memo<Utf8PathBuf, Arc<Walked>>,
    dir_digests: Memo<Utf8PathBuf, Option<receipt::DirDigest>>,
    file_bytes: Memo<Utf8PathBuf, Arc<Vec<u8>>>,
    dep_info_paths: Memo<Vec<Utf8PathBuf>, Option<Utf8PathBuf>>,
    build_outputs: Memo<Utf8PathBuf, Option<Utf8PathBuf>>,
    dep_info: Memo<Utf8PathBuf, Arc<Result<depinfo::DepInfo, String>>>,
    sources: Memo<(Utf8PathBuf, scan::Roles, Utf8PathBuf), Arc<SourceScan>>,
    manifests: Memo<Utf8PathBuf, Arc<Result<scan::Findings, String>>>,
    /// External source directories checked against Cargo.lock.
    verified: Memo<Utf8PathBuf, Result<(), String>>,
    /// Cargo.lock checksums of registry crates verified live during this run.
    verified_crate_checksums: Mutex<BTreeSet<String>>,
}

struct CrateTreeCacheSpec {
    project_dir: Utf8PathBuf,
    raw_project_dir: Utf8PathBuf,
    env: ChildEnv,
    in_target_dir: Option<Utf8PathBuf>,
}

/// Per-run context shared by the units (and the threads of the execution
/// pool).
struct RunCtx {
    probe: Probe,
    ws: Workspace,
    lock: Vec<Locked>,
    lock_bytes: Arc<Vec<u8>>,
    repo_root: Utf8PathBuf,
    target_dir: Utf8PathBuf,
    /// Whether `build.build-dir` or `CARGO_BUILD_BUILD_DIR` is configured.
    has_build_dir: bool,
    /// Directories for caching extracted `.crate` archive tree digests,
    /// resolved lazily only when a unit actually verifies an external crate.
    crate_tree_cache_dirs: OnceLock<Vec<Utf8PathBuf>>,
    crate_tree_cache_spec: Option<CrateTreeCacheSpec>,
    /// Never inputs (and left out of listings): the workspace target dir,
    /// the repository's `.git` and `.vci/out`, and `cargo_home`.
    excluded: Vec<Utf8PathBuf>,
    /// `$CARGO_HOME` when it lies inside the repository (CI mounting it under
    /// the checkout): the registry's extracted crates and git checkouts
    /// there are external packages, not the repository's, and never inputs.
    cargo_home: Option<Utf8PathBuf>,
    /// The repository's cargo config and rustc wrappers, for every unit.
    config: config::ConfigFacts,
    /// The `[env]` table of the cargo configuration (test processes get it).
    config_env: Vec<exec::ConfigEnv>,
    /// `CARGO` for test processes, and whether cargo is rustup's proxy.
    cargo_exe: (String, bool),
    /// What rustup's proxy sets for cargo (see [`exec::proxy_env`]), for
    /// test processes; empty when cargo is not the proxy. Populated eagerly
    /// on XDG cache hit, or lazily / concurrently with `warm_up_group` on
    /// cold XDG cache miss.
    proxy_env: OnceLock<Vec<(String, String)>>,
    shared_ctx: Arc<SharedEnvCtx>,
    /// Workspace members by canonical package directory (index into
    /// `ws.meta.packages`).
    members: BTreeMap<Utf8PathBuf, usize>,
    /// Packages of the repository cleaned from `target_dir` in this run, as
    /// (name, version): every artifact of theirs was built in this run.
    cleaned: Mutex<BTreeSet<(String, String)>>,
    caches: Caches,
}

impl RunCtx {
    /// [`canonical`], once per path.
    fn canon(&self, p: &Utf8Path) -> Utf8PathBuf {
        self.caches.canonical.get(p, || canonical(p))
    }

    fn crate_tree_cache_dirs(&self) -> &[Utf8PathBuf] {
        self.crate_tree_cache_dirs.get_or_init(|| {
            let Some(spec) = self.crate_tree_cache_spec.as_ref() else {
                return vec![];
            };
            let mut dirs = cargo_xdg_cache_dirs(
                &spec.project_dir,
                &spec.raw_project_dir,
                &spec.env,
                CARGO_CRATE_TREE_CACHE_BUCKET,
            );
            if let Some(in_target) = &spec.in_target_dir
                && in_target.is_dir()
                && !dirs.contains(in_target)
            {
                dirs.push(in_target.clone());
            }
            dirs
        })
    }

    /// Whether `p` is part of the repository: under its root and not under a
    /// `$CARGO_HOME` kept there.
    fn in_repo(&self, p: &Utf8Path) -> bool {
        p.starts_with(&self.repo_root)
            && !self.cargo_home.as_ref().is_some_and(|h| p.starts_with(h))
    }

    /// The walk of `dir` (see [`Walker`]), once per directory.
    fn walk(&self, dir: &Utf8Path) -> Arc<Walked> {
        self.caches.walks.get(dir, || {
            let mut w = Walked::default();
            Walker::new(&self.repo_root, &self.excluded).walk(
                dir,
                &mut w.o,
                &mut w.problems,
                &mut w.has_symlinks,
            );
            Arc::new(w)
        })
    }

    /// Locate an artifact's `.d` dep-info file once per artifact filename list.
    fn dep_info_for(&self, filenames: &[Utf8PathBuf]) -> Option<Utf8PathBuf> {
        self.caches
            .dep_info_paths
            .get(filenames, || depinfo::dep_info_for(filenames))
    }

    /// Locate a build script's captured stdout file once per `OUT_DIR`.
    fn build_script_output(&self, out_dir: &Utf8Path) -> Option<Utf8PathBuf> {
        self.caches
            .build_outputs
            .get(out_dir, || build_script_output(out_dir))
    }

    /// Cryptographic directory-tree content + stat digests of `dir` (memoized
    /// across receipts in the same run). Also seeds `caches.walks` and
    /// `caches.file_bytes` so `analyse()` reuses the exact directory listing
    /// and file contents without re-walking or re-reading them.
    fn dir_digest_full(&self, dir: &Utf8Path) -> Option<receipt::DirDigest> {
        self.caches.dir_digests.get(dir, || {
            let walked = receipt::dir_tree_digest_with_walk(dir, &self.repo_root, &self.excluded)?;
            self.caches
                .walks
                .insert(dir.to_owned(), Arc::new(walked.walked));
            for (path, bytes) in walked.files {
                self.caches.file_bytes.insert(path, Arc::new(bytes));
            }
            Some(walked.digest)
        })
    }

    /// Cryptographic directory-tree content digest of `dir` (memoized across
    /// receipts in the same run).
    fn dir_digest(&self, dir: &Utf8Path) -> Option<String> {
        self.dir_digest_full(dir).map(|d| d.content)
    }

    /// The dep-info file `d`, parsed once (reusing verified bytes seeded by
    /// `receipt::plan_receipts` when present).
    fn dep_info(&self, d: &Utf8Path) -> Arc<Result<depinfo::DepInfo, String>> {
        self.caches.dep_info.get(d, || {
            let text = if let Some(bytes) = self.caches.file_bytes.get_if_present(d) {
                std::str::from_utf8(bytes.as_slice())
                    .map(str::to_owned)
                    .map_err(|e| format!("cargo: reading {d}: {e}"))
            } else {
                std::fs::read_to_string(d).map_err(|e| format!("cargo: reading {d}: {e}"))
            };
            Arc::new(text.map(|t| depinfo::parse(&t, &self.ws.root)))
        })
    }

    /// Seed `caches.file_bytes` with verified `.d` bytes already read by
    /// `receipt::plan_receipts` for a package that survived eviction, avoiding
    /// both a second disk read and serial `.d` parsing before spawning tests.
    fn seed_verified_file_bytes(&self, p: Utf8PathBuf, bytes: Vec<u8>) {
        self.caches.file_bytes.insert(p, Arc::new(bytes));
    }

    /// Seed `caches.dep_info` with an already-parsed verified `.d` entry from
    /// `receipt::plan_receipts` for a package that survived eviction.
    fn seed_parsed_dep_info(&self, d: &Utf8Path, parsed: Arc<Result<depinfo::DepInfo, String>>) {
        self.caches.dep_info.insert(d.to_owned(), parsed);
    }

    /// The scan of a package manifest, once per file.
    fn manifest_scan(&self, manifest: &Utf8Path) -> Arc<Result<scan::Findings, String>> {
        self.caches.manifests.get(manifest, || {
            let text = if let Some(bytes) = self.caches.file_bytes.get_if_present(manifest) {
                std::str::from_utf8(bytes.as_slice())
                    .map(str::to_owned)
                    .map_err(|e| format!("cargo: reading {manifest}: {e}"))
            } else {
                std::fs::read_to_string(manifest)
                    .map_err(|e| format!("cargo: reading {manifest}: {e}"))
            };
            Arc::new(text.map(|t| {
                let mut f = scan::Findings::default();
                f.scan_manifest(manifest, &t);
                f
            }))
        })
    }

    /// The scan of source file `f` with `roles` for the crate in `pkg`;
    /// remembered when `cacheable`.
    fn source_scan(
        &self,
        f: &Utf8Path,
        roles: scan::Roles,
        pkg: &Utf8Path,
        cacheable: bool,
    ) -> Arc<SourceScan> {
        let scan = || {
            let cached = self.caches.file_bytes.get_if_present(f);
            let res: Result<Option<scan::Findings>, String> = match cached {
                Some(bytes) => match std::str::from_utf8(bytes.as_slice()) {
                    Err(_) => Ok(None),
                    Ok(t) => {
                        let md_buf;
                        let src = if matches!(f.extension(), Some("md" | "markdown")) {
                            md_buf = t.lines().map(|l| format!("///{l}\n")).collect::<String>();
                            md_buf.as_str()
                        } else {
                            t
                        };
                        let mut found = scan::Findings::default();
                        found.scan_source(f, src, roles, pkg);
                        Ok(Some(found))
                    }
                },
                None => match std::fs::read(f) {
                    Err(e) => Err(format!("cargo: reading {f}: {e}")),
                    Ok(bytes) => match String::from_utf8(bytes) {
                        Err(_) => Ok(None),
                        Ok(t) => {
                            let t = if matches!(f.extension(), Some("md" | "markdown")) {
                                // Documentation included as doc comments (its
                                // doctests run): scanned line by line like `///`
                                // comments.
                                t.lines().map(|l| format!("///{l}\n")).collect::<String>()
                            } else {
                                t
                            };
                            let mut found = scan::Findings::default();
                            found.scan_source(f, &t, roles, pkg);
                            Ok(Some(found))
                        }
                    },
                },
            };
            Arc::new(res)
        };
        if cacheable {
            self.caches
                .sources
                .get(&(f.to_owned(), roles, pkg.to_owned()), scan)
        } else {
            scan()
        }
    }

    /// Whether the external source directory `dir` is what Cargo.lock pins,
    /// checked once.
    fn verified(
        &self,
        dir: &Utf8Path,
        check: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        self.caches.verified.get(dir, check)
    }

    /// The workspace member whose package directory is `pkg_rel` (relative
    /// to the project dir).
    fn member(&self, project_dir: &Utf8Path, pkg_rel: &str) -> Option<&Package> {
        let dir = self.canon(&project_dir.join(pkg_rel));
        self.members.get(&dir).map(|&i| &self.ws.meta.packages[i])
    }
}

pub(super) const CARGO_PROBE_CACHE_ENV: &str = "VCI_CARGO_PROBE_CACHE";
const CARGO_PROBE_CACHE_BUCKET: &str = "cargo-probe-v2";
const CARGO_DIRECT_TC_CACHE_BUCKET: &str = "cargo-direct-tc-v1";
const CARGO_DIRECT_VERSIONS_CACHE_BUCKET: &str = "cargo-direct-versions-v1";
pub(super) const CARGO_DIRECT_WORKSPACE_CACHE_BUCKET: &str = "cargo-direct-workspace-v1";
const CARGO_WORKSPACE_CACHE_BUCKET: &str = "cargo-workspace-v2";
const CARGO_PROXY_ENV_CACHE_BUCKET: &str = "cargo-proxy-env-v2";
const CARGO_CRATE_TREE_CACHE_BUCKET: &str = "cargo-crate-tree-v1";
const CARGO_RUSTUP_CAP_CACHE_BUCKET: &str = "cargo-rustup-cap-v1";
const CARGO_MAX_RUSTUP_TOOLCHAINS: usize = 64;
const CARGO_MAX_GLOB_ENTRIES: usize = 1024;
const WORKSPACE_ROOT_TOKEN: &str = "<VCI_WS_ROOT>";

#[derive(Debug, Clone, PartialEq, Eq)]
struct CargoCacheKey {
    key: String,
    portable: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct CargoDirectTcCacheEntry {
    cargo_vv: String,
    rustc_vv: String,
    sysroot: String,
    plain_cfg: Vec<String>,
    sysroot_stat: StatFingerprint,
    rustc_id: NativeBinaryIdentity,
    cargo_id: NativeBinaryIdentity,
}

#[derive(Debug, Clone)]
struct DirectTcHit {
    cargo_vv: String,
    rustc_vv: String,
    sysroot: Utf8PathBuf,
    plain_cfg: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CargoProxyEnvCacheEntry {
    sysroot: String,
    sysroot_stat: StatFingerprint,
    proxy_env: Vec<(String, String)>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CargoProbeCacheEntry {
    runner: String,
    cargo: String,
    rust_host: String,
    rust_cfg: Vec<String>,
    sysroot: String,
    rustflags: Vec<String>,
    sysroot_stat: StatFingerprint,
    sysroot_rustc: NativeBinaryIdentity,
    sysroot_cargo: Option<NativeBinaryIdentity>,
}

#[derive(Debug, Serialize, Deserialize)]
enum TargetDirSpec {
    Rel(String),
    Abs(String),
}

#[derive(Debug, Serialize, Deserialize)]
struct CargoMemberCheck {
    rel_dir: String,
    manifest_sha256: String,
    auto_targets_digest: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct CargoWorkspaceCacheEntry {
    fixed_root: Option<String>,
    meta: Metadata,
    target_dir: TargetDirSpec,
    member_checks: Vec<CargoMemberCheck>,
}

fn parse_vv_kv(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect()
}

fn cargo_vv_has_identity(text: &str) -> bool {
    let kv = parse_vv_kv(text);
    kv.get("release").is_some_and(|s| !s.is_empty())
        && kv.get("commit-hash").is_some_and(|s| !s.is_empty())
}

/// Whether `target_dir` may contain compiled artifacts that need `cargo clean -p`.
///
/// Returns `false` only when `has_build_dir` is `false` and `target_dir` either
/// does not exist or contains solely Cargo/vci root metadata entries
/// (`.cargo-lock`, `.rustc_info.json`, `CACHEDIR.TAG`, `.vci-receipts`) with no
/// profile or target subdirectories. Fails closed (`true`) on any other entry
/// or I/O error.
fn target_dir_needs_clean(target_dir: &Utf8Path, has_build_dir: bool) -> bool {
    if has_build_dir {
        return true;
    }
    if !target_dir.exists() {
        return false;
    }
    if target_dir.join("debug").exists() {
        return true;
    }
    let Ok(entries) = std::fs::read_dir(target_dir.as_std_path()) else {
        return true;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return true;
        };
        let name = entry.file_name();
        let known_meta = matches!(
            name.to_str(),
            Some(".cargo-lock" | ".rustc_info.json" | "CACHEDIR.TAG" | ".vci-receipts")
        );
        if !known_meta {
            return true;
        }
    }
    false
}

/// Whether the environment or Cargo config customizes `rustdoc`, `rustc`,
/// `rustdocflags`, `rustflags`, wrappers, runners, or linkers in a way that
/// could alter `rustdoc --test` arguments.
fn has_custom_rustdoc_config(env: &ChildEnv, cfg_files: &[config::ConfigFile]) -> bool {
    for k in [
        "RUSTDOC",
        "RUSTDOCFLAGS",
        "CARGO_ENCODED_RUSTDOCFLAGS",
        "CARGO_BUILD_RUSTDOC",
        "CARGO_BUILD_RUSTDOCFLAGS",
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
    ] {
        if CargoAdapter::child_var(env, k).is_some() {
            return true;
        }
    }
    for (k, v) in child_vars(env) {
        if v.is_empty() {
            continue;
        }
        if k.starts_with("CARGO_TARGET_")
            && (k.ends_with("_RUSTDOCFLAGS")
                || k.ends_with("_RUSTFLAGS")
                || k.ends_with("_RUNNER")
                || k.ends_with("_LINKER"))
        {
            return true;
        }
    }
    for c in cfg_files {
        let Ok(table) = &c.table else {
            return true;
        };
        if let Some(b) = table.get("build").and_then(toml::Value::as_table) {
            for k in [
                "rustdoc",
                "rustdocflags",
                "rustc",
                "rustc-wrapper",
                "rustc-workspace-wrapper",
                "rustflags",
            ] {
                if b.contains_key(k) {
                    return true;
                }
            }
        }
        if let Some(targets) = table.get("target").and_then(toml::Value::as_table) {
            for (_, tv) in targets {
                if let Some(tt) = tv.as_table() {
                    for k in ["rustdocflags", "rustflags", "runner", "linker"] {
                        if tt.contains_key(k) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn has_build_dir(env: &ChildEnv, cfg_files: &[config::ConfigFile]) -> bool {
    if CargoAdapter::child_var(env, "CARGO_BUILD_BUILD_DIR").is_some() {
        return true;
    }
    cfg_files.iter().any(|c| {
        c.table
            .as_ref()
            .ok()
            .and_then(|t| t.get("build"))
            .and_then(toml::Value::as_table)
            .is_some_and(|b| b.contains_key("build-dir"))
    })
}

fn is_rustup_proxy_path(path: &Path) -> bool {
    path.file_stem()
        .and_then(OsStr::to_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("rustup"))
}

fn is_rustup_proxy(id: &NativeBinaryIdentity) -> bool {
    is_rustup_proxy_path(Path::new(&id.canonical_path))
}

fn rustup_home(env: &ChildEnv) -> Option<PathBuf> {
    CargoAdapter::child_var(env, "RUSTUP_HOME")
        .map(PathBuf::from)
        .or_else(|| CargoAdapter::child_var(env, "HOME").map(|h| PathBuf::from(h).join(".rustup")))
}

fn cargo_home(env: &ChildEnv) -> Option<PathBuf> {
    CargoAdapter::child_var(env, "CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| CargoAdapter::child_var(env, "HOME").map(|h| PathBuf::from(h).join(".cargo")))
}

fn exe_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_owned()
    }
}

fn sysroot_bin(sysroot: &str, base: &str) -> PathBuf {
    Path::new(sysroot).join("bin").join(exe_name(base))
}

fn cargo_probe_env_relevant(k: &str) -> bool {
    matches!(
        k,
        "PATH"
            | "HOME"
            | "CARGO"
            | "RUSTC"
            | "RUSTDOC"
            | "RUSTFLAGS"
            | "RUSTDOCFLAGS"
            | "RUSTC_BOOTSTRAP"
            | "RUSTC_WRAPPER"
            | "RUSTC_WORKSPACE_WRAPPER"
            | "LD_LIBRARY_PATH"
            | "LD_PRELOAD"
            | "DYLD_LIBRARY_PATH"
            | "DYLD_FALLBACK_LIBRARY_PATH"
            | "DYLD_INSERT_LIBRARIES"
    ) || k.starts_with("CARGO_")
        || k.starts_with("RUSTUP_")
}

trait HashSink {
    fn write_bytes(&mut self, bytes: &[u8]);
}

impl HashSink for Sha256 {
    fn write_bytes(&mut self, bytes: &[u8]) {
        Sha256::update(self, bytes);
    }
}

impl HashSink for Vec<u8> {
    fn write_bytes(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

fn os_str_bytes(s: &OsStr) -> Vec<u8> {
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

fn is_executable_mode(mode: u32) -> bool {
    #[cfg(unix)]
    {
        mode & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        true
    }
}

fn is_executable_meta(meta: &std::fs::Metadata) -> bool {
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        is_executable_mode(meta.permissions().mode())
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| is_executable_meta(&meta))
}

fn is_hex16(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn matches_stem_prefix(name: &str, stems: &BTreeSet<String>) -> bool {
    stems.iter().any(|stem| {
        name.strip_prefix(stem.as_str())
            .is_some_and(|r| r.starts_with('-'))
    })
}

fn matches_stem_hex16_exact(name: &str, stems: &BTreeSet<String>) -> bool {
    stems.iter().any(|stem| {
        name.strip_prefix(stem.as_str())
            .and_then(|r| r.strip_prefix('-'))
            .is_some_and(is_hex16)
    })
}

fn matches_stem_hex16_or_ext(name: &str, stems: &BTreeSet<String>) -> bool {
    stems.iter().any(|stem| {
        name.strip_prefix(stem.as_str())
            .and_then(|r| r.strip_prefix('-'))
            .is_some_and(|rest| {
                if rest.len() == 16 {
                    is_hex16(rest)
                } else {
                    rest.len() > 16 && rest.as_bytes()[16] == b'.' && is_hex16(&rest[..16])
                }
            })
    })
}

fn matches_stem_alnum(name: &str, stems: &BTreeSet<String>) -> bool {
    stems.iter().any(|stem| {
        name.strip_prefix(stem.as_str())
            .and_then(|r| r.strip_prefix('-'))
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric()))
    })
}

fn has_shims_component(path: &Path) -> bool {
    path.components().any(|c| {
        c.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case("shims")
    })
}

pub(super) fn now_unix_timespec() -> Option<(i64, u32)> {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some((i64::try_from(dur.as_secs()).ok()?, dur.subsec_nanos()))
}

pub(super) fn stat_is_stable_for_cache(st: &StatFingerprint, now: (i64, u32)) -> bool {
    let m = (st.mtime_sec, st.mtime_nsec);
    let c = (st.ctime_sec, st.ctime_nsec);
    let latest = if m >= c { m } else { c };
    if latest > now {
        return false;
    }
    if st.mtime_nsec == 0 && st.ctime_nsec == 0 {
        return now.0.saturating_sub(latest.0) >= 2;
    }
    let diff_ns = (i128::from(now.0) * 1_000_000_000 + i128::from(now.1))
        .saturating_sub(i128::from(latest.0) * 1_000_000_000 + i128::from(latest.1));
    diff_ns >= 20_000_000
}

fn lstat_fingerprint(path: &Path) -> Option<StatFingerprint> {
    #[cfg(target_os = "linux")]
    {
        match WaveStampLstat::probe_live_kind_reuse_open_fd(path) {
            WaveLstatKind::RegularFile(fp)
            | WaveLstatKind::Dir(fp)
            | WaveLstatKind::Symlink(fp) => Some(fp),
            WaveLstatKind::NotFound => None,
            WaveLstatKind::Other => {
                let meta = std::fs::symlink_metadata(path).ok()?;
                Some(stat_fingerprint_from_meta(&meta))
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let meta = std::fs::symlink_metadata(path).ok()?;
        Some(stat_fingerprint_from_meta(&meta))
    }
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

#[cfg(target_os = "linux")]
pub(super) fn stat_fingerprint_from_libc_stat(st: &libc::stat) -> (StatFingerprint, libc::mode_t) {
    #[allow(clippy::unnecessary_cast)]
    let fp = StatFingerprint {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        size: u64::try_from(st.st_size).unwrap_or(0),
        mtime_sec: st.st_mtime as i64,
        mtime_nsec: u32::try_from(st.st_mtime_nsec).unwrap_or(0),
        ctime_sec: st.st_ctime as i64,
        ctime_nsec: u32::try_from(st.st_ctime_nsec).unwrap_or(0),
        mode: st.st_mode as u32,
    };
    (fp, st.st_mode & libc::S_IFMT)
}

#[cfg(target_os = "linux")]
pub(super) fn fstat_fd_with_mode(
    fd: std::os::unix::io::RawFd,
) -> Option<(StatFingerprint, libc::mode_t)> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fd` is a valid open file descriptor and `st` is writable.
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: `fstat` succeeded so `st` is initialized.
    let st = unsafe { st.assume_init() };
    Some(stat_fingerprint_from_libc_stat(&st))
}

/// Forward an already-verified wave/snapshot [`StatFingerprint`] (`pre_stat`)
/// into the `fstat_fd_with_mode` path so callers that already proved
/// `mode/dev/ino/size/mtime` (outside `VCI_PLAN_RECHECK=1`) skip the redundant
/// `libc::fstat(fd)` syscall while failing closed on any file-type mismatch.
#[cfg(target_os = "linux")]
pub(super) fn fstat_fd_with_mode_or_prestat(
    fd: std::os::unix::io::RawFd,
    pre_stat: Option<StatFingerprint>,
    expected_ftype: libc::mode_t,
) -> Option<StatFingerprint> {
    if let Some(fp) = pre_stat
        && !cargo_wave_disabled()
        && (fp.mode & libc::S_IFMT) == expected_ftype
    {
        return Some(fp);
    }
    let (fp, ftype) = fstat_fd_with_mode(fd)?;
    if ftype != expected_ftype {
        return None;
    }
    Some(fp)
}

/// Stat an already-open [`std::fs::File`] via `libc::fstat(fd)` on Linux
/// (avoiding Rust std's `statx(fd, "", AT_EMPTY_PATH)`), returning
/// `(StatFingerprint, is_regular_file, is_dir)`.
#[cfg(unix)]
pub(super) fn fstat_file_with_kind(file: &std::fs::File) -> Option<(StatFingerprint, bool, bool)> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd as _;
        let (fp, ftype) = fstat_fd_with_mode(file.as_raw_fd())?;
        Some((fp, ftype == libc::S_IFREG, ftype == libc::S_IFDIR))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let meta = file.metadata().ok()?;
        let ft = meta.file_type();
        Some((stat_fingerprint_from_meta(&meta), ft.is_file(), ft.is_dir()))
    }
}

fn native_binary_identity_from_canonical_live(canonical: &Path) -> Option<NativeBinaryIdentity> {
    #[cfg(unix)]
    let f = std::fs::File::open(canonical).ok()?;
    #[cfg(not(unix))]
    let mut f = std::fs::File::open(canonical).ok()?;
    #[cfg(target_os = "linux")]
    let (stat, file_len) = {
        use std::os::unix::io::AsRawFd as _;
        let pre = lookup_wave_stamp_regular_file(canonical);
        let had_pre = pre.is_some();
        let fp = fstat_fd_with_mode_or_prestat(f.as_raw_fd(), pre, libc::S_IFREG)?;
        if !had_pre {
            seed_wave_stamp_lstat(canonical, WaveStampLstat::RegularFile(fp.clone()));
        }
        let len = fp.size;
        (fp, len)
    };
    #[cfg(all(unix, not(target_os = "linux")))]
    let (stat, file_len) = {
        if let Some(pre) = lookup_wave_stamp_regular_file(canonical)
            && !cargo_wave_disabled()
        {
            let len = pre.size;
            (pre, len)
        } else {
            let (fp, is_file, _) = fstat_file_with_kind(&f)?;
            if !is_file {
                return None;
            }
            seed_wave_stamp_lstat(canonical, WaveStampLstat::RegularFile(fp.clone()));
            let len = fp.size;
            (fp, len)
        }
    };
    #[cfg(not(unix))]
    let (stat, file_len) = {
        let meta = f.metadata().ok()?;
        if !meta.is_file() {
            return None;
        }
        (stat_fingerprint_from_meta(&meta), meta.len())
    };
    #[cfg(target_os = "linux")]
    if file_len > 16_384 {
        use std::os::unix::io::AsRawFd as _;
        // SAFETY: `f` is a valid open fd; `posix_fadvise` is strictly advisory.
        unsafe {
            let _ = libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_RANDOM);
        }
    }
    const EDGE: usize = 4096;
    let head_len = EDGE.min(file_len as usize);
    let mut h = Sha256::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt as _;

        let mut head = [0u8; EDGE];
        f.read_exact_at(&mut head[..head_len], 0).ok()?;
        if !is_native_binary_magic(&head[..head_len]) {
            return None;
        }
        h.update(&head[..head_len]);
        if file_len > EDGE as u64 {
            let mut tail = [0u8; EDGE];
            f.read_exact_at(&mut tail, file_len - EDGE as u64).ok()?;
            h.update(tail);
        }
    }
    #[cfg(not(unix))]
    {
        use std::io::{Seek as _, SeekFrom};

        let mut head = vec![0u8; head_len];
        f.read_exact(&mut head).ok()?;
        if !is_native_binary_magic(&head) {
            return None;
        }
        h.update(&head);
        if file_len > EDGE as u64 {
            let mut tail = vec![0u8; EDGE];
            f.seek(SeekFrom::End(-(EDGE as i64))).ok()?;
            f.read_exact(&mut tail).ok()?;
            h.update(&tail);
        }
    }
    Some(NativeBinaryIdentity {
        canonical_path: canonical.to_string_lossy().into_owned(),
        stat,
        edge_sha256: hex::encode(h.finalize()),
    })
}

/// Compute `NativeBinaryIdentity` using an already-canonicalized path so
/// callers that already resolved symlinks skip redundant `canonicalize()` calls.
/// Shares verified identities across the active probe wave keyed by canonical
/// ELF path (strictly bypassed under `VCI_PLAN_RECHECK=1`).
fn native_binary_identity_from_canonical(
    original: &Path,
    canonical: &Path,
) -> Option<NativeBinaryIdentity> {
    if looks_like_shim_path(original, canonical) {
        return None;
    }
    native_binary_identity_from_canonical_shared_with(
        original,
        canonical,
        native_binary_identity_from_canonical_live,
    )
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CargoBinCacheKey {
    program: OsString,
    path_env: Option<String>,
    /// Populated only when `$PATH` contains a relative component or `program`
    /// is relative so `cwd` changes cannot hit a stale entry.
    cwd: Option<PathBuf>,
    require_executable: bool,
}

#[derive(Debug, Clone)]
pub(super) struct ResolvedCargoBin {
    pub(super) resolved: PathBuf,
    pub(super) is_executable: bool,
    /// `true` when `probe_uncached` scanned a PATH with no empty components
    /// and encountered no non-executable regular file ahead of `resolved`
    /// (and all visited dirs were valid UTF-8), so a `require_executable = true`
    /// entry is semantically identical to a `require_executable = false` lookup.
    first_file_was_executable: bool,
    pub(super) canonical: Option<PathBuf>,
    pub(super) link_target: Option<PathBuf>,
    target_stat: StatFingerprint,
    link_stat: Option<StatFingerprint>,
}

fn path_has_empty_component(path_env: Option<&str>) -> bool {
    path_env.is_some_and(|p| std::env::split_paths(p).any(|d| d.as_os_str().is_empty()))
}

#[derive(Clone)]
struct CachedCargoBin {
    key: CargoBinCacheKey,
    entry: ResolvedCargoBin,
    generation: u64,
}

#[derive(Default)]
struct CargoBinCacheState {
    entries: Vec<CachedCargoBin>,
    in_flight: Vec<CargoBinCacheKey>,
    waiters: usize,
    generation: u64,
}

#[derive(Default)]
struct CargoBinCache {
    state: Mutex<CargoBinCacheState>,
    notify: Condvar,
    #[cfg(test)]
    miss_count: std::sync::atomic::AtomicUsize,
}

impl CargoBinCache {
    const MAX_ENTRIES: usize = 16;

    fn make_key(
        program: &OsStr,
        path_env: Option<&str>,
        require_executable: bool,
    ) -> CargoBinCacheKey {
        let has_sep = program.to_string_lossy().contains(['/', '\\']);
        let path_owned = if has_sep {
            None
        } else {
            path_env.filter(|p| !p.is_empty()).map(str::to_owned)
        };
        let needs_cwd = if has_sep {
            !Path::new(program).is_absolute()
        } else {
            path_owned.as_deref().is_some_and(|p| {
                std::env::split_paths(p).any(|d| d.as_os_str().is_empty() || !d.is_absolute())
            })
        };
        let cwd = if needs_cwd {
            std::env::current_dir().ok()
        } else {
            None
        };
        CargoBinCacheKey {
            program: program.to_os_string(),
            path_env: path_owned,
            cwd,
            require_executable,
        }
    }

    fn entry_is_fresh(entry: &ResolvedCargoBin, now_ts: (i64, u32)) -> bool {
        if !stat_is_stable_for_cache(&entry.target_stat, now_ts) {
            return false;
        }
        if let Some(expected_link) = &entry.link_stat {
            if !stat_is_stable_for_cache(expected_link, now_ts)
                || lstat_fingerprint(&entry.resolved).as_ref() != Some(expected_link)
            {
                return false;
            }
        } else if let Some(expected_lt) = &entry.link_target
            && std::fs::read_link(&entry.resolved).ok().as_ref() != Some(expected_lt)
        {
            return false;
        }
        #[cfg(target_os = "linux")]
        let live_target = Self::stat_follow_fp_linux(&entry.resolved).map(|(fp, _)| fp);
        #[cfg(not(target_os = "linux"))]
        let live_target = stat_fingerprint(&entry.resolved);
        live_target.as_ref() == Some(&entry.target_stat)
    }

    fn key_compatible_for_entry(req: &CargoBinCacheKey, cached: &CachedCargoBin) -> bool {
        if cached.key == *req {
            return true;
        }
        if cached.key.program != req.program
            || cached.key.path_env != req.path_env
            || cached.key.cwd != req.cwd
        {
            return false;
        }
        if path_has_empty_component(req.path_env.as_deref()) {
            return false;
        }
        if req.require_executable {
            cached.entry.is_executable
        } else {
            cached.entry.first_file_was_executable
        }
    }

    fn key_compatible_in_flight(req: &CargoBinCacheKey, active: &CargoBinCacheKey) -> bool {
        if active == req {
            return true;
        }
        active.program == req.program
            && active.path_env == req.path_env
            && active.cwd == req.cwd
            && !path_has_empty_component(req.path_env.as_deref())
    }

    #[cfg(target_os = "linux")]
    fn stat_follow_fp_linux(path: &Path) -> Option<(StatFingerprint, libc::mode_t)> {
        use std::os::unix::ffi::OsStrExt as _;

        let raw = path.as_os_str().as_bytes();
        if raw.is_empty() || raw.contains(&0) {
            return None;
        }
        let stat_cstr = |c: &std::ffi::CStr| -> Option<(StatFingerprint, libc::mode_t)> {
            let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: `c` is NUL-terminated and `st` is writable.
            if unsafe { libc::fstatat(libc::AT_FDCWD, c.as_ptr(), st.as_mut_ptr(), 0) } != 0 {
                return None;
            }
            // SAFETY: `fstatat` succeeded so `st` is initialized.
            Some(stat_fingerprint_from_libc_stat(&unsafe {
                st.assume_init()
            }))
        };
        if raw.len() < 512 {
            let mut buf = std::mem::MaybeUninit::<[u8; 512]>::uninit();
            let base = buf.as_mut_ptr().cast::<u8>();
            // SAFETY: `raw.len() < 512`, `raw` contains no NUL, and we write
            // `raw.len() + 1` bytes ending in NUL.
            let c = unsafe {
                std::ptr::copy_nonoverlapping(raw.as_ptr(), base, raw.len());
                *base.add(raw.len()) = 0;
                std::ffi::CStr::from_bytes_with_nul_unchecked(std::slice::from_raw_parts(
                    base,
                    raw.len() + 1,
                ))
            };
            stat_cstr(c)
        } else {
            let c = std::ffi::CString::new(raw).ok()?;
            stat_cstr(&c)
        }
    }

    fn probe_uncached(
        program: &OsStr,
        path_env: Option<&str>,
        require_executable: bool,
    ) -> Option<ResolvedCargoBin> {
        let p = Path::new(program);
        let has_sep = program.to_string_lossy().contains(['/', '\\']);
        let mut first_file_was_executable = !path_has_empty_component(path_env);
        let mut precomputed_link_target: Option<Option<PathBuf>> = None;
        let mut precomputed_canonical: Option<Option<PathBuf>> = None;

        #[cfg(target_os = "linux")]
        type ResolvedSymlinkTarget = (
            StatFingerprint,
            bool,
            bool,
            Option<PathBuf>,
            Option<PathBuf>,
        );
        #[cfg(target_os = "linux")]
        let resolve_symlink_with_lt = |cand: &Path,
                                       lt: Option<PathBuf>|
         -> Option<ResolvedSymlinkTarget> {
            if !has_shims_component(cand)
                && let Some(lt_ref) = lt.as_deref()
                && let Some(parent) = cand.parent()
                && lt_ref.components().count() == 1
                && matches!(
                    lt_ref.components().next(),
                    Some(std::path::Component::Normal(_))
                )
            {
                let (fp, canon) =
                    crate::cache_util::stat_fp_and_canonicalize_path_linux(&parent.join(lt_ref))
                        .ok()?;
                let is_file = (fp.mode & libc::S_IFMT) == libc::S_IFREG;
                let is_exec = is_executable_mode(fp.mode);
                return Some((fp, is_file, is_exec, lt, Some(canon)));
            }
            let (fp, ftype) = Self::stat_follow_fp_linux(cand)?;
            let is_file = ftype == libc::S_IFREG;
            let is_exec = is_executable_mode(fp.mode);
            Some((fp, is_file, is_exec, lt, None))
        };
        #[cfg(target_os = "linux")]
        let resolve_symlink_target = |cand: &Path| -> Option<ResolvedSymlinkTarget> {
            let lt = match probe_readlink_shared(cand) {
                WaveReadlinkProbe::Target(t) => Some(t),
                WaveReadlinkProbe::NotFound
                | WaveReadlinkProbe::NotSymlink
                | WaveReadlinkProbe::NotDir
                | WaveReadlinkProbe::Other => None,
            };
            resolve_symlink_with_lt(cand, lt)
        };

        let (resolved, target_stat, is_executable, link_stat, link_target, precomputed_canonical) =
            if has_sep {
                if !p.is_absolute() {
                    return None;
                }
                #[cfg(target_os = "linux")]
                {
                    let mut seed_owned_lstat = false;
                    let mut pre_lstat: Option<WaveLstatKind> = None;
                    if cargo_probe_wave().has_active_scope_fast() || cargo_snapshot_wave_active() {
                        match cargo_probe_wave().lookup_stamp_lstat_kind(p) {
                            WaveStampKindLookup::Hit(hit) => pre_lstat = Some(hit),
                            WaveStampKindLookup::OwnedMiss => seed_owned_lstat = true,
                            WaveStampKindLookup::Unowned => {}
                        }
                    }
                    // When uncached, probe `readlink` first so symlinked binaries
                    // (e.g. rustup's `cargo -> rustup`) resolve in a single syscall
                    // without a preceding `newfstatat`. `ENOENT` also finishes in
                    // one syscall; non-symlinks (`EINVAL`) fall through to `fstatat`.
                    let mut fast_symlink = None;
                    if pre_lstat.is_none() {
                        match probe_readlink_shared(p) {
                            WaveReadlinkProbe::Target(lt) => {
                                let (fp, is_file, is_exec, lt, canon) =
                                    resolve_symlink_with_lt(p, Some(lt))?;
                                if seed_owned_lstat
                                    && is_file
                                    && let Some(ref c) = canon
                                {
                                    cargo_probe_wave().insert_stamp_lstat_kind(
                                        c,
                                        &WaveLstatKind::RegularFile(fp.clone()),
                                        true,
                                    );
                                }
                                fast_symlink =
                                    Some((fp, is_file, is_exec, None, lt, canon.map(Some)));
                            }
                            WaveReadlinkProbe::NotFound => {
                                if seed_owned_lstat {
                                    cargo_probe_wave().insert_stamp_lstat_kind(
                                        p,
                                        &WaveLstatKind::NotFound,
                                        true,
                                    );
                                }
                                return None;
                            }
                            WaveReadlinkProbe::NotDir => {
                                return None;
                            }
                            WaveReadlinkProbe::NotSymlink | WaveReadlinkProbe::Other => {}
                        }
                    }
                    let (target_fp, is_file, is_exec, link_fp, lt, canon) = if let Some(sym) =
                        fast_symlink
                    {
                        sym
                    } else {
                        let probed_kind = pre_lstat
                            .unwrap_or_else(|| WaveStampLstat::probe_live_kind_reuse_open_fd(p));
                        match probed_kind {
                            WaveLstatKind::RegularFile(fp) => {
                                if seed_owned_lstat {
                                    cargo_probe_wave().insert_stamp_lstat_kind(
                                        p,
                                        &WaveLstatKind::RegularFile(fp.clone()),
                                        true,
                                    );
                                }
                                let exec = is_executable_mode(fp.mode);
                                (fp, true, exec, None, None, None)
                            }
                            WaveLstatKind::Symlink(lfp) => {
                                if seed_owned_lstat {
                                    cargo_probe_wave().insert_stamp_lstat_kind(
                                        p,
                                        &WaveLstatKind::Symlink(lfp.clone()),
                                        false,
                                    );
                                }
                                let (fp, is_file, is_exec, lt, canon) = resolve_symlink_target(p)?;
                                if seed_owned_lstat
                                    && is_file
                                    && let Some(ref c) = canon
                                {
                                    cargo_probe_wave().insert_stamp_lstat_kind(
                                        c,
                                        &WaveLstatKind::RegularFile(fp.clone()),
                                        true,
                                    );
                                }
                                (fp, is_file, is_exec, Some(lfp), lt, canon.map(Some))
                            }
                            WaveLstatKind::NotFound => {
                                if seed_owned_lstat {
                                    cargo_probe_wave().insert_stamp_lstat_kind(
                                        p,
                                        &WaveLstatKind::NotFound,
                                        true,
                                    );
                                }
                                return None;
                            }
                            WaveLstatKind::Dir(fp) => {
                                if seed_owned_lstat {
                                    cargo_probe_wave().insert_stamp_lstat_kind(
                                        p,
                                        &WaveLstatKind::Dir(fp),
                                        true,
                                    );
                                }
                                return None;
                            }
                            WaveLstatKind::Other => {
                                let lmeta = std::fs::symlink_metadata(p).ok()?;
                                let meta = if lmeta.file_type().is_symlink() {
                                    std::fs::metadata(p).ok()?
                                } else {
                                    lmeta.clone()
                                };
                                let is_sym = lmeta.file_type().is_symlink();
                                (
                                    stat_fingerprint_from_meta(&meta),
                                    meta.is_file(),
                                    is_executable_meta(&meta),
                                    is_sym.then(|| stat_fingerprint_from_meta(&lmeta)),
                                    is_sym.then(|| std::fs::read_link(p).ok()).flatten(),
                                    None,
                                )
                            }
                        }
                    };
                    if !is_file || (require_executable && !is_exec) {
                        return None;
                    }
                    first_file_was_executable = is_exec;
                    let _ = (&mut precomputed_link_target, &mut precomputed_canonical);
                    (p.to_path_buf(), target_fp, is_exec, link_fp, lt, canon)
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let lmeta = std::fs::symlink_metadata(p).ok()?;
                    let (meta, lmeta_opt) = if lmeta.file_type().is_symlink() {
                        (std::fs::metadata(p).ok()?, Some(lmeta))
                    } else {
                        (lmeta, None)
                    };
                    if !meta.is_file() || (require_executable && !is_executable_meta(&meta)) {
                        return None;
                    }
                    let is_exec = is_executable_meta(&meta);
                    first_file_was_executable = is_exec;
                    let (ls, lt) = match lmeta_opt {
                        Some(lm) => (
                            Some(stat_fingerprint_from_meta(&lm)),
                            match precomputed_link_target {
                                Some(lt) => lt,
                                None => std::fs::read_link(p).ok(),
                            },
                        ),
                        None => (None, None),
                    };
                    (
                        p.to_path_buf(),
                        stat_fingerprint_from_meta(&meta),
                        is_exec,
                        ls,
                        lt,
                        precomputed_canonical,
                    )
                }
            } else {
                let path_env = path_env.filter(|s| !s.is_empty())?;
                let wave_active =
                    cargo_probe_wave().has_active_scope_fast() || cargo_snapshot_wave_active();
                let mut seen_dirs: Vec<PathBuf> = Vec::new();
                let mut found = None;
                for dir in std::env::split_paths(path_env) {
                    if seen_dirs.iter().any(|prev| prev.as_path() == dir.as_path()) {
                        continue;
                    }
                    if require_executable {
                        if dir.as_os_str().is_empty() {
                            seen_dirs.push(dir);
                            first_file_was_executable = false;
                            continue;
                        }
                        if dir.to_str().is_none() {
                            first_file_was_executable = false;
                        }
                    } else if dir.to_str().is_none() {
                        seen_dirs.push(dir);
                        continue;
                    }
                    let cand = dir.join(p);
                    seen_dirs.push(dir);

                    // Reuse wave-owned / process-wave `WaveLstatKind` entries
                    // (including cached symlinks like `$CARGO_HOME/bin/cargo`)
                    // before issuing a fresh `newfstatat`.
                    let mut seed_owned_lstat = false;
                    if wave_active {
                        match cargo_probe_wave().lookup_stamp_lstat_kind(&cand) {
                            WaveStampKindLookup::Hit(
                                WaveLstatKind::NotFound | WaveLstatKind::Dir(_),
                            ) => continue,
                            WaveStampKindLookup::Hit(WaveLstatKind::RegularFile(fp)) => {
                                let is_exec = is_executable_mode(fp.mode);
                                if require_executable {
                                    if is_exec {
                                        found = Some((cand, fp, true, None, None, None));
                                        break;
                                    }
                                    first_file_was_executable = false;
                                    continue;
                                }
                                first_file_was_executable &= is_exec;
                                found = Some((cand, fp, is_exec, None, None, None));
                                break;
                            }
                            WaveStampKindLookup::Hit(WaveLstatKind::Symlink(link_fp)) => {
                                #[cfg(target_os = "linux")]
                                {
                                    let Some((target_fp, is_file, is_exec, lt, canon)) =
                                        resolve_symlink_target(&cand)
                                    else {
                                        continue;
                                    };
                                    if is_file {
                                        if let Some(ref c) = canon {
                                            cargo_probe_wave().insert_stamp_lstat_kind(
                                                c,
                                                &WaveLstatKind::RegularFile(target_fp.clone()),
                                                true,
                                            );
                                        }
                                        if require_executable && !is_exec {
                                            first_file_was_executable = false;
                                            continue;
                                        }
                                        if !require_executable {
                                            first_file_was_executable &= is_exec;
                                        }
                                        found = Some((
                                            cand,
                                            target_fp,
                                            is_exec,
                                            Some(link_fp),
                                            lt,
                                            canon.map(Some),
                                        ));
                                        break;
                                    }
                                    continue;
                                }
                                #[cfg(not(target_os = "linux"))]
                                {
                                    let _ = link_fp;
                                }
                            }
                            WaveStampKindLookup::Hit(WaveLstatKind::Other) => {}
                            WaveStampKindLookup::OwnedMiss => {
                                seed_owned_lstat = true;
                            }
                            WaveStampKindLookup::Unowned => {}
                        }
                    }

                    #[cfg(target_os = "linux")]
                    {
                        // Probe `readlink` first on Linux so rustup proxy symlinks
                        // (`cargo -> rustup`) resolve in one syscall without an extra
                        // `newfstatat`, and absent PATH candidates finish in one
                        // `ENOENT` syscall. Non-symlinks (`EINVAL`) fall through to
                        // `WaveStampLstat::probe_live_kind_reuse_open_fd`.
                        match probe_readlink_shared(&cand) {
                            WaveReadlinkProbe::Target(lt) => {
                                let Some((target_fp, is_file, is_exec, lt, canon)) =
                                    resolve_symlink_with_lt(&cand, Some(lt))
                                else {
                                    continue;
                                };
                                if is_file {
                                    if seed_owned_lstat && let Some(ref c) = canon {
                                        cargo_probe_wave().insert_stamp_lstat_kind(
                                            c,
                                            &WaveLstatKind::RegularFile(target_fp.clone()),
                                            true,
                                        );
                                    }
                                    if require_executable && !is_exec {
                                        first_file_was_executable = false;
                                        continue;
                                    }
                                    if !require_executable {
                                        first_file_was_executable &= is_exec;
                                    }
                                    found =
                                        Some((cand, target_fp, is_exec, None, lt, canon.map(Some)));
                                    break;
                                }
                                continue;
                            }
                            WaveReadlinkProbe::NotFound => {
                                if seed_owned_lstat {
                                    cargo_probe_wave().insert_stamp_lstat_kind(
                                        &cand,
                                        &WaveLstatKind::NotFound,
                                        true,
                                    );
                                }
                                continue;
                            }
                            WaveReadlinkProbe::NotDir => {
                                continue;
                            }
                            WaveReadlinkProbe::NotSymlink | WaveReadlinkProbe::Other => {}
                        }
                        match WaveStampLstat::probe_live_kind_reuse_open_fd(&cand) {
                            WaveLstatKind::NotFound => {
                                if seed_owned_lstat {
                                    cargo_probe_wave().insert_stamp_lstat_kind(
                                        &cand,
                                        &WaveLstatKind::NotFound,
                                        true,
                                    );
                                }
                                continue;
                            }
                            WaveLstatKind::Dir(fp) => {
                                if seed_owned_lstat {
                                    cargo_probe_wave().insert_stamp_lstat_kind(
                                        &cand,
                                        &WaveLstatKind::Dir(fp),
                                        true,
                                    );
                                }
                                continue;
                            }
                            WaveLstatKind::RegularFile(fp) => {
                                if seed_owned_lstat {
                                    cargo_probe_wave().insert_stamp_lstat_kind(
                                        &cand,
                                        &WaveLstatKind::RegularFile(fp.clone()),
                                        true,
                                    );
                                }
                                let is_exec = is_executable_mode(fp.mode);
                                if require_executable {
                                    if is_exec {
                                        found = Some((cand, fp, true, None, None, None));
                                        break;
                                    }
                                    first_file_was_executable = false;
                                    continue;
                                }
                                first_file_was_executable &= is_exec;
                                found = Some((cand, fp, is_exec, None, None, None));
                                break;
                            }
                            WaveLstatKind::Symlink(link_fp) => {
                                if seed_owned_lstat {
                                    cargo_probe_wave().insert_stamp_lstat_kind(
                                        &cand,
                                        &WaveLstatKind::Symlink(link_fp.clone()),
                                        false,
                                    );
                                }
                                let Some((target_fp, is_file, is_exec, lt, canon)) =
                                    resolve_symlink_target(&cand)
                                else {
                                    continue;
                                };
                                if is_file {
                                    if seed_owned_lstat && let Some(ref c) = canon {
                                        cargo_probe_wave().insert_stamp_lstat_kind(
                                            c,
                                            &WaveLstatKind::RegularFile(target_fp.clone()),
                                            true,
                                        );
                                    }
                                    if require_executable && !is_exec {
                                        first_file_was_executable = false;
                                        continue;
                                    }
                                    if !require_executable {
                                        first_file_was_executable &= is_exec;
                                    }
                                    found = Some((
                                        cand,
                                        target_fp,
                                        is_exec,
                                        Some(link_fp),
                                        lt,
                                        canon.map(Some),
                                    ));
                                    break;
                                }
                                continue;
                            }
                            WaveLstatKind::Other => {}
                        }
                    }

                    let lmeta = match std::fs::symlink_metadata(&cand) {
                        Ok(m) => m,
                        Err(e) => {
                            if seed_owned_lstat && e.kind() == std::io::ErrorKind::NotFound {
                                cargo_probe_wave()
                                    .insert_stamp_lstat(&cand, &WaveStampLstat::NotFound);
                            }
                            continue;
                        }
                    };
                    let mut cand_lt: Option<Option<PathBuf>> = None;
                    let mut cand_canon: Option<Option<PathBuf>> = None;
                    let (target_fp, is_file, is_exec, lmeta_opt) = if lmeta.file_type().is_symlink()
                    {
                        #[cfg(target_os = "linux")]
                        {
                            let Some((fp, is_file, is_exec, lt, canon)) =
                                resolve_symlink_target(&cand)
                            else {
                                continue;
                            };
                            cand_lt = Some(lt);
                            if canon.is_some() {
                                cand_canon = Some(canon);
                            }
                            (fp, is_file, is_exec, Some(lmeta))
                        }
                        #[cfg(not(target_os = "linux"))]
                        match std::fs::metadata(&cand) {
                            Ok(m) => (
                                stat_fingerprint_from_meta(&m),
                                m.is_file(),
                                is_executable_meta(&m),
                                Some(lmeta),
                            ),
                            Err(_) => continue,
                        }
                    } else {
                        let fp = stat_fingerprint_from_meta(&lmeta);
                        if seed_owned_lstat {
                            let ft = lmeta.file_type();
                            let wl = if ft.is_file() {
                                WaveStampLstat::RegularFile(fp.clone())
                            } else if ft.is_dir() {
                                WaveStampLstat::Dir(fp.clone())
                            } else {
                                WaveStampLstat::Other
                            };
                            cargo_probe_wave().insert_stamp_lstat(&cand, &wl);
                        }
                        let is_file = lmeta.is_file();
                        let is_exec = is_executable_meta(&lmeta);
                        (fp, is_file, is_exec, None)
                    };
                    if is_file {
                        if require_executable && !is_exec {
                            first_file_was_executable = false;
                            continue;
                        }
                        if !require_executable {
                            first_file_was_executable &= is_exec;
                        }
                        let (ls, lt) = match lmeta_opt {
                            Some(lm) => (
                                Some(stat_fingerprint_from_meta(&lm)),
                                match cand_lt {
                                    Some(lt) => lt,
                                    None => std::fs::read_link(&cand).ok(),
                                },
                            ),
                            None => (None, None),
                        };
                        found = Some((cand, target_fp, is_exec, ls, lt, cand_canon));
                        break;
                    }
                }
                found?
            };

        let canonical = match precomputed_canonical {
            Some(c) => c,
            None => (!has_shims_component(&resolved))
                .then(|| {
                    // When `resolved` is a symlink to a sibling filename in the same
                    // directory (e.g. `cargo -> rustup`), resolve the target path
                    // directly to avoid a duplicate `readlink(resolved)` syscall.
                    if let Some(lt) = link_target.as_deref()
                        && let Some(parent) = resolved.parent()
                        && lt.components().count() == 1
                        && matches!(
                            lt.components().next(),
                            Some(std::path::Component::Normal(_))
                        )
                    {
                        return canonicalize_path_cached(&parent.join(lt)).ok();
                    }
                    canonicalize_path_cached(&resolved).ok()
                })
                .flatten(),
        };

        Some(ResolvedCargoBin {
            resolved,
            is_executable,
            first_file_was_executable: is_executable && first_file_was_executable,
            canonical,
            link_target,
            target_stat,
            link_stat,
        })
    }

    fn resolve_with_path(
        &self,
        program: &OsStr,
        path_env: Option<&str>,
        require_executable: bool,
    ) -> Option<ResolvedCargoBin> {
        self.resolve_with_now(program, path_env, require_executable, now_unix_timespec())
    }

    fn resolve_with_now(
        &self,
        program: &OsStr,
        path_env: Option<&str>,
        require_executable: bool,
        now: Option<(i64, u32)>,
    ) -> Option<ResolvedCargoBin> {
        let key = Self::make_key(program, path_env, require_executable);
        if let Some(wave_hit) = cargo_probe_wave().get_bin_path_memo(&key) {
            return wave_hit;
        }
        let mut guard = self.state.lock().ok()?;
        loop {
            if guard
                .in_flight
                .iter()
                .any(|k| Self::key_compatible_in_flight(&key, k))
            {
                let wait_gen = guard.generation;
                guard.waiters += 1;
                guard = match self.notify.wait(guard) {
                    Ok(mut g) => {
                        g.waiters = g.waiters.saturating_sub(1);
                        g
                    }
                    Err(_) => return None,
                };
                if let Some(hit) = guard
                    .entries
                    .iter()
                    .find(|e| Self::key_compatible_for_entry(&key, e) && e.generation > wait_gen)
                {
                    let res = hit.entry.clone();
                    drop(guard);
                    cargo_probe_wave().insert_bin_path_memo(key, Some(res.clone()));
                    return Some(res);
                }
                if let Some(wave_hit) = cargo_probe_wave().get_bin_path_memo(&key) {
                    return wave_hit;
                }
                continue;
            }

            if let Some(now_ts) = now
                && let Some(hit) = guard
                    .entries
                    .iter()
                    .find(|e| Self::key_compatible_for_entry(&key, e))
                    .cloned()
            {
                let matched_key = hit.key.clone();
                drop(guard);
                if Self::entry_is_fresh(&hit.entry, now_ts) {
                    cargo_probe_wave().insert_bin_path_memo(key, Some(hit.entry.clone()));
                    return Some(hit.entry);
                }
                guard = self.state.lock().ok()?;
                guard.entries.retain(|e| e.key != matched_key);
                if guard
                    .in_flight
                    .iter()
                    .any(|k| Self::key_compatible_in_flight(&key, k))
                {
                    continue;
                }
            }

            guard.in_flight.push(key.clone());
            drop(guard);
            break;
        }

        #[cfg(test)]
        self.miss_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        struct InFlightGuard<'a> {
            cache: &'a CargoBinCache,
            key: CargoBinCacheKey,
        }
        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut guard) = self.cache.state.lock() {
                    if let Some(pos) = guard.in_flight.iter().position(|k| k == &self.key) {
                        guard.in_flight.swap_remove(pos);
                    }
                    if guard.waiters > 0 {
                        self.cache.notify.notify_all();
                    }
                }
            }
        }
        let _in_flight = InFlightGuard {
            cache: self,
            key: key.clone(),
        };

        let entry = Self::probe_uncached(program, path_env, require_executable);
        cargo_probe_wave().insert_bin_path_memo(key.clone(), entry.clone());
        let entry = entry?;
        if let Ok(mut guard) = self.state.lock() {
            guard.generation = guard.generation.wrapping_add(1).max(1);
            let generation = guard.generation;
            guard.entries.retain(|e| e.key != key);
            if guard.entries.len() >= Self::MAX_ENTRIES {
                guard.entries.remove(0);
            }
            guard.entries.push(CachedCargoBin {
                key,
                entry: entry.clone(),
                generation,
            });
        }
        Some(entry)
    }
}

fn cargo_bin_cache() -> &'static CargoBinCache {
    static CACHE: OnceLock<CargoBinCache> = OnceLock::new();
    CACHE.get_or_init(CargoBinCache::default)
}

pub(super) fn resolve_cargo_bin_for_exec(
    program: &OsStr,
    path_env: Option<&str>,
) -> Option<ResolvedCargoBin> {
    cargo_bin_cache().resolve_with_path(program, path_env, false)
}

fn resolve_executable_path(program: &OsStr, env: &ChildEnv) -> Option<PathBuf> {
    let path_env = CargoAdapter::child_var(env, "PATH");
    cargo_bin_cache()
        .resolve_with_path(program, path_env.as_deref(), true)
        .map(|e| e.resolved)
}

/// Parse combined `rustc --print sysroot --print cfg` stdout:
/// line 1 is the sysroot directory (must be absolute and contain `lib/rustlib`),
/// lines 2..N are sorted cfg entries (must be non-empty).
/// Returns `None` on any unexpected output so the caller fails closed to
/// separate `--print sysroot` and `--print cfg` invocations.
#[cfg(test)]
fn parse_sysroot_and_cfg(stdout: &str) -> Option<(Utf8PathBuf, Vec<String>)> {
    parse_sysroot_and_cfg_with_wave(stdout, None)
}

fn parse_sysroot_and_cfg_with_wave(
    stdout: &str,
    bin_key: Option<&WaveBinKey>,
) -> Option<(Utf8PathBuf, Vec<String>)> {
    let mut lines = stdout.lines();
    let sysroot_line = lines.next()?.trim();
    if sysroot_line.is_empty() {
        return None;
    }
    let sysroot_path = Utf8Path::new(sysroot_line);
    if !sysroot_path.is_absolute() {
        return None;
    }
    let canon_sysroot = probe_sysroot_rustlib_canon_shared(sysroot_path, bin_key)?;
    let mut cfg: Vec<String> = lines
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    if cfg.is_empty() {
        return None;
    }
    cfg.sort();
    Some((canon_sysroot, cfg))
}

/// Cargo config files that change the build but cannot be hashed (outside
/// the repository), or that make vci's toolchain probe wrong.
fn config_problems_for(files: &[config::ConfigFile]) -> Vec<String> {
    let mut out = Vec::new();
    for c in files {
        let f = &c.path;
        let table = match &c.table {
            Ok(t) => t,
            Err(e) => {
                out.push(format!("cargo config {f} cannot be read: {e}"));
                continue;
            }
        };
        let build = table.get("build").and_then(toml::Value::as_table);
        if c.inside {
            // Hashed as a global input; only settings that make vci's
            // probe or the unit model wrong are refused here (the rest of
            // what is not the same everywhere: `config::repo_facts`).
            for k in ["rustc", "rustdoc", "target"] {
                if build.is_some_and(|b| b.contains_key(k)) {
                    out.push(format!(
                        "cargo config {f} sets build.{k}, which the cargo adapter does not support (vci compares the rustc on PATH and runs tests for the host)"
                    ));
                }
            }
            continue;
        }
        for (k, v) in table {
            if HARMLESS_CONFIG_KEYS.contains(&k.as_str()) {
                continue;
            }
            if k == "build"
                && let Some(b) = v.as_table()
            {
                for bk in b.keys() {
                    if !HARMLESS_BUILD_KEYS.contains(&bk.as_str()) {
                        out.push(format!(
                            "cargo config {f} (outside the repository, not hashed) sets build.{bk}, which changes what is built; move it into the repository's .cargo/config.toml or remove it"
                        ));
                    }
                }
                continue;
            }
            out.push(format!(
                "cargo config {f} (outside the repository, not hashed) sets [{k}], which can change what is built; move it into the repository's .cargo/config.toml or remove it"
            ));
        }
    }
    out
}

const KNOWN_HOST_TRIPLES: &[&str] = &[
    "x86_64-unknown-linux-gnu",
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-gnu",
    "aarch64-unknown-linux-musl",
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "x86_64-pc-windows-msvc",
    "x86_64-pc-windows-gnu",
    "aarch64-pc-windows-msvc",
];

fn compile_host_triple() -> Option<&'static str> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    {
        Some("x86_64-unknown-linux-gnu")
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "musl"))]
    {
        Some("x86_64-unknown-linux-musl")
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64", target_env = "gnu"))]
    {
        Some("aarch64-unknown-linux-gnu")
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64", target_env = "musl"))]
    {
        Some("aarch64-unknown-linux-musl")
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        Some("aarch64-apple-darwin")
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        Some("x86_64-apple-darwin")
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
    {
        Some("x86_64-pc-windows-msvc")
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "gnu"))]
    {
        Some("x86_64-pc-windows-gnu")
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64", target_env = "msvc"))]
    {
        Some("aarch64-pc-windows-msvc")
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"),
        all(target_os = "linux", target_arch = "x86_64", target_env = "musl"),
        all(target_os = "linux", target_arch = "aarch64", target_env = "gnu"),
        all(target_os = "linux", target_arch = "aarch64", target_env = "musl"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"),
        all(target_os = "windows", target_arch = "x86_64", target_env = "gnu"),
        all(target_os = "windows", target_arch = "aarch64", target_env = "msvc"),
    )))]
    {
        None
    }
}

fn is_valid_toolchain_spec(spec: &str) -> bool {
    !spec.is_empty()
        && !spec.starts_with('+')
        && !spec.starts_with('.')
        && !spec.contains(['/', '\\', '\0'])
        && !spec.contains("..")
        && !spec.chars().any(char::is_whitespace)
}

fn parse_toolchain_toml(text: &str) -> Option<String> {
    let table: toml::Table = toml::from_str(text).ok()?;
    let tc = table.get("toolchain")?.as_table()?;
    if tc.contains_key("path") {
        return None;
    }
    let channel = tc.get("channel")?.as_str()?.trim();
    is_valid_toolchain_spec(channel).then(|| channel.to_owned())
}

fn parse_toolchain_file(is_toml: bool, bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    if is_toml {
        return parse_toolchain_toml(text);
    }
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('[') || trimmed.contains('=') {
        parse_toolchain_toml(trimmed)
    } else if !trimmed.contains('\n') && !trimmed.contains('\r') {
        is_valid_toolchain_spec(trimmed).then(|| trimmed.to_owned())
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EnvKey([u8; 32]);

impl EnvKey {
    fn from_child_env(env: &ChildEnv) -> Self {
        let mut h = Sha256::new();
        match env {
            Some(vars) => {
                h.update(b"S\0");
                for (k, v) in vars {
                    let kb = os_str_bytes(k);
                    let vb = os_str_bytes(v);
                    h.update((kb.len() as u64).to_le_bytes());
                    h.update(&kb);
                    h.update((vb.len() as u64).to_le_bytes());
                    h.update(&vb);
                    h.update(b"\0");
                }
            }
            None => {
                h.update(b"N\0");
                let mut vars: Vec<(Vec<u8>, Vec<u8>)> = std::env::vars_os()
                    .map(|(k, v)| (os_str_bytes(&k), os_str_bytes(&v)))
                    .collect();
                vars.sort();
                for (kb, vb) in vars {
                    h.update((kb.len() as u64).to_le_bytes());
                    h.update(&kb);
                    h.update((vb.len() as u64).to_le_bytes());
                    h.update(&vb);
                    h.update(b"\0");
                }
            }
        }
        Self(h.finalize().into())
    }
}

#[derive(Debug, Clone)]
struct DirectToolchain {
    sysroot: Utf8PathBuf,
    toolchain_name: String,
    toolchain_source: exec::DirectToolchainSource,
    cargo_bin: OsString,
    rustc_bin: OsString,
    cargo_id: OnceLock<Option<NativeBinaryIdentity>>,
    rustc_id: OnceLock<Option<NativeBinaryIdentity>>,
    dir_stats: Option<toolchain::PrecomputedDirStats>,
}

impl DirectToolchain {
    fn cargo_id(&self) -> Option<&NativeBinaryIdentity> {
        self.cargo_id
            .get_or_init(|| {
                let p = Path::new(&self.cargo_bin);
                native_binary_identity_from_canonical(p, p)
            })
            .as_ref()
    }

    fn rustc_id(&self) -> Option<&NativeBinaryIdentity> {
        self.rustc_id
            .get_or_init(|| {
                let p = Path::new(&self.rustc_bin);
                native_binary_identity_from_canonical(p, p)
            })
            .as_ref()
    }
}

/// Direct-toolchain probe children (`cargo -vV`, `rustc -vV`, `rustc --print
/// sysroot --print cfg`) spawned at `t=0` concurrently with `cargo metadata`
/// so `run_probe` reaps them without waiting for thread scheduling or serial
/// `list_test_files` -> `tool_versions_with_env` ordering.
#[derive(Debug)]
struct SpawnedDirectProbe {
    cargo_vv: Option<(Child, String)>,
    rustc_vv: Option<(Child, String)>,
    sysroot_cfg: Option<(Child, String)>,
    inspected: Option<toolchain::DirectVersions>,
    inspected_cache_entry: Option<toolchain::DirectVersionsCacheEntry>,
}

impl Drop for SpawnedDirectProbe {
    fn drop(&mut self) {
        for slot in [
            &mut self.cargo_vv,
            &mut self.rustc_vv,
            &mut self.sysroot_cfg,
        ] {
            if let Some((mut child, _)) = slot.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

#[derive(Debug, Clone)]
enum SettingsState {
    Absent,
    Malformed,
    Parsed {
        default_toolchain: Option<String>,
        default_host_triple: Option<String>,
        matched_overrides: Vec<(String, String)>,
    },
}

#[derive(Debug)]
struct RustupFast {
    rh: Option<PathBuf>,
    settings_bytes: Option<Vec<u8>>,
    settings: SettingsState,
    tc_dir: Option<PathBuf>,
    installed_names: OnceLock<Option<(bool, Vec<String>)>>,
}

impl RustupFast {
    /// Lazily scan `$RUSTUP_HOME/toolchains` (only needed when `RustupCtx`
    /// hashes the full toolchain directory or when `resolve_direct_toolchain`
    /// must disambiguate a host triple without `default_host_triple` /
    /// `default_toolchain`).
    fn installed_toolchains(&self) -> Option<(bool, &[String])> {
        let res = self.installed_names.get_or_init(|| {
            let Some(tc_dir) = self.tc_dir.as_ref() else {
                return Some((false, Vec::new()));
            };
            match std::fs::read_dir(tc_dir) {
                Ok(rd) => {
                    let mut names: Vec<String> = Vec::new();
                    for ent in rd {
                        let ent = ent.ok()?;
                        if names.len() >= CARGO_MAX_RUSTUP_TOOLCHAINS {
                            return None;
                        }
                        names.push(ent.file_name().to_str()?.to_owned());
                    }
                    names.sort();
                    Some((true, names))
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    Some((false, Vec::new()))
                }
                Err(_) => None,
            }
        });
        res.as_ref()
            .map(|(exists, names)| (*exists, names.as_slice()))
    }
}

#[derive(Debug, Clone)]
enum ParsedRustupSettingsRaw {
    Malformed,
    Parsed {
        default_toolchain: Option<String>,
        default_host_triple: Option<String>,
        overrides: Vec<(String, String)>,
    },
}

#[derive(Debug, Clone)]
struct RustupSettingsCacheEntry {
    stat: StatFingerprint,
    bytes: Vec<u8>,
    parsed: ParsedRustupSettingsRaw,
}

const MAX_RUSTUP_SETTINGS_CACHE_ENTRIES: usize = 64;

fn rustup_settings_cache() -> &'static RwLock<FxHashMap<PathBuf, RustupSettingsCacheEntry>> {
    static CACHE: OnceLock<RwLock<FxHashMap<PathBuf, RustupSettingsCacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(FxHashMap::default()))
}

fn parse_rustup_settings_raw(bytes: &[u8]) -> ParsedRustupSettingsRaw {
    let Some(mut table) = std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| toml::from_str::<toml::Table>(s).ok())
    else {
        return ParsedRustupSettingsRaw::Malformed;
    };
    let default_toolchain = table
        .get("default_toolchain")
        .and_then(toml::Value::as_str)
        .map(str::to_owned);
    let default_host_triple = table
        .get("default_host_triple")
        .and_then(toml::Value::as_str)
        .map(str::to_owned);
    match table.remove("overrides") {
        None => ParsedRustupSettingsRaw::Parsed {
            default_toolchain,
            default_host_triple,
            overrides: Vec::new(),
        },
        Some(toml::Value::Table(ov_table)) => {
            let mut overrides = Vec::with_capacity(ov_table.len());
            for (k, v) in ov_table {
                let Some(val) = v.as_str() else {
                    return ParsedRustupSettingsRaw::Malformed;
                };
                if !Path::new(&k).is_absolute() {
                    return ParsedRustupSettingsRaw::Malformed;
                }
                overrides.push((k, val.to_owned()));
            }
            ParsedRustupSettingsRaw::Parsed {
                default_toolchain,
                default_host_triple,
                overrides,
            }
        }
        Some(_) => ParsedRustupSettingsRaw::Malformed,
    }
}

fn settings_state_for_project(
    raw: &ParsedRustupSettingsRaw,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
) -> SettingsState {
    match raw {
        ParsedRustupSettingsRaw::Malformed => SettingsState::Malformed,
        ParsedRustupSettingsRaw::Parsed {
            default_toolchain,
            default_host_triple,
            overrides,
        } => {
            let mut matched: Vec<(String, String)> = Vec::new();
            for (k, val) in overrides {
                let ov_path = Path::new(k);
                if path_starts_with_override(project_dir.as_std_path(), ov_path)
                    || path_starts_with_override(raw_project_dir.as_std_path(), ov_path)
                {
                    matched.push((k.clone(), val.clone()));
                }
            }
            matched.sort();
            SettingsState::Parsed {
                default_toolchain: default_toolchain.clone(),
                default_host_triple: default_host_triple.clone(),
                matched_overrides: matched,
            }
        }
    }
}

#[derive(Debug)]
struct RustupCtx {
    hash_bytes: Vec<u8>,
    portable: bool,
}

#[derive(Debug)]
struct CargoConfigsCtx {
    files: Vec<config::ConfigFile>,
    hash_buf: Option<Vec<u8>>,
    base_portable: bool,
    ch_path: Option<PathBuf>,
    project_dir: Utf8PathBuf,
    raw_project_dir: Utf8PathBuf,
    ancestors: Option<Arc<AncestorProbeCache>>,
    repo_root_override: Option<Utf8PathBuf>,
    ch_inside: OnceLock<bool>,
}

impl CargoConfigsCtx {
    fn hash_material(&self, known_canon_descendant: Option<&Path>) -> Option<(&[u8], bool)> {
        let buf = self.hash_buf.as_deref()?;
        if !self.base_portable {
            return Some((buf, false));
        }
        let ch_inside = *self.ch_inside.get_or_init(|| {
            let Some(ch_path) = self.ch_path.as_deref() else {
                return false;
            };
            if known_canon_descendant.is_some_and(|c| is_clean_abs_prefix_of_canon(ch_path, c)) {
                if let Some(anc) = &self.ancestors {
                    anc.is_canon_inside_clone_lazy(ch_path)
                } else {
                    let rr = self
                        .repo_root_override
                        .clone()
                        .unwrap_or_else(|| repo_root_of(&self.project_dir));
                    is_canon_inside_clone(ch_path, &self.project_dir, &self.raw_project_dir, &rr)
                }
            } else if let Some(anc) = &self.ancestors {
                if anc.is_canon_inside_clone_lazy(ch_path) {
                    true
                } else {
                    resolve_cargo_home_canon_shared(ch_path)
                        .is_some_and(|c| anc.is_canon_inside_clone_lazy(&c))
                }
            } else {
                let rr = self
                    .repo_root_override
                    .clone()
                    .unwrap_or_else(|| repo_root_of(&self.project_dir));
                is_cargo_home_inside_clone_shared(
                    ch_path,
                    &self.project_dir,
                    &self.raw_project_dir,
                    &rr,
                )
            }
        });
        Some((buf, !ch_inside))
    }
}

#[derive(Debug)]
struct ToolchainFilesAt {
    toml_bytes: Option<Vec<u8>>,
    toml_stat: Option<StatFingerprint>,
    plain_bytes: Option<Vec<u8>>,
    portable: bool,
}

#[derive(Debug)]
struct AncestorToolchainEntry {
    dir: Utf8PathBuf,
    toml_bytes: Option<Vec<u8>>,
    toml_stat: Option<StatFingerprint>,
    plain_bytes: Option<Vec<u8>>,
    portable: bool,
}

#[derive(Debug, Clone)]
struct LazyRootToolchainToml {
    stat: StatFingerprint,
    text: String,
    recorded_at: (i64, u32),
    now: (i64, u32),
    #[cfg(target_os = "linux")]
    parent_fd_ctx: Option<WaveParentFdCtx>,
}

#[derive(Debug, Default)]
struct ToolchainFileScan {
    entries: Vec<AncestorToolchainEntry>,
    error: bool,
    lazy_root_toml: Option<LazyRootToolchainToml>,
}

#[derive(Debug)]
struct AncestorDotCargoFile {
    path: Utf8PathBuf,
    inside: bool,
    depth: usize,
    name: &'static str,
    is_symlink: bool,
    is_regular_file: bool,
    bytes_res: Result<Vec<u8>, String>,
    parsed_table: Result<toml::Table, String>,
    canon_path: Option<PathBuf>,
}

#[derive(Debug)]
struct AncestorDotCargoScan {
    portable: bool,
    hash_ok: bool,
    root_dot_cargo_absent: bool,
    files: Vec<AncestorDotCargoFile>,
    absent_or_not_dir_parents: Vec<Utf8PathBuf>,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CachedDotCargoStatus {
    Absent,
    Dir,
    NotDir,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DotCargoDirProbe {
    Absent,
    Dir,
    NotDir,
    SymlinkDir,
    Error,
}

#[cfg(test)]
const MAX_DOT_CARGO_DIR_CACHE_ENTRIES: usize = 1024;

#[cfg(test)]
static DOT_CARGO_CACHE_HITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static DOT_CARGO_CACHE_MISSES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct DotCargoDirCacheEntry {
    stat: StatFingerprint,
    #[cfg(unix)]
    nlink: u64,
    status: CachedDotCargoStatus,
}

fn dir_stat_is_non_racy(st: &StatFingerprint, now: (i64, u32)) -> bool {
    let cutoff = now.0.saturating_sub(1);
    st.mtime_sec < cutoff && st.ctime_sec < cutoff
}

#[cfg(test)]
static CARGO_HOME_CONFIG_CACHE_HITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static CARGO_HOME_CONFIG_CACHE_MISSES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct CargoHomeAbsenceCacheEntry {
    stat: StatFingerprint,
    #[cfg(unix)]
    nlink: u64,
}

#[cfg(test)]
fn cargo_home_absence_cache() -> &'static RwLock<FxHashMap<PathBuf, CargoHomeAbsenceCacheEntry>> {
    static CACHE: OnceLock<RwLock<FxHashMap<PathBuf, CargoHomeAbsenceCacheEntry>>> =
        OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(FxHashMap::default()))
}

#[cfg(test)]
#[derive(Default)]
struct DotCargoInFlightState {
    in_flight: Vec<Utf8PathBuf>,
    waiters: usize,
}

#[cfg(test)]
struct DotCargoSingleFlight {
    state: Mutex<DotCargoInFlightState>,
    notify: Condvar,
}

#[cfg(test)]
fn dot_cargo_single_flight() -> &'static DotCargoSingleFlight {
    static SF: OnceLock<DotCargoSingleFlight> = OnceLock::new();
    SF.get_or_init(|| DotCargoSingleFlight {
        state: Mutex::new(DotCargoInFlightState::default()),
        notify: Condvar::new(),
    })
}

#[cfg(test)]
fn dot_cargo_dir_cache() -> &'static RwLock<FxHashMap<Utf8PathBuf, DotCargoDirCacheEntry>> {
    static CACHE: OnceLock<RwLock<FxHashMap<Utf8PathBuf, DotCargoDirCacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(FxHashMap::default()))
}

#[cfg(test)]
fn check_dot_cargo_dir_cache(dir: &Utf8Path, now: Option<(i64, u32)>) -> Option<DotCargoDirProbe> {
    let cached = dot_cargo_dir_cache()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(dir)
        .cloned()?;
    let now = now?;
    if let Ok(lmeta) = std::fs::symlink_metadata(dir.as_std_path())
        && lmeta.file_type().is_dir()
    {
        let cur_stat = stat_fingerprint_from_meta(&lmeta);
        #[cfg(unix)]
        let nlink_ok = {
            use std::os::unix::fs::MetadataExt as _;
            lmeta.nlink() == cached.nlink
        };
        #[cfg(not(unix))]
        let nlink_ok = true;
        if cur_stat == cached.stat && nlink_ok && dir_stat_is_non_racy(&cur_stat, now) {
            #[cfg(test)]
            DOT_CARGO_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
            return Some(match cached.status {
                CachedDotCargoStatus::Absent => DotCargoDirProbe::Absent,
                CachedDotCargoStatus::Dir => DotCargoDirProbe::Dir,
                CachedDotCargoStatus::NotDir => DotCargoDirProbe::NotDir,
            });
        }
    }
    dot_cargo_dir_cache()
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .remove(dir);
    None
}

/// Stat-validated process-wide probe of `<dir>/.cargo` that memoizes non-racy
/// regular `Absent` (ENOENT), `Dir`, and `NotDir` results across adapters and
/// `CargoConfigsCtx` calls (with single-flight coalescing across concurrent
/// threads) while failing closed (never caching) on symlinks or I/O errors.
#[cfg(test)]
fn probe_dot_cargo_dir_at(dir: &Utf8Path, now: Option<(i64, u32)>) -> DotCargoDirProbe {
    if let Some(hit) = check_dot_cargo_dir_cache(dir, now) {
        return hit;
    }

    let sf = dot_cargo_single_flight();
    {
        let mut guard = sf.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut waited = false;
        while guard.in_flight.iter().any(|p| p == dir) {
            waited = true;
            guard.waiters += 1;
            guard = sf.notify.wait(guard).unwrap_or_else(|e| e.into_inner());
            guard.waiters = guard.waiters.saturating_sub(1);
        }
        if waited {
            drop(guard);
            if let Some(hit) = check_dot_cargo_dir_cache(dir, now) {
                return hit;
            }
            guard = sf.state.lock().unwrap_or_else(|e| e.into_inner());
            while guard.in_flight.iter().any(|p| p == dir) {
                guard.waiters += 1;
                guard = sf.notify.wait(guard).unwrap_or_else(|e| e.into_inner());
                guard.waiters = guard.waiters.saturating_sub(1);
            }
        }
        guard.in_flight.push(dir.to_owned());
    }

    struct SfGuard<'a> {
        sf: &'a DotCargoSingleFlight,
        dir: Utf8PathBuf,
    }
    impl Drop for SfGuard<'_> {
        fn drop(&mut self) {
            let mut guard = self.sf.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(pos) = guard.in_flight.iter().position(|p| p == &self.dir) {
                guard.in_flight.swap_remove(pos);
            }
            if guard.waiters > 0 {
                self.sf.notify.notify_all();
            }
        }
    }
    let _sf_guard = SfGuard {
        sf,
        dir: dir.to_owned(),
    };

    #[cfg(test)]
    DOT_CARGO_CACHE_MISSES.fetch_add(1, Ordering::Relaxed);

    let dot_cargo = dir.join(".cargo");
    let (probe, cacheable) = match std::fs::symlink_metadata(dot_cargo.as_std_path()) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                match std::fs::metadata(dot_cargo.as_std_path()) {
                    Ok(target_meta) if target_meta.is_dir() => (DotCargoDirProbe::SymlinkDir, None),
                    Ok(_) => (DotCargoDirProbe::NotDir, None),
                    Err(_) => (DotCargoDirProbe::Error, None),
                }
            } else if meta.is_dir() {
                (DotCargoDirProbe::Dir, Some(CachedDotCargoStatus::Dir))
            } else {
                (DotCargoDirProbe::NotDir, Some(CachedDotCargoStatus::NotDir))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            (DotCargoDirProbe::Absent, Some(CachedDotCargoStatus::Absent))
        }
        Err(_) => (DotCargoDirProbe::Error, None),
    };

    if let (Some(status), Some(now)) = (cacheable, now)
        && let Ok(dir_meta) = std::fs::symlink_metadata(dir.as_std_path())
        && dir_meta.file_type().is_dir()
    {
        let dir_stat = stat_fingerprint_from_meta(&dir_meta);
        if dir_stat_is_non_racy(&dir_stat, now) {
            #[cfg(unix)]
            let nlink = {
                use std::os::unix::fs::MetadataExt as _;
                dir_meta.nlink()
            };
            let mut guard = dot_cargo_dir_cache()
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if guard.len() >= MAX_DOT_CARGO_DIR_CACHE_ENTRIES && !guard.contains_key(dir) {
                guard.clear();
            }
            guard.insert(
                dir.to_owned(),
                DotCargoDirCacheEntry {
                    stat: dir_stat,
                    #[cfg(unix)]
                    nlink,
                    status,
                },
            );
        }
    }

    probe
}

/// Stat-validated probe for `config.toml` and `config` inside `$CARGO_HOME`.
///
/// - When `$CARGO_HOME` is `<parent>/.cargo` and `<parent>/.cargo` is already
///   known `Absent` / `NotDir` via [`probe_dot_cargo_dir_at`], returns an empty
///   list with 0 `config*` `statx` ENOENTs.
/// - When `$CARGO_HOME` is an existing non-symlink directory with neither
///   `config.toml` nor `config` and a non-racy stat fingerprint, memoizes that
///   absence keyed on `$CARGO_HOME` and validated against `(stat, nlink)` on
///   every subsequent call so creating/modifying a config invalidates
///   immediately.
#[cfg(test)]
fn probe_cargo_home_configs_at(
    ch_dir: &Path,
    now: Option<(i64, u32)>,
) -> Vec<(&'static str, PathBuf, std::io::Result<std::fs::Metadata>)> {
    if ch_dir.file_name().and_then(OsStr::to_str) == Some(".cargo")
        && let Some(parent) = ch_dir.parent().and_then(Utf8Path::from_path)
    {
        match probe_dot_cargo_dir_at(parent, now) {
            DotCargoDirProbe::Absent | DotCargoDirProbe::NotDir => return Vec::new(),
            DotCargoDirProbe::Dir | DotCargoDirProbe::SymlinkDir | DotCargoDirProbe::Error => {}
        }
    }

    let cached = cargo_home_absence_cache()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(ch_dir)
        .cloned();
    if let (Some(expected), Some(now_ts)) = (cached, now) {
        if let Ok(lmeta) = std::fs::symlink_metadata(ch_dir)
            && lmeta.file_type().is_dir()
        {
            let cur_stat = stat_fingerprint_from_meta(&lmeta);
            #[cfg(unix)]
            let nlink_ok = {
                use std::os::unix::fs::MetadataExt as _;
                lmeta.nlink() == expected.nlink
            };
            #[cfg(not(unix))]
            let nlink_ok = true;
            if cur_stat == expected.stat && nlink_ok && dir_stat_is_non_racy(&cur_stat, now_ts) {
                #[cfg(test)]
                CARGO_HOME_CONFIG_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
                return Vec::new();
            }
        }
        cargo_home_absence_cache()
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(ch_dir);
    }

    #[cfg(test)]
    CARGO_HOME_CONFIG_CACHE_MISSES.fetch_add(1, Ordering::Relaxed);

    let entries: Vec<(&'static str, PathBuf, std::io::Result<std::fs::Metadata>)> =
        ["config.toml", "config"]
            .into_iter()
            .map(|n| {
                let p = ch_dir.join(n);
                let meta = std::fs::symlink_metadata(&p);
                (n, p, meta)
            })
            .collect();

    let both_not_found = entries
        .iter()
        .all(|(_, _, res)| matches!(res, Err(e) if e.kind() == std::io::ErrorKind::NotFound));
    if both_not_found
        && let Some(now_ts) = now
        && let Ok(dir_meta) = std::fs::symlink_metadata(ch_dir)
        && dir_meta.file_type().is_dir()
    {
        let dir_stat = stat_fingerprint_from_meta(&dir_meta);
        if dir_stat_is_non_racy(&dir_stat, now_ts) {
            #[cfg(unix)]
            let nlink = {
                use std::os::unix::fs::MetadataExt as _;
                dir_meta.nlink()
            };
            let mut guard = cargo_home_absence_cache()
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if guard.len() >= MAX_DOT_CARGO_DIR_CACHE_ENTRIES && !guard.contains_key(ch_dir) {
                guard.clear();
            }
            guard.insert(
                ch_dir.to_path_buf(),
                CargoHomeAbsenceCacheEntry {
                    stat: dir_stat,
                    #[cfg(unix)]
                    nlink,
                },
            );
        }
    }

    entries
}

enum ValueFlightState<V> {
    Running,
    Ready(V),
    Aborted,
}

type ValueFlightSlot<V> = Arc<(Mutex<ValueFlightState<V>>, Condvar)>;

/// Generic in-flight coalescer so concurrent Cargo adapter threads probing the
/// same shared filesystem path (`.cargo` ancestors, `$CARGO_HOME/config{.toml}`,
/// `rust-toolchain{.toml}`, `settings.toml`, or `$RUSTUP_HOME/toolchains/<tc>`)
/// execute the probe once with zero extra syscalls on cold single-project runs.
struct ValueSingleFlight<K, V> {
    inflight: Mutex<BTreeMap<K, ValueFlightSlot<V>>>,
}

impl<K: Ord + Clone, V: Clone> ValueSingleFlight<K, V> {
    fn new() -> Self {
        Self {
            inflight: Mutex::new(BTreeMap::new()),
        }
    }

    fn is_inflight(&self, key: &K) -> bool {
        self.inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(key)
    }

    #[cfg(test)]
    fn waiter_count(&self, key: &K) -> usize {
        self.inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .map_or(0, |slot| Arc::strong_count(slot).saturating_sub(1))
    }

    fn run_or_wait(&self, key: K, compute: impl FnOnce() -> V) -> V {
        let waiter = {
            let mut guard = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = guard.get(&key) {
                Some(Arc::clone(slot))
            } else {
                guard.insert(
                    key.clone(),
                    Arc::new((Mutex::new(ValueFlightState::Running), Condvar::new())),
                );
                None
            }
        };
        if let Some(slot) = waiter {
            let (m, cv) = &*slot;
            let mut state = m.lock().unwrap_or_else(|e| e.into_inner());
            while matches!(*state, ValueFlightState::Running) {
                state = cv.wait(state).unwrap_or_else(|e| e.into_inner());
            }
            if let ValueFlightState::Ready(val) = &*state {
                return val.clone();
            }
            drop(state);
            return compute();
        }

        struct Cleanup<'a, K: Ord, V> {
            sf: &'a ValueSingleFlight<K, V>,
            key: K,
            completed: bool,
        }
        impl<K: Ord, V> Cleanup<'_, K, V> {
            fn finish(mut self, value: V) -> V
            where
                V: Clone,
            {
                self.completed = true;
                let slot = {
                    let mut guard = self.sf.inflight.lock().unwrap_or_else(|e| e.into_inner());
                    guard.remove(&self.key)
                };
                if let Some(slot) = slot
                    && Arc::strong_count(&slot) > 1
                {
                    let (m, cv) = &*slot;
                    let mut state = m.lock().unwrap_or_else(|e| e.into_inner());
                    *state = ValueFlightState::Ready(value.clone());
                    drop(state);
                    cv.notify_all();
                }
                value
            }
        }
        impl<K: Ord, V> Drop for Cleanup<'_, K, V> {
            fn drop(&mut self) {
                if self.completed {
                    return;
                }
                let slot = {
                    let mut guard = self.sf.inflight.lock().unwrap_or_else(|e| e.into_inner());
                    guard.remove(&self.key)
                };
                if let Some(slot) = slot
                    && Arc::strong_count(&slot) > 1
                {
                    let (m, cv) = &*slot;
                    let mut state = m.lock().unwrap_or_else(|e| e.into_inner());
                    *state = ValueFlightState::Aborted;
                    drop(state);
                    cv.notify_all();
                }
            }
        }
        let cleanup = Cleanup {
            sf: self,
            key,
            completed: false,
        };
        let value = compute();
        cleanup.finish(value)
    }
}

fn dot_cargo_probe_single_flight() -> &'static ValueSingleFlight<Utf8PathBuf, DotCargoDirProbe> {
    static SF: OnceLock<ValueSingleFlight<Utf8PathBuf, DotCargoDirProbe>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

#[cfg(test)]
fn dot_cargo_direct_probes_map() -> &'static Mutex<FxHashMap<Utf8PathBuf, usize>> {
    static MAP: OnceLock<Mutex<FxHashMap<Utf8PathBuf, usize>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(FxHashMap::default()))
}

#[cfg(test)]
fn dot_cargo_direct_probe_count(dir: &Utf8Path) -> usize {
    dot_cargo_direct_probes_map()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(dir)
        .copied()
        .unwrap_or(0)
}

/// Direct single-`statx` probe of `<dir>/.cargo` without paying an extra
/// `statx(<dir>)` on cold single-project runs. Reuses wave-owned
/// [`WaveStampLstat`] entries when an active wave already observed `<dir>/.cargo`.
fn probe_dot_cargo_dir_direct(dir: &Utf8Path) -> DotCargoDirProbe {
    let dot_cargo = dir.join(".cargo");
    let mut seed_owned_lstat = false;
    if cargo_probe_wave().has_active_scope_fast() || cargo_snapshot_wave_active() {
        match cargo_probe_wave().lookup_stamp_lstat_kind(dot_cargo.as_std_path()) {
            WaveStampKindLookup::Hit(WaveLstatKind::NotFound) => return DotCargoDirProbe::Absent,
            WaveStampKindLookup::Hit(WaveLstatKind::Dir(_)) => return DotCargoDirProbe::Dir,
            WaveStampKindLookup::Hit(WaveLstatKind::RegularFile(_)) => {
                return DotCargoDirProbe::NotDir;
            }
            WaveStampKindLookup::Hit(WaveLstatKind::Symlink(_)) => {
                return match std::fs::metadata(dot_cargo.as_std_path()) {
                    Ok(target_meta) if target_meta.is_dir() => DotCargoDirProbe::SymlinkDir,
                    Ok(_) => DotCargoDirProbe::NotDir,
                    Err(_) => DotCargoDirProbe::Error,
                };
            }
            WaveStampKindLookup::Hit(WaveLstatKind::Other) => {}
            WaveStampKindLookup::OwnedMiss => {
                seed_owned_lstat = true;
            }
            WaveStampKindLookup::Unowned => {}
        }
    }
    #[cfg(test)]
    {
        let mut counts = dot_cargo_direct_probes_map()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *counts.entry(dir.to_owned()).or_insert(0) += 1;
    }
    #[cfg(target_os = "linux")]
    match WaveStampLstat::probe_live_kind_reuse_open_fd(dot_cargo.as_std_path()) {
        WaveLstatKind::NotFound => {
            if seed_owned_lstat {
                cargo_probe_wave().insert_stamp_lstat_kind(
                    dot_cargo.as_std_path(),
                    &WaveLstatKind::NotFound,
                    true,
                );
            }
            return DotCargoDirProbe::Absent;
        }
        WaveLstatKind::Dir(fp) => {
            if seed_owned_lstat {
                cargo_probe_wave().insert_stamp_lstat_kind(
                    dot_cargo.as_std_path(),
                    &WaveLstatKind::Dir(fp),
                    true,
                );
            }
            return DotCargoDirProbe::Dir;
        }
        WaveLstatKind::RegularFile(fp) => {
            if seed_owned_lstat {
                cargo_probe_wave().insert_stamp_lstat_kind(
                    dot_cargo.as_std_path(),
                    &WaveLstatKind::RegularFile(fp),
                    true,
                );
            }
            return DotCargoDirProbe::NotDir;
        }
        WaveLstatKind::Symlink(fp) => {
            if seed_owned_lstat {
                cargo_probe_wave().insert_stamp_lstat_kind(
                    dot_cargo.as_std_path(),
                    &WaveLstatKind::Symlink(fp),
                    false,
                );
            }
            return match std::fs::metadata(dot_cargo.as_std_path()) {
                Ok(target_meta) if target_meta.is_dir() => DotCargoDirProbe::SymlinkDir,
                Ok(_) => DotCargoDirProbe::NotDir,
                Err(_) => DotCargoDirProbe::Error,
            };
        }
        WaveLstatKind::Other => {}
    }
    match std::fs::symlink_metadata(dot_cargo.as_std_path()) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                match std::fs::metadata(dot_cargo.as_std_path()) {
                    Ok(target_meta) if target_meta.is_dir() => DotCargoDirProbe::SymlinkDir,
                    Ok(_) => DotCargoDirProbe::NotDir,
                    Err(_) => DotCargoDirProbe::Error,
                }
            } else if meta.is_dir() {
                if seed_owned_lstat {
                    cargo_probe_wave().insert_stamp_lstat(
                        dot_cargo.as_std_path(),
                        &WaveStampLstat::Dir(stat_fingerprint_from_meta(&meta)),
                    );
                }
                DotCargoDirProbe::Dir
            } else {
                if seed_owned_lstat {
                    let wl = if meta.is_file() {
                        WaveStampLstat::RegularFile(stat_fingerprint_from_meta(&meta))
                    } else {
                        WaveStampLstat::Other
                    };
                    cargo_probe_wave().insert_stamp_lstat(dot_cargo.as_std_path(), &wl);
                }
                DotCargoDirProbe::NotDir
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if seed_owned_lstat {
                cargo_probe_wave()
                    .insert_stamp_lstat(dot_cargo.as_std_path(), &WaveStampLstat::NotFound);
            }
            DotCargoDirProbe::Absent
        }
        Err(_) => DotCargoDirProbe::Error,
    }
}

/// Single-flighted single-`statx` probe of `<dir>/.cargo`: zero extra syscalls
/// on cold single-project runs, and full deduplication across both simultaneous
/// and staggered threads within an active [`CargoWaveGuard`].
fn probe_dot_cargo_dir_shared(dir: &Utf8Path) -> DotCargoDirProbe {
    if let Some(hit) = cargo_probe_wave().get_dot_cargo(dir) {
        return hit;
    }
    dot_cargo_probe_single_flight().run_or_wait(dir.to_owned(), || {
        if let Some(hit) = cargo_probe_wave().get_dot_cargo(dir) {
            return hit;
        }
        let res = probe_dot_cargo_dir_direct(dir);
        cargo_probe_wave().insert_dot_cargo(dir, res);
        res
    })
}

#[derive(Debug, Clone)]
struct WaveDotCargoConfigEntry {
    path: Utf8PathBuf,
    name: &'static str,
    is_symlink: bool,
    is_regular_file: bool,
    bytes_res: Result<Vec<u8>, String>,
    parsed_table: Result<toml::Table, String>,
    canon_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct WaveDotCargoDirConfigs {
    portable: bool,
    hash_ok: bool,
    files: Vec<WaveDotCargoConfigEntry>,
}

fn dot_cargo_configs_single_flight()
-> &'static ValueSingleFlight<Utf8PathBuf, WaveDotCargoDirConfigs> {
    static SF: OnceLock<ValueSingleFlight<Utf8PathBuf, WaveDotCargoDirConfigs>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

fn probe_dot_cargo_dir_configs_shared(dir: &Utf8Path) -> WaveDotCargoDirConfigs {
    if let Some(hit) = cargo_probe_wave().get_dot_cargo_configs(dir) {
        return hit;
    }
    dot_cargo_configs_single_flight().run_or_wait(dir.to_owned(), || {
        if let Some(hit) = cargo_probe_wave().get_dot_cargo_configs(dir) {
            return hit;
        }
        let dot_cargo = dir.join(".cargo");
        let mut portable = true;
        let mut hash_ok = true;
        let mut files = Vec::new();
        for name in ["config.toml", "config"] {
            let p = dot_cargo.join(name);
            let meta = match std::fs::symlink_metadata(p.as_std_path()) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => {
                    hash_ok = false;
                    continue;
                }
            };
            let is_symlink = meta.file_type().is_symlink();
            if is_symlink {
                portable = false;
            }
            let is_regular_file = if is_symlink {
                std::fs::metadata(p.as_std_path()).is_ok_and(|m| m.is_file())
            } else {
                meta.is_file()
            };
            let (bytes_res, parsed_table, canon_path) =
                read_cargo_config_cached(p.as_std_path(), &meta);
            files.push(WaveDotCargoConfigEntry {
                path: p,
                name,
                is_symlink,
                is_regular_file,
                bytes_res,
                parsed_table,
                canon_path,
            });
        }
        let res = WaveDotCargoDirConfigs {
            portable,
            hash_ok,
            files,
        };
        cargo_probe_wave().insert_dot_cargo_configs(dir, &res);
        res
    })
}

#[derive(Debug, Clone)]
struct CachedCargoConfigFile {
    stat: StatFingerprint,
    bytes: Vec<u8>,
    parsed_table: Result<toml::Table, String>,
    canon_path: Option<PathBuf>,
}

const MAX_CARGO_CONFIG_FILE_CACHE_ENTRIES: usize = 64;

fn cargo_config_file_cache() -> &'static RwLock<FxHashMap<PathBuf, CachedCargoConfigFile>> {
    static CACHE: OnceLock<RwLock<FxHashMap<PathBuf, CachedCargoConfigFile>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(FxHashMap::default()))
}

type CargoConfigReadResult = (
    Result<Vec<u8>, String>,
    Result<toml::Table, String>,
    Option<PathBuf>,
);

/// Stat-validated process-wide reader/parser for existing non-symlink Cargo
/// config files (`<dir>/.cargo/config{.toml}` and `$CARGO_HOME/config{.toml}`),
/// reusing the caller's already-fetched `lstat` metadata (zero extra syscalls
/// on cold misses; skips `openat`/`read`/`toml::from_str`/`canonicalize` on
/// non-racy repeat probes).
fn read_cargo_config_cached(path: &Path, lmeta: &std::fs::Metadata) -> CargoConfigReadResult {
    let is_plain_file = !lmeta.file_type().is_symlink() && lmeta.is_file();
    let now = is_plain_file.then(now_unix_timespec).flatten();
    let cur_stat = is_plain_file.then(|| stat_fingerprint_from_meta(lmeta));
    if let (Some(stat), Some(now_ts)) = (cur_stat.as_ref(), now)
        && dir_stat_is_non_racy(stat, now_ts)
    {
        let cached = cargo_config_file_cache()
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .cloned();
        if let Some(entry) = cached {
            if &entry.stat == stat {
                return (Ok(entry.bytes), entry.parsed_table, entry.canon_path);
            }
            cargo_config_file_cache()
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(path);
        }
    }

    let bytes_res = read_file_fast(path).map_err(|e| e.to_string());
    let parsed_table = match &bytes_res {
        Ok(bytes) => std::str::from_utf8(bytes)
            .map_err(|e| e.to_string())
            .and_then(|t| toml::from_str::<toml::Table>(t).map_err(|e| e.to_string())),
        Err(e) => Err(e.clone()),
    };
    let canon_path =
        if is_plain_file && let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
            canonicalize_path_cached(parent).ok().map(|p| p.join(name))
        } else {
            canonicalize_path_cached(path).ok()
        };

    if let (Ok(bytes), Some(stat), Some(now_ts)) = (&bytes_res, cur_stat, now)
        && dir_stat_is_non_racy(&stat, now_ts)
    {
        let mut guard = cargo_config_file_cache()
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_CARGO_CONFIG_FILE_CACHE_ENTRIES && !guard.contains_key(path) {
            guard.clear();
        }
        guard.insert(
            path.to_path_buf(),
            CachedCargoConfigFile {
                stat,
                bytes: bytes.clone(),
                parsed_table: parsed_table.clone(),
                canon_path: canon_path.clone(),
            },
        );
    }

    (bytes_res, parsed_table, canon_path)
}

#[derive(Debug, Clone)]
enum CargoHomeConfigProbe {
    NotFound,
    Error,
    Present {
        is_symlink: bool,
        is_file: bool,
        stat: Option<StatFingerprint>,
    },
}

type CargoHomeProbeList = Vec<(&'static str, PathBuf, CargoHomeConfigProbe)>;

fn cargo_home_probe_single_flight() -> &'static ValueSingleFlight<PathBuf, CargoHomeProbeList> {
    static SF: OnceLock<ValueSingleFlight<PathBuf, CargoHomeProbeList>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

/// Lean, single-flighted `$CARGO_HOME/config{.toml}` probe used by
/// [`CargoConfigsCtx`]: reuses `ancestor_scan`'s already-probed absent
/// `<parent>/.cargo` results with 0 syscalls, and otherwise probes
/// `config.toml` + `config` directly (coalescing concurrent threads via
/// singleflight without adding a 3rd `statx($CARGO_HOME)`).
fn probe_cargo_home_configs_lean(
    ch_dir: &Path,
    ancestor_scan: Option<&AncestorDotCargoScan>,
) -> CargoHomeProbeList {
    if ch_dir.file_name().and_then(OsStr::to_str) == Some(".cargo")
        && let Some(parent) = ch_dir.parent().and_then(Utf8Path::from_path)
        && ancestor_scan
            .is_some_and(|scan| scan.absent_or_not_dir_parents.iter().any(|p| p == parent))
    {
        return Vec::new();
    }

    if let Some(hit) = cargo_probe_wave().get_cargo_home_configs(ch_dir) {
        return hit;
    }

    cargo_home_probe_single_flight().run_or_wait(ch_dir.to_path_buf(), || {
        if let Some(hit) = cargo_probe_wave().get_cargo_home_configs(ch_dir) {
            return hit;
        }
        let res: CargoHomeProbeList = ["config.toml", "config"]
            .into_iter()
            .map(|n| {
                let p = ch_dir.join(n);
                #[cfg(target_os = "linux")]
                let fast_probe = match stat_stamp_kind_shared_with(
                    &p,
                    WaveStampLstat::probe_live_kind_reuse_open_fd,
                ) {
                    WaveLstatKind::NotFound => Some(CargoHomeConfigProbe::NotFound),
                    WaveLstatKind::RegularFile(fp) => Some(CargoHomeConfigProbe::Present {
                        is_symlink: false,
                        is_file: true,
                        stat: Some(fp),
                    }),
                    WaveLstatKind::Dir(_) => Some(CargoHomeConfigProbe::Present {
                        is_symlink: false,
                        is_file: false,
                        stat: None,
                    }),
                    WaveLstatKind::Symlink(_) => Some(CargoHomeConfigProbe::Present {
                        is_symlink: true,
                        is_file: false,
                        stat: None,
                    }),
                    WaveLstatKind::Other => None,
                };
                #[cfg(not(target_os = "linux"))]
                let fast_probe: Option<CargoHomeConfigProbe> = None;
                let probe = fast_probe.unwrap_or_else(|| match std::fs::symlink_metadata(&p) {
                    Ok(meta) => {
                        let is_symlink = meta.file_type().is_symlink();
                        let is_file = meta.is_file();
                        let stat =
                            (!is_symlink && is_file).then(|| stat_fingerprint_from_meta(&meta));
                        CargoHomeConfigProbe::Present {
                            is_symlink,
                            is_file,
                            stat,
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        CargoHomeConfigProbe::NotFound
                    }
                    Err(_) => CargoHomeConfigProbe::Error,
                });
                (n, p, probe)
            })
            .collect();
        cargo_probe_wave().insert_cargo_home_configs(ch_dir, &res);
        res
    })
}

/// Read/parse a `$CARGO_HOME` config file using the stat-validated present-file
/// cache when `probe` observed a non-symlink regular file.
fn read_cargo_config_from_probe(
    path: &Path,
    is_symlink: bool,
    is_file: bool,
    stat: Option<&StatFingerprint>,
) -> CargoConfigReadResult {
    let is_plain_file = !is_symlink && is_file;
    let now = is_plain_file.then(now_unix_timespec).flatten();
    if let (Some(st), Some(now_ts)) = (stat, now)
        && dir_stat_is_non_racy(st, now_ts)
    {
        let cached = cargo_config_file_cache()
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .cloned();
        if let Some(entry) = cached {
            if &entry.stat == st {
                return (Ok(entry.bytes), entry.parsed_table, entry.canon_path);
            }
            cargo_config_file_cache()
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(path);
        }
    }

    let bytes_res = read_file_fast(path).map_err(|e| e.to_string());
    let parsed_table = match &bytes_res {
        Ok(bytes) => std::str::from_utf8(bytes)
            .map_err(|e| e.to_string())
            .and_then(|t| toml::from_str::<toml::Table>(t).map_err(|e| e.to_string())),
        Err(e) => Err(e.clone()),
    };
    let canon_path =
        if is_plain_file && let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
            canonicalize_path_cached(parent).ok().map(|p| p.join(name))
        } else {
            canonicalize_path_cached(path).ok()
        };

    if let (Ok(bytes), Some(st), Some(now_ts)) = (&bytes_res, stat, now)
        && dir_stat_is_non_racy(st, now_ts)
    {
        let mut guard = cargo_config_file_cache()
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_CARGO_CONFIG_FILE_CACHE_ENTRIES && !guard.contains_key(path) {
            guard.clear();
        }
        guard.insert(
            path.to_path_buf(),
            CachedCargoConfigFile {
                stat: st.clone(),
                bytes: bytes.clone(),
                parsed_table: parsed_table.clone(),
                canon_path: canon_path.clone(),
            },
        );
    }

    (bytes_res, parsed_table, canon_path)
}

#[derive(Debug, Clone)]
struct CachedToolchainFile {
    stat: StatFingerprint,
    bytes: Vec<u8>,
}

const MAX_TOOLCHAIN_FILE_CACHE_ENTRIES: usize = 64;

fn toolchain_file_cache() -> &'static RwLock<FxHashMap<PathBuf, CachedToolchainFile>> {
    static CACHE: OnceLock<RwLock<FxHashMap<PathBuf, CachedToolchainFile>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(FxHashMap::default()))
}

#[derive(Debug, Clone)]
pub(super) struct SharedToolchainDirFiles {
    pub(super) toml_bytes: Option<Vec<u8>>,
    pub(super) toml_stat: Option<StatFingerprint>,
    pub(super) plain_bytes: Option<Vec<u8>>,
    pub(super) portable: bool,
}

fn toolchain_dir_single_flight()
-> &'static ValueSingleFlight<Utf8PathBuf, Option<SharedToolchainDirFiles>> {
    static SF: OnceLock<ValueSingleFlight<Utf8PathBuf, Option<SharedToolchainDirFiles>>> =
        OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

/// Stat-validated process-wide reader for an optional `rust-toolchain{.toml}`
/// file: zero extra syscalls on cold misses (reuses `fstat` from the open fd
/// for present non-symlink files when `need_stat` is true, or elides `fstat`
/// via bounded `< 32 KiB` `pread64` when `!need_stat`, never caches absence),
/// and single-`statx` reuse for subsequent probes of present non-racy files.
fn read_optional_toolchain_file_cached(
    path: &Path,
    need_stat: bool,
    portable: &mut bool,
) -> Option<(Option<Vec<u8>>, Option<StatFingerprint>)> {
    let now = now_unix_timespec();
    let cached = toolchain_file_cache()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(path)
        .cloned();
    if let (Some(entry), Some(now_ts)) = (cached, now) {
        if let WaveStampLstat::RegularFile(cur_stat) = stat_stamp_path_shared(path)
            && cur_stat == entry.stat
            && dir_stat_is_non_racy(&cur_stat, now_ts)
        {
            return Some((Some(entry.bytes), need_stat.then_some(cur_stat)));
        }
        toolchain_file_cache()
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(path);
    }

    let (bytes_opt, file_stat) = read_optional_for_cache_inner(path, portable, need_stat)?;
    if let (Some(bytes), Some(stat), Some(now_ts)) = (&bytes_opt, file_stat.as_ref(), now)
        && dir_stat_is_non_racy(stat, now_ts)
    {
        let mut guard = toolchain_file_cache()
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_TOOLCHAIN_FILE_CACHE_ENTRIES && !guard.contains_key(path) {
            guard.clear();
        }
        guard.insert(
            path.to_path_buf(),
            CachedToolchainFile {
                stat: stat.clone(),
                bytes: bytes.clone(),
            },
        );
    }
    Some((bytes_opt, file_stat))
}

fn read_toolchain_dir_files_shared(dir: &Utf8Path) -> Option<SharedToolchainDirFiles> {
    if let Some(hit) = cargo_probe_wave().get_toolchain_dir_files(dir) {
        return hit;
    }
    toolchain_dir_single_flight().run_or_wait(dir.to_owned(), || {
        if let Some(hit) = cargo_probe_wave().get_toolchain_dir_files(dir) {
            return hit;
        }
        let computed = (|| {
            let mut entry_portable = true;
            let (toml_bytes, toml_stat) = read_optional_toolchain_file_cached(
                dir.join("rust-toolchain.toml").as_std_path(),
                true,
                &mut entry_portable,
            )?;
            // `plain_stat` is never persisted in `RootDirSnapshot`, so inside
            // an active wave (where `SharedToolchainDirFiles` is wave-cached)
            // elide `fstat` via bounded `< 32 KiB` `pread64`.
            let plain_need_stat =
                !cargo_probe_wave().has_active_scope_fast() && !cargo_wave_recheck_active();
            let (plain_bytes, _) = read_optional_toolchain_file_cached(
                dir.join("rust-toolchain").as_std_path(),
                plain_need_stat,
                &mut entry_portable,
            )?;
            Some(SharedToolchainDirFiles {
                toml_bytes,
                toml_stat,
                plain_bytes,
                portable: entry_portable,
            })
        })();
        cargo_probe_wave().insert_toolchain_dir_files(dir, &computed);
        computed
    })
}

impl AncestorDotCargoScan {
    fn scan<'a>(
        project_dir: &Utf8Path,
        root_dot_cargo_absent: bool,
        repo_root: impl Fn() -> &'a Utf8Path,
    ) -> Self {
        let mut portable = true;
        let mut hash_ok = true;
        let mut observed_root_absent = false;
        let mut files = Vec::new();
        let mut absent_or_not_dir_parents = Vec::new();
        let mut resolved_repo_root: Option<&Utf8Path> = None;

        for (depth, d) in project_dir.ancestors().enumerate() {
            let probe = if depth == 0 && root_dot_cargo_absent {
                DotCargoDirProbe::Absent
            } else {
                probe_dot_cargo_dir_shared(d)
            };
            if depth == 0 && matches!(probe, DotCargoDirProbe::Absent) {
                observed_root_absent = true;
            }
            match probe {
                DotCargoDirProbe::Absent | DotCargoDirProbe::NotDir => {
                    absent_or_not_dir_parents.push(d.to_owned());
                    continue;
                }
                DotCargoDirProbe::Error => {
                    hash_ok = false;
                    continue;
                }
                DotCargoDirProbe::SymlinkDir => {
                    portable = false;
                }
                DotCargoDirProbe::Dir => {}
            }
            let dir_configs = probe_dot_cargo_dir_configs_shared(d);
            portable &= dir_configs.portable;
            hash_ok &= dir_configs.hash_ok;
            if dir_configs.files.is_empty() {
                continue;
            }
            let rr = *resolved_repo_root.get_or_insert_with(&repo_root);
            let inside = d.starts_with(rr);
            for entry in dir_configs.files {
                files.push(AncestorDotCargoFile {
                    path: entry.path,
                    inside,
                    depth,
                    name: entry.name,
                    is_symlink: entry.is_symlink,
                    is_regular_file: entry.is_regular_file,
                    bytes_res: entry.bytes_res,
                    parsed_table: entry.parsed_table,
                    canon_path: entry.canon_path,
                });
            }
        }

        Self {
            portable,
            hash_ok,
            root_dot_cargo_absent: observed_root_absent,
            files,
            absent_or_not_dir_parents,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DotGitEntryProbe {
    Absent,
    PlainDir,
    /// Regular file (linked worktree / submodule `.git` pointer), symlink,
    /// or unexpected I/O error: delegate to [`find_git_repo_from_canonical`].
    Complex,
}

#[derive(Debug, Clone)]
enum GitRootEntry {
    PlainDir(Utf8PathBuf),
    Complex(GitRepo),
}

#[derive(Debug, Clone)]
struct WaveCanonVciDir {
    canon: Option<PathBuf>,
    exists: Option<bool>,
}

#[derive(Debug, Clone)]
enum WaveBucketProbe {
    Absent,
    Dir,
    SymlinkDir(PathBuf),
    NotDirOrError,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct WaveBinKey {
    cargo: OsString,
    path_env: Option<String>,
    rustc_env: Option<String>,
}

impl WaveBinKey {
    fn new(cargo: &OsStr, env: &ChildEnv) -> Self {
        Self {
            cargo: cargo.to_os_string(),
            path_env: CargoAdapter::child_var(env, "PATH"),
            rustc_env: CargoAdapter::child_var(env, "RUSTC"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct WaveStatKey {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: u32,
    ctime_sec: i64,
    ctime_nsec: u32,
    mode: u32,
}

impl From<&StatFingerprint> for WaveStatKey {
    fn from(s: &StatFingerprint) -> Self {
        Self {
            dev: s.dev,
            ino: s.ino,
            size: s.size,
            mtime_sec: s.mtime_sec,
            mtime_nsec: s.mtime_nsec,
            ctime_sec: s.ctime_sec,
            ctime_nsec: s.ctime_nsec,
            mode: s.mode,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct WaveToolProbeKey {
    canonical_bin: PathBuf,
    bin_stat: WaveStatKey,
    args: Vec<OsString>,
    env_digest: [u8; 32],
}

#[derive(Debug, Clone)]
struct WaveToolProbeEntry {
    output: Arc<std::process::Output>,
    owner_bin_keys: Vec<WaveBinKey>,
}

#[derive(Debug, Clone)]
struct WaveNativeBinaryEntry {
    id: Option<NativeBinaryIdentity>,
    owners: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
struct WaveSysrootStatEntry {
    stat: Option<StatFingerprint>,
    owner_bin_keys: Vec<WaveBinKey>,
}

#[derive(Debug, Clone)]
struct WaveSysrootRustlibEntry {
    canon_sysroot: Option<Utf8PathBuf>,
    owner_bin_keys: Vec<WaveBinKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct WaveDirectVersionsKey {
    bucket_dir: Utf8PathBuf,
    sysroot: Utf8PathBuf,
    toolchain_name: String,
    host: String,
}

#[derive(Debug, Clone)]
struct WaveDirectVersionsEntry {
    precomputed: Option<toolchain::PrecomputedDirStats>,
    versions: Option<toolchain::DirectVersions>,
}

#[derive(Debug)]
struct WaveScope {
    id: u64,
    project_dir: Utf8PathBuf,
    workspace_roots: Vec<Utf8PathBuf>,
    cargo_home: Option<PathBuf>,
    rustup_home: Option<PathBuf>,
    bin_key: WaveBinKey,
    cache_roots: Vec<Utf8PathBuf>,
}

impl WaveScope {
    fn matches_cache_root(&self, root: &Utf8Path) -> bool {
        self.cache_roots.iter().any(|r| r == root)
    }

    fn owns_stamp_path(&self, path: &Path) -> bool {
        let pd = self.project_dir.as_std_path();
        if path.starts_with(pd) || pd.starts_with(path) {
            return true;
        }
        self.workspace_roots.iter().any(|ws| {
            let w = ws.as_std_path();
            path.starts_with(w) || w.starts_with(path)
        })
    }

    fn owns_binary_path(&self, path: &Path) -> bool {
        if self.owns_stamp_path(path) {
            return true;
        }
        if self
            .rustup_home
            .as_deref()
            .is_some_and(|rh| path.starts_with(rh))
        {
            return true;
        }
        if self
            .cargo_home
            .as_deref()
            .is_some_and(|ch| path.starts_with(ch))
        {
            return true;
        }
        let cargo_p = Path::new(&self.bin_key.cargo);
        if cargo_p.is_absolute()
            && (path == cargo_p
                || cargo_p
                    .parent()
                    .is_some_and(|d| path.starts_with(d) || d.parent() == Some(path)))
        {
            return true;
        }
        if let Some(ref rustc) = self.bin_key.rustc_env {
            let rustc_p = Path::new(rustc);
            if rustc_p.is_absolute()
                && (path == rustc_p
                    || rustc_p
                        .parent()
                        .is_some_and(|d| path.starts_with(d) || d.parent() == Some(path)))
            {
                return true;
            }
        }
        if let Some(ref path_env) = self.bin_key.path_env {
            for dir in std::env::split_paths(path_env) {
                if dir.is_absolute() && (path.starts_with(&dir) || dir.parent() == Some(path)) {
                    return true;
                }
            }
        }
        false
    }

    fn overlaps_roots(&self, other: &WaveScope) -> bool {
        let self_roots = std::iter::once(self.project_dir.as_path())
            .chain(self.workspace_roots.iter().map(Utf8PathBuf::as_path));
        for a in self_roots {
            let other_roots = std::iter::once(other.project_dir.as_path())
                .chain(other.workspace_roots.iter().map(Utf8PathBuf::as_path));
            for b in other_roots {
                if a.starts_with(b) || b.starts_with(a) {
                    return true;
                }
            }
        }
        false
    }
}

const MAX_WAVE_STAMP_LSTATS: usize = 4096;
const MAX_WAVE_NATIVE_BINARY_IDS: usize = 128;
const MAX_WAVE_TOOL_PROBES: usize = 64;
const MAX_WAVE_PROBE_CACHE_READS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum WaveStampLstat {
    RegularFile(StatFingerprint),
    Dir(StatFingerprint),
    NotFound,
    Other,
}

#[cfg(target_os = "linux")]
fn open_dir_opath_nofollow(dir: &Path) -> Option<std::fs::File> {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::FromRawFd as _;

    let raw = dir.as_os_str().as_bytes();
    if raw.is_empty() || raw.contains(&0) {
        return None;
    }
    let open_cstr = |c: &std::ffi::CStr| -> Option<std::fs::File> {
        let fd = loop {
            // SAFETY: `c` is NUL-terminated.
            let r = unsafe {
                libc::openat(
                    libc::AT_FDCWD,
                    c.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if r >= 0 {
                break r;
            }
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        };
        // SAFETY: `fd` was just returned by `openat` and is uniquely owned here.
        Some(unsafe { std::fs::File::from_raw_fd(fd) })
    };
    if raw.len() < 512 {
        let mut buf = std::mem::MaybeUninit::<[u8; 512]>::uninit();
        let base = buf.as_mut_ptr().cast::<u8>();
        // SAFETY: `raw.len() < 512`, `raw` contains no interior NUL, and we
        // initialize `raw.len() + 1` bytes ending in NUL.
        let c = unsafe {
            std::ptr::copy_nonoverlapping(raw.as_ptr(), base, raw.len());
            *base.add(raw.len()) = 0;
            std::ffi::CStr::from_bytes_with_nul_unchecked(std::slice::from_raw_parts(
                base,
                raw.len() + 1,
            ))
        };
        return open_cstr(c);
    }
    let c = std::ffi::CString::new(raw).ok()?;
    open_cstr(&c)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum WaveLstatKind {
    NotFound,
    RegularFile(StatFingerprint),
    Dir(StatFingerprint),
    Symlink(StatFingerprint),
    Other,
}

impl WaveLstatKind {
    #[inline]
    fn to_stamp_lstat(&self) -> WaveStampLstat {
        match self {
            Self::NotFound => WaveStampLstat::NotFound,
            Self::RegularFile(fp) => WaveStampLstat::RegularFile(fp.clone()),
            Self::Dir(fp) => WaveStampLstat::Dir(fp.clone()),
            Self::Symlink(_) | Self::Other => WaveStampLstat::Other,
        }
    }

    #[inline]
    fn from_stamp_lstat(val: &WaveStampLstat) -> Self {
        match val {
            WaveStampLstat::NotFound => Self::NotFound,
            WaveStampLstat::RegularFile(fp) => Self::RegularFile(fp.clone()),
            WaveStampLstat::Dir(fp) => Self::Dir(fp.clone()),
            WaveStampLstat::Other => Self::Other,
        }
    }
}

impl WaveStampLstat {
    /// Unified single-syscall `fstatat(..., AT_SYMLINK_NOFOLLOW)` probe used
    /// by both `WaveStampLstat` and `WaveLstatKind` callers, distinguishing
    /// `S_IFLNK` so symlink callers never issue a second `statx`/`fstatat`.
    #[cfg(target_os = "linux")]
    fn probe_live_kind_at_cstr(
        dir_fd: std::os::unix::io::RawFd,
        rel: &std::ffi::CStr,
    ) -> WaveLstatKind {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `dir_fd` is a valid open directory fd (or `AT_FDCWD`),
        // `rel` is NUL-terminated, and `st` is writable.
        if unsafe {
            libc::fstatat(
                dir_fd,
                rel.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            return if err.kind() == std::io::ErrorKind::NotFound {
                WaveLstatKind::NotFound
            } else {
                WaveLstatKind::Other
            };
        }
        // SAFETY: `fstatat` succeeded so `st` is initialized.
        let st = unsafe { st.assume_init() };
        let (fp, ftype) = stat_fingerprint_from_libc_stat(&st);
        match ftype {
            libc::S_IFREG => WaveLstatKind::RegularFile(fp),
            libc::S_IFDIR => WaveLstatKind::Dir(fp),
            libc::S_IFLNK => WaveLstatKind::Symlink(fp),
            _ => WaveLstatKind::Other,
        }
    }

    #[cfg(target_os = "linux")]
    fn probe_live_kind_at_bytes(
        dir_fd: std::os::unix::io::RawFd,
        rel_bytes: &[u8],
    ) -> WaveLstatKind {
        if rel_bytes.is_empty() || rel_bytes.contains(&0) {
            return WaveLstatKind::Other;
        }
        if rel_bytes.len() < 512 {
            let mut buf = std::mem::MaybeUninit::<[u8; 512]>::uninit();
            let base = buf.as_mut_ptr().cast::<u8>();
            // SAFETY: `rel_bytes.len() < 512`, `rel_bytes` contains no NUL,
            // and we initialize `rel_bytes.len() + 1` bytes ending in NUL.
            let c = unsafe {
                std::ptr::copy_nonoverlapping(rel_bytes.as_ptr(), base, rel_bytes.len());
                *base.add(rel_bytes.len()) = 0;
                std::ffi::CStr::from_bytes_with_nul_unchecked(std::slice::from_raw_parts(
                    base,
                    rel_bytes.len() + 1,
                ))
            };
            return Self::probe_live_kind_at_cstr(dir_fd, c);
        }
        let Ok(c) = std::ffi::CString::new(rel_bytes) else {
            return WaveLstatKind::Other;
        };
        Self::probe_live_kind_at_cstr(dir_fd, &c)
    }

    /// Issue one `fstatat(..., AT_SYMLINK_NOFOLLOW)` reusing an already-open
    /// wave `parent_dir_fd` when one exists (never opening a new `O_PATH` fd on
    /// cold paths) and distinguishing `S_IFLNK` so symlink callers never fall
    /// back to a second `statx` syscall.
    #[cfg(target_os = "linux")]
    fn probe_live_kind_reuse_open_fd(path: &Path) -> WaveLstatKind {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::io::AsRawFd as _;

        if let Some((dir_file, rel_bytes)) =
            cargo_probe_wave().resolve_already_open_stamp_parent_fd(path)
        {
            return Self::probe_live_kind_at_bytes(dir_file.as_raw_fd(), rel_bytes);
        }
        Self::probe_live_kind_at_bytes(libc::AT_FDCWD, path.as_os_str().as_bytes())
    }

    #[cfg(not(target_os = "linux"))]
    fn probe_live_kind_reuse_open_fd(path: &Path) -> WaveLstatKind {
        match std::fs::symlink_metadata(path) {
            Ok(lmeta) => {
                let ft = lmeta.file_type();
                if ft.is_symlink() {
                    WaveLstatKind::Symlink(stat_fingerprint_from_meta(&lmeta))
                } else if ft.is_file() {
                    WaveLstatKind::RegularFile(stat_fingerprint_from_meta(&lmeta))
                } else if ft.is_dir() {
                    WaveLstatKind::Dir(stat_fingerprint_from_meta(&lmeta))
                } else {
                    WaveLstatKind::Other
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => WaveLstatKind::NotFound,
            Err(_) => WaveLstatKind::Other,
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn probe_live_at_cstr(
        dir_fd: std::os::unix::io::RawFd,
        rel: &std::ffi::CStr,
    ) -> Self {
        Self::probe_live_kind_at_cstr(dir_fd, rel).to_stamp_lstat()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn probe_live_at_bytes(dir_fd: std::os::unix::io::RawFd, rel_bytes: &[u8]) -> Self {
        Self::probe_live_kind_at_bytes(dir_fd, rel_bytes).to_stamp_lstat()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn probe_live_kind_direct(path: &Path) -> WaveLstatKind {
        use std::os::unix::ffi::OsStrExt as _;
        Self::probe_live_kind_at_bytes(libc::AT_FDCWD, path.as_os_str().as_bytes())
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn probe_live_kind_direct(path: &Path) -> WaveLstatKind {
        Self::probe_live_kind_reuse_open_fd(path)
    }

    pub(super) fn probe_live_kind(path: &Path) -> WaveLstatKind {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStrExt as _;
            use std::os::unix::io::AsRawFd as _;

            if let Some((dir_file, rel_bytes)) =
                cargo_probe_wave().resolve_or_open_stamp_parent_fd(path)
            {
                return Self::probe_live_kind_at_bytes(dir_file.as_raw_fd(), rel_bytes);
            }
            Self::probe_live_kind_at_bytes(libc::AT_FDCWD, path.as_os_str().as_bytes())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::probe_live_kind_reuse_open_fd(path)
        }
    }

    pub(super) fn probe_live(path: &Path) -> Self {
        Self::probe_live_kind(path).to_stamp_lstat()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WaveChildStampKind {
    Absent,
    RegularFile,
    DirNonSymlink,
}

impl WaveChildStampKind {
    fn matches(self, lstat: &WaveStampLstat) -> bool {
        match self {
            Self::Absent => matches!(lstat, WaveStampLstat::NotFound),
            Self::RegularFile => matches!(lstat, WaveStampLstat::RegularFile(_)),
            Self::DirNonSymlink => matches!(lstat, WaveStampLstat::Dir(_)),
        }
    }
}

#[inline]
fn path_starts_with_fast(path: &Path, prefix: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let pb = path.as_os_str().as_bytes();
        let pre = prefix.as_os_str().as_bytes();
        if pre.is_empty() || pb.len() < pre.len() || !pb.starts_with(pre) {
            return false;
        }
        pb.len() == pre.len() || pb[pre.len()] == b'/' || pre == b"/"
    }
    #[cfg(not(unix))]
    {
        path.starts_with(prefix)
    }
}

#[derive(Debug, Default)]
struct WaveStampScope {
    id: u64,
    project_dir: PathBuf,
    workspace_roots: Vec<PathBuf>,
    cargo_home: Option<PathBuf>,
    rustup_home: Option<PathBuf>,
    bin_key: Option<WaveBinKey>,
    sysroots: Vec<PathBuf>,
    bin_dirs: Vec<PathBuf>,
    cache_roots: Vec<PathBuf>,
    extra_roots: Vec<PathBuf>,
}

impl WaveStampScope {
    fn owns_ancestor_probe_path(anchor: &Path, path: &Path) -> bool {
        let Some(parent) = path.parent() else {
            return false;
        };
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        if path_starts_with_fast(anchor, parent) {
            return matches!(
                name,
                "Cargo.toml" | "rust-toolchain.toml" | "rust-toolchain" | ".cargo" | ".git"
            );
        }
        if matches!(name, "config.toml" | "config")
            && parent.file_name().and_then(|n| n.to_str()) == Some(".cargo")
            && let Some(grand) = parent.parent()
            && path_starts_with_fast(anchor, grand)
        {
            return true;
        }
        false
    }

    fn owns_stamp_path(&self, path: &Path) -> bool {
        if path_starts_with_fast(path, &self.project_dir)
            || path_starts_with_fast(&self.project_dir, path)
        {
            return true;
        }
        if Self::owns_ancestor_probe_path(&self.project_dir, path) {
            return true;
        }
        if self.workspace_roots.iter().any(|w| {
            path_starts_with_fast(path, w)
                || path_starts_with_fast(w, path)
                || Self::owns_ancestor_probe_path(w, path)
        }) {
            return true;
        }
        if self
            .rustup_home
            .as_deref()
            .is_some_and(|rh| path_starts_with_fast(path, rh))
        {
            return true;
        }
        if self
            .cargo_home
            .as_deref()
            .is_some_and(|ch| path_starts_with_fast(path, ch))
        {
            return true;
        }
        if self
            .sysroots
            .iter()
            .any(|sr| path_starts_with_fast(path, sr))
        {
            return true;
        }
        if self
            .bin_dirs
            .iter()
            .any(|bd| path_starts_with_fast(path, bd))
        {
            return true;
        }
        if self
            .cache_roots
            .iter()
            .any(|cr| path_starts_with_fast(path, cr))
        {
            return true;
        }
        self.extra_roots
            .iter()
            .any(|er| path_starts_with_fast(path, er))
    }
}

#[inline]
pub(super) fn cargo_plan_snapshot_wave_active() -> bool {
    !cargo_wave_recheck_active() && crate::cache_util::plan_snapshot_wave_active()
}

#[inline]
pub(super) fn cargo_recheck_plan_wave_active() -> bool {
    cargo_wave_recheck_active() && crate::cache_util::recheck_plan_wave_active()
}

#[inline]
pub(super) fn cargo_wave_disabled() -> bool {
    cargo_wave_recheck_active() && !crate::cache_util::recheck_plan_wave_active()
}

#[inline]
pub(super) fn cargo_snapshot_wave_active() -> bool {
    cargo_plan_snapshot_wave_active() || cargo_recheck_plan_wave_active()
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum WaveReadlinkProbe {
    Target(PathBuf),
    NotFound,
    NotSymlink,
    NotDir,
    Other,
}

pub(super) fn lookup_plan_snapshot_lstat_kind(path: &Path) -> Option<WaveLstatKind> {
    #[cfg(target_os = "linux")]
    {
        if !cargo_snapshot_wave_active() {
            return None;
        }
        match crate::cache_util::lookup_plan_snapshot_lstat(path) {
            crate::cache_util::PlanSnapshotLstat::NonSymlink(fp) => match fp.mode & libc::S_IFMT {
                libc::S_IFDIR => Some(WaveLstatKind::Dir(fp)),
                libc::S_IFREG => Some(WaveLstatKind::RegularFile(fp)),
                _ => Some(WaveLstatKind::Other),
            },
            crate::cache_util::PlanSnapshotLstat::Enoent => Some(WaveLstatKind::NotFound),
            crate::cache_util::PlanSnapshotLstat::Miss => None,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        None
    }
}

fn seed_plan_snapshot_lstat_kind(path: &Path, val: &WaveLstatKind, allow_enoent_seed: bool) {
    #[cfg(target_os = "linux")]
    {
        if !cargo_snapshot_wave_active() {
            return;
        }
        match val {
            WaveLstatKind::Dir(fp) | WaveLstatKind::RegularFile(fp) => {
                crate::cache_util::record_plan_snapshot_non_symlink_lstat(path, fp);
            }
            WaveLstatKind::NotFound if allow_enoent_seed => {
                crate::cache_util::record_plan_snapshot_enoent(path);
            }
            WaveLstatKind::NotFound | WaveLstatKind::Symlink(_) | WaveLstatKind::Other => {}
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, val, allow_enoent_seed);
    }
}

#[derive(Debug, Default)]
struct WaveStampState {
    scopes: Vec<WaveStampScope>,
    /// Unified wave-scoped `WaveLstatKind` table (including `Symlink(fp)`),
    /// evicted on `CargoWaveGuard::drop` for any path no longer owned by an
    /// active scope.
    stamp_lstats: FxHashMap<PathBuf, WaveLstatKind>,
    /// Process-wide cross-workspace `WaveLstatKind` table active exclusively
    /// during single-shot read-only `vci plan` / `vci explain` commands when
    /// `VCI_PLAN_RECHECK` is unset; bypassed under `VCI_PLAN_RECHECK=1` and
    /// explicitly evicted on `vci run` (`run_collect`) and cache-dir mutations.
    process_wave_lstats: FxHashMap<PathBuf, WaveLstatKind>,
    /// Wave-scoped `readlink(2)` cache sharing symlink targets, `ENOENT`, and
    /// `EINVAL` (non-symlink) observations across sibling workspaces in the
    /// active wave (including isolated `recheck_cargo_probe_wave` scopes).
    wave_readlinks: FxHashMap<PathBuf, WaveReadlinkProbe>,
    /// Verified non-racy parent directory `DirFingerprint`s recorded within the
    /// active wave so direct child `Absent`/`RegularFile`/`DirNonSymlink`
    /// probes fold without extra `statx` syscalls (strictly bypassed under
    /// `VCI_PLAN_RECHECK=1`).
    verified_dir_fps: FxHashMap<PathBuf, StatFingerprint>,
    /// Wave-shared open parent directory descriptors (`O_PATH | O_DIRECTORY |
    /// O_NOFOLLOW | O_CLOEXEC`) keyed by strict parent directory of active
    /// wave scopes so sibling workspaces share one ancestor fd and issue short
    /// relative `newfstatat(dir_fd, rel, AT_SYMLINK_NOFOLLOW)` probes.
    #[cfg(target_os = "linux")]
    parent_dir_fds: Vec<(PathBuf, Option<Arc<std::fs::File>>)>,
}

impl WaveStampState {
    fn evict_unowned(&mut self, is_recheck: bool) {
        if is_recheck {
            if self.scopes.is_empty() {
                self.process_wave_lstats.clear();
            }
        } else if !cargo_plan_snapshot_wave_active() {
            self.process_wave_lstats.clear();
        }
        if self.scopes.is_empty() {
            self.stamp_lstats.clear();
            self.wave_readlinks.clear();
            self.verified_dir_fps.clear();
            #[cfg(target_os = "linux")]
            self.parent_dir_fds.clear();
            return;
        }
        let scopes = &self.scopes;
        self.stamp_lstats
            .retain(|path, _| scopes.iter().any(|s| s.owns_stamp_path(path)));
        self.wave_readlinks
            .retain(|path, _| scopes.iter().any(|s| s.owns_stamp_path(path)));
        self.verified_dir_fps
            .retain(|path, _| scopes.iter().any(|s| s.owns_stamp_path(path)));
        #[cfg(target_os = "linux")]
        self.parent_dir_fds
            .retain(|(dir, _)| scopes.iter().any(|s| s.owns_stamp_path(dir)));
    }
}

#[cfg(test)]
enum WaveStampLookup {
    Hit(WaveStampLstat),
    OwnedMiss,
    Unowned,
}

enum WaveStampKindLookup {
    Hit(WaveLstatKind),
    OwnedMiss,
    Unowned,
}

#[derive(Debug, Default)]
struct CargoProbeWaveState {
    next_id: u64,
    active_scopes: Vec<WaveScope>,
    dot_cargo: FxHashMap<Utf8PathBuf, DotCargoDirProbe>,
    dot_cargo_configs: FxHashMap<Utf8PathBuf, WaveDotCargoDirConfigs>,
    dot_git: FxHashMap<Utf8PathBuf, DotGitEntryProbe>,
    plain_commondir_absent: FxHashMap<Utf8PathBuf, bool>,
    toolchain_dir_files: FxHashMap<Utf8PathBuf, Option<SharedToolchainDirFiles>>,
    enclosing_cargo_toml_absent: FxHashMap<Utf8PathBuf, bool>,
    cargo_home_configs: FxHashMap<PathBuf, CargoHomeProbeList>,
    cargo_home_canon: FxHashMap<PathBuf, Option<PathBuf>>,
    rustup_settings: FxHashMap<PathBuf, Option<RawRustupSettings>>,
    direct_toolchain_core: FxHashMap<DirectToolchainCacheKey, Option<ResolvedDirectToolchainCore>>,
    bin_info: FxHashMap<WaveBinKey, SharedBinInfo>,
    /// Per-wave `$PATH` / explicit-path binary lookup memo storing both
    /// resolved entries and `None` (`ENOENT`) misses so multi-workspace and
    /// multi-unit waves do not re-walk `$PATH` or re-`statx` missing binaries.
    bin_path_memo: FxHashMap<CargoBinCacheKey, Option<ResolvedCargoBin>>,
    vci_cache_dir_canon: FxHashMap<Utf8PathBuf, WaveCanonVciDir>,
    cache_bucket: FxHashMap<(Utf8PathBuf, &'static str), WaveBucketProbe>,
    cache_root_exists: FxHashMap<Utf8PathBuf, bool>,
    direct_versions_read: FxHashMap<WaveDirectVersionsKey, WaveDirectVersionsEntry>,
    direct_versions_written: FxHashSet<(Utf8PathBuf, String)>,
    /// Wave-shared verified native binary identities keyed by canonical ELF
    /// path (`native_binary_identity_from_canonical`).
    native_binary_ids: FxHashMap<PathBuf, WaveNativeBinaryEntry>,
    /// Wave-shared immutable toolchain probe outputs (`cargo -vV`,
    /// `rustc -vV`, `rustc --print sysroot --print cfg`, etc.).
    tool_probe_outputs: FxHashMap<WaveToolProbeKey, WaveToolProbeEntry>,
    /// Wave-shared `sysroot` directory stat fingerprints.
    sysroot_stats: FxHashMap<Utf8PathBuf, WaveSysrootStatEntry>,
    /// Wave-shared `<sysroot>/lib/rustlib` verification and canonical sysroot.
    sysroot_rustlib_canon: FxHashMap<Utf8PathBuf, WaveSysrootRustlibEntry>,
    /// Cache bucket directories already verified/created for writing in this wave.
    created_cache_buckets: FxHashSet<Utf8PathBuf>,
    /// Wave-shared `cargo-probe-v2` cache reads keyed by `(bucket_dir, key)`.
    probe_cache_reads: FxHashMap<(Utf8PathBuf, String), Option<Probe>>,
    /// Portable `cargo-probe-v2` cache keys already claimed or written in this
    /// wave, optionally linked to the owning adapter's background-write scope so
    /// peer adapters that skip duplicate writes still flush deterministically.
    probe_cache_written: FxHashMap<(Utf8PathBuf, String), Option<Arc<CargoBgScopeState>>>,
}

#[derive(Debug)]
enum ProbeWriteClaim {
    Claimed,
    AlreadyWritten(Option<Arc<CargoBgScopeState>>),
}

impl CargoProbeWaveState {
    fn clear_all(&mut self) {
        self.dot_cargo.clear();
        self.dot_cargo_configs.clear();
        self.dot_git.clear();
        self.plain_commondir_absent.clear();
        self.toolchain_dir_files.clear();
        self.enclosing_cargo_toml_absent.clear();
        self.cargo_home_configs.clear();
        self.cargo_home_canon.clear();
        self.rustup_settings.clear();
        self.direct_toolchain_core.clear();
        self.bin_info.clear();
        self.bin_path_memo.clear();
        self.vci_cache_dir_canon.clear();
        self.cache_bucket.clear();
        self.cache_root_exists.clear();
        self.direct_versions_read.clear();
        self.direct_versions_written.clear();
        self.native_binary_ids.clear();
        self.tool_probe_outputs.clear();
        self.sysroot_stats.clear();
        self.sysroot_rustlib_canon.clear();
        self.created_cache_buckets.clear();
        self.probe_cache_reads.clear();
        self.probe_cache_written.clear();
    }

    fn evict_unowned(&mut self) {
        if self.active_scopes.is_empty() {
            self.clear_all();
            return;
        }
        let scopes = &self.active_scopes;
        self.dot_cargo
            .retain(|dir, _| scopes.iter().any(|s| s.project_dir.starts_with(dir)));
        self.dot_cargo_configs
            .retain(|dir, _| scopes.iter().any(|s| s.project_dir.starts_with(dir)));
        self.dot_git
            .retain(|dir, _| scopes.iter().any(|s| s.project_dir.starts_with(dir)));
        self.plain_commondir_absent
            .retain(|root, _| scopes.iter().any(|s| s.project_dir.starts_with(root)));
        self.toolchain_dir_files
            .retain(|dir, _| scopes.iter().any(|s| s.project_dir.starts_with(dir)));
        self.enclosing_cargo_toml_absent
            .retain(|dir, _| scopes.iter().any(|s| s.project_dir.starts_with(dir)));
        self.cargo_home_configs.retain(|ch, _| {
            scopes
                .iter()
                .any(|s| s.cargo_home.as_deref() == Some(ch.as_path()))
        });
        self.cargo_home_canon.retain(|ch, _| {
            scopes
                .iter()
                .any(|s| s.cargo_home.as_deref() == Some(ch.as_path()))
        });
        self.rustup_settings.retain(|path, _| {
            path.parent()
                .is_some_and(|rh| scopes.iter().any(|s| s.rustup_home.as_deref() == Some(rh)))
        });
        self.direct_toolchain_core.retain(|k, _| {
            k.tc_dir
                .parent()
                .is_some_and(|rh| scopes.iter().any(|s| s.rustup_home.as_deref() == Some(rh)))
        });
        self.bin_info
            .retain(|k, _| scopes.iter().any(|s| &s.bin_key == k));
        self.bin_path_memo.retain(|k, entry| {
            scopes.iter().any(|s| {
                s.bin_key.path_env == k.path_env
                    || entry
                        .as_ref()
                        .is_some_and(|e| s.owns_binary_path(&e.resolved))
                    || s.owns_binary_path(Path::new(&k.program))
            })
        });
        self.vci_cache_dir_canon
            .retain(|vci_dir, _| scopes.iter().any(|s| s.matches_cache_root(vci_dir)));
        self.cache_bucket
            .retain(|(root, _), _| scopes.iter().any(|s| s.matches_cache_root(root)));
        self.cache_root_exists
            .retain(|root, _| scopes.iter().any(|s| s.matches_cache_root(root)));
        self.direct_versions_read.retain(|k, _| {
            k.bucket_dir
                .parent()
                .is_some_and(|root| scopes.iter().any(|s| s.matches_cache_root(root)))
        });
        self.direct_versions_written.retain(|(bucket_dir, _)| {
            bucket_dir
                .parent()
                .is_some_and(|root| scopes.iter().any(|s| s.matches_cache_root(root)))
        });
        self.native_binary_ids.retain(|canon, entry| {
            scopes.iter().any(|s| {
                s.owns_binary_path(canon) || entry.owners.iter().any(|o| s.owns_binary_path(o))
            })
        });
        self.tool_probe_outputs.retain(|k, entry| {
            scopes.iter().any(|s| {
                entry.owner_bin_keys.contains(&s.bin_key) || s.owns_binary_path(&k.canonical_bin)
            })
        });
        self.sysroot_stats.retain(|sr, entry| {
            scopes.iter().any(|s| {
                s.owns_binary_path(sr.as_std_path()) || entry.owner_bin_keys.contains(&s.bin_key)
            })
        });
        self.sysroot_rustlib_canon.retain(|sr, entry| {
            scopes.iter().any(|s| {
                s.owns_binary_path(sr.as_std_path()) || entry.owner_bin_keys.contains(&s.bin_key)
            })
        });
        self.created_cache_buckets.retain(|bucket_dir| {
            bucket_dir
                .parent()
                .is_some_and(|root| scopes.iter().any(|s| s.matches_cache_root(root)))
        });
        self.probe_cache_reads.retain(|(bucket_dir, _), _| {
            bucket_dir
                .parent()
                .is_some_and(|root| scopes.iter().any(|s| s.matches_cache_root(root)))
        });
        self.probe_cache_written.retain(|(bucket_dir, _), _| {
            bucket_dir
                .parent()
                .is_some_and(|root| scopes.iter().any(|s| s.matches_cache_root(root)))
        });
    }
}

/// Scope-refcounted concurrent probe wave cache shared across parallel Cargo
/// workspaces inside one `vci plan`/`vci run` invocation. Every cached entry
/// has an exact scope-ownership predicate and is evicted immediately when its
/// owning [`CargoWaveGuard`] drops (and cleared completely when the wave ends),
/// so sequential adapter calls and parallel unit tests in distinct directories
/// never observe stale filesystem metadata.
struct CargoProbeWave {
    is_recheck: bool,
    state: RwLock<CargoProbeWaveState>,
    stamp_state: RwLock<WaveStampState>,
    has_active_scope: AtomicBool,
    has_overlapping_roots: AtomicBool,
    #[cfg(target_os = "linux")]
    has_open_parent_fds: AtomicBool,
}

impl CargoProbeWave {
    fn new(is_recheck: bool) -> Self {
        Self {
            is_recheck,
            state: RwLock::new(CargoProbeWaveState::default()),
            stamp_state: RwLock::new(WaveStampState::default()),
            has_active_scope: AtomicBool::new(false),
            has_overlapping_roots: AtomicBool::new(false),
            #[cfg(target_os = "linux")]
            has_open_parent_fds: AtomicBool::new(false),
        }
    }

    #[inline]
    fn snapshot_active(&self) -> bool {
        if self.is_recheck {
            cargo_recheck_plan_wave_active()
        } else {
            cargo_plan_snapshot_wave_active()
        }
    }

    fn refresh_scope_flags(&self, scopes: &[WaveScope]) {
        self.has_active_scope
            .store(!scopes.is_empty(), Ordering::Release);
        let mut overlaps = false;
        for (i, a) in scopes.iter().enumerate() {
            for b in &scopes[i + 1..] {
                if a.overlaps_roots(b) {
                    overlaps = true;
                    break;
                }
            }
            if overlaps {
                break;
            }
        }
        self.has_overlapping_roots
            .store(overlaps, Ordering::Release);
    }

    fn has_active_scope_fast(&self) -> bool {
        !cargo_wave_disabled() && self.has_active_scope.load(Ordering::Acquire)
    }

    fn has_overlapping_roots(&self) -> bool {
        !cargo_wave_disabled() && self.has_overlapping_roots.load(Ordering::Acquire)
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, CargoProbeWaveState> {
        self.state.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, CargoProbeWaveState> {
        self.state.write().unwrap_or_else(|e| e.into_inner())
    }

    fn stamp_read(&self) -> std::sync::RwLockReadGuard<'_, WaveStampState> {
        self.stamp_state.read().unwrap_or_else(|e| e.into_inner())
    }

    fn stamp_write(&self) -> std::sync::RwLockWriteGuard<'_, WaveStampState> {
        self.stamp_state.write().unwrap_or_else(|e| e.into_inner())
    }

    fn enter(&self, project_dir: &Utf8Path, cargo: &OsStr, env: &ChildEnv) -> CargoWaveGuard {
        let mut cache_roots = Vec::with_capacity(3);
        if let Some(r) = cargo_explicit_xdg_cache_root(env) {
            push_unique_utf8(&mut cache_roots, r.join("vci"));
        }
        if let Some(r) = cargo_default_user_cache_root(env) {
            push_unique_utf8(&mut cache_roots, r.join("vci"));
        }
        let bin_key = WaveBinKey {
            cargo: cargo.to_os_string(),
            path_env: CargoAdapter::child_var(env, "PATH"),
            rustc_env: CargoAdapter::child_var(env, "RUSTC"),
        };
        let ch = cargo_home(env);
        let rh = rustup_home(env);
        let mut canon_roots: Vec<PathBuf> = Vec::with_capacity(cache_roots.len() + 3);
        canon_roots.push(project_dir.as_std_path().to_path_buf());
        if let Some(ref p) = ch {
            canon_roots.push(p.clone());
        }
        if let Some(ref p) = rh {
            canon_roots.push(p.clone());
        }
        for r in &cache_roots {
            canon_roots.push(r.as_std_path().to_path_buf());
        }
        let mut stamp_bin_dirs: Vec<PathBuf> = Vec::new();
        let push_bin_dir = |dirs: &mut Vec<PathBuf>, p: &Path| {
            if p.is_absolute()
                && p != Path::new("/")
                && p != Path::new("/usr")
                && p != Path::new("/usr/bin")
                && p != Path::new("/bin")
                && !dirs.iter().any(|d| d.as_path() == p)
            {
                dirs.push(p.to_path_buf());
            }
        };
        if let Some(par) = Path::new(cargo).parent() {
            push_bin_dir(&mut stamp_bin_dirs, par);
        }
        if let Some(ref rustc) = bin_key.rustc_env
            && let Some(par) = Path::new(rustc).parent()
        {
            push_bin_dir(&mut stamp_bin_dirs, par);
        }
        let stamp_ch = ch.clone();
        let stamp_rh = rh.clone();
        let stamp_cache_roots: Vec<PathBuf> = cache_roots
            .iter()
            .map(|r| r.as_std_path().to_path_buf())
            .collect();
        let stamp_bin_key = bin_key.clone();
        let mut st = self.write();
        st.next_id = st.next_id.wrapping_add(1);
        let id = st.next_id;
        st.active_scopes.push(WaveScope {
            id,
            project_dir: project_dir.to_owned(),
            workspace_roots: Vec::new(),
            cargo_home: ch,
            rustup_home: rh,
            bin_key,
            cache_roots,
        });
        self.refresh_scope_flags(&st.active_scopes);
        drop(st);
        {
            let mut sst = self.stamp_write();
            let mut inherited_sysroots: Vec<PathBuf> = Vec::new();
            let mut inherited_extra_roots: Vec<PathBuf> = Vec::new();
            for existing in &sst.scopes {
                let shares_toolchain = stamp_rh
                    .as_deref()
                    .is_some_and(|rh| existing.rustup_home.as_deref() == Some(rh))
                    || existing.bin_key.as_ref() == Some(&stamp_bin_key);
                let shares_cargo_home = stamp_ch
                    .as_deref()
                    .is_some_and(|ch| existing.cargo_home.as_deref() == Some(ch));
                if shares_toolchain {
                    for sr in &existing.sysroots {
                        if !inherited_sysroots.iter().any(|s| s == sr) {
                            inherited_sysroots.push(sr.clone());
                        }
                    }
                    for bd in &existing.bin_dirs {
                        if !stamp_bin_dirs.iter().any(|d| d == bd) {
                            stamp_bin_dirs.push(bd.clone());
                        }
                    }
                }
                if shares_cargo_home {
                    for er in &existing.extra_roots {
                        if !inherited_extra_roots.iter().any(|e| e == er) {
                            inherited_extra_roots.push(er.clone());
                        }
                    }
                }
            }
            sst.scopes.push(WaveStampScope {
                id,
                project_dir: project_dir.as_std_path().to_path_buf(),
                workspace_roots: Vec::new(),
                cargo_home: stamp_ch,
                rustup_home: stamp_rh,
                bin_key: Some(stamp_bin_key),
                sysroots: inherited_sysroots,
                bin_dirs: stamp_bin_dirs,
                cache_roots: stamp_cache_roots,
                extra_roots: inherited_extra_roots,
            });
        }
        let canon_wave = if self.is_recheck {
            CanonWaveGuard::recheck_bypass()
        } else {
            CanonWaveGuard::enter(canon_roots)
        };
        CargoWaveGuard {
            id: Some(id),
            recheck: self.is_recheck,
            _canon_wave: canon_wave,
        }
    }

    fn exit(&self, id: u64) {
        {
            let mut st = self.write();
            if let Some(pos) = st.active_scopes.iter().position(|s| s.id == id) {
                st.active_scopes.swap_remove(pos);
            }
            self.refresh_scope_flags(&st.active_scopes);
            st.evict_unowned();
        }
        let mut sst = self.stamp_write();
        if let Some(pos) = sst.scopes.iter().position(|s| s.id == id) {
            sst.scopes.swap_remove(pos);
        }
        sst.evict_unowned(self.is_recheck);
        #[cfg(target_os = "linux")]
        self.has_open_parent_fds.store(
            sst.parent_dir_fds.iter().any(|(_, fd)| fd.is_some()),
            Ordering::Release,
        );
    }

    fn register_cache_root(&self, project_dir: &Utf8Path, root: &Utf8Path) {
        if cargo_wave_disabled() {
            return;
        }
        let repo_parent = root
            .parent()
            .filter(|p| p.file_name() == Some(".git"))
            .and_then(Utf8Path::parent);
        let mut matched_ids = Vec::new();
        {
            let mut st = self.write();
            for scope in &mut st.active_scopes {
                let matches = scope.project_dir == project_dir
                    || repo_parent.is_some_and(|rp| {
                        path_starts_with_fast(scope.project_dir.as_std_path(), rp.as_std_path())
                    });
                if matches && !scope.matches_cache_root(root) {
                    scope.cache_roots.push(root.to_owned());
                    matched_ids.push(scope.id);
                }
            }
        }
        if !matched_ids.is_empty() {
            let root_pb = root.as_std_path().to_path_buf();
            let mut sst = self.stamp_write();
            for scope in &mut sst.scopes {
                if matched_ids.contains(&scope.id)
                    && !scope.cache_roots.iter().any(|r| r == &root_pb)
                {
                    scope.cache_roots.push(root_pb.clone());
                }
            }
        }
    }

    fn register_workspace_root(&self, project_dir: &Utf8Path, ws_root: &Utf8Path) {
        if cargo_wave_disabled() || ws_root == project_dir {
            return;
        }
        let mut matched_ids = Vec::new();
        {
            let mut st = self.write();
            let mut changed = false;
            for scope in &mut st.active_scopes {
                if scope.project_dir == project_dir
                    && !scope.workspace_roots.iter().any(|w| w == ws_root)
                {
                    scope.workspace_roots.push(ws_root.to_owned());
                    matched_ids.push(scope.id);
                    changed = true;
                }
            }
            if changed {
                self.refresh_scope_flags(&st.active_scopes);
            }
        }
        if !matched_ids.is_empty() {
            let ws_pb = ws_root.as_std_path().to_path_buf();
            let mut sst = self.stamp_write();
            for scope in &mut sst.scopes {
                if matched_ids.contains(&scope.id)
                    && !scope.workspace_roots.iter().any(|w| w == &ws_pb)
                {
                    scope.workspace_roots.push(ws_pb.clone());
                }
            }
        }
    }

    fn register_sysroot_for(&self, project_dir: &Utf8Path, sysroot: &Path) {
        if cargo_wave_disabled()
            || !self.has_active_scope_fast()
            || !sysroot.is_absolute()
            || sysroot == Path::new("/")
            || sysroot == Path::new("/usr")
        {
            return;
        }
        let proj = project_dir.as_std_path();
        let mut sst = self.stamp_write();
        let (owner_rh, owner_bin_key) = sst
            .scopes
            .iter()
            .find(|s| s.project_dir.as_path() == proj)
            .map(|s| (s.rustup_home.clone(), s.bin_key.clone()))
            .unwrap_or((None, None));
        for scope in &mut sst.scopes {
            let matches = scope.project_dir.as_path() == proj
                || owner_rh
                    .as_deref()
                    .is_some_and(|rh| scope.rustup_home.as_deref() == Some(rh))
                || owner_bin_key
                    .as_ref()
                    .is_some_and(|bk| scope.bin_key.as_ref() == Some(bk));
            if matches && !scope.sysroots.iter().any(|sr| sr.as_path() == sysroot) {
                scope.sysroots.push(sysroot.to_path_buf());
            }
        }
    }

    fn register_bin_dir_for_bin_key(&self, bin_key: &WaveBinKey, bin_dir: &Path) {
        if cargo_wave_disabled()
            || !self.has_active_scope_fast()
            || !bin_dir.is_absolute()
            || bin_dir == Path::new("/")
            || bin_dir == Path::new("/usr")
            || bin_dir == Path::new("/usr/bin")
            || bin_dir == Path::new("/bin")
        {
            return;
        }
        let mut sst = self.stamp_write();
        for scope in &mut sst.scopes {
            if scope.bin_key.as_ref() == Some(bin_key)
                && !scope.bin_dirs.iter().any(|bd| bd.as_path() == bin_dir)
            {
                scope.bin_dirs.push(bin_dir.to_path_buf());
            }
        }
    }

    fn lookup_stamp_lstat_kind(&self, path: &Path) -> WaveStampKindLookup {
        if cargo_wave_disabled() {
            return WaveStampKindLookup::Unowned;
        }
        let plan_snapshot = self.snapshot_active();
        let st = self.stamp_read();
        if !st.scopes.is_empty()
            && let Some(exact) = st.stamp_lstats.get(path)
        {
            return WaveStampKindLookup::Hit(exact.clone());
        }
        if plan_snapshot && let Some(exact) = st.process_wave_lstats.get(path) {
            return WaveStampKindLookup::Hit(exact.clone());
        }
        let owned_by_scope =
            !st.scopes.is_empty() && st.scopes.iter().any(|s| s.owns_stamp_path(path));
        if !owned_by_scope && !plan_snapshot {
            return WaveStampKindLookup::Unowned;
        }
        // Fold descendants of any wave-owned / process-wave ancestor already
        // known absent (`NotFound`) without issuing redundant `ENOENT` probes.
        for anc in path.ancestors().skip(1) {
            if owned_by_scope && st.scopes.iter().any(|s| s.owns_stamp_path(anc)) {
                match st.stamp_lstats.get(anc) {
                    Some(WaveLstatKind::NotFound) => {
                        return WaveStampKindLookup::Hit(WaveLstatKind::NotFound);
                    }
                    Some(WaveLstatKind::Dir(_)) => break,
                    _ => {}
                }
            }
            if plan_snapshot {
                match st.process_wave_lstats.get(anc) {
                    Some(WaveLstatKind::NotFound) => {
                        return WaveStampKindLookup::Hit(WaveLstatKind::NotFound);
                    }
                    Some(WaveLstatKind::Dir(_)) => break,
                    _ => {}
                }
            } else if !owned_by_scope {
                break;
            }
        }
        drop(st);
        if plan_snapshot && let Some(snap) = lookup_plan_snapshot_lstat_kind(path) {
            return WaveStampKindLookup::Hit(snap);
        }
        WaveStampKindLookup::OwnedMiss
    }

    #[cfg(test)]
    fn lookup_stamp_lstat(&self, path: &Path) -> WaveStampLookup {
        match self.lookup_stamp_lstat_kind(path) {
            WaveStampKindLookup::Hit(kind) => WaveStampLookup::Hit(kind.to_stamp_lstat()),
            WaveStampKindLookup::OwnedMiss => WaveStampLookup::OwnedMiss,
            WaveStampKindLookup::Unowned => WaveStampLookup::Unowned,
        }
    }

    fn insert_stamp_lstat_kind(
        &self,
        path: &Path,
        val: &WaveLstatKind,
        allow_plan_snapshot_enoent: bool,
    ) {
        if cargo_wave_disabled() {
            return;
        }
        let plan_snapshot = self.snapshot_active();
        {
            let mut st = self.stamp_write();
            if st.scopes.iter().any(|s| s.owns_stamp_path(path)) {
                if st.stamp_lstats.len() >= MAX_WAVE_STAMP_LSTATS
                    && !st.stamp_lstats.contains_key(path)
                {
                    st.stamp_lstats.clear();
                }
                st.stamp_lstats.insert(path.to_path_buf(), val.clone());
            }
            if plan_snapshot {
                if st.process_wave_lstats.len() >= MAX_WAVE_STAMP_LSTATS
                    && !st.process_wave_lstats.contains_key(path)
                {
                    st.process_wave_lstats.clear();
                }
                st.process_wave_lstats
                    .insert(path.to_path_buf(), val.clone());
            }
        }
        if plan_snapshot {
            seed_plan_snapshot_lstat_kind(path, val, allow_plan_snapshot_enoent);
        }
    }

    fn insert_stamp_lstat(&self, path: &Path, val: &WaveStampLstat) {
        let kind = WaveLstatKind::from_stamp_lstat(val);
        self.insert_stamp_lstat_kind(path, &kind, true);
    }

    fn evict_stamp_lstat_paths(&self, paths: &[&Path]) {
        if paths.is_empty() {
            return;
        }
        let mut st = self.stamp_write();
        for p in paths {
            st.stamp_lstats.remove(*p);
            st.process_wave_lstats.remove(*p);
            st.wave_readlinks.remove(*p);
            st.verified_dir_fps.remove(*p);
        }
    }

    fn evict_process_wave_lstats(&self) {
        let mut st = self.stamp_write();
        st.process_wave_lstats.clear();
        if st.scopes.is_empty() {
            st.stamp_lstats.clear();
            st.wave_readlinks.clear();
            st.verified_dir_fps.clear();
        }
    }

    fn lookup_wave_readlink(&self, path: &Path) -> Option<WaveReadlinkProbe> {
        if !self.has_active_scope_fast() {
            return None;
        }
        let st = self.stamp_read();
        if st.scopes.is_empty() || !st.scopes.iter().any(|s| s.owns_stamp_path(path)) {
            return None;
        }
        st.wave_readlinks.get(path).cloned()
    }

    fn insert_wave_readlink(&self, path: &Path, val: &WaveReadlinkProbe) {
        if !self.has_active_scope_fast() {
            return;
        }
        let mut st = self.stamp_write();
        if st.scopes.is_empty() || !st.scopes.iter().any(|s| s.owns_stamp_path(path)) {
            return;
        }
        if st.wave_readlinks.len() >= MAX_WAVE_STAMP_LSTATS && !st.wave_readlinks.contains_key(path)
        {
            st.wave_readlinks.clear();
        }
        st.wave_readlinks.insert(path.to_path_buf(), val.clone());
    }

    fn record_verified_dir_fp(&self, dir: &Path, fp: &StatFingerprint) {
        if cargo_wave_disabled() {
            return;
        }
        let plan_snapshot = self.snapshot_active();
        let kind = WaveLstatKind::Dir(fp.clone());
        {
            let mut st = self.stamp_write();
            let owned = st.scopes.iter().any(|s| s.owns_stamp_path(dir));
            if owned {
                if st.verified_dir_fps.len() >= MAX_WAVE_STAMP_LSTATS
                    && !st.verified_dir_fps.contains_key(dir)
                {
                    st.verified_dir_fps.clear();
                }
                st.verified_dir_fps.insert(dir.to_path_buf(), fp.clone());
                if st.stamp_lstats.get(dir) != Some(&kind) {
                    if st.stamp_lstats.len() >= MAX_WAVE_STAMP_LSTATS
                        && !st.stamp_lstats.contains_key(dir)
                    {
                        st.stamp_lstats.clear();
                    }
                    st.stamp_lstats.insert(dir.to_path_buf(), kind.clone());
                }
            }
            if plan_snapshot && st.process_wave_lstats.get(dir) != Some(&kind) {
                if st.process_wave_lstats.len() >= MAX_WAVE_STAMP_LSTATS
                    && !st.process_wave_lstats.contains_key(dir)
                {
                    st.process_wave_lstats.clear();
                }
                st.process_wave_lstats
                    .insert(dir.to_path_buf(), kind.clone());
            }
        }
        if plan_snapshot {
            seed_plan_snapshot_lstat_kind(dir, &kind, false);
        }
    }

    fn is_verified_dir_fp(&self, dir: &Path, expected: &StatFingerprint) -> bool {
        if cargo_wave_disabled() {
            return false;
        }
        let st = self.stamp_read();
        if !st.scopes.iter().any(|s| s.owns_stamp_path(dir)) {
            return false;
        }
        st.verified_dir_fps.get(dir) == Some(expected)
    }

    fn has_any_stamp_under_root(&self, root: &Path) -> bool {
        if cargo_wave_disabled() {
            return false;
        }
        let active = self.has_active_scope_fast();
        let plan_snapshot = self.snapshot_active();
        if !active && !plan_snapshot {
            return false;
        }
        let st = self.stamp_read();
        (active
            && st
                .stamp_lstats
                .keys()
                .any(|k| k.as_path() != root && path_starts_with_fast(k, root)))
            || (plan_snapshot
                && st
                    .process_wave_lstats
                    .keys()
                    .any(|k| k.as_path() != root && path_starts_with_fast(k, root)))
    }

    fn record_stamps_batch(
        &self,
        lstats: &[(PathBuf, WaveStampLstat)],
        verified_dirs: &[(PathBuf, StatFingerprint)],
    ) {
        if cargo_wave_disabled() || (lstats.is_empty() && verified_dirs.is_empty()) {
            return;
        }
        let plan_snapshot = self.snapshot_active();
        {
            let mut st = self.stamp_write();
            if st.scopes.is_empty() && !plan_snapshot {
                return;
            }
            for (path, val) in lstats {
                let kind = WaveLstatKind::from_stamp_lstat(val);
                if st.scopes.iter().any(|s| s.owns_stamp_path(path)) {
                    if st.stamp_lstats.len() >= MAX_WAVE_STAMP_LSTATS
                        && !st.stamp_lstats.contains_key(path)
                    {
                        st.stamp_lstats.clear();
                    }
                    st.stamp_lstats.insert(path.clone(), kind.clone());
                }
                if plan_snapshot {
                    if st.process_wave_lstats.len() >= MAX_WAVE_STAMP_LSTATS
                        && !st.process_wave_lstats.contains_key(path)
                    {
                        st.process_wave_lstats.clear();
                    }
                    st.process_wave_lstats.insert(path.clone(), kind);
                }
            }
            for (dir, fp) in verified_dirs {
                let kind = WaveLstatKind::Dir(fp.clone());
                if st.scopes.iter().any(|s| s.owns_stamp_path(dir)) {
                    if st.verified_dir_fps.len() >= MAX_WAVE_STAMP_LSTATS
                        && !st.verified_dir_fps.contains_key(dir)
                    {
                        st.verified_dir_fps.clear();
                    }
                    st.verified_dir_fps.insert(dir.clone(), fp.clone());
                    if st.stamp_lstats.get(dir) != Some(&kind) {
                        if st.stamp_lstats.len() >= MAX_WAVE_STAMP_LSTATS
                            && !st.stamp_lstats.contains_key(dir)
                        {
                            st.stamp_lstats.clear();
                        }
                        st.stamp_lstats.insert(dir.clone(), kind.clone());
                    }
                }
                if plan_snapshot && st.process_wave_lstats.get(dir) != Some(&kind) {
                    if st.process_wave_lstats.len() >= MAX_WAVE_STAMP_LSTATS
                        && !st.process_wave_lstats.contains_key(dir)
                    {
                        st.process_wave_lstats.clear();
                    }
                    st.process_wave_lstats.insert(dir.clone(), kind);
                }
            }
        }
        if plan_snapshot {
            for (path, val) in lstats {
                seed_plan_snapshot_lstat_kind(path, &WaveLstatKind::from_stamp_lstat(val), true);
            }
            for (dir, fp) in verified_dirs {
                seed_plan_snapshot_lstat_kind(dir, &WaveLstatKind::Dir(fp.clone()), false);
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn resolve_already_open_stamp_parent_fd<'a>(
        &self,
        path: &'a Path,
    ) -> Option<(Arc<std::fs::File>, &'a [u8])> {
        use std::os::unix::ffi::OsStrExt as _;

        if !self.has_open_parent_fds.load(Ordering::Acquire) || !self.has_active_scope_fast() {
            return None;
        }
        let st = self.stamp_read();
        if st.parent_dir_fds.is_empty() {
            return None;
        }
        let mut best: Option<(&Path, &Arc<std::fs::File>)> = None;
        for (dir, fd_opt) in &st.parent_dir_fds {
            let Some(fd) = fd_opt.as_ref() else {
                continue;
            };
            if path_starts_with_fast(path, dir)
                && path != dir
                && best.is_none_or(|(cur, _)| {
                    dir.as_os_str().as_bytes().len() > cur.as_os_str().as_bytes().len()
                })
            {
                best = Some((dir.as_path(), fd));
            }
        }
        let (dir, fd) = best?;
        let rel = path.strip_prefix(dir).ok()?.as_os_str().as_bytes();
        (!rel.is_empty()).then(|| (Arc::clone(fd), rel))
    }

    #[cfg(target_os = "linux")]
    fn resolve_or_open_stamp_parent_fd<'a>(
        &self,
        path: &'a Path,
    ) -> Option<(Arc<std::fs::File>, &'a [u8])> {
        use std::os::unix::ffi::OsStrExt as _;

        if !self.has_active_scope_fast() {
            return None;
        }
        let candidate_parent: Option<PathBuf> = {
            let st = self.stamp_read();
            if st.scopes.is_empty() {
                return None;
            }
            // Pick the deepest strict parent of any active scope that is a strict
            // ancestor of `path` (and not `/`). Computing this before consulting
            // `parent_dir_fds` guarantees deterministic parent selection even when
            // unrelated scopes share a shallower ancestor (e.g. `/tmp`) and keeps
            // the opened fd strictly above every workspace root so replacing a
            // workspace root itself with a symlink is still caught by `fstatat`.
            let mut best_parent: Option<&Path> = None;
            for s in &st.scopes {
                if !s.owns_stamp_path(path) {
                    continue;
                }
                for root in std::iter::once(s.project_dir.as_path())
                    .chain(s.workspace_roots.iter().map(PathBuf::as_path))
                {
                    if let Some(par) = root.parent()
                        && par.as_os_str().as_bytes().len() > 1
                        && path.starts_with(par)
                        && path != par
                        && best_parent.is_none_or(|cur| {
                            par.as_os_str().as_bytes().len() > cur.as_os_str().as_bytes().len()
                        })
                    {
                        best_parent = Some(par);
                    }
                }
            }
            let parent = best_parent?;
            if let Some((_, fd_opt)) = st
                .parent_dir_fds
                .iter()
                .find(|(d, _)| d.as_path() == parent)
            {
                let fd = fd_opt.as_ref().map(Arc::clone)?;
                let rel = path.strip_prefix(parent).ok()?.as_os_str().as_bytes();
                return (!rel.is_empty()).then_some((fd, rel));
            }
            Some(parent.to_path_buf())
        };

        let parent = candidate_parent?;
        let mut st = self.stamp_write();
        if !st.scopes.iter().any(|s| s.owns_stamp_path(path)) {
            return None;
        }
        if let Some((_, existing)) = st.parent_dir_fds.iter().find(|(d, _)| d == &parent) {
            let fd = existing.as_ref().map(Arc::clone)?;
            let rel = path.strip_prefix(&parent).ok()?.as_os_str().as_bytes();
            return (!rel.is_empty()).then_some((fd, rel));
        }
        // Single-flight the `O_PATH` open under the write lock so parallel
        // sibling workspaces in a wave open their shared ancestor exactly once.
        let opened = open_dir_opath_nofollow(&parent).map(Arc::new);
        if st.parent_dir_fds.len() < 256 {
            st.parent_dir_fds.push((parent.clone(), opened.clone()));
            if opened.is_some() {
                self.has_open_parent_fds.store(true, Ordering::Release);
            }
        }
        let fd = opened?;
        let rel = path.strip_prefix(&parent).ok()?.as_os_str().as_bytes();
        (!rel.is_empty()).then_some((fd, rel))
    }

    #[cfg(test)]
    fn contains_stamp_lstat(&self, path: &Path) -> bool {
        self.stamp_read().stamp_lstats.contains_key(path)
    }

    #[cfg(test)]
    fn contains_verified_dir_fp(&self, dir: &Path) -> bool {
        self.stamp_read().verified_dir_fps.contains_key(dir)
    }

    #[cfg(all(target_os = "linux", test))]
    fn has_parent_dir_fd(&self, dir: &Path) -> bool {
        self.stamp_read()
            .parent_dir_fds
            .iter()
            .any(|(d, _)| d.as_path() == dir)
    }

    fn get_bin_path_memo(&self, req: &CargoBinCacheKey) -> Option<Option<ResolvedCargoBin>> {
        if !self.has_active_scope_fast() {
            return None;
        }
        let st = self.read();
        if st.active_scopes.is_empty() || st.bin_path_memo.is_empty() {
            return None;
        }
        if let Some(hit) = st.bin_path_memo.get(req) {
            return Some(hit.clone());
        }
        let alt = CargoBinCacheKey {
            program: req.program.clone(),
            path_env: req.path_env.clone(),
            cwd: req.cwd.clone(),
            require_executable: !req.require_executable,
        };
        let alt_hit = st.bin_path_memo.get(&alt)?;
        let path_has_empty_component = req
            .path_env
            .as_deref()
            .is_some_and(|p| std::env::split_paths(p).any(|d| d.as_os_str().is_empty()));
        if path_has_empty_component {
            return None;
        }
        match alt_hit {
            Some(entry) => {
                let compatible = if req.require_executable {
                    entry.is_executable
                } else {
                    entry.first_file_was_executable
                };
                compatible.then(|| Some(entry.clone()))
            }
            None => {
                // If `!require_executable` found no regular file anywhere on
                // `$PATH`, then `require_executable` also cannot find one.
                // Conversely, `require_executable == true` returning `None`
                // cannot rule out a non-executable file for `false`.
                req.require_executable.then_some(None)
            }
        }
    }

    fn insert_bin_path_memo(&self, key: CargoBinCacheKey, entry: Option<ResolvedCargoBin>) {
        if !self.has_active_scope_fast() {
            return;
        }
        let mut st = self.write();
        if st.active_scopes.iter().any(|s| {
            s.bin_key.path_env == key.path_env
                || entry
                    .as_ref()
                    .is_some_and(|e| s.owns_binary_path(&e.resolved))
                || s.owns_binary_path(Path::new(&key.program))
        }) {
            st.bin_path_memo.insert(key, entry);
        }
    }

    fn get_dot_cargo(&self, dir: &Utf8Path) -> Option<DotCargoDirProbe> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        (!st.active_scopes.is_empty())
            .then(|| st.dot_cargo.get(dir).copied())
            .flatten()
    }

    fn insert_dot_cargo(&self, dir: &Utf8Path, probe: DotCargoDirProbe) {
        if cargo_wave_disabled() {
            return;
        }
        let mut st = self.write();
        if st
            .active_scopes
            .iter()
            .any(|s| s.project_dir.starts_with(dir))
        {
            st.dot_cargo.insert(dir.to_owned(), probe);
        }
    }

    fn get_dot_cargo_configs(&self, dir: &Utf8Path) -> Option<WaveDotCargoDirConfigs> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        (!st.active_scopes.is_empty())
            .then(|| st.dot_cargo_configs.get(dir).cloned())
            .flatten()
    }

    fn insert_dot_cargo_configs(&self, dir: &Utf8Path, configs: &WaveDotCargoDirConfigs) {
        if cargo_wave_disabled() {
            return;
        }
        let mut st = self.write();
        if st
            .active_scopes
            .iter()
            .any(|s| s.project_dir.starts_with(dir))
        {
            st.dot_cargo_configs.insert(dir.to_owned(), configs.clone());
        }
    }

    fn get_rustup_settings(&self, path: &Path) -> Option<Option<RawRustupSettings>> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        (!st.active_scopes.is_empty())
            .then(|| st.rustup_settings.get(path).cloned())
            .flatten()
    }

    fn insert_rustup_settings(&self, path: &Path, raw: &Option<RawRustupSettings>) {
        if cargo_wave_disabled() {
            return;
        }
        let mut st = self.write();
        if path.parent().is_some_and(|rh| {
            st.active_scopes
                .iter()
                .any(|s| s.rustup_home.as_deref() == Some(rh))
        }) {
            st.rustup_settings.insert(path.to_path_buf(), raw.clone());
        }
    }

    fn get_direct_toolchain_core(
        &self,
        key: &DirectToolchainCacheKey,
    ) -> Option<Option<ResolvedDirectToolchainCore>> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        (!st.active_scopes.is_empty())
            .then(|| st.direct_toolchain_core.get(key).cloned())
            .flatten()
    }

    fn insert_direct_toolchain_core(
        &self,
        key: DirectToolchainCacheKey,
        core: Option<ResolvedDirectToolchainCore>,
    ) {
        if cargo_wave_disabled() {
            return;
        }
        let mut st = self.write();
        if key.tc_dir.parent().is_some_and(|rh| {
            st.active_scopes
                .iter()
                .any(|s| s.rustup_home.as_deref() == Some(rh))
        }) {
            st.direct_toolchain_core.insert(key, core);
        }
    }

    fn get_direct_versions_read(
        &self,
        key: &WaveDirectVersionsKey,
        precomputed: Option<&toolchain::PrecomputedDirStats>,
    ) -> Option<Option<toolchain::DirectVersions>> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        if st.active_scopes.is_empty() {
            return None;
        }
        let entry = st.direct_versions_read.get(key)?;
        (entry.precomputed.as_ref() == precomputed).then(|| entry.versions.clone())
    }

    fn insert_direct_versions_read(
        &self,
        key: WaveDirectVersionsKey,
        entry: WaveDirectVersionsEntry,
    ) {
        if cargo_wave_disabled() {
            return;
        }
        let mut st = self.write();
        if key
            .bucket_dir
            .parent()
            .is_some_and(|root| st.active_scopes.iter().any(|s| s.matches_cache_root(root)))
        {
            st.direct_versions_read.insert(key, entry);
        }
    }

    fn get_dot_git(&self, dir: &Utf8Path) -> Option<DotGitEntryProbe> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        (!st.active_scopes.is_empty())
            .then(|| st.dot_git.get(dir).copied())
            .flatten()
    }

    fn insert_dot_git(&self, dir: &Utf8Path, probe: DotGitEntryProbe) {
        if cargo_wave_disabled() {
            return;
        }
        let mut st = self.write();
        if st
            .active_scopes
            .iter()
            .any(|s| s.project_dir.starts_with(dir))
        {
            st.dot_git.insert(dir.to_owned(), probe);
        }
    }

    fn get_plain_commondir_absent(&self, repo_root: &Utf8Path) -> Option<bool> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        (!st.active_scopes.is_empty())
            .then(|| st.plain_commondir_absent.get(repo_root).copied())
            .flatten()
    }

    fn insert_plain_commondir_absent(&self, repo_root: &Utf8Path, absent: bool) {
        if cargo_wave_disabled() {
            return;
        }
        let mut st = self.write();
        if st
            .active_scopes
            .iter()
            .any(|s| s.project_dir.starts_with(repo_root))
        {
            st.plain_commondir_absent
                .insert(repo_root.to_owned(), absent);
        }
    }

    fn get_toolchain_dir_files(&self, dir: &Utf8Path) -> Option<Option<SharedToolchainDirFiles>> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        (!st.active_scopes.is_empty())
            .then(|| st.toolchain_dir_files.get(dir).cloned())
            .flatten()
    }

    fn insert_toolchain_dir_files(&self, dir: &Utf8Path, files: &Option<SharedToolchainDirFiles>) {
        if cargo_wave_disabled() {
            return;
        }
        let mut st = self.write();
        if st
            .active_scopes
            .iter()
            .any(|s| s.project_dir.starts_with(dir))
        {
            st.toolchain_dir_files.insert(dir.to_owned(), files.clone());
        }
    }

    fn get_enclosing_cargo_toml_absent(&self, dir: &Utf8Path) -> Option<bool> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        (!st.active_scopes.is_empty())
            .then(|| st.enclosing_cargo_toml_absent.get(dir).copied())
            .flatten()
    }

    fn insert_enclosing_cargo_toml_absent(&self, dir: &Utf8Path, absent: bool) {
        if cargo_wave_disabled() {
            return;
        }
        let mut st = self.write();
        if st
            .active_scopes
            .iter()
            .any(|s| s.project_dir.starts_with(dir))
        {
            st.enclosing_cargo_toml_absent
                .insert(dir.to_owned(), absent);
        }
    }

    fn get_cargo_home_configs(&self, ch_dir: &Path) -> Option<CargoHomeProbeList> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        (!st.active_scopes.is_empty())
            .then(|| st.cargo_home_configs.get(ch_dir).cloned())
            .flatten()
    }

    fn insert_cargo_home_configs(&self, ch_dir: &Path, entries: &CargoHomeProbeList) {
        if cargo_wave_disabled() {
            return;
        }
        let mut st = self.write();
        if st
            .active_scopes
            .iter()
            .any(|s| s.cargo_home.as_deref() == Some(ch_dir))
        {
            st.cargo_home_configs
                .insert(ch_dir.to_path_buf(), entries.clone());
        }
    }

    fn get_bin_info(&self, key: &WaveBinKey) -> Option<SharedBinInfo> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        (!st.active_scopes.is_empty())
            .then(|| st.bin_info.get(key).cloned())
            .flatten()
    }

    fn insert_bin_info(&self, key: WaveBinKey, info: &SharedBinInfo) {
        if cargo_wave_disabled() {
            return;
        }
        let mut st = self.write();
        if st.active_scopes.iter().any(|s| s.bin_key == key) {
            st.bin_info.insert(key, info.clone());
        }
    }

    fn get_vci_cache_dir_canon(&self, vci_dir: &Utf8Path) -> Option<WaveCanonVciDir> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        (!st.active_scopes.is_empty())
            .then(|| st.vci_cache_dir_canon.get(vci_dir).cloned())
            .flatten()
    }

    fn insert_vci_cache_dir_canon(&self, vci_dir: &Utf8Path, res: &WaveCanonVciDir) {
        if cargo_wave_disabled() {
            return;
        }
        let mut st = self.write();
        if st
            .active_scopes
            .iter()
            .any(|s| s.matches_cache_root(vci_dir))
        {
            st.vci_cache_dir_canon
                .insert(vci_dir.to_owned(), res.clone());
        }
    }

    fn get_cache_bucket(&self, root: &Utf8Path, bucket: &'static str) -> Option<WaveBucketProbe> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        (!st.active_scopes.is_empty())
            .then(|| st.cache_bucket.get(&(root.to_owned(), bucket)).cloned())
            .flatten()
    }

    fn insert_cache_bucket(&self, root: &Utf8Path, bucket: &'static str, probe: &WaveBucketProbe) {
        if cargo_wave_disabled() {
            return;
        }
        let mut st = self.write();
        if st.active_scopes.iter().any(|s| s.matches_cache_root(root)) {
            st.cache_bucket
                .insert((root.to_owned(), bucket), probe.clone());
        }
    }

    fn get_cache_root_exists(&self, root: &Utf8Path) -> Option<bool> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        (!st.active_scopes.is_empty())
            .then(|| st.cache_root_exists.get(root).copied())
            .flatten()
    }

    fn insert_cache_root_exists(&self, root: &Utf8Path, exists: bool) {
        if cargo_wave_disabled() {
            return;
        }
        let mut st = self.write();
        if st.active_scopes.iter().any(|s| s.matches_cache_root(root)) {
            st.cache_root_exists.insert(root.to_owned(), exists);
        }
    }

    fn invalidate_cache_bucket(&self, root: &Utf8Path, bucket: &str) {
        {
            let mut st = self.write();
            if !st.active_scopes.is_empty() {
                st.cache_bucket
                    .retain(|(r, b), _| !(r == root && *b == bucket));
                if bucket == CARGO_DIRECT_VERSIONS_CACHE_BUCKET {
                    st.direct_versions_read
                        .retain(|k, _| k.bucket_dir.parent() != Some(root));
                }
                if bucket == CARGO_PROBE_CACHE_BUCKET {
                    st.probe_cache_reads
                        .retain(|(bucket_dir, _), _| bucket_dir.parent() != Some(root));
                }
                if st.cache_root_exists.get(root) != Some(&true) {
                    st.cache_root_exists.remove(root);
                }
                if st
                    .vci_cache_dir_canon
                    .get(root)
                    .is_none_or(|c| c.exists != Some(true))
                {
                    st.vci_cache_dir_canon.remove(root);
                }
            }
        }
        let bucket_dir = root.join(bucket);
        self.evict_stamp_lstat_paths(&[root.as_std_path(), bucket_dir.as_std_path()]);
    }

    fn has_direct_versions_written(&self, dirs: &[Utf8PathBuf], key: &str) -> bool {
        if cargo_wave_disabled() {
            return false;
        }
        let st = self.read();
        !st.active_scopes.is_empty()
            && dirs.iter().any(|d| {
                st.direct_versions_written
                    .contains(&(d.clone(), key.to_owned()))
            })
    }

    fn record_direct_versions_written(&self, bucket_dir: &Utf8Path, key: &str) {
        let mut st = self.write();
        st.direct_versions_read
            .retain(|k, _| k.bucket_dir != bucket_dir);
        if let Some(root) = bucket_dir.parent() {
            if st.active_scopes.iter().any(|s| s.matches_cache_root(root)) {
                st.direct_versions_written
                    .insert((bucket_dir.to_owned(), key.to_owned()));
            }
            st.cache_bucket
                .retain(|(r, b), _| !(r == root && *b == CARGO_DIRECT_VERSIONS_CACHE_BUCKET));
            if st.cache_root_exists.get(root) != Some(&true) {
                st.cache_root_exists.remove(root);
            }
            if st
                .vci_cache_dir_canon
                .get(root)
                .is_none_or(|c| c.exists != Some(true))
            {
                st.vci_cache_dir_canon.remove(root);
            }
        }
    }

    fn has_active_scope(&self) -> bool {
        !self.read().active_scopes.is_empty()
    }

    fn get_native_binary_id(&self, canon: &Path) -> Option<Option<NativeBinaryIdentity>> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        if st.active_scopes.is_empty() {
            return None;
        }
        st.native_binary_ids.get(canon).map(|e| e.id.clone())
    }

    fn insert_native_binary_id(
        &self,
        original: &Path,
        canon: &Path,
        id: Option<NativeBinaryIdentity>,
    ) {
        if cargo_wave_disabled() {
            return;
        }
        let mut st = self.write();
        if st.active_scopes.is_empty() {
            return;
        }
        let owned = st
            .active_scopes
            .iter()
            .any(|s| s.owns_binary_path(canon) || s.owns_binary_path(original));
        if !owned {
            return;
        }
        if let Some(entry) = st.native_binary_ids.get_mut(canon) {
            entry.id = id;
            if original != canon && !entry.owners.iter().any(|p| p == original) {
                entry.owners.push(original.to_path_buf());
            }
            return;
        }
        if st.native_binary_ids.len() < MAX_WAVE_NATIVE_BINARY_IDS {
            let owners = if original != canon {
                vec![original.to_path_buf()]
            } else {
                Vec::new()
            };
            st.native_binary_ids
                .insert(canon.to_path_buf(), WaveNativeBinaryEntry { id, owners });
        }
    }

    fn get_tool_probe_output(&self, key: &WaveToolProbeKey) -> Option<Arc<std::process::Output>> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        if st.active_scopes.is_empty() {
            return None;
        }
        st.tool_probe_outputs
            .get(key)
            .map(|e| Arc::clone(&e.output))
    }

    fn insert_tool_probe_output(
        &self,
        key: WaveToolProbeKey,
        output: &std::process::Output,
        bin_key: &WaveBinKey,
    ) {
        if cargo_wave_disabled() || !output.status.success() {
            return;
        }
        let mut st = self.write();
        if st.active_scopes.is_empty() {
            return;
        }
        let owned = st
            .active_scopes
            .iter()
            .any(|s| s.owns_binary_path(&key.canonical_bin) || &s.bin_key == bin_key);
        if !owned {
            return;
        }
        let arc = Arc::new(output.clone());
        if let Some(entry) = st.tool_probe_outputs.get_mut(&key) {
            entry.output = arc;
            if !entry.owner_bin_keys.contains(bin_key) {
                entry.owner_bin_keys.push(bin_key.clone());
            }
            return;
        }
        if st.tool_probe_outputs.len() < MAX_WAVE_TOOL_PROBES {
            st.tool_probe_outputs.insert(
                key,
                WaveToolProbeEntry {
                    output: arc,
                    owner_bin_keys: vec![bin_key.clone()],
                },
            );
        }
    }

    fn get_sysroot_stat(&self, sysroot: &Utf8Path) -> Option<Option<StatFingerprint>> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        if st.active_scopes.is_empty() {
            return None;
        }
        st.sysroot_stats.get(sysroot).map(|e| e.stat.clone())
    }

    fn get_sysroot_rustlib_canon(&self, sysroot: &Utf8Path) -> Option<Option<Utf8PathBuf>> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        if st.active_scopes.is_empty() {
            return None;
        }
        st.sysroot_rustlib_canon
            .get(sysroot)
            .map(|e| e.canon_sysroot.clone())
    }

    fn insert_sysroot_rustlib_canon(
        &self,
        sysroot: &Utf8Path,
        canon_sysroot: Option<Utf8PathBuf>,
        bin_key: Option<&WaveBinKey>,
    ) {
        if cargo_wave_disabled() {
            return;
        }
        let mut st = self.write();
        if st.active_scopes.is_empty() {
            return;
        }
        let owned = st.active_scopes.iter().any(|s| {
            s.owns_binary_path(sysroot.as_std_path()) || bin_key.is_some_and(|bk| &s.bin_key == bk)
        });
        if !owned {
            return;
        }
        if let Some(entry) = st.sysroot_rustlib_canon.get_mut(sysroot) {
            entry.canon_sysroot = canon_sysroot;
            if let Some(bk) = bin_key
                && !entry.owner_bin_keys.contains(bk)
            {
                entry.owner_bin_keys.push(bk.clone());
            }
            return;
        }
        st.sysroot_rustlib_canon.insert(
            sysroot.to_owned(),
            WaveSysrootRustlibEntry {
                canon_sysroot,
                owner_bin_keys: bin_key.cloned().into_iter().collect(),
            },
        );
    }

    fn is_cache_bucket_created(&self, bucket_dir: &Utf8Path) -> bool {
        if cargo_wave_disabled() {
            return false;
        }
        let st = self.read();
        if st.active_scopes.is_empty() {
            return false;
        }
        st.created_cache_buckets.contains(bucket_dir)
    }

    fn record_cache_bucket_created(&self, bucket_dir: &Utf8Path) {
        if cargo_wave_disabled() {
            return;
        }
        {
            let mut st = self.write();
            if !st.active_scopes.is_empty()
                && let Some(root) = bucket_dir.parent()
                && st.active_scopes.iter().any(|s| s.matches_cache_root(root))
            {
                st.created_cache_buckets.insert(bucket_dir.to_owned());
                st.cache_root_exists.insert(root.to_owned(), true);
                if let Some(c) = st.vci_cache_dir_canon.get_mut(root) {
                    c.exists = Some(true);
                }
            }
        }
        if let Some(root) = bucket_dir.parent() {
            self.evict_stamp_lstat_paths(&[root.as_std_path(), bucket_dir.as_std_path()]);
        } else {
            self.evict_stamp_lstat_paths(&[bucket_dir.as_std_path()]);
        }
    }

    fn remove_cache_bucket_created(&self, bucket_dir: &Utf8Path) {
        {
            let mut st = self.write();
            st.created_cache_buckets.remove(bucket_dir);
        }
        self.evict_stamp_lstat_paths(&[bucket_dir.as_std_path()]);
    }

    fn insert_sysroot_stat(
        &self,
        sysroot: &Utf8Path,
        stat: Option<StatFingerprint>,
        bin_key: &WaveBinKey,
    ) {
        if cargo_wave_disabled() {
            return;
        }
        let mut st = self.write();
        if st.active_scopes.is_empty() {
            return;
        }
        let owned = st
            .active_scopes
            .iter()
            .any(|s| s.owns_binary_path(sysroot.as_std_path()) || &s.bin_key == bin_key);
        if !owned {
            return;
        }
        if let Some(entry) = st.sysroot_stats.get_mut(sysroot) {
            entry.stat = stat;
            if !entry.owner_bin_keys.contains(bin_key) {
                entry.owner_bin_keys.push(bin_key.clone());
            }
            return;
        }
        if st.sysroot_stats.len() < MAX_WAVE_NATIVE_BINARY_IDS {
            st.sysroot_stats.insert(
                sysroot.to_owned(),
                WaveSysrootStatEntry {
                    stat,
                    owner_bin_keys: vec![bin_key.clone()],
                },
            );
        }
    }

    fn get_probe_cache_read(&self, bucket_dir: &Utf8Path, key: &str) -> Option<Option<Probe>> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        if st.active_scopes.is_empty() {
            return None;
        }
        st.probe_cache_reads
            .get(&(bucket_dir.to_owned(), key.to_owned()))
            .cloned()
    }

    fn insert_probe_cache_read(&self, bucket_dir: &Utf8Path, key: &str, probe: Option<Probe>) {
        if cargo_wave_disabled() {
            return;
        }
        let mut st = self.write();
        if !bucket_dir
            .parent()
            .is_some_and(|root| st.active_scopes.iter().any(|s| s.matches_cache_root(root)))
        {
            return;
        }
        if st.probe_cache_reads.len() < MAX_WAVE_PROBE_CACHE_READS {
            st.probe_cache_reads
                .insert((bucket_dir.to_owned(), key.to_owned()), probe);
        }
    }

    fn get_cargo_home_canon(&self, cargo_home: &Path) -> Option<Option<PathBuf>> {
        if cargo_wave_disabled() {
            return None;
        }
        let st = self.read();
        (!st.active_scopes.is_empty())
            .then(|| st.cargo_home_canon.get(cargo_home).cloned())
            .flatten()
    }

    fn insert_cargo_home_canon(&self, cargo_home: &Path, canon: &Option<PathBuf>) {
        if cargo_wave_disabled() {
            return;
        }
        let mut owned = false;
        {
            let mut st = self.write();
            if st
                .active_scopes
                .iter()
                .any(|s| s.cargo_home.as_deref() == Some(cargo_home))
            {
                st.cargo_home_canon
                    .insert(cargo_home.to_path_buf(), canon.clone());
                owned = true;
            }
        }
        if owned
            && let Some(canon_path) = canon.as_deref()
            && canon_path != cargo_home
            && canon_path.is_absolute()
            && canon_path != Path::new("/")
        {
            let mut sst = self.stamp_write();
            for scope in &mut sst.scopes {
                if scope.cargo_home.as_deref() == Some(cargo_home)
                    && !scope.extra_roots.iter().any(|r| r.as_path() == canon_path)
                {
                    scope.extra_roots.push(canon_path.to_path_buf());
                }
            }
        }
    }

    fn has_probe_cache_written(&self, dirs: &[Utf8PathBuf], key: &str) -> bool {
        if cargo_wave_disabled() {
            return false;
        }
        let st = self.read();
        !st.active_scopes.is_empty()
            && dirs.iter().any(|d| {
                st.probe_cache_written
                    .contains_key(&(d.clone(), key.to_owned()))
            })
    }

    fn claim_probe_cache_write(
        &self,
        bucket_dir: &Utf8Path,
        key: &str,
        scope: &Arc<CargoBgScopeState>,
    ) -> ProbeWriteClaim {
        if cargo_wave_disabled() {
            return ProbeWriteClaim::Claimed;
        }
        let mut st = self.write();
        if st.active_scopes.is_empty() {
            return ProbeWriteClaim::Claimed;
        }
        let entry_key = (bucket_dir.to_owned(), key.to_owned());
        if let Some(existing) = st.probe_cache_written.get(&entry_key) {
            return ProbeWriteClaim::AlreadyWritten(existing.clone());
        }
        if bucket_dir
            .parent()
            .is_some_and(|root| st.active_scopes.iter().any(|s| s.matches_cache_root(root)))
        {
            st.probe_cache_written
                .insert(entry_key, Some(Arc::clone(scope)));
        }
        ProbeWriteClaim::Claimed
    }

    fn record_probe_cache_written(&self, bucket_dir: &Utf8Path, key: &str) {
        let mut st = self.write();
        st.probe_cache_reads.retain(|(dir, _), _| dir != bucket_dir);
        if let Some(root) = bucket_dir.parent() {
            if st.active_scopes.iter().any(|s| s.matches_cache_root(root)) {
                st.probe_cache_written
                    .entry((bucket_dir.to_owned(), key.to_owned()))
                    .or_insert(None);
            }
            st.cache_bucket
                .retain(|(r, b), _| !(r == root && *b == CARGO_PROBE_CACHE_BUCKET));
            if st.cache_root_exists.get(root) != Some(&true) {
                st.cache_root_exists.remove(root);
            }
            if st
                .vci_cache_dir_canon
                .get(root)
                .is_none_or(|c| c.exists != Some(true))
            {
                st.vci_cache_dir_canon.remove(root);
            }
        }
    }

    #[cfg(test)]
    fn contains_native_binary_id(&self, canon: &Path) -> bool {
        self.read().native_binary_ids.contains_key(canon)
    }

    #[cfg(test)]
    fn contains_tool_probe_output(&self, key: &WaveToolProbeKey) -> bool {
        self.read().tool_probe_outputs.contains_key(key)
    }

    #[cfg(test)]
    fn contains_dot_cargo(&self, dir: &Utf8Path) -> bool {
        self.read().dot_cargo.contains_key(dir)
    }

    #[cfg(test)]
    fn contains_dot_cargo_configs(&self, dir: &Utf8Path) -> bool {
        self.read().dot_cargo_configs.contains_key(dir)
    }

    #[cfg(test)]
    fn contains_dot_git(&self, dir: &Utf8Path) -> bool {
        self.read().dot_git.contains_key(dir)
    }

    #[cfg(test)]
    fn contains_cache_bucket(&self, root: &Utf8Path, bucket: &'static str) -> bool {
        self.read()
            .cache_bucket
            .contains_key(&(root.to_owned(), bucket))
    }

    #[cfg(test)]
    fn contains_direct_versions_read(&self, bucket_dir: &Utf8Path) -> bool {
        self.read()
            .direct_versions_read
            .keys()
            .any(|k| k.bucket_dir == bucket_dir)
    }

    #[cfg(test)]
    fn contains_direct_toolchain_core(&self, tc_dir: &Path) -> bool {
        self.read()
            .direct_toolchain_core
            .keys()
            .any(|k| k.tc_dir == tc_dir)
    }

    #[cfg(test)]
    fn contains_rustup_settings(&self, path: &Path) -> bool {
        self.read().rustup_settings.contains_key(path)
    }

    #[cfg(test)]
    fn contains_toolchain_dir_files(&self, dir: &Utf8Path) -> bool {
        self.read().toolchain_dir_files.contains_key(dir)
    }

    #[cfg(test)]
    fn contains_enclosing_cargo_toml_absent(&self, dir: &Utf8Path) -> bool {
        self.read().enclosing_cargo_toml_absent.contains_key(dir)
    }

    #[cfg(test)]
    fn contains_bin_path_memo(&self, key: &CargoBinCacheKey) -> bool {
        self.read().bin_path_memo.contains_key(key)
    }
}

fn normal_cargo_probe_wave() -> &'static CargoProbeWave {
    static WAVE: OnceLock<CargoProbeWave> = OnceLock::new();
    WAVE.get_or_init(|| CargoProbeWave::new(false))
}

fn recheck_cargo_probe_wave() -> &'static CargoProbeWave {
    static WAVE: OnceLock<CargoProbeWave> = OnceLock::new();
    WAVE.get_or_init(|| CargoProbeWave::new(true))
}

fn cargo_probe_wave() -> &'static CargoProbeWave {
    if cargo_wave_recheck_active() {
        recheck_cargo_probe_wave()
    } else {
        normal_cargo_probe_wave()
    }
}

fn probe_readlink_shared(path: &Path) -> WaveReadlinkProbe {
    let wave = cargo_probe_wave();
    if let Some(hit) = wave.lookup_wave_readlink(path) {
        return hit;
    }
    let res = match std::fs::read_link(path) {
        Ok(target) => WaveReadlinkProbe::Target(target),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => WaveReadlinkProbe::NotFound,
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => WaveReadlinkProbe::NotSymlink,
        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => WaveReadlinkProbe::NotDir,
        Err(_) => WaveReadlinkProbe::Other,
    };
    if !matches!(res, WaveReadlinkProbe::NotDir | WaveReadlinkProbe::Other) {
        wave.insert_wave_readlink(path, &res);
    }
    res
}

thread_local! {
    static CARGO_WAVE_RECHECK_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) fn cargo_wave_recheck_active() -> bool {
    CARGO_WAVE_RECHECK_DEPTH.with(|c| c.get() > 0)
}

fn enclosing_cargo_toml_single_flight() -> &'static ValueSingleFlight<Utf8PathBuf, bool> {
    static SF: OnceLock<ValueSingleFlight<Utf8PathBuf, bool>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

pub(super) fn probe_enclosing_cargo_toml_absent_shared(dir: &Utf8Path) -> bool {
    if let Some(hit) = cargo_probe_wave().get_enclosing_cargo_toml_absent(dir) {
        return hit;
    }
    enclosing_cargo_toml_single_flight().run_or_wait(dir.to_owned(), || {
        if let Some(hit) = cargo_probe_wave().get_enclosing_cargo_toml_absent(dir) {
            return hit;
        }
        let manifest = dir.join("Cargo.toml");
        let absent = if cargo_wave_active() {
            match stat_stamp_path_shared(manifest.as_std_path()) {
                WaveStampLstat::NotFound => true,
                WaveStampLstat::RegularFile(_) | WaveStampLstat::Dir(_) => false,
                WaveStampLstat::Other => matches!(
                    std::fs::symlink_metadata(manifest.as_std_path()),
                    Err(e) if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    )
                ),
            }
        } else {
            matches!(
                std::fs::symlink_metadata(manifest.as_std_path()),
                Err(e) if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                )
            )
        };
        cargo_probe_wave().insert_enclosing_cargo_toml_absent(dir, absent);
        absent
    })
}

pub(super) fn cargo_wave_active() -> bool {
    cargo_probe_wave().has_active_scope_fast()
}

pub(super) fn wave_has_overlapping_roots() -> bool {
    cargo_probe_wave().has_overlapping_roots()
}

pub(super) fn wave_has_any_stamp_under_root(root: &Path) -> bool {
    cargo_probe_wave().has_any_stamp_under_root(root)
}

pub(super) fn record_wave_stamps_batch(
    lstats: &[(PathBuf, WaveStampLstat)],
    verified_dirs: &[(PathBuf, StatFingerprint)],
) {
    cargo_probe_wave().record_stamps_batch(lstats, verified_dirs);
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub(super) struct WaveParentFdCtx {
    dir_file: Arc<std::fs::File>,
    ws_prefix: Vec<u8>,
}

#[cfg(target_os = "linux")]
impl WaveParentFdCtx {
    pub(super) fn from_resolved(dir_file: Arc<std::fs::File>, rel_root: &[u8]) -> Self {
        let mut ws_prefix = Vec::with_capacity(rel_root.len() + 1);
        ws_prefix.extend_from_slice(rel_root);
        if !ws_prefix.ends_with(b"/") {
            ws_prefix.push(b'/');
        }
        Self {
            dir_file,
            ws_prefix,
        }
    }

    pub(super) fn probe_rel(&self, rel: &str) -> WaveStampLstat {
        use std::os::unix::io::AsRawFd as _;

        let raw_fd = self.dir_file.as_raw_fd();
        if rel.is_empty() {
            let trimmed = self.ws_prefix.strip_suffix(b"/").unwrap_or(&self.ws_prefix);
            return WaveStampLstat::probe_live_at_bytes(raw_fd, trimmed);
        }
        let total = self.ws_prefix.len() + rel.len();
        if total < 512 && !self.ws_prefix.contains(&0) && !rel.as_bytes().contains(&0) {
            let mut stack = std::mem::MaybeUninit::<[u8; 512]>::uninit();
            let base = stack.as_mut_ptr().cast::<u8>();
            // SAFETY: `total < 512`, neither slice contains NUL, and we
            // initialize `total + 1` bytes ending in NUL.
            let c = unsafe {
                std::ptr::copy_nonoverlapping(self.ws_prefix.as_ptr(), base, self.ws_prefix.len());
                std::ptr::copy_nonoverlapping(
                    rel.as_bytes().as_ptr(),
                    base.add(self.ws_prefix.len()),
                    rel.len(),
                );
                *base.add(total) = 0;
                std::ffi::CStr::from_bytes_with_nul_unchecked(std::slice::from_raw_parts(
                    base,
                    total + 1,
                ))
            };
            return WaveStampLstat::probe_live_at_cstr(raw_fd, c);
        }
        let mut heap = Vec::with_capacity(total);
        heap.extend_from_slice(&self.ws_prefix);
        heap.extend_from_slice(rel.as_bytes());
        WaveStampLstat::probe_live_at_bytes(raw_fd, &heap)
    }

    #[cfg(test)]
    pub(super) fn raw_fd(&self) -> std::os::unix::io::RawFd {
        use std::os::unix::io::AsRawFd as _;
        self.dir_file.as_raw_fd()
    }
}

#[cfg(target_os = "linux")]
pub(super) fn resolve_wave_stamp_parent_fd(path: &Path) -> Option<(Arc<std::fs::File>, &[u8])> {
    cargo_probe_wave().resolve_or_open_stamp_parent_fd(path)
}

#[cfg(target_os = "linux")]
pub(super) fn resolve_wave_stamp_parent_fd_ctx(root: &Path) -> Option<WaveParentFdCtx> {
    if cargo_wave_disabled() {
        return None;
    }
    let (fd, rel_root) = resolve_wave_stamp_parent_fd(root)?;
    Some(WaveParentFdCtx::from_resolved(fd, rel_root))
}

fn cargo_home_canon_single_flight() -> &'static ValueSingleFlight<PathBuf, Option<PathBuf>> {
    static SF: OnceLock<ValueSingleFlight<PathBuf, Option<PathBuf>>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

fn resolve_cargo_home_canon_shared(ch_path: &Path) -> Option<PathBuf> {
    if let Some(hit) = cargo_probe_wave().get_cargo_home_canon(ch_path) {
        hit
    } else if cargo_wave_active() {
        cargo_home_canon_single_flight().run_or_wait(ch_path.to_path_buf(), || {
            if let Some(hit) = cargo_probe_wave().get_cargo_home_canon(ch_path) {
                return hit;
            }
            let val = canonicalize_path_cached(ch_path).ok();
            cargo_probe_wave().insert_cargo_home_canon(ch_path, &val);
            val
        })
    } else {
        canonicalize_path_cached(ch_path).ok()
    }
}

fn is_cargo_home_inside_clone_shared(
    ch_path: &Path,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    repo_root: &Utf8Path,
) -> bool {
    if is_canon_inside_clone(ch_path, project_dir, raw_project_dir, repo_root) {
        return true;
    }
    resolve_cargo_home_canon_shared(ch_path)
        .is_some_and(|c| is_canon_inside_clone(&c, project_dir, raw_project_dir, repo_root))
}

pub(super) fn register_wave_workspace_root(project_dir: &Utf8Path, ws_root: &Utf8Path) {
    cargo_probe_wave().register_workspace_root(project_dir, ws_root);
}

pub(super) fn register_wave_sysroot_for(project_dir: &Utf8Path, sysroot: &Path) {
    cargo_probe_wave().register_sysroot_for(project_dir, sysroot);
}

pub(super) fn seed_wave_stamp_lstat(path: &Path, val: WaveStampLstat) {
    cargo_probe_wave().insert_stamp_lstat(path, &val);
}

fn evict_cargo_process_wave_lstats() {
    normal_cargo_probe_wave().evict_process_wave_lstats();
    recheck_cargo_probe_wave().evict_process_wave_lstats();
}

fn stamp_lstat_kind_single_flight() -> &'static ValueSingleFlight<PathBuf, WaveLstatKind> {
    static SF: OnceLock<ValueSingleFlight<PathBuf, WaveLstatKind>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

fn stat_stamp_kind_shared_inner<F>(
    path: &Path,
    allow_plan_snapshot_enoent: bool,
    probe: F,
) -> WaveLstatKind
where
    F: FnOnce(&Path) -> WaveLstatKind,
{
    if cargo_wave_disabled() {
        return probe(path);
    }
    match cargo_probe_wave().lookup_stamp_lstat_kind(path) {
        WaveStampKindLookup::Hit(hit) => return hit,
        WaveStampKindLookup::Unowned => return probe(path),
        WaveStampKindLookup::OwnedMiss => {}
    }
    stamp_lstat_kind_single_flight().run_or_wait(path.to_path_buf(), || {
        if let WaveStampKindLookup::Hit(hit) = cargo_probe_wave().lookup_stamp_lstat_kind(path) {
            return hit;
        }
        let val = probe(path);
        cargo_probe_wave().insert_stamp_lstat_kind(path, &val, allow_plan_snapshot_enoent);
        val
    })
}

pub(super) fn stat_stamp_kind_shared(path: &Path) -> WaveLstatKind {
    stat_stamp_kind_shared_with(path, WaveStampLstat::probe_live_kind)
}

fn stat_stamp_kind_shared_with<F>(path: &Path, probe: F) -> WaveLstatKind
where
    F: FnOnce(&Path) -> WaveLstatKind,
{
    stat_stamp_kind_shared_inner(path, true, probe)
}

fn stat_stamp_kind_shared_cache_dir_with<F>(path: &Path, probe: F) -> WaveLstatKind
where
    F: FnOnce(&Path) -> WaveLstatKind,
{
    // Cache directories may be created during a cold `vci plan`, so keep
    // `ENOENT` strictly inside Cargo's evictable wave tables rather than
    // seeding `cache_util`'s append-only `PlanSnapshotLstat`.
    stat_stamp_kind_shared_inner(path, false, probe)
}

pub(super) fn stat_stamp_path_shared_with<F>(path: &Path, probe: F) -> WaveStampLstat
where
    F: FnOnce(&Path) -> WaveStampLstat,
{
    stat_stamp_kind_shared_with(path, |p| WaveLstatKind::from_stamp_lstat(&probe(p)))
        .to_stamp_lstat()
}

pub(super) fn stat_stamp_path_shared(path: &Path) -> WaveStampLstat {
    stat_stamp_kind_shared_with(path, WaveStampLstat::probe_live_kind).to_stamp_lstat()
}

/// Wave-shared lstat for external toolchain/sysroot/registry paths that live
/// outside the workspace tree and therefore never benefit from locking
/// `WaveStampState` to look up a repo parent-dir fd.
pub(super) fn stat_stamp_path_shared_direct(path: &Path) -> WaveStampLstat {
    stat_stamp_kind_shared_with(path, WaveStampLstat::probe_live_kind_direct).to_stamp_lstat()
}

/// Wave-shared lstat for a known relative path under an already-open directory
/// fd (e.g. `<sysroot>/lib` -> `rustlib/manifest-rustc-<host>`), consulting
/// `WaveStampLstat` / `PlanSnapshotLstat` first and falling back to a single
/// relative `fstatat(dir_fd, rel, AT_SYMLINK_NOFOLLOW)` on miss.
#[cfg(target_os = "linux")]
pub(super) fn stat_stamp_path_shared_at_fd(
    dir_fd: std::os::unix::io::RawFd,
    rel: &str,
    full_path: &Path,
) -> WaveStampLstat {
    stat_stamp_kind_shared_with(full_path, |_| {
        WaveStampLstat::probe_live_kind_at_bytes(dir_fd, rel.as_bytes())
    })
    .to_stamp_lstat()
}

fn native_binary_id_single_flight()
-> &'static ValueSingleFlight<PathBuf, Option<NativeBinaryIdentity>> {
    static SF: OnceLock<ValueSingleFlight<PathBuf, Option<NativeBinaryIdentity>>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

fn native_binary_identity_from_canonical_shared_with<F>(
    original: &Path,
    canon: &Path,
    probe: F,
) -> Option<NativeBinaryIdentity>
where
    F: FnOnce(&Path) -> Option<NativeBinaryIdentity>,
{
    if cargo_wave_disabled() {
        return probe(canon);
    }
    if let Some(hit) = cargo_probe_wave().get_native_binary_id(canon) {
        return hit;
    }
    if !cargo_probe_wave().has_active_scope() {
        return probe(canon);
    }
    native_binary_id_single_flight().run_or_wait(canon.to_path_buf(), || {
        if let Some(hit) = cargo_probe_wave().get_native_binary_id(canon) {
            return hit;
        }
        let val = probe(canon);
        cargo_probe_wave().insert_native_binary_id(original, canon, val.clone());
        val
    })
}

fn tool_probe_env_relevant(key: &OsStr) -> bool {
    let Some(s) = key.to_str() else {
        return false;
    };
    matches!(
        s,
        "RUSTUP_TOOLCHAIN"
            | "RUSTUP_HOME"
            | "RUSTC"
            | "CARGO"
            | "CARGO_HOME"
            | "RUSTFLAGS"
            | "CARGO_ENCODED_RUSTFLAGS"
            | "RUSTDOCFLAGS"
            | "CARGO_ENCODED_RUSTDOCFLAGS"
            | "RUSTC_WRAPPER"
            | "RUSTC_WORKSPACE_WRAPPER"
            | "RUSTC_BOOTSTRAP"
            | "CARGO_BUILD_TARGET"
            | "CARGO_TARGET_DIR"
            | "PATH"
            | "LD_LIBRARY_PATH"
            | "DYLD_LIBRARY_PATH"
            | "DYLD_FALLBACK_LIBRARY_PATH"
            | "RUST_BACKTRACE"
            | "CARGO_TERM_COLOR"
            | "NO_COLOR"
            | "TERM"
            | "LANG"
            | "LC_ALL"
            | "LC_CTYPE"
            | "TZ"
    ) || s.starts_with("RUSTC_")
        || s.starts_with("RUSTUP_")
        || s.starts_with("CARGO_TARGET_")
        || s.starts_with("CARGO_BUILD_")
}

fn tool_probe_env_digest_from<I>(vars: I, env_overrides: &[(&str, Option<&str>)]) -> [u8; 32]
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut relevant: BTreeMap<OsString, OsString> = vars
        .into_iter()
        .filter(|(k, _)| tool_probe_env_relevant(k.as_os_str()))
        .collect();
    for &(k, v) in env_overrides {
        let key = OsString::from(k);
        if !tool_probe_env_relevant(key.as_os_str()) {
            continue;
        }
        match v {
            Some(val) => {
                relevant.insert(key, OsString::from(val));
            }
            None => {
                relevant.remove(&key);
            }
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(b"vci.cargo.wave_tool_probe_env.v1\0");
    for (k, v) in relevant {
        let kb = k.as_encoded_bytes();
        let vb = v.as_encoded_bytes();
        hasher.update((kb.len() as u64).to_le_bytes());
        hasher.update(kb);
        hasher.update((vb.len() as u64).to_le_bytes());
        hasher.update(vb);
    }
    let out: [u8; 32] = hasher.finalize().into();
    out
}

fn tool_probe_env_digest(env: &ChildEnv, env_overrides: &[(&str, Option<&str>)]) -> [u8; 32] {
    match env {
        Some(vars) => tool_probe_env_digest_from(vars.iter().cloned(), env_overrides),
        None => tool_probe_env_digest_from(std::env::vars_os(), env_overrides),
    }
}

fn tool_probe_codegen_arg_pure(val: &str) -> bool {
    let key = val.split('=').next().unwrap_or("");
    matches!(
        key,
        "target-cpu"
            | "target-feature"
            | "opt-level"
            | "panic"
            | "debuginfo"
            | "lto"
            | "relocation-model"
            | "code-model"
            | "crt-static"
            | "overflow-checks"
            | "debug-assertions"
            | "embed-bitcode"
            | "strip"
            | "control-flow-guard"
            | "force-frame-pointers"
            | "prefer-dynamic"
            | "soft-float"
    )
}

fn tool_probe_args_cwd_independent(what: &str, args: &[OsString]) -> bool {
    if args.is_empty() {
        return false;
    }
    let strs: Option<Vec<&str>> = args.iter().map(|a| a.to_str()).collect();
    let Some(strs) = strs else {
        return false;
    };
    if matches!(what, "cargo" | "rustc") && (strs == ["-vV"] || strs == ["--version"]) {
        return true;
    }
    if what != "rustc" {
        return false;
    }
    let mut saw_print = false;
    let mut i = 0;
    while i < strs.len() {
        let arg = strs[i];
        if arg.starts_with('@') {
            return false;
        }
        match arg {
            "--print" => {
                let Some(&what_print) = strs.get(i + 1) else {
                    return false;
                };
                if !matches!(
                    what_print,
                    "sysroot" | "cfg" | "target-libdir" | "host-tuple"
                ) {
                    return false;
                }
                saw_print = true;
                i += 2;
            }
            "--target" => {
                let Some(&triple) = strs.get(i + 1) else {
                    return false;
                };
                if triple.is_empty()
                    || triple.starts_with('@')
                    || triple.ends_with(".json")
                    || triple.contains('/')
                    || triple.contains('\\')
                {
                    return false;
                }
                i += 2;
            }
            "--cfg" => {
                let Some(&cfg_val) = strs.get(i + 1) else {
                    return false;
                };
                if cfg_val.starts_with('@') {
                    return false;
                }
                i += 2;
            }
            "-C" | "--codegen" => {
                let Some(&cg_val) = strs.get(i + 1) else {
                    return false;
                };
                if !tool_probe_codegen_arg_pure(cg_val) {
                    return false;
                }
                i += 2;
            }
            _ if arg.starts_with("-C") && arg.len() > 2 => {
                if !tool_probe_codegen_arg_pure(&arg[2..]) {
                    return false;
                }
                i += 1;
            }
            _ => return false,
        }
    }
    saw_print
}

fn tool_probe_single_flight()
-> &'static ValueSingleFlight<WaveToolProbeKey, Option<Arc<std::process::Output>>> {
    static SF: OnceLock<ValueSingleFlight<WaveToolProbeKey, Option<Arc<std::process::Output>>>> =
        OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

fn run_wave_tool_probe_with<F>(
    wave_key: Option<WaveToolProbeKey>,
    bin_key: &WaveBinKey,
    env: &ChildEnv,
    probe: F,
) -> Result<std::process::Output, AdapterError>
where
    F: FnOnce() -> Result<std::process::Output, AdapterError>,
{
    let Some(key) = wave_key else {
        return probe();
    };
    if workspace::plan_recheck_enabled(env)
        || cargo_wave_recheck_active()
        || !cargo_probe_wave().has_active_scope()
    {
        return probe();
    }
    if let Some(hit) = cargo_probe_wave().get_tool_probe_output(&key) {
        return Ok((*hit).clone());
    }
    let mut probe_opt = Some(probe);
    let mut leader_err: Option<AdapterError> = None;
    let shared = tool_probe_single_flight().run_or_wait(key.clone(), || {
        if let Some(hit) = cargo_probe_wave().get_tool_probe_output(&key) {
            return Some(hit);
        }
        let run = probe_opt
            .take()
            .expect("singleflight leader closure runs once");
        match run() {
            Ok(out) => {
                if out.status.success() {
                    cargo_probe_wave().insert_tool_probe_output(key.clone(), &out, bin_key);
                }
                Some(Arc::new(out))
            }
            Err(e) => {
                leader_err = Some(e);
                None
            }
        }
    });
    if let Some(out) = shared {
        return Ok((*out).clone());
    }
    if let Some(err) = leader_err {
        return Err(err);
    }
    probe_opt
        .take()
        .expect("waiter did not consume probe closure")()
}

fn sysroot_stat_single_flight() -> &'static ValueSingleFlight<Utf8PathBuf, Option<StatFingerprint>>
{
    static SF: OnceLock<ValueSingleFlight<Utf8PathBuf, Option<StatFingerprint>>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

fn sysroot_rustlib_canon_single_flight()
-> &'static ValueSingleFlight<Utf8PathBuf, Option<Utf8PathBuf>> {
    static SF: OnceLock<ValueSingleFlight<Utf8PathBuf, Option<Utf8PathBuf>>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

fn probe_sysroot_rustlib_canon_shared(
    sysroot: &Utf8Path,
    bin_key: Option<&WaveBinKey>,
) -> Option<Utf8PathBuf> {
    let live = |sr: &Utf8Path| sr.join("lib/rustlib").is_dir().then(|| canonical(sr));
    if cargo_wave_disabled() {
        return live(sysroot);
    }
    if let Some(hit) = cargo_probe_wave().get_sysroot_rustlib_canon(sysroot) {
        return hit;
    }
    if !cargo_probe_wave().has_active_scope() {
        return live(sysroot);
    }
    sysroot_rustlib_canon_single_flight().run_or_wait(sysroot.to_owned(), || {
        if let Some(hit) = cargo_probe_wave().get_sysroot_rustlib_canon(sysroot) {
            return hit;
        }
        let val = live(sysroot);
        cargo_probe_wave().insert_sysroot_rustlib_canon(sysroot, val.clone(), bin_key);
        val
    })
}

#[derive(Serialize)]
struct WaveCheckedCacheEnvelope {
    version: u32,
    sha256: String,
    payload: String,
}

fn cache_bucket_create_single_flight() -> &'static ValueSingleFlight<Utf8PathBuf, bool> {
    static SF: OnceLock<ValueSingleFlight<Utf8PathBuf, bool>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

#[cfg(target_os = "linux")]
fn fstatat_is_dir_follow_linux(c_path: &std::ffi::CStr) -> bool {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `c_path` is NUL-terminated and `st` is writable.
    if unsafe { libc::fstatat(libc::AT_FDCWD, c_path.as_ptr(), st.as_mut_ptr(), 0) } != 0 {
        return false;
    }
    // SAFETY: `fstatat` succeeded so `st` is initialized.
    let st = unsafe { st.assume_init() };
    (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
}

/// Zero-`statx` Linux equivalent of `std::fs::create_dir_all`: uses
/// `libc::mkdir` directly with a stack C-string buffer and verifies `EEXIST`
/// via `libc::fstatat(..., 0)` (following symlinks just like `create_dir_all`,
/// with zero `statx` syscalls). Also skips doomed `mkdir(dir) -> ENOENT` when
/// an active wave already knows `dir`'s parent is absent.
#[cfg(target_os = "linux")]
fn ensure_dir_all_no_statx_linux(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;

    let raw_in = dir.as_os_str().as_bytes();
    let mut raw = raw_in;
    while raw.len() > 1 && raw.last() == Some(&b'/') {
        raw = &raw[..raw.len() - 1];
    }
    if raw.is_empty() || raw.contains(&0) {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    if raw == b"/" {
        return Ok(());
    }
    let clean = Path::new(OsStr::from_bytes(raw));

    let parent_known_missing = !cargo_wave_disabled()
        && clean.parent().is_some_and(|p| {
            !p.as_os_str().is_empty()
                && p != clean
                && lookup_wave_stamp_lstat(p) == Some(WaveStampLstat::NotFound)
        });
    if parent_known_missing && let Some(parent) = clean.parent() {
        ensure_dir_all_no_statx_linux(parent)?;
    }

    let mkdir_once = |c_path: &std::ffi::CStr| -> std::io::Result<()> {
        // SAFETY: `c_path` is NUL-terminated.
        if unsafe { libc::mkdir(c_path.as_ptr(), 0o777) } == 0 {
            cargo_probe_wave().evict_stamp_lstat_paths(&[clean]);
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EEXIST) && fstatat_is_dir_follow_linux(c_path) {
            return Ok(());
        }
        Err(err)
    };

    let run_with_cstr = |c_path: &std::ffi::CStr| -> std::io::Result<()> {
        match mkdir_once(c_path) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                let Some(parent) = clean.parent() else {
                    return Err(e);
                };
                if parent == clean || parent.as_os_str().is_empty() {
                    return Err(e);
                }
                ensure_dir_all_no_statx_linux(parent)?;
                mkdir_once(c_path)
            }
            Err(e) => Err(e),
        }
    };

    if raw.len() < 512 {
        let mut buf = std::mem::MaybeUninit::<[u8; 512]>::uninit();
        let base = buf.as_mut_ptr().cast::<u8>();
        // SAFETY: `raw.len() < 512`, `raw` contains no interior NUL, and we
        // initialize `raw.len() + 1` bytes ending with NUL.
        let c_path = unsafe {
            std::ptr::copy_nonoverlapping(raw.as_ptr(), base, raw.len());
            *base.add(raw.len()) = 0;
            std::ffi::CStr::from_bytes_with_nul_unchecked(std::slice::from_raw_parts(
                base,
                raw.len() + 1,
            ))
        };
        run_with_cstr(c_path)
    } else {
        let c_path = std::ffi::CString::new(raw)
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        run_with_cstr(&c_path)
    }
}

fn ensure_dir_all_no_statx(dir: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        ensure_dir_all_no_statx_linux(dir)
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::fs::create_dir_all(dir)
    }
}

fn ensure_cache_bucket_dir_wave_fast(dir: &Utf8Path) -> bool {
    if cargo_probe_wave().is_cache_bucket_created(dir) {
        return true;
    }
    if !cargo_wave_disabled() && lookup_wave_stamp_dir(dir.as_std_path()).is_some() {
        cargo_probe_wave().record_cache_bucket_created(dir);
        return true;
    }
    if cargo_probe_wave().has_active_scope_fast() {
        return cache_bucket_create_single_flight().run_or_wait(dir.to_owned(), || {
            if cargo_probe_wave().is_cache_bucket_created(dir) {
                return true;
            }
            if !cargo_wave_disabled() && lookup_wave_stamp_dir(dir.as_std_path()).is_some() {
                cargo_probe_wave().record_cache_bucket_created(dir);
                return true;
            }
            if ensure_dir_all_no_statx(dir.as_std_path()).is_ok() {
                cargo_probe_wave().record_cache_bucket_created(dir);
                true
            } else {
                false
            }
        });
    }
    ensure_dir_all_no_statx(dir.as_std_path()).is_ok()
}

/// Write `bytes` atomically to `dest` inside `dir` using a deterministic
/// `O_CREAT | O_EXCL` temp path (`.vci-cargo-tmp-<pid>-<seq>.tmp`) with RAII
/// unlink cleanup on failure, avoiding `tempfile`/`fastrand` `getrandom`
/// syscalls on cold cache writes.
fn write_atomic_bytes_in_dir(dir: &Path, dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    static NEXT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static CACHED_PID: OnceLock<u32> = OnceLock::new();
    struct TempGuard {
        path: PathBuf,
        armed: bool,
    }
    impl Drop for TempGuard {
        fn drop(&mut self) {
            if self.armed {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }

    let pid = *CACHED_PID.get_or_init(std::process::id);
    for _ in 0..16 {
        let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dir.join(format!(".vci-cargo-tmp-{pid}-{seq}.tmp"));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600).custom_flags(libc::O_CLOEXEC);
        }
        match opts.open(&tmp_path) {
            Ok(mut f) => {
                let mut guard = TempGuard {
                    path: tmp_path,
                    armed: true,
                };
                f.write_all(bytes)?;
                drop(f);
                std::fs::rename(&guard.path, dest)?;
                guard.armed = false;
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "exhausted atomic temp file slots",
    ))
}

pub(super) fn write_checked_cache_wave_fast<T: Serialize>(
    dir: &Utf8Path,
    key: &str,
    entry: &T,
) -> Option<Utf8PathBuf> {
    if ensure_cache_bucket_dir_wave_fast(dir) {
        let payload = serde_json::to_string(entry).ok()?;
        let sha256 = hex::encode(Sha256::digest(payload.as_bytes()));
        let envelope = WaveCheckedCacheEnvelope {
            version: PROBE_CACHE_ENVELOPE_VERSION,
            sha256,
            payload,
        };
        let bytes = serde_json::to_vec(&envelope).ok()?;
        let dest = dir.join(format!("{key}.json"));
        if write_atomic_bytes_in_dir(dir.as_std_path(), dest.as_std_path(), &bytes).is_ok() {
            return Some(dest);
        }
        cargo_probe_wave().remove_cache_bucket_created(dir);
        if ensure_dir_all_no_statx(dir.as_std_path()).is_ok()
            && write_atomic_bytes_in_dir(dir.as_std_path(), dest.as_std_path(), &bytes).is_ok()
        {
            cargo_probe_wave().record_cache_bucket_created(dir);
            return Some(dest);
        }
    }
    let dir_buf = dir.to_owned();
    let written = write_checked_cache_returning_path(std::slice::from_ref(&dir_buf), key, entry);
    if written.is_some() {
        cargo_probe_wave().record_cache_bucket_created(dir);
    }
    written
}

pub(super) fn write_checked_cache_wave_fast_dirs<T: Serialize>(
    dirs: &[Utf8PathBuf],
    key: &str,
    entry: &T,
) -> Option<Utf8PathBuf> {
    for dir in dirs {
        if let Some(p) = write_checked_cache_wave_fast(dir, key, entry) {
            return Some(p);
        }
    }
    None
}

fn probe_sysroot_stat_shared(sysroot: &Utf8Path, bin_key: &WaveBinKey) -> Option<StatFingerprint> {
    let live = |sr: &Utf8Path| stat_fingerprint(sr.as_std_path());
    if cargo_wave_disabled() {
        return live(sysroot);
    }
    if let Some(hit) = cargo_probe_wave().get_sysroot_stat(sysroot) {
        return hit;
    }
    if !cargo_probe_wave().has_active_scope() {
        return live(sysroot);
    }
    sysroot_stat_single_flight().run_or_wait(sysroot.to_owned(), || {
        if let Some(hit) = cargo_probe_wave().get_sysroot_stat(sysroot) {
            return hit;
        }
        let val = live(sysroot);
        cargo_probe_wave().insert_sysroot_stat(sysroot, val.clone(), bin_key);
        val
    })
}

fn probe_cache_read_single_flight()
-> &'static ValueSingleFlight<(Utf8PathBuf, String), Option<Probe>> {
    static SF: OnceLock<ValueSingleFlight<(Utf8PathBuf, String), Option<Probe>>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

pub(super) fn record_wave_verified_dir_fp(dir: &Path, fp: &StatFingerprint) {
    cargo_probe_wave().record_verified_dir_fp(dir, fp);
}

pub(super) fn validate_child_stamp_with_parent_fp_with<F>(
    path: &Path,
    kind: WaveChildStampKind,
    expected_parent: Option<(&Path, &StatFingerprint)>,
    use_shared_wave: bool,
    probe: F,
) -> bool
where
    F: FnOnce(&Path) -> WaveStampLstat,
{
    if cargo_wave_disabled() {
        return kind.matches(&probe(path));
    }
    if let Some((parent_dir, expected_fp)) = expected_parent
        && path.parent() == Some(parent_dir)
        && cargo_probe_wave().is_verified_dir_fp(parent_dir, expected_fp)
    {
        return true;
    }
    let lstat = if use_shared_wave {
        stat_stamp_path_shared_with(path, probe)
    } else {
        probe(path)
    };
    kind.matches(&lstat)
}

struct CargoWaveGuard {
    id: Option<u64>,
    recheck: bool,
    _canon_wave: CanonWaveGuard,
}

impl CargoWaveGuard {
    fn enter(project_dir: &Utf8Path, cargo: &OsStr, env: &ChildEnv) -> Self {
        if workspace::plan_recheck_enabled(env) {
            CARGO_WAVE_RECHECK_DEPTH.with(|c| c.set(c.get() + 1));
            if crate::cache_util::recheck_plan_wave_active() {
                recheck_cargo_probe_wave().enter(project_dir, cargo, env)
            } else {
                Self {
                    id: None,
                    recheck: true,
                    _canon_wave: CanonWaveGuard::recheck_bypass(),
                }
            }
        } else {
            normal_cargo_probe_wave().enter(project_dir, cargo, env)
        }
    }
}

impl Drop for CargoWaveGuard {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            if self.recheck {
                recheck_cargo_probe_wave().exit(id);
            } else {
                normal_cargo_probe_wave().exit(id);
            }
        }
        if self.recheck {
            CARGO_WAVE_RECHECK_DEPTH.with(|c| c.set(c.get().saturating_sub(1)));
        }
    }
}

fn dot_git_entry_single_flight() -> &'static ValueSingleFlight<Utf8PathBuf, DotGitEntryProbe> {
    static SF: OnceLock<ValueSingleFlight<Utf8PathBuf, DotGitEntryProbe>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

fn probe_dot_git_entry_shared(dir: &Utf8Path) -> DotGitEntryProbe {
    if let Some(hit) = cargo_probe_wave().get_dot_git(dir) {
        return hit;
    }
    dot_git_entry_single_flight().run_or_wait(dir.to_owned(), || {
        if let Some(hit) = cargo_probe_wave().get_dot_git(dir) {
            return hit;
        }
        let dot_git = dir.join(".git");
        let lstat = stat_stamp_kind_shared_with(
            dot_git.as_std_path(),
            WaveStampLstat::probe_live_kind_reuse_open_fd,
        );
        let res = match lstat {
            WaveLstatKind::NotFound => DotGitEntryProbe::Absent,
            WaveLstatKind::Dir(_) => DotGitEntryProbe::PlainDir,
            WaveLstatKind::RegularFile(_) | WaveLstatKind::Symlink(_) | WaveLstatKind::Other => {
                DotGitEntryProbe::Complex
            }
        };
        cargo_probe_wave().insert_dot_git(dir, res);
        res
    })
}

fn plain_commondir_single_flight() -> &'static ValueSingleFlight<Utf8PathBuf, bool> {
    static SF: OnceLock<ValueSingleFlight<Utf8PathBuf, bool>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

fn probe_plain_commondir_absent_shared(repo_root: &Utf8Path) -> bool {
    if let Some(hit) = cargo_probe_wave().get_plain_commondir_absent(repo_root) {
        return hit;
    }
    plain_commondir_single_flight().run_or_wait(repo_root.to_owned(), || {
        if let Some(hit) = cargo_probe_wave().get_plain_commondir_absent(repo_root) {
            return hit;
        }
        let res = matches!(
            std::fs::read_to_string(repo_root.join(".git/commondir").as_std_path()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        );
        cargo_probe_wave().insert_plain_commondir_absent(repo_root, res);
        res
    })
}

fn bin_info_single_flight() -> &'static ValueSingleFlight<WaveBinKey, SharedBinInfo> {
    static SF: OnceLock<ValueSingleFlight<WaveBinKey, SharedBinInfo>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

fn vci_cache_dir_canon_single_flight() -> &'static ValueSingleFlight<Utf8PathBuf, WaveCanonVciDir> {
    static SF: OnceLock<ValueSingleFlight<Utf8PathBuf, WaveCanonVciDir>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

fn resolve_vci_cache_dir_canon_shared(vci_dir: &Utf8Path) -> WaveCanonVciDir {
    if let Some(hit) = cargo_probe_wave().get_vci_cache_dir_canon(vci_dir) {
        return hit;
    }
    vci_cache_dir_canon_single_flight().run_or_wait(vci_dir.to_owned(), || {
        if let Some(hit) = cargo_probe_wave().get_vci_cache_dir_canon(vci_dir) {
            return hit;
        }
        let res = match canonicalize_path_cached(vci_dir.as_std_path()) {
            Ok(canon) => WaveCanonVciDir {
                canon: Some(canon),
                exists: Some(true),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let resolved = if let (Some(name), Some(mut cur)) = (
                    vci_dir.as_std_path().file_name(),
                    vci_dir.as_std_path().parent(),
                ) {
                    let mut tail: Vec<&OsStr> = vec![name];
                    loop {
                        match canonicalize_path_cached(cur) {
                            Ok(mut base) => {
                                for seg in tail.into_iter().rev() {
                                    base.push(seg);
                                }
                                break Some(base);
                            }
                            Err(ae) if ae.kind() == std::io::ErrorKind::NotFound => {
                                let Some(seg) = cur.file_name() else {
                                    break None;
                                };
                                tail.push(seg);
                                let Some(parent) = cur.parent() else {
                                    break None;
                                };
                                cur = parent;
                            }
                            Err(_) => break None,
                        }
                    }
                } else {
                    None
                };
                WaveCanonVciDir {
                    canon: resolved,
                    exists: Some(false),
                }
            }
            Err(_) => WaveCanonVciDir {
                canon: None,
                exists: None,
            },
        };
        cargo_probe_wave().insert_vci_cache_dir_canon(vci_dir, &res);
        if res.exists == Some(false) {
            cargo_probe_wave().insert_cache_root_exists(vci_dir, false);
        }
        res
    })
}

fn cache_bucket_single_flight()
-> &'static ValueSingleFlight<(Utf8PathBuf, &'static str), WaveBucketProbe> {
    static SF: OnceLock<ValueSingleFlight<(Utf8PathBuf, &'static str), WaveBucketProbe>> =
        OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

fn probe_cache_bucket_shared(root: &Utf8Path, bucket: &'static str) -> WaveBucketProbe {
    if let Some(hit) = cargo_probe_wave().get_cache_bucket(root, bucket) {
        return hit;
    }
    if cargo_probe_wave().get_cache_root_exists(root) == Some(false) {
        return WaveBucketProbe::Absent;
    }
    cache_bucket_single_flight().run_or_wait((root.to_owned(), bucket), || {
        if let Some(hit) = cargo_probe_wave().get_cache_bucket(root, bucket) {
            return hit;
        }
        if cargo_probe_wave().get_cache_root_exists(root) == Some(false) {
            return WaveBucketProbe::Absent;
        }
        let dir = root.join(bucket);
        #[cfg(target_os = "linux")]
        let res_fast = match stat_stamp_kind_shared_cache_dir_with(
            dir.as_std_path(),
            WaveStampLstat::probe_live_kind_reuse_open_fd,
        ) {
            WaveLstatKind::NotFound => Some(WaveBucketProbe::Absent),
            WaveLstatKind::Dir(_) => Some(WaveBucketProbe::Dir),
            WaveLstatKind::RegularFile(_) => Some(WaveBucketProbe::NotDirOrError),
            WaveLstatKind::Symlink(_) => Some(
                if let Ok(canon) = canonicalize_path_cached(dir.as_std_path())
                    && std::fs::metadata(&canon).is_ok_and(|m| m.is_dir())
                {
                    WaveBucketProbe::SymlinkDir(canon)
                } else {
                    WaveBucketProbe::NotDirOrError
                },
            ),
            WaveLstatKind::Other => None,
        };
        #[cfg(not(target_os = "linux"))]
        let res_fast: Option<WaveBucketProbe> = None;
        let res = if let Some(fast) = res_fast {
            fast
        } else {
            match std::fs::symlink_metadata(dir.as_std_path()) {
                Ok(lmeta) => {
                    if lmeta.file_type().is_symlink() {
                        if let Ok(canon) = canonicalize_path_cached(dir.as_std_path())
                            && std::fs::metadata(&canon).is_ok_and(|m| m.is_dir())
                        {
                            WaveBucketProbe::SymlinkDir(canon)
                        } else {
                            WaveBucketProbe::NotDirOrError
                        }
                    } else if lmeta.is_dir() {
                        WaveBucketProbe::Dir
                    } else {
                        WaveBucketProbe::NotDirOrError
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => WaveBucketProbe::Absent,
                Err(_) => WaveBucketProbe::NotDirOrError,
            }
        };
        cargo_probe_wave().insert_cache_bucket(root, bucket, &res);
        res
    })
}

fn cache_root_exists_single_flight() -> &'static ValueSingleFlight<Utf8PathBuf, bool> {
    static SF: OnceLock<ValueSingleFlight<Utf8PathBuf, bool>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

fn probe_cache_root_exists_shared(root: &Utf8Path) -> bool {
    if let Some(hit) = cargo_probe_wave().get_cache_root_exists(root) {
        return hit;
    }
    cache_root_exists_single_flight().run_or_wait(root.to_owned(), || {
        if let Some(hit) = cargo_probe_wave().get_cache_root_exists(root) {
            return hit;
        }
        #[cfg(target_os = "linux")]
        let res_fast = match stat_stamp_kind_shared_cache_dir_with(
            root.as_std_path(),
            WaveStampLstat::probe_live_kind_reuse_open_fd,
        ) {
            WaveLstatKind::NotFound => Some(false),
            WaveLstatKind::Dir(_) | WaveLstatKind::RegularFile(_) | WaveLstatKind::Symlink(_) => {
                Some(true)
            }
            WaveLstatKind::Other => None,
        };
        #[cfg(not(target_os = "linux"))]
        let res_fast: Option<bool> = None;
        let res = res_fast.unwrap_or_else(|| {
            !matches!(
                std::fs::symlink_metadata(root.as_std_path()),
                Err(re) if re.kind() == std::io::ErrorKind::NotFound
            )
        });
        cargo_probe_wave().insert_cache_root_exists(root, res);
        res
    })
}

fn direct_versions_read_single_flight()
-> &'static ValueSingleFlight<WaveDirectVersionsKey, WaveDirectVersionsEntry> {
    static SF: OnceLock<ValueSingleFlight<WaveDirectVersionsKey, WaveDirectVersionsEntry>> =
        OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

fn read_direct_versions_cache_shared(
    bucket_dir: &Utf8Path,
    sysroot: &Utf8Path,
    toolchain_name: &str,
    host: &str,
    precomputed: Option<&toolchain::PrecomputedDirStats>,
) -> Option<toolchain::DirectVersions> {
    let key = WaveDirectVersionsKey {
        bucket_dir: bucket_dir.to_owned(),
        sysroot: sysroot.to_owned(),
        toolchain_name: toolchain_name.to_owned(),
        host: host.to_owned(),
    };
    if let Some(hit) = cargo_probe_wave().get_direct_versions_read(&key, precomputed) {
        return hit;
    }
    let entry = direct_versions_read_single_flight().run_or_wait(key.clone(), || {
        if let Some(hit) = cargo_probe_wave().get_direct_versions_read(&key, precomputed) {
            return WaveDirectVersionsEntry {
                precomputed: precomputed.cloned(),
                versions: hit,
            };
        }
        let versions = toolchain::read_direct_versions_cache(
            std::slice::from_ref(&key.bucket_dir),
            &key.sysroot,
            &key.toolchain_name,
            &key.host,
            precomputed,
        );
        let entry = WaveDirectVersionsEntry {
            precomputed: precomputed.cloned(),
            versions,
        };
        cargo_probe_wave().insert_direct_versions_read(key.clone(), entry.clone());
        entry
    });
    if entry.precomputed.as_ref() == precomputed {
        entry.versions
    } else {
        toolchain::read_direct_versions_cache(
            std::slice::from_ref(&key.bucket_dir),
            &key.sysroot,
            &key.toolchain_name,
            &key.host,
            precomputed,
        )
    }
}

fn direct_versions_write_single_flight() -> &'static ValueSingleFlight<(Utf8PathBuf, String), bool>
{
    static SF: OnceLock<ValueSingleFlight<(Utf8PathBuf, String), bool>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

fn write_direct_versions_cache_shared(
    dirs: &[Utf8PathBuf],
    key: &str,
    entry: &toolchain::DirectVersionsCacheEntry,
) -> bool {
    let Some(primary_dir) = dirs.first() else {
        return false;
    };
    if cargo_probe_wave().has_direct_versions_written(dirs, key) {
        return true;
    }
    direct_versions_write_single_flight().run_or_wait((primary_dir.clone(), key.to_owned()), || {
        if cargo_probe_wave().has_direct_versions_written(dirs, key) {
            return true;
        }
        if let Some(written_path) = toolchain::write_direct_versions_cache(dirs, entry) {
            if let Some(bucket_dir) = written_path.parent() {
                cargo_probe_wave().record_direct_versions_written(bucket_dir, key);
            }
            true
        } else {
            // `write_cache` returns `None` when proof timestamps are still
            // within the 1-second racy window or writing failed; return
            // `true` so callers don't spawn a redundant fallback thread.
            true
        }
    })
}

/// Walk canonical ancestors from `canonical_start` upward to locate the
/// innermost `.git` entry without eagerly opening `<root>/.git/commondir`.
/// Plain `.git` directories stop immediately (`GitRootEntry::PlainDir`);
/// worktree `.git` files, symlinked `.git` entries, and unexpected I/O errors
/// delegate to [`find_git_repo_from_canonical`].
#[cfg(test)]
fn find_git_root_entry_with_root_hint(
    canonical_start: &Utf8Path,
    root_dot_git_hint: u8,
) -> Option<GitRootEntry> {
    for (depth, dir) in canonical_start.ancestors().enumerate() {
        let probe = if depth == 0 {
            match root_dot_git_hint {
                1 => DotGitEntryProbe::Absent,
                2 => DotGitEntryProbe::PlainDir,
                _ => probe_dot_git_entry_shared(dir),
            }
        } else {
            probe_dot_git_entry_shared(dir)
        };
        match probe {
            DotGitEntryProbe::Absent => continue,
            DotGitEntryProbe::PlainDir => return Some(GitRootEntry::PlainDir(dir.to_owned())),
            DotGitEntryProbe::Complex => {
                return find_git_repo_from_canonical(canonical_start).map(GitRootEntry::Complex);
            }
        }
    }
    None
}

#[cfg(test)]
fn find_git_root_entry(canonical_start: &Utf8Path) -> Option<GitRootEntry> {
    find_git_root_entry_with_root_hint(canonical_start, 0)
}

/// Lean `.git` ancestor discovery for an already-canonical project directory.
/// Reuses wave-shared per-ancestor `.git` and `commondir` probes on plain
/// repositories while delegating worktrees (`.git` file or `commondir`),
/// symlinked `.git` entries, and unexpected I/O errors to
/// [`find_git_repo_from_canonical`].
#[cfg(test)]
fn find_git_repo_direct(canonical_start: &Utf8Path) -> Option<GitRepo> {
    match find_git_root_entry(canonical_start)? {
        GitRootEntry::Complex(repo) => Some(repo),
        GitRootEntry::PlainDir(dir) => {
            if probe_plain_commondir_absent_shared(&dir) {
                let common_dir = dir.join(".git");
                Some(GitRepo {
                    root: dir.clone(),
                    raw_root: dir,
                    common_dir,
                })
            } else {
                find_git_repo_from_canonical(canonical_start)
            }
        }
    }
}

/// Per-adapter memoization of environment-independent ancestor filesystem
/// probes (`.git` discovery, ancestor `.cargo/config{.toml}`, and ancestor
/// `rust-toolchain{.toml}`). Shared across all [`SharedEnvCtx`] instances on
/// the same [`CargoAdapter`] while env-specific paths (`$CARGO_HOME`,
/// `$RUSTUP_HOME`, `$XDG_CACHE_HOME`) remain scoped to each [`ChildEnv`].
#[derive(Debug)]
struct AncestorProbeCache {
    project_dir: Utf8PathBuf,
    raw_project_dir: Utf8PathBuf,
    root_dot_cargo_absent: AtomicBool,
    /// `0` = unknown, `1` = confirmed absent, `2` = confirmed plain `.git` dir.
    root_dot_git_hint: std::sync::atomic::AtomicU8,
    git_root_entry: OnceLock<Option<GitRootEntry>>,
    git_repo: OnceLock<Option<GitRepo>>,
    raw_git_repo: OnceLock<Option<GitRepo>>,
    repo_root: OnceLock<Utf8PathBuf>,
    dot_git_local: Mutex<FxHashMap<Utf8PathBuf, DotGitEntryProbe>>,
    dot_cargo: OnceLock<AncestorDotCargoScan>,
    toolchain_scan: Mutex<ToolchainFileScan>,
}

impl AncestorProbeCache {
    fn new(project_dir: &Utf8Path, raw_project_dir: &Utf8Path) -> Self {
        Self {
            project_dir: project_dir.to_owned(),
            raw_project_dir: raw_project_dir.to_owned(),
            root_dot_cargo_absent: AtomicBool::new(false),
            root_dot_git_hint: std::sync::atomic::AtomicU8::new(0),
            git_root_entry: OnceLock::new(),
            git_repo: OnceLock::new(),
            raw_git_repo: OnceLock::new(),
            repo_root: OnceLock::new(),
            dot_git_local: Mutex::new(FxHashMap::default()),
            dot_cargo: OnceLock::new(),
            toolchain_scan: Mutex::new(ToolchainFileScan::default()),
        }
    }

    fn probe_dot_git_cached(&self, dir: &Utf8Path) -> DotGitEntryProbe {
        if let Some(&hit) = lock(&self.dot_git_local).get(dir) {
            return hit;
        }
        let probe = probe_dot_git_entry_shared(dir);
        lock(&self.dot_git_local).insert(dir.to_owned(), probe);
        probe
    }

    fn seed_root_dot_cargo_absent(&self, publish_to_wave: bool) {
        self.root_dot_cargo_absent.store(true, Ordering::Release);
        if publish_to_wave {
            cargo_probe_wave().insert_dot_cargo(&self.project_dir, DotCargoDirProbe::Absent);
        }
    }

    fn seed_root_dot_git_absent(&self, publish_to_wave: bool) {
        self.root_dot_git_hint.store(1, Ordering::Release);
        if publish_to_wave {
            cargo_probe_wave().insert_dot_git(&self.project_dir, DotGitEntryProbe::Absent);
        }
    }

    fn seed_root_dot_git_plain_dir(&self, publish_to_wave: bool) {
        self.root_dot_git_hint.store(2, Ordering::Release);
        if publish_to_wave {
            cargo_probe_wave().insert_dot_git(&self.project_dir, DotGitEntryProbe::PlainDir);
        }
    }

    fn seed_root_toolchain_files(&self, files: SharedToolchainDirFiles, publish_to_wave: bool) {
        if publish_to_wave {
            cargo_probe_wave().insert_toolchain_dir_files(&self.project_dir, &Some(files.clone()));
        }
        let mut scan = lock(&self.toolchain_scan);
        if !scan.error && scan.entries.is_empty() {
            scan.lazy_root_toml = None;
            scan.entries.push(AncestorToolchainEntry {
                dir: self.project_dir.clone(),
                toml_bytes: files.toml_bytes,
                toml_stat: files.toml_stat,
                plain_bytes: files.plain_bytes,
                portable: files.portable,
            });
        }
    }

    /// Defer `statx(<project_dir>/rust-toolchain.toml)` until a caller actually
    /// queries `toolchain_files_at(0, &project_dir)` (e.g. rustup proxy
    /// resolution or receipt hashing), saving one lstat per workspace on
    /// non-rustup warm `vci plan` while preserving exact stat-mismatch and
    /// symlink invalidation on first access.
    fn seed_root_toolchain_toml_lazy(
        &self,
        stat: StatFingerprint,
        text: String,
        recorded_at: (i64, u32),
        now: (i64, u32),
        #[cfg(target_os = "linux")] parent_fd_ctx: Option<WaveParentFdCtx>,
    ) {
        let mut scan = lock(&self.toolchain_scan);
        if !scan.error && scan.entries.is_empty() {
            scan.lazy_root_toml = Some(LazyRootToolchainToml {
                stat,
                text,
                recorded_at,
                now,
                #[cfg(target_os = "linux")]
                parent_fd_ctx,
            });
        }
    }

    fn git_root_entry(&self) -> Option<&GitRootEntry> {
        self.git_root_entry
            .get_or_init(|| {
                let root_hint = self.root_dot_git_hint.load(Ordering::Acquire);
                for (depth, dir) in self.project_dir.ancestors().enumerate() {
                    let probe = if depth == 0 {
                        match root_hint {
                            1 => DotGitEntryProbe::Absent,
                            2 => DotGitEntryProbe::PlainDir,
                            _ => self.probe_dot_git_cached(dir),
                        }
                    } else {
                        self.probe_dot_git_cached(dir)
                    };
                    match probe {
                        DotGitEntryProbe::Absent => continue,
                        DotGitEntryProbe::PlainDir => {
                            return Some(GitRootEntry::PlainDir(dir.to_owned()));
                        }
                        DotGitEntryProbe::Complex => {
                            return find_git_repo_from_canonical(&self.project_dir)
                                .map(GitRootEntry::Complex);
                        }
                    }
                }
                None
            })
            .as_ref()
    }

    fn git_repo(&self) -> Option<&GitRepo> {
        self.git_repo
            .get_or_init(|| match self.git_root_entry()? {
                GitRootEntry::Complex(repo) => Some(repo.clone()),
                GitRootEntry::PlainDir(dir) => {
                    if probe_plain_commondir_absent_shared(dir) {
                        Some(GitRepo {
                            root: dir.clone(),
                            raw_root: dir.clone(),
                            common_dir: dir.join(".git"),
                        })
                    } else {
                        find_git_repo_from_canonical(&self.project_dir)
                    }
                }
            })
            .as_ref()
    }

    fn raw_git_repo(&self) -> Option<&GitRepo> {
        if self.raw_project_dir == self.project_dir {
            return None;
        }
        self.raw_git_repo
            .get_or_init(|| find_git_repo(&self.raw_project_dir))
            .as_ref()
    }

    fn repo_root(&self) -> &Utf8Path {
        self.repo_root
            .get_or_init(|| {
                if let Some(root) = ReceiptSharedGuard::current_repo_root(&self.project_dir) {
                    return root;
                }
                match self.git_root_entry() {
                    Some(GitRootEntry::PlainDir(dir)) => dir.clone(),
                    Some(GitRootEntry::Complex(repo)) => repo.raw_root.clone(),
                    None => {
                        if self.raw_project_dir == self.project_dir {
                            self.project_dir.clone()
                        } else {
                            repo_root_of(&self.project_dir)
                        }
                    }
                }
            })
            .as_path()
    }

    /// Check whether canonical path `canon` lies inside the working tree.
    /// Resolves `repo_root` directly from `project_dir` upward (0 `commondir`
    /// reads and wave-shared across sibling workspaces) instead of walking
    /// shallow LCA ancestors above the repository root.
    fn is_canon_inside_clone_lazy(&self, canon: &Path) -> bool {
        if canon.starts_with(self.project_dir.as_std_path())
            || canon.starts_with(self.raw_project_dir.as_std_path())
        {
            return true;
        }
        if self.raw_project_dir != self.project_dir {
            if let Some(raw_git) = self.raw_git_repo()
                && (canon.starts_with(raw_git.root.as_std_path())
                    || canon.starts_with(raw_git.raw_root.as_std_path()))
            {
                return true;
            }
            return is_canon_inside_clone(
                canon,
                &self.project_dir,
                &self.raw_project_dir,
                self.repo_root(),
            );
        }
        if let Some(rr) = self.repo_root.get() {
            return is_canon_inside_clone(canon, &self.project_dir, &self.raw_project_dir, rr);
        }
        if let Some(rr) = ReceiptSharedGuard::current_repo_root(&self.project_dir) {
            return is_canon_inside_clone(canon, &self.project_dir, &self.raw_project_dir, &rr);
        }
        // `canon` can only lie inside `repo_root` if `repo_root` is an ancestor
        // of both `project_dir` and `canon` (hence at or above their lowest
        // common ancestor). When no ancestor of that LCA has a `.git` entry,
        // `canon` cannot lie inside any git repository containing `project_dir`,
        // avoiding per-workspace `<project_dir>/.git` stats on warm XDG lookups.
        if let Some(canon_utf8) = Utf8Path::from_path(canon)
            && let Some(lca) = lowest_common_ancestor_utf8(&self.project_dir, canon_utf8)
        {
            // Any plain `.git` directory strictly between `project_dir` and `lca`
            // pins `repo_root` strictly below `lca`, so `canon` cannot lie inside
            // `repo_root`. Check the root hint and already-warm wave entries first
            // (0 syscalls), then prefer probing the shorter side when inner
            // ancestors are strictly fewer than `lca.ancestors()` (which also
            // warms `CargoProbeWave::dot_git` for subsequent `git_repo()` calls).
            let root_hint = self.root_dot_git_hint.load(Ordering::Acquire);
            if root_hint == 2 {
                return false;
            }
            let mut inner_dirs: Vec<&Utf8Path> = Vec::new();
            for (depth, dir) in self.project_dir.ancestors().enumerate() {
                if dir == lca {
                    break;
                }
                if depth == 0 && root_hint == 1 {
                    continue;
                }
                inner_dirs.push(dir);
            }
            if inner_dirs.iter().any(|dir| {
                if matches!(
                    cargo_probe_wave().get_dot_git(dir),
                    Some(DotGitEntryProbe::PlainDir)
                ) {
                    return true;
                }
                let dot_git = dir.as_std_path().join(".git");
                matches!(
                    lookup_plan_snapshot_lstat_kind(&dot_git),
                    Some(WaveLstatKind::Dir(_))
                ) || matches!(
                    cargo_probe_wave().lookup_stamp_lstat_kind(&dot_git),
                    WaveStampKindLookup::Hit(WaveLstatKind::Dir(_))
                )
            }) {
                return false;
            }
            let lca_depth = lca.ancestors().count();
            // Probe outermost-first when `inner_dirs.len() <= lca_depth`: a
            // plain `.git` dir strictly below `lca` proves `canon` is outside
            // `repo_root` in one wave-shared stat (avoiding `lca_depth` ENOENTs
            // up to `/.git`). On `DotGitEntryProbe::Complex` (e.g. a linked
            // worktree `.git` file), fall through to `lca.ancestors()` rather
            // than eagerly calling `repo_root()` / `commondir` so linked
            // worktrees never read `.git`/`commondir` or canonicalize
            // `common_dir` when no `.git` exists at or above `lca`.
            if !inner_dirs.is_empty() && inner_dirs.len() <= lca_depth {
                for dir in inner_dirs.iter().rev() {
                    match self.probe_dot_git_cached(dir) {
                        DotGitEntryProbe::PlainDir => return false,
                        DotGitEntryProbe::Complex => break,
                        DotGitEntryProbe::Absent => {}
                    }
                }
            }
            let mut any_dot_git_at_or_above_lca = false;
            for anc in lca.ancestors() {
                if !matches!(self.probe_dot_git_cached(anc), DotGitEntryProbe::Absent) {
                    any_dot_git_at_or_above_lca = true;
                    break;
                }
            }
            if !any_dot_git_at_or_above_lca {
                return false;
            }
        }
        is_canon_inside_clone(
            canon,
            &self.project_dir,
            &self.raw_project_dir,
            self.repo_root(),
        )
    }

    fn dot_cargo(&self) -> &AncestorDotCargoScan {
        self.dot_cargo.get_or_init(|| {
            AncestorDotCargoScan::scan(
                &self.project_dir,
                self.root_dot_cargo_absent.load(Ordering::Acquire),
                || self.repo_root(),
            )
        })
    }

    fn toolchain_files_at(&self, depth: usize, dir: &Utf8Path) -> Option<ToolchainFilesAt> {
        let mut scan = lock(&self.toolchain_scan);
        if scan.error {
            return None;
        }
        if scan.entries.is_empty()
            && let Some(lazy) = scan.lazy_root_toml.take()
        {
            let toml_path = self.project_dir.join("rust-toolchain.toml");
            let lstat = {
                #[cfg(target_os = "linux")]
                {
                    if let Some(ref pctx) = lazy.parent_fd_ctx {
                        stat_stamp_path_shared_with(toml_path.as_std_path(), |_| {
                            pctx.probe_rel("rust-toolchain.toml")
                        })
                    } else {
                        stat_stamp_path_shared(toml_path.as_std_path())
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    stat_stamp_path_shared(toml_path.as_std_path())
                }
            };
            if stat_is_stable_for_cache(&lazy.stat, lazy.recorded_at)
                && let WaveStampLstat::RegularFile(cur) = lstat
                && cur == lazy.stat
                && stat_is_stable_for_cache(&cur, lazy.now)
            {
                let files = SharedToolchainDirFiles {
                    toml_bytes: Some(lazy.text.into_bytes()),
                    toml_stat: Some(cur),
                    plain_bytes: None,
                    portable: true,
                };
                cargo_probe_wave()
                    .insert_toolchain_dir_files(&self.project_dir, &Some(files.clone()));
                scan.entries.push(AncestorToolchainEntry {
                    dir: self.project_dir.clone(),
                    toml_bytes: files.toml_bytes,
                    toml_stat: files.toml_stat,
                    plain_bytes: files.plain_bytes,
                    portable: files.portable,
                });
            }
        }
        if let Some(entry) = scan.entries.get(depth)
            && entry.dir == dir
        {
            let portable = scan.entries[..=depth].iter().all(|e| e.portable);
            return Some(ToolchainFilesAt {
                toml_bytes: entry.toml_bytes.clone(),
                toml_stat: entry.toml_stat.clone(),
                plain_bytes: entry.plain_bytes.clone(),
                portable,
            });
        }
        // Fill any skipped depths up to `depth` in ancestor order.
        let needed_end = depth + 1;
        for anc in self.project_dir.ancestors().skip(scan.entries.len()) {
            if scan.entries.len() >= needed_end {
                break;
            }
            let Some(shared) = read_toolchain_dir_files_shared(anc) else {
                scan.error = true;
                return None;
            };
            scan.entries.push(AncestorToolchainEntry {
                dir: anc.to_owned(),
                toml_bytes: shared.toml_bytes,
                toml_stat: shared.toml_stat,
                plain_bytes: shared.plain_bytes,
                portable: shared.portable,
            });
        }
        let entry = scan.entries.get(depth)?;
        if entry.dir != dir {
            return None;
        }
        let portable = scan.entries[..=depth].iter().all(|e| e.portable);
        Some(ToolchainFilesAt {
            toml_bytes: entry.toml_bytes.clone(),
            toml_stat: entry.toml_stat.clone(),
            plain_bytes: entry.plain_bytes.clone(),
            portable,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct DirectToolchainCacheKey {
    tc_dir: PathBuf,
    spec: String,
    host: String,
    default_host_triple: Option<String>,
    default_confirms_host: bool,
}

#[derive(Debug, Clone)]
struct ResolvedDirectToolchainCore {
    sysroot: Utf8PathBuf,
    toolchain_name: String,
    cargo_bin: OsString,
    rustc_bin: OsString,
    dir_stats: Option<toolchain::PrecomputedDirStats>,
    exact_was_absent: bool,
}

const MAX_DIRECT_TOOLCHAIN_CACHE_ENTRIES: usize = 32;

fn direct_toolchain_cache()
-> &'static RwLock<FxHashMap<DirectToolchainCacheKey, ResolvedDirectToolchainCore>> {
    static CACHE: OnceLock<
        RwLock<FxHashMap<DirectToolchainCacheKey, ResolvedDirectToolchainCore>>,
    > = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(FxHashMap::default()))
}

fn direct_toolchain_single_flight()
-> &'static ValueSingleFlight<DirectToolchainCacheKey, Option<ResolvedDirectToolchainCore>> {
    static SF: OnceLock<
        ValueSingleFlight<DirectToolchainCacheKey, Option<ResolvedDirectToolchainCore>>,
    > = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

fn direct_toolchain_core_is_fresh(
    key: &DirectToolchainCacheKey,
    cached: &ResolvedDirectToolchainCore,
    now: (i64, u32),
) -> bool {
    let Some(stats) = &cached.dir_stats else {
        return false;
    };
    let (Some(cargo_stat), Some(rustc_stat)) = (&stats.cargo_stat, &stats.rustc_stat) else {
        return false;
    };
    // If `<tc_dir>/<spec>` was absent when `<spec>-<host>` was chosen, ensure
    // no conflicting `<tc_dir>/<spec>` directory/symlink was created since.
    if cached.exact_was_absent
        && !matches!(
            stat_stamp_path_shared_direct(&key.tc_dir.join(&key.spec)),
            WaveStampLstat::NotFound
        )
    {
        return false;
    }
    let tc_path = key.tc_dir.join(&cached.toolchain_name);
    let WaveStampLstat::Dir(cur_tc) = stat_stamp_path_shared_direct(&tc_path) else {
        return false;
    };
    if cur_tc != stats.sysroot_stat || !dir_stat_is_non_racy(&cur_tc, now) {
        return false;
    }
    let bin_dir = tc_path.join("bin");
    let WaveStampLstat::Dir(cur_bin) = stat_stamp_path_shared_direct(&bin_dir) else {
        return false;
    };
    if cur_bin != stats.bin_dir_stat || !dir_stat_is_non_racy(&cur_bin, now) {
        return false;
    }
    let cargo_path = bin_dir.join(exe_name("cargo"));
    let WaveStampLstat::RegularFile(cur_c) = stat_stamp_path_shared_direct(&cargo_path) else {
        return false;
    };
    if !is_executable_mode(cur_c.mode) || &cur_c != cargo_stat || !dir_stat_is_non_racy(&cur_c, now)
    {
        return false;
    }
    let rustc_path = bin_dir.join(exe_name("rustc"));
    let WaveStampLstat::RegularFile(cur_r) = stat_stamp_path_shared_direct(&rustc_path) else {
        return false;
    };
    is_executable_mode(cur_r.mode) && &cur_r == rustc_stat && dir_stat_is_non_racy(&cur_r, now)
}

fn direct_toolchain_core_is_cacheable(core: &ResolvedDirectToolchainCore, now: (i64, u32)) -> bool {
    let Some(stats) = &core.dir_stats else {
        return false;
    };
    let (Some(cargo_stat), Some(rustc_stat)) = (&stats.cargo_stat, &stats.rustc_stat) else {
        return false;
    };
    dir_stat_is_non_racy(&stats.sysroot_stat, now)
        && dir_stat_is_non_racy(&stats.bin_dir_stat, now)
        && dir_stat_is_non_racy(&stats.rustlib_dir_stat, now)
        && dir_stat_is_non_racy(cargo_stat, now)
        && dir_stat_is_non_racy(rustc_stat, now)
}

fn cargo_explicit_xdg_cache_root(env: &ChildEnv) -> Option<Utf8PathBuf> {
    let v = env_var_pub(env, "XDG_CACHE_HOME")?;
    let p = Utf8PathBuf::from_path_buf(v.into()).ok()?;
    p.is_absolute().then_some(p)
}

fn cargo_default_user_cache_root(env: &ChildEnv) -> Option<Utf8PathBuf> {
    #[cfg(windows)]
    if let Some(v) = env_var_pub(env, "LOCALAPPDATA")
        && let Ok(p) = Utf8PathBuf::from_path_buf(v.into())
        && p.is_absolute()
    {
        return Some(p);
    }
    let v = env_var_pub(env, "HOME")?;
    let p = Utf8PathBuf::from_path_buf(v.into()).ok()?;
    p.is_absolute().then(|| p.join(".cache"))
}

fn push_unique_utf8(out: &mut Vec<Utf8PathBuf>, p: Utf8PathBuf) {
    if !out.iter().any(|existing| existing == &p) {
        out.push(p);
    }
}

fn lowest_common_ancestor_utf8(a: &Utf8Path, b: &Utf8Path) -> Option<Utf8PathBuf> {
    let mut out = Utf8PathBuf::new();
    for (ca, cb) in a.components().zip(b.components()) {
        if ca != cb {
            break;
        }
        out.push(ca.as_str());
    }
    (!out.as_str().is_empty()).then_some(out)
}

#[derive(Debug, Clone)]
struct SharedBinInfo {
    cargo_path: Option<PathBuf>,
    cargo_canon: Option<PathBuf>,
    rustc: OsString,
    rustc_path: Option<PathBuf>,
    rustc_canon: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CacheRootState {
    FirstMiss,
    SecondMiss,
    Absent,
    Exists,
}

#[derive(Debug)]
struct SharedEnvCtx {
    project_dir: Utf8PathBuf,
    raw_project_dir: Utf8PathBuf,
    ancestors: Arc<AncestorProbeCache>,
    cargo: OsString,
    env: ChildEnv,
    bin_info: OnceLock<SharedBinInfo>,
    cargo_id: OnceLock<Option<NativeBinaryIdentity>>,
    rustc_id: OnceLock<Option<NativeBinaryIdentity>>,
    rustup_fast: OnceLock<Option<RustupFast>>,
    rustup: OnceLock<Option<RustupCtx>>,
    configs: OnceLock<CargoConfigsCtx>,
    direct_tc: OnceLock<Option<DirectToolchain>>,
    direct_tc_hit: OnceLock<DirectTcHit>,
    sysroot_stat: OnceLock<Option<(Utf8PathBuf, StatFingerprint)>>,
    early_probe_claimed: AtomicBool,
    early_probe: OnceLock<Mutex<Option<SpawnedDirectProbe>>>,
    /// Lazy cache roots resolved independently so explicit `$XDG_CACHE_HOME`
    /// skips `$HOME/.cache/vci` on portable lookups and warm XDG hits skip
    /// `.git` discovery entirely.
    explicit_xdg_root: OnceLock<Option<Utf8PathBuf>>,
    default_user_root: OnceLock<Option<Utf8PathBuf>>,
    git_common_root: OnceLock<Option<Utf8PathBuf>>,
    xdg_first_roots: OnceLock<Vec<Utf8PathBuf>>,
    local_probe_roots: OnceLock<Vec<Utf8PathBuf>>,
    /// Memoized existence of each parent cache root (`FirstMiss` defers
    /// `statx(root)` until a second bucket is probed against `root`; `Absent`
    /// skips all remaining bucket probes; `Exists` avoids re-statting `root`).
    cache_root_exists: Mutex<Vec<(Utf8PathBuf, CacheRootState)>>,
    missing_cache_buckets: Mutex<Vec<Utf8PathBuf>>,
    /// Workspace-root `target` entry hint (`0 = Unknown, 1 = Absent, 2 = PresentNonSymlink`).
    root_target_hint: std::sync::atomic::AtomicU8,
    resolved_target_dir: OnceLock<Option<(Utf8PathBuf, bool)>>,
    direct_ws_cache_preload: OnceLock<Mutex<Option<workspace::PreloadedDirectWorkspaceCache>>>,
    #[cfg(target_os = "linux")]
    cold_root_scan: OnceLock<Mutex<Option<workspace::RootDirScan>>>,
}

impl SharedEnvCtx {
    /// Zero-syscall lazy environment context so `load_workspace` and
    /// `run_probe` start in full parallel at `t=0`: workspace loading only
    /// triggers ancestor/config probes, while toolchain probing resolves
    /// `cargo`/`rustc` binaries and rustup metadata independently.
    #[cfg(test)]
    fn compute(
        project_dir: &Utf8Path,
        raw_project_dir: &Utf8Path,
        cargo: &OsStr,
        env: &ChildEnv,
    ) -> Self {
        let ancestors = Arc::new(AncestorProbeCache::new(project_dir, raw_project_dir));
        Self::compute_with_ancestors(project_dir, raw_project_dir, cargo, env, ancestors)
    }

    fn compute_with_ancestors(
        project_dir: &Utf8Path,
        raw_project_dir: &Utf8Path,
        cargo: &OsStr,
        env: &ChildEnv,
        ancestors: Arc<AncestorProbeCache>,
    ) -> Self {
        Self {
            project_dir: project_dir.to_owned(),
            raw_project_dir: raw_project_dir.to_owned(),
            ancestors,
            cargo: cargo.to_os_string(),
            env: env.clone(),
            bin_info: OnceLock::new(),
            cargo_id: OnceLock::new(),
            rustc_id: OnceLock::new(),
            rustup_fast: OnceLock::new(),
            rustup: OnceLock::new(),
            configs: OnceLock::new(),
            direct_tc: OnceLock::new(),
            direct_tc_hit: OnceLock::new(),
            sysroot_stat: OnceLock::new(),
            early_probe_claimed: AtomicBool::new(false),
            early_probe: OnceLock::new(),
            explicit_xdg_root: OnceLock::new(),
            default_user_root: OnceLock::new(),
            git_common_root: OnceLock::new(),
            xdg_first_roots: OnceLock::new(),
            local_probe_roots: OnceLock::new(),
            cache_root_exists: Mutex::new(Vec::new()),
            missing_cache_buckets: Mutex::new(Vec::new()),
            root_target_hint: std::sync::atomic::AtomicU8::new(0),
            resolved_target_dir: OnceLock::new(),
            direct_ws_cache_preload: OnceLock::new(),
            #[cfg(target_os = "linux")]
            cold_root_scan: OnceLock::new(),
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn store_cold_root_scan(&self, scan: workspace::RootDirScan) {
        let _ = self.cold_root_scan.set(Mutex::new(Some(scan)));
    }

    #[cfg(target_os = "linux")]
    pub(super) fn take_cold_root_scan(&self) -> Option<workspace::RootDirScan> {
        self.cold_root_scan.get().and_then(|m| lock(m).take())
    }

    pub(super) fn seed_root_dot_cargo_absent(&self) {
        self.ancestors.seed_root_dot_cargo_absent(true);
    }

    pub(super) fn seed_root_dot_git_absent(&self) {
        self.ancestors.seed_root_dot_git_absent(true);
    }

    pub(super) fn seed_root_dot_git_plain_dir(&self) {
        self.ancestors.seed_root_dot_git_plain_dir(true);
    }

    pub(super) fn seed_root_target_absent(&self) {
        self.root_target_hint.store(1, Ordering::Release);
    }

    pub(super) fn seed_root_target_present_non_symlink(&self) {
        self.root_target_hint.store(2, Ordering::Release);
    }

    pub(super) fn seed_root_toolchain_files(&self, files: SharedToolchainDirFiles) {
        self.ancestors.seed_root_toolchain_files(files, true);
    }

    #[cfg(target_os = "linux")]
    pub(super) fn seed_root_dot_cargo_absent_with_wave(&self, publish_to_wave: bool) {
        self.ancestors.seed_root_dot_cargo_absent(publish_to_wave);
    }

    #[cfg(target_os = "linux")]
    pub(super) fn seed_root_dot_git_absent_with_wave(&self, publish_to_wave: bool) {
        self.ancestors.seed_root_dot_git_absent(publish_to_wave);
    }

    #[cfg(target_os = "linux")]
    pub(super) fn seed_root_dot_git_plain_dir_with_wave(&self, publish_to_wave: bool) {
        self.ancestors.seed_root_dot_git_plain_dir(publish_to_wave);
    }

    #[cfg(target_os = "linux")]
    pub(super) fn seed_root_toolchain_files_with_wave(
        &self,
        files: SharedToolchainDirFiles,
        publish_to_wave: bool,
    ) {
        self.ancestors
            .seed_root_toolchain_files(files, publish_to_wave);
    }

    pub(super) fn seed_root_toolchain_toml_lazy(
        &self,
        stat: StatFingerprint,
        text: String,
        recorded_at: (i64, u32),
        now: (i64, u32),
        #[cfg(target_os = "linux")] parent_fd_ctx: Option<WaveParentFdCtx>,
    ) {
        self.ancestors.seed_root_toolchain_toml_lazy(
            stat,
            text,
            recorded_at,
            now,
            #[cfg(target_os = "linux")]
            parent_fd_ctx,
        );
    }

    pub(super) fn root_toolchain_is_loaded(&self) -> bool {
        let scan = lock(&self.ancestors.toolchain_scan);
        scan.error || !scan.entries.is_empty() || scan.lazy_root_toml.is_some()
    }

    pub(super) fn observed_root_dot_cargo_absent(&self) -> bool {
        self.ancestors.root_dot_cargo_absent.load(Ordering::Acquire)
            || self
                .ancestors
                .dot_cargo
                .get()
                .is_some_and(|scan| scan.root_dot_cargo_absent)
    }

    /// Returns `Some(true)` if `<project_dir>/.git` was observed absent,
    /// `Some(false)` if it was observed as a plain `.git` directory, or `None`
    /// if not probed or complex (symlink / worktree `.git` file / error).
    pub(super) fn observed_root_dot_git(&self) -> Option<bool> {
        if let Some(entry) = self.ancestors.git_root_entry.get() {
            return match entry {
                None => Some(true),
                Some(GitRootEntry::PlainDir(dir)) if dir == &self.project_dir => Some(false),
                Some(GitRootEntry::PlainDir(_)) => Some(true),
                Some(GitRootEntry::Complex(_)) => None,
            };
        }
        match self.ancestors.root_dot_git_hint.load(Ordering::Acquire) {
            1 => Some(true),
            2 => Some(false),
            _ => None,
        }
    }

    pub(super) fn observed_default_target_absent(&self) -> bool {
        if let Some(resolved) = self.resolved_target_dir.get() {
            return resolved
                .as_ref()
                .is_some_and(|(p, exists)| !*exists && p == &self.project_dir.join("target"));
        }
        self.root_target_hint.load(Ordering::Acquire) == 1
    }

    pub(super) fn observed_default_target_present_non_symlink(&self) -> bool {
        if let Some(resolved) = self.resolved_target_dir.get() {
            return resolved
                .as_ref()
                .is_some_and(|(p, exists)| *exists && p == &self.project_dir.join("target"));
        }
        self.root_target_hint.load(Ordering::Acquire) == 2
    }

    pub(super) fn root_toolchain_files_for_snapshot(&self) -> Option<SharedToolchainDirFiles> {
        let at = self.ancestors.toolchain_files_at(0, &self.project_dir)?;
        Some(SharedToolchainDirFiles {
            toml_bytes: at.toml_bytes,
            toml_stat: at.toml_stat,
            plain_bytes: at.plain_bytes,
            portable: at.portable,
        })
    }

    fn repo_root(&self) -> &Utf8Path {
        self.ancestors.repo_root()
    }

    fn is_canon_inside_clone_lazy(&self, canon: &Path) -> bool {
        self.ancestors.is_canon_inside_clone_lazy(canon)
    }

    fn bin_info(&self) -> &SharedBinInfo {
        self.bin_info.get_or_init(|| {
            let cargo = self.cargo.as_os_str();
            let env = &self.env;
            let path_env = CargoAdapter::child_var(env, "PATH");
            let rustc_env = CargoAdapter::child_var(env, "RUSTC");
            let wave_key = WaveBinKey {
                cargo: self.cargo.clone(),
                path_env: path_env.clone(),
                rustc_env: rustc_env.clone(),
            };
            if let Some(hit) = cargo_probe_wave().get_bin_info(&wave_key) {
                return hit;
            }
            bin_info_single_flight().run_or_wait(wave_key.clone(), || {
                if let Some(hit) = cargo_probe_wave().get_bin_info(&wave_key) {
                    return hit;
                }
                let cargo_str = Utf8PathBuf::from(cargo.to_string_lossy().into_owned());
                let cargo_cached = if cargo_str.components().count() > 1 {
                    Path::new(cargo)
                        .is_absolute()
                        .then(|| cargo_bin_cache().resolve_with_path(cargo, None, false))
                        .flatten()
                } else {
                    cargo_bin_cache().resolve_with_path(cargo, path_env.as_deref(), false)
                };
                if let Some(entry) = cargo_cached.as_ref() {
                    if let Some(parent) = entry.resolved.parent() {
                        cargo_probe_wave().register_bin_dir_for_bin_key(&wave_key, parent);
                    }
                    if let Some(canon) = entry.canonical.as_deref() {
                        if let Some(parent) = canon.parent() {
                            cargo_probe_wave().register_bin_dir_for_bin_key(&wave_key, parent);
                        }
                        seed_wave_stamp_lstat(
                            canon,
                            WaveStampLstat::RegularFile(entry.target_stat.clone()),
                        );
                    }
                }
                let (cargo_path_for_sibling, cargo_exec_checked) =
                    if let Some(entry) = cargo_cached.as_ref() {
                        let exec_ok = entry.resolved.is_absolute() && entry.is_executable;
                        (
                            Utf8PathBuf::from_path_buf(entry.resolved.clone()).ok(),
                            exec_ok,
                        )
                    } else if cargo_str.components().count() > 1 {
                        (Some(cargo_str), false)
                    } else {
                        (None, false)
                    };
                let cargo_sibling_link_target = cargo_cached.as_ref().and_then(|e| {
                    let lt = e.link_target.as_deref()?;
                    (cargo_exec_checked
                        && e.canonical.is_some()
                        && lt.components().count() == 1
                        && matches!(
                            lt.components().next(),
                            Some(std::path::Component::Normal(_))
                        ))
                    .then_some(lt)
                });
                let mut rustc_canon_from_cache: Option<Option<PathBuf>> = None;
                let (rustc, rustc_path): (OsString, Option<PathBuf>) = if let Some(r) =
                    rustc_env.clone()
                {
                    let r_os: OsString = r.into();
                    let entry =
                        cargo_bin_cache().resolve_with_path(&r_os, path_env.as_deref(), true);
                    let rp = entry.as_ref().map(|e| e.resolved.clone());
                    rustc_canon_from_cache = entry.map(|e| e.canonical);
                    (r_os, rp)
                } else if let Some(c) = cargo_path_for_sibling.as_ref() {
                    let r = c.with_file_name(if c.extension() == Some("exe") {
                        "rustc.exe"
                    } else {
                        "rustc"
                    });
                    // When `cargo` is already a verified executable symlink to a
                    // single sibling filename (e.g. `cargo -> rustup`), check
                    // `readlink(rustc)` first: matching the exact same target
                    // proves `rustc` resolves to that already-verified executable
                    // and shares its canonical path with zero extra `statx`.
                    if let Some(expected_lt) = cargo_sibling_link_target
                        && r.as_std_path().is_absolute()
                        && !has_shims_component(r.as_std_path())
                        && matches!(
                            probe_readlink_shared(r.as_std_path()),
                            WaveReadlinkProbe::Target(ref rl) if rl.as_path() == expected_lt
                        )
                    {
                        rustc_canon_from_cache =
                            Some(cargo_cached.as_ref().and_then(|e| e.canonical.clone()));
                        let r_os = OsString::from(r.as_str());
                        (r_os, Some(r.into_std_path_buf()))
                    } else {
                        let sibling_ok: Option<(bool, bool)> =
                            match stat_stamp_path_shared_direct(r.as_std_path()) {
                                WaveStampLstat::RegularFile(fp) => {
                                    Some((false, is_executable_mode(fp.mode)))
                                }
                                WaveStampLstat::NotFound | WaveStampLstat::Dir(_) => None,
                                WaveStampLstat::Other => std::fs::symlink_metadata(r.as_std_path())
                                    .ok()
                                    .and_then(|lmeta| {
                                        let ft = lmeta.file_type();
                                        let meta = if ft.is_symlink() {
                                            std::fs::metadata(r.as_std_path())
                                                .ok()
                                                .filter(|m| m.is_file())?
                                        } else if ft.is_file() {
                                            lmeta
                                        } else {
                                            return None;
                                        };
                                        Some((ft.is_symlink(), is_executable_meta(&meta)))
                                    }),
                            };
                        if let Some((is_symlink, is_exec)) = sibling_ok {
                            let r_os = OsString::from(r.as_str());
                            let rp = if r.as_std_path().is_absolute() && is_exec {
                                if !is_symlink
                                    && !has_shims_component(r.as_std_path())
                                    && let Some(entry) = cargo_cached.as_ref()
                                    && entry.link_target.is_none()
                                    && entry.resolved.parent() == r.as_std_path().parent()
                                    && let Some(canon_parent) =
                                        entry.canonical.as_deref().and_then(Path::parent)
                                    && let Some(r_name) = r.as_std_path().file_name()
                                {
                                    rustc_canon_from_cache = Some(Some(canon_parent.join(r_name)));
                                }
                                Some(r.into_std_path_buf())
                            } else {
                                resolve_executable_path(&r_os, env)
                            };
                            (r_os, rp)
                        } else {
                            let r_os: OsString = "rustc".into();
                            let entry = cargo_bin_cache().resolve_with_path(
                                &r_os,
                                path_env.as_deref(),
                                true,
                            );
                            let rp = entry.as_ref().map(|e| e.resolved.clone());
                            rustc_canon_from_cache = entry.map(|e| e.canonical);
                            (r_os, rp)
                        }
                    }
                } else {
                    let r_os: OsString = "rustc".into();
                    let entry =
                        cargo_bin_cache().resolve_with_path(&r_os, path_env.as_deref(), true);
                    let rp = entry.as_ref().map(|e| e.resolved.clone());
                    rustc_canon_from_cache = entry.map(|e| e.canonical);
                    (r_os, rp)
                };

                let (cargo_path, cargo_canon, cargo_link_target) =
                    if cargo_exec_checked && let Some(entry) = cargo_cached {
                        (Some(entry.resolved), entry.canonical, entry.link_target)
                    } else if let Some(cp) = cargo_path_for_sibling.as_ref()
                        && cp.as_std_path().is_absolute()
                        && is_executable_file(cp.as_std_path())
                    {
                        let p = cp.as_std_path().to_path_buf();
                        let canon = (!has_shims_component(&p))
                            .then(|| canonicalize_path_cached(&p).ok())
                            .flatten();
                        let link = std::fs::read_link(&p).ok();
                        (Some(p), canon, link)
                    } else if let Some(entry) =
                        cargo_bin_cache().resolve_with_path(cargo, path_env.as_deref(), true)
                    {
                        (Some(entry.resolved), entry.canonical, entry.link_target)
                    } else {
                        (None, None, None)
                    };
                let rustc_canon = if let Some(cached_canon) = rustc_canon_from_cache {
                    cached_canon
                } else {
                    rustc_path.as_deref().and_then(|p| {
                        if has_shims_component(p) {
                            return None;
                        }
                        // Sibling rustup proxies (`cargo` and `rustc` in the same dir
                        // pointing to the exact same symlink target, e.g. `"rustup"`)
                        // share the same canonical target without re-walking parent dirs.
                        if let (Some(cp), Some(cc), Some(cl)) = (
                            cargo_path.as_deref(),
                            cargo_canon.as_ref(),
                            cargo_link_target.as_ref(),
                        ) && cp.parent() == p.parent()
                            && let Ok(rl) = std::fs::read_link(p)
                            && cl == &rl
                        {
                            return Some(cc.clone());
                        }
                        canonicalize_path_cached(p).ok()
                    })
                };

                if let Some(parent) = rustc_path.as_deref().and_then(Path::parent) {
                    cargo_probe_wave().register_bin_dir_for_bin_key(&wave_key, parent);
                }
                if let Some(parent) = rustc_canon.as_deref().and_then(Path::parent) {
                    cargo_probe_wave().register_bin_dir_for_bin_key(&wave_key, parent);
                }

                let info = SharedBinInfo {
                    cargo_path,
                    cargo_canon,
                    rustc,
                    rustc_path,
                    rustc_canon,
                };
                cargo_probe_wave().insert_bin_info(wave_key, &info);
                info
            })
        })
    }

    fn rustc(&self) -> &OsStr {
        self.bin_info().rustc.as_os_str()
    }

    fn cargo_canon_if_resolved(&self) -> Option<&Path> {
        self.bin_info.get().and_then(|b| b.cargo_canon.as_deref())
    }

    fn target_dir_with_exists(&self, env: &ChildEnv) -> Option<(&Utf8Path, bool)> {
        self.resolved_target_dir
            .get_or_init(|| {
                let hint = match self.root_target_hint.load(Ordering::Acquire) {
                    1 => workspace::RootTargetHint::Absent,
                    2 => workspace::RootTargetHint::PresentNonSymlink,
                    _ => workspace::RootTargetHint::Unknown,
                };
                workspace::resolve_target_dir_with_exists_hint(
                    &self.project_dir,
                    env,
                    &self.cargo_configs(env).files,
                    hint,
                )
            })
            .as_ref()
            .map(|(p, exists)| (p.as_path(), *exists))
    }

    pub(super) fn target_dir(&self, env: &ChildEnv) -> Option<&Utf8Path> {
        self.target_dir_with_exists(env).map(|(p, _)| p)
    }

    fn is_target_dir_known_absent(&self, target_dir: &Utf8Path) -> bool {
        self.resolved_target_dir
            .get()
            .and_then(|opt| opt.as_ref())
            .is_some_and(|(p, exists)| !*exists && p == target_dir)
    }

    fn record_cache_root_state(&self, root: &Utf8Path, state: CacheRootState) {
        let mut root_state = lock(&self.cache_root_exists);
        if let Some((_, cur)) = root_state.iter_mut().find(|(r, _)| r == root) {
            *cur = state;
        } else {
            root_state.push((root.to_owned(), state));
        }
    }

    /// Validate a candidate user cache root (`<root>/vci`) strictly outside the
    /// working tree with one wave-shared canonicalization call and record its
    /// existence in `self.cache_root_exists`.
    fn resolve_vci_cache_dir_lazy(&self, root: Utf8PathBuf) -> Option<Utf8PathBuf> {
        let vci_dir = root.join("vci");
        if vci_dir.starts_with(&self.project_dir) || vci_dir.starts_with(&self.raw_project_dir) {
            return None;
        }
        if let Some(rr) = self.ancestors.repo_root.get()
            && vci_dir.starts_with(rr)
        {
            return None;
        }
        let resolved = resolve_vci_cache_dir_canon_shared(&vci_dir);
        match resolved.exists {
            Some(true) => {
                if let Some(canon) = resolved.canon.as_deref()
                    && self.is_canon_inside_clone_lazy(canon)
                {
                    return None;
                }
                self.record_cache_root_state(&vci_dir, CacheRootState::Exists);
                Some(vci_dir)
            }
            Some(false) => {
                if let Some(canon) = resolved.canon.as_deref()
                    && self.is_canon_inside_clone_lazy(canon)
                {
                    return None;
                }
                self.record_cache_root_state(&vci_dir, CacheRootState::Absent);
                Some(vci_dir)
            }
            None => {
                if self.is_canon_inside_clone_lazy(vci_dir.as_std_path()) {
                    return None;
                }
                Some(vci_dir)
            }
        }
    }

    fn explicit_xdg_cache_root(&self, env: &ChildEnv) -> Option<&Utf8Path> {
        self.explicit_xdg_root
            .get_or_init(|| {
                cargo_explicit_xdg_cache_root(env)
                    .and_then(|root| self.resolve_vci_cache_dir_lazy(root))
            })
            .as_deref()
    }

    fn default_user_cache_root(&self, env: &ChildEnv) -> Option<&Utf8Path> {
        self.default_user_root
            .get_or_init(|| {
                cargo_default_user_cache_root(env)
                    .and_then(|root| self.resolve_vci_cache_dir_lazy(root))
            })
            .as_deref()
    }

    pub(super) fn primary_xdg_cache_root(&self, env: &ChildEnv) -> Option<&Utf8Path> {
        self.explicit_xdg_cache_root(env)
            .or_else(|| self.default_user_cache_root(env))
    }

    pub(super) fn git_common_cache_root(&self) -> Option<&Utf8Path> {
        self.git_common_root
            .get_or_init(|| {
                let root = self
                    .ancestors
                    .git_repo()
                    .map(|g| g.common_dir.join("vci"))?;
                cargo_probe_wave().register_cache_root(&self.project_dir, &root);
                Some(root)
            })
            .as_deref()
    }

    fn cache_roots_for(&self, env: &ChildEnv, portable: bool) -> &[Utf8PathBuf] {
        if portable {
            self.xdg_first_roots.get_or_init(|| {
                let mut out = Vec::with_capacity(2);
                if let Some(p) = self.primary_xdg_cache_root(env) {
                    push_unique_utf8(&mut out, p.to_owned());
                }
                if let Some(g) = self.git_common_cache_root() {
                    push_unique_utf8(&mut out, g.to_owned());
                }
                out
            })
        } else {
            self.local_probe_roots.get_or_init(|| {
                let mut out = Vec::with_capacity(3);
                if let Some(x) = self.explicit_xdg_cache_root(env) {
                    push_unique_utf8(&mut out, x.to_owned());
                }
                if let Some(g) = self.git_common_cache_root() {
                    push_unique_utf8(&mut out, g.to_owned());
                }
                if let Some(d) = self.default_user_cache_root(env) {
                    push_unique_utf8(&mut out, d.to_owned());
                }
                out
            })
        }
    }

    pub(super) fn cache_dir_for_root_write(
        &self,
        root: &Utf8Path,
        bucket: &'static str,
    ) -> Option<Utf8PathBuf> {
        let dir = root.join(bucket);
        // Capture whether an earlier wave/snapshot probe already proved `dir`
        // is a non-symlink directory before `invalidate_cache_bucket` clears
        // read-side caches, so writing a new entry into an existing bucket
        // elides both the redundant `newfstatat` symlink guard and `mkdir`
        // (`write_checked_cache_wave_fast` still recreates `dir` if deleted
        // mid-wave).
        let already_created = cargo_probe_wave().is_cache_bucket_created(&dir);
        let already_verified_dir = already_created
            || (!cargo_wave_disabled()
                && (matches!(
                    cargo_probe_wave().get_cache_bucket(root, bucket),
                    Some(WaveBucketProbe::Dir)
                ) || lookup_wave_stamp_dir(dir.as_std_path()).is_some()));
        // Invalidate any wave-cached bucket/root absence before
        // creating or writing into `dir`.
        cargo_probe_wave().invalidate_cache_bucket(root, bucket);
        if already_verified_dir {
            cargo_probe_wave().record_cache_bucket_created(&dir);
        }
        // If an earlier read on this same `SharedEnvCtx` already
        // observed `ENOENT` for `dir` or its parent `root`, it cannot
        // be a symlink pointing inside the clone; clear both caches
        // because the caller is about to create/write into it.
        let root_was_missing = {
            let mut root_state = lock(&self.cache_root_exists);
            if let Some(pos) = root_state
                .iter()
                .position(|(r, state)| r == root && *state != CacheRootState::Exists)
            {
                let state = root_state.swap_remove(pos).1;
                state == CacheRootState::Absent
            } else {
                false
            }
        };
        let bucket_was_missing = {
            let mut missing = lock(&self.missing_cache_buckets);
            if let Some(pos) = missing.iter().position(|d| d == &dir) {
                missing.swap_remove(pos);
                true
            } else {
                false
            }
        };
        if !root_was_missing
            && !bucket_was_missing
            && !already_verified_dir
            && !cargo_probe_wave().is_cache_bucket_created(&dir)
        {
            match WaveStampLstat::probe_live_kind_reuse_open_fd(dir.as_std_path()) {
                WaveLstatKind::Dir(_) => {
                    cargo_probe_wave().record_cache_bucket_created(&dir);
                }
                WaveLstatKind::Symlink(_) => {
                    let canon = canonicalize_path_cached(dir.as_std_path()).ok()?;
                    if self.is_canon_inside_clone_lazy(&canon) {
                        return None;
                    }
                }
                WaveLstatKind::NotFound | WaveLstatKind::RegularFile(_) => {}
                WaveLstatKind::Other => {
                    if let Ok(lmeta) = std::fs::symlink_metadata(dir.as_std_path())
                        && lmeta.file_type().is_symlink()
                    {
                        let canon = canonicalize_path_cached(dir.as_std_path()).ok()?;
                        if self.is_canon_inside_clone_lazy(&canon) {
                            return None;
                        }
                    }
                }
            }
        }
        Some(dir)
    }

    pub(super) fn cache_dirs(
        &self,
        env: &ChildEnv,
        bucket: &'static str,
        portable: bool,
    ) -> Vec<Utf8PathBuf> {
        let roots = self.cache_roots_for(env, portable);
        roots
            .iter()
            .filter_map(|root| self.cache_dir_for_root_write(root, bucket))
            .collect()
    }

    /// Check a single cache `root`/`bucket` directory, sharing probes across
    /// concurrent workspaces in the active wave and deferring `statx(root)`
    /// until a second bucket is actually probed against `root`.
    pub(super) fn cache_dir_existing_for_root(
        &self,
        root: &Utf8Path,
        bucket: &'static str,
    ) -> Option<Utf8PathBuf> {
        let dir = root.join(bucket);
        let record_missing_bucket = |d: Utf8PathBuf| {
            let mut missing = lock(&self.missing_cache_buckets);
            if !missing.iter().any(|existing| existing == &d) {
                missing.push(d);
            }
        };
        let cur_root_state = lock(&self.cache_root_exists)
            .iter()
            .find(|(r, _)| r == root)
            .map(|(_, state)| *state);
        if cur_root_state == Some(CacheRootState::Absent) {
            record_missing_bucket(dir);
            return None;
        }
        if cargo_probe_wave().get_cache_root_exists(root) == Some(false) {
            self.record_cache_root_state(root, CacheRootState::Absent);
            record_missing_bucket(dir);
            return None;
        }
        if lock(&self.missing_cache_buckets).iter().any(|d| d == &dir) {
            return None;
        }
        if cur_root_state == Some(CacheRootState::SecondMiss) {
            let exists = probe_cache_root_exists_shared(root);
            self.record_cache_root_state(
                root,
                if exists {
                    CacheRootState::Exists
                } else {
                    CacheRootState::Absent
                },
            );
            if !exists {
                record_missing_bucket(dir);
                return None;
            }
        }
        match probe_cache_bucket_shared(root, bucket) {
            WaveBucketProbe::Absent => {
                match cur_root_state {
                    None => self.record_cache_root_state(root, CacheRootState::FirstMiss),
                    Some(CacheRootState::FirstMiss) => {
                        self.record_cache_root_state(root, CacheRootState::SecondMiss);
                    }
                    _ => {}
                }
                let mut missing = lock(&self.missing_cache_buckets);
                if !missing.iter().any(|d| d == &dir) {
                    missing.push(dir);
                }
                None
            }
            WaveBucketProbe::Dir => Some(dir),
            WaveBucketProbe::SymlinkDir(canon) => {
                (!self.is_canon_inside_clone_lazy(&canon)).then_some(dir)
            }
            WaveBucketProbe::NotDirOrError => None,
        }
    }

    /// Return only the safe cache directories for `bucket` that already exist
    /// as directories on disk, memoizing `ENOENT` roots & bucket dirs across
    /// read/write checks on the same `SharedEnvCtx` and active probe wave.
    fn cache_dirs_existing(
        &self,
        env: &ChildEnv,
        bucket: &'static str,
        portable: bool,
    ) -> Vec<Utf8PathBuf> {
        self.cache_roots_for(env, portable)
            .iter()
            .filter_map(|root| self.cache_dir_existing_for_root(root, bucket))
            .collect()
    }

    /// Read `(rust-toolchain.toml, rust-toolchain)` at ancestor index `depth`
    /// (`dir`), memoizing each ancestor once across `resolve_direct_toolchain`,
    /// `RustupCtx::compute`, and every [`SharedEnvCtx`] on the same adapter.
    fn toolchain_files_at(&self, depth: usize, dir: &Utf8Path) -> Option<ToolchainFilesAt> {
        self.ancestors.toolchain_files_at(depth, dir)
    }

    fn sysroot_stat(&self, sysroot: &Utf8Path) -> Option<StatFingerprint> {
        if let Some(Some(direct)) = self.direct_tc.get()
            && direct.sysroot == sysroot
            && let Some(stats) = &direct.dir_stats
        {
            return Some(stats.sysroot_stat.clone());
        }
        let cached = self.sysroot_stat.get_or_init(|| {
            let bin_key = WaveBinKey::new(&self.cargo, &self.env);
            probe_sysroot_stat_shared(sysroot, &bin_key).map(|fp| (sysroot.to_owned(), fp))
        });
        if let Some((path, fp)) = cached
            && path == sysroot
        {
            return Some(fp.clone());
        }
        let bin_key = WaveBinKey::new(&self.cargo, &self.env);
        probe_sysroot_stat_shared(sysroot, &bin_key)
    }

    fn sysroot_binary_id(
        &self,
        sysroot: &str,
        name: &str,
        direct: Option<&DirectToolchain>,
    ) -> Option<NativeBinaryIdentity> {
        if let Some(d) = direct.filter(|d| d.sysroot.as_str() == sysroot) {
            let from_direct = match name {
                "rustc" => d.rustc_id(),
                "cargo" => d.cargo_id(),
                _ => None,
            };
            if let Some(id) = from_direct {
                return Some(id.clone());
            }
        }
        let bin = sysroot_bin(sysroot, name);
        if let Some(bins) = self.bin_info.get() {
            let (raw_opt, canon_opt) = match name {
                "rustc" => (bins.rustc_path.as_deref(), bins.rustc_canon.as_deref()),
                "cargo" => (bins.cargo_path.as_deref(), bins.cargo_canon.as_deref()),
                _ => (None, None),
            };
            if raw_opt == Some(bin.as_path()) || canon_opt == Some(bin.as_path()) {
                let id = match name {
                    "rustc" => self.rustc_id(),
                    "cargo" => self.cargo_id(),
                    _ => None,
                };
                if let Some(id) = id {
                    return Some(id.clone());
                }
            }
        }
        native_binary_identity_at(&bin)
    }

    fn cargo_id(&self) -> Option<&NativeBinaryIdentity> {
        self.cargo_id
            .get_or_init(|| {
                let bins = self.bin_info();
                let path = bins.cargo_path.as_deref()?;
                if let Some(canon) = bins.cargo_canon.as_deref() {
                    return native_binary_identity_from_canonical(path, canon);
                }
                native_binary_identity_at(path)
            })
            .as_ref()
    }

    fn rustc_id(&self) -> Option<&NativeBinaryIdentity> {
        self.rustc_id
            .get_or_init(|| {
                let bins = self.bin_info();
                let path = bins.rustc_path.as_deref()?;
                if !has_shims_component(path)
                    && bins.rustc_canon.is_some()
                    && bins.rustc_canon == bins.cargo_canon
                    && let Some(cid) = self.cargo_id()
                {
                    return Some(cid.clone());
                }
                if let Some(canon) = bins.rustc_canon.as_deref() {
                    return native_binary_identity_from_canonical(path, canon);
                }
                native_binary_identity_at(path)
            })
            .as_ref()
    }

    fn rustup_fast(&self, env: &ChildEnv) -> Option<&RustupFast> {
        self.rustup_fast
            .get_or_init(|| RustupFast::compute(&self.project_dir, &self.raw_project_dir, env))
            .as_ref()
    }

    fn rustup_ctx(&self, env: &ChildEnv) -> Option<&RustupCtx> {
        self.rustup
            .get_or_init(|| {
                let fast = self.rustup_fast(env)?;
                RustupCtx::compute_with_scan(
                    &self.project_dir,
                    &self.raw_project_dir,
                    self.repo_root(),
                    fast,
                    Some(self),
                )
            })
            .as_ref()
    }

    fn cargo_configs(&self, env: &ChildEnv) -> &CargoConfigsCtx {
        self.configs.get_or_init(|| {
            CargoConfigsCtx::compute_with_ancestors(
                &self.project_dir,
                &self.raw_project_dir,
                None,
                Some(Arc::clone(&self.ancestors)),
                env,
                Some(self.ancestors.dot_cargo()),
            )
        })
    }

    /// Resolve `$RUSTUP_HOME/toolchains/<tc>/bin/{cargo,rustc}` directly when
    /// the configured `cargo` and `rustc` are rustup proxies with no custom
    /// `RUSTC`/`CARGO` overrides and rustup's precedence rules unambiguously
    /// select an already-installed toolchain on disk. Returns `None`
    /// (fail-closed back to `rustup`/PATH) on any ambiguity, override
    /// conflict, missing toolchain, or non-executable binary.
    ///
    /// Uses only stat/canonicalize and lightweight [`RustupFast`] metadata (no
    /// 8 KiB binary edge-hashing or per-toolchain stat hashing) so direct
    /// probe and `cargo metadata` children can spawn at `t=0`.
    fn direct_toolchain(&self, env: &ChildEnv) -> Option<&DirectToolchain> {
        self.direct_tc
            .get_or_init(|| self.resolve_direct_toolchain(env))
            .as_ref()
    }

    fn resolve_direct_toolchain(&self, env: &ChildEnv) -> Option<DirectToolchain> {
        if CargoAdapter::child_var(env, "RUSTC").is_some()
            || CargoAdapter::child_var(env, "CARGO").is_some()
            || CargoAdapter::child_var(env, "RUSTUP_FORCE_ARG0").is_some()
        {
            return None;
        }
        let bins = self.bin_info();
        let cargo_canon = bins.cargo_canon.as_deref()?;
        let rustc_canon = bins.rustc_canon.as_deref()?;
        if !is_rustup_proxy_path(cargo_canon) || !is_rustup_proxy_path(rustc_canon) {
            return None;
        }
        let fast = self.rustup_fast(env)?;
        let tc_dir = fast.tc_dir.as_ref()?;

        let (default_toolchain, default_host_triple, matched_overrides) = match &fast.settings {
            SettingsState::Malformed => return None,
            SettingsState::Absent => (None, None, &[][..]),
            SettingsState::Parsed {
                default_toolchain,
                default_host_triple,
                matched_overrides,
            } => (
                default_toolchain.as_deref(),
                default_host_triple.as_deref(),
                matched_overrides.as_slice(),
            ),
        };

        // Exact rustup precedence:
        // 1. `RUSTUP_TOOLCHAIN` env var (non-empty)
        // 2. Directory-by-directory ancestor walk: at each directory `d`,
        //    `[overrides]` in `settings.toml` beats `rust-toolchain{.toml}`
        //    (stops at the first matching ancestor)
        // 3. `default_toolchain` in `settings.toml`
        let (spec, toolchain_source): (String, exec::DirectToolchainSource) = if let Some(env_tc) =
            CargoAdapter::child_var(env, "RUSTUP_TOOLCHAIN")
        {
            if !is_valid_toolchain_spec(&env_tc) {
                return None;
            }
            (env_tc, exec::DirectToolchainSource::Env)
        } else {
            let mut override_by_dir: BTreeMap<Utf8PathBuf, &str> = BTreeMap::new();
            if !matched_overrides.is_empty() {
                if self.project_dir != self.raw_project_dir {
                    return None;
                }
                for (ov_path, ov_tc) in matched_overrides {
                    if !is_valid_toolchain_spec(ov_tc) {
                        return None;
                    }
                    let canon_ov = Utf8PathBuf::from_path_buf(
                        canonicalize_path_cached(Path::new(ov_path)).ok()?,
                    )
                    .ok()?;
                    if !self.project_dir.starts_with(&canon_ov) {
                        return None;
                    }
                    if override_by_dir.insert(canon_ov, ov_tc.as_str()).is_some() {
                        return None;
                    }
                }
            }

            let mut selected: Option<(String, exec::DirectToolchainSource)> = None;
            for (depth, d) in self.project_dir.ancestors().enumerate() {
                if let Some(&ov_tc) = override_by_dir.get(d) {
                    selected = Some((ov_tc.to_owned(), exec::DirectToolchainSource::PathOverride));
                    break;
                }
                let tc_files = self.toolchain_files_at(depth, d)?;
                match (tc_files.toml_bytes, tc_files.plain_bytes) {
                    (None, None) => {}
                    (Some(_), Some(_)) => return None,
                    (Some(b), None) => {
                        let ch = parse_toolchain_file(true, &b)?;
                        selected = Some((ch, exec::DirectToolchainSource::ToolchainFile));
                        break;
                    }
                    (None, Some(b)) => {
                        let ch = parse_toolchain_file(false, &b)?;
                        selected = Some((ch, exec::DirectToolchainSource::ToolchainFile));
                        break;
                    }
                }
            }
            match selected {
                Some(s) => s,
                None => {
                    let def = default_toolchain?.trim();
                    if !is_valid_toolchain_spec(def) {
                        return None;
                    }
                    (def.to_owned(), exec::DirectToolchainSource::Default)
                }
            }
        };

        let host: &str = if let Some(h) = default_host_triple {
            if !is_valid_toolchain_spec(h) {
                return None;
            }
            h
        } else {
            let h = compile_host_triple()?;
            if let Some(def) = default_toolchain
                && KNOWN_HOST_TRIPLES
                    .iter()
                    .any(|&other| other != h && def.ends_with(&format!("-{other}")))
            {
                return None;
            }
            h
        };
        let default_confirms_host =
            default_toolchain.is_some_and(|d| d.ends_with(&format!("-{host}")));
        let cache_key = DirectToolchainCacheKey {
            tc_dir: tc_dir.clone(),
            spec: spec.clone(),
            host: host.to_owned(),
            default_host_triple: default_host_triple.map(str::to_owned),
            default_confirms_host,
        };
        if let Some(wave_core) = cargo_probe_wave().get_direct_toolchain_core(&cache_key) {
            let core = wave_core?;
            return Some(DirectToolchain {
                sysroot: core.sysroot,
                toolchain_name: core.toolchain_name,
                toolchain_source,
                cargo_bin: core.cargo_bin,
                rustc_bin: core.rustc_bin,
                cargo_id: OnceLock::new(),
                rustc_id: OnceLock::new(),
                dir_stats: core.dir_stats,
            });
        }
        let now = now_unix_timespec();
        if let Some(now_ts) = now {
            let cached = direct_toolchain_cache()
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(&cache_key)
                .cloned();
            if let Some(core) = cached {
                if direct_toolchain_core_is_fresh(&cache_key, &core, now_ts) {
                    cargo_probe_wave()
                        .insert_direct_toolchain_core(cache_key.clone(), Some(core.clone()));
                    return Some(DirectToolchain {
                        sysroot: core.sysroot,
                        toolchain_name: core.toolchain_name,
                        toolchain_source,
                        cargo_bin: core.cargo_bin,
                        rustc_bin: core.rustc_bin,
                        cargo_id: OnceLock::new(),
                        rustc_id: OnceLock::new(),
                        dir_stats: core.dir_stats,
                    });
                }
                direct_toolchain_cache()
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&cache_key);
            }
        }

        let core = direct_toolchain_single_flight().run_or_wait(cache_key.clone(), || {
            if let Some(wave_core) = cargo_probe_wave().get_direct_toolchain_core(&cache_key) {
                return wave_core;
            }
            let computed = (|| -> Option<ResolvedDirectToolchainCore> {
                enum TcCandidateMeta {
                    Dir(StatFingerprint),
                    Symlink,
                    OtherPresent,
                }
                let probe_tc_candidate = |p: &Path| -> Option<Option<TcCandidateMeta>> {
                    match stat_stamp_kind_shared_with(p, WaveStampLstat::probe_live_kind_direct) {
                        WaveLstatKind::NotFound => Some(None),
                        WaveLstatKind::Dir(fp) => Some(Some(TcCandidateMeta::Dir(fp))),
                        WaveLstatKind::Symlink(_) => Some(Some(TcCandidateMeta::Symlink)),
                        WaveLstatKind::RegularFile(_) => Some(Some(TcCandidateMeta::OtherPresent)),
                        WaveLstatKind::Other => match std::fs::symlink_metadata(p) {
                            Ok(m) if m.file_type().is_symlink() => {
                                Some(Some(TcCandidateMeta::Symlink))
                            }
                            Ok(m) if m.file_type().is_dir() => {
                                Some(Some(TcCandidateMeta::Dir(stat_fingerprint_from_meta(&m))))
                            }
                            Ok(_) => Some(Some(TcCandidateMeta::OtherPresent)),
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::NotFound
                                        | std::io::ErrorKind::NotADirectory
                                ) =>
                            {
                                Some(None)
                            }
                            Err(_) => None,
                        },
                    }
                };
                let exact_path = tc_dir.join(&spec);
                let exact_meta = probe_tc_candidate(&exact_path)?;
                // Skip redundant `<spec>-<host>` probe when `spec` already ends
                // with a host triple (e.g. `1.101.0-x86_64-unknown-linux-gnu`).
                let spec_already_has_host = spec.ends_with(&format!("-{host}"))
                    || KNOWN_HOST_TRIPLES
                        .iter()
                        .any(|&h| spec.ends_with(&format!("-{h}")));
                let with_host = format!("{spec}-{host}");
                let host_path = tc_dir.join(&with_host);
                let host_meta = if spec_already_has_host {
                    None
                } else {
                    probe_tc_candidate(&host_path)?
                };
                let exact_exists = exact_meta.is_some();
                let host_exists = host_meta.is_some();
                if exact_exists && host_exists {
                    return None;
                }
                if !exact_exists
                    && host_exists
                    && default_host_triple.is_none()
                    && !default_confirms_host
                {
                    let (_, installed_names) = fast.installed_toolchains()?;
                    if KNOWN_HOST_TRIPLES.iter().any(|&other| {
                        other != host
                            && installed_names
                                .iter()
                                .any(|n| n == &format!("{spec}-{other}"))
                    }) {
                        return None;
                    }
                }
                let (dir_name, tc_path, tc_meta) = match (exact_meta, host_meta) {
                    (Some(m), None) => (spec, exact_path, m),
                    (None, Some(m)) => (with_host, host_path, m),
                    _ => return None,
                };

                let (tc_is_symlink, tc_stat) = match tc_meta {
                    TcCandidateMeta::Dir(fp) => (false, Some(fp)),
                    TcCandidateMeta::Symlink => (true, None),
                    TcCandidateMeta::OtherPresent => return None,
                };
                let rustlib_path = tc_path.join("lib").join("rustlib");
                let rustlib_stat = match stat_stamp_kind_shared_with(
                    &rustlib_path,
                    WaveStampLstat::probe_live_kind_direct,
                ) {
                    WaveLstatKind::Dir(fp) => Some(fp),
                    WaveLstatKind::NotFound | WaveLstatKind::RegularFile(_) => return None,
                    WaveLstatKind::Symlink(_) => {
                        if !rustlib_path.is_dir() {
                            return None;
                        }
                        None
                    }
                    WaveLstatKind::Other => {
                        let rustlib_lmeta = std::fs::symlink_metadata(&rustlib_path).ok()?;
                        let non_sym = rustlib_lmeta.file_type().is_dir()
                            && !rustlib_lmeta.file_type().is_symlink();
                        if !non_sym && !rustlib_path.is_dir() {
                            return None;
                        }
                        non_sym.then(|| stat_fingerprint_from_meta(&rustlib_lmeta))
                    }
                };
                let bin_dir = tc_path.join("bin");
                let (bin_non_symlink, bin_stat) = match stat_stamp_kind_shared_with(
                    &bin_dir,
                    WaveStampLstat::probe_live_kind_direct,
                ) {
                    WaveLstatKind::Dir(fp) => (true, Some(fp)),
                    WaveLstatKind::NotFound | WaveLstatKind::RegularFile(_) => return None,
                    WaveLstatKind::Symlink(_) => {
                        if !bin_dir.is_dir() {
                            return None;
                        }
                        (false, None)
                    }
                    WaveLstatKind::Other => {
                        let bin_lmeta = std::fs::symlink_metadata(&bin_dir).ok()?;
                        let non_sym =
                            bin_lmeta.file_type().is_dir() && !bin_lmeta.file_type().is_symlink();
                        (
                            non_sym,
                            non_sym.then(|| stat_fingerprint_from_meta(&bin_lmeta)),
                        )
                    }
                };
                let probe_exec = |p: &Path| -> Option<(bool, Option<StatFingerprint>)> {
                    match stat_stamp_kind_shared_with(p, WaveStampLstat::probe_live_kind_direct) {
                        WaveLstatKind::RegularFile(fp) => {
                            is_executable_mode(fp.mode).then_some((false, Some(fp)))
                        }
                        WaveLstatKind::NotFound | WaveLstatKind::Dir(_) => None,
                        WaveLstatKind::Symlink(_) => is_executable_file(p).then_some((true, None)),
                        WaveLstatKind::Other => {
                            let lmeta = std::fs::symlink_metadata(p).ok()?;
                            let is_sym = lmeta.file_type().is_symlink();
                            if is_sym {
                                is_executable_file(p).then_some((true, None))
                            } else if lmeta.file_type().is_file() && is_executable_meta(&lmeta) {
                                Some((false, Some(stat_fingerprint_from_meta(&lmeta))))
                            } else {
                                None
                            }
                        }
                    }
                };
                let cargo_path = bin_dir.join(exe_name("cargo"));
                let rustc_path = bin_dir.join(exe_name("rustc"));
                let (cargo_is_symlink, cargo_stat) = probe_exec(&cargo_path)?;
                let (rustc_is_symlink, rustc_stat) = probe_exec(&rustc_path)?;
                let sysroot_std = if !tc_is_symlink {
                    canonicalize_path_cached(tc_dir).ok()?.join(&dir_name)
                } else {
                    canonicalize_path_cached(&tc_path).ok()?
                };
                let sysroot = Utf8PathBuf::from_path_buf(sysroot_std).ok()?;
                register_wave_sysroot_for(&self.project_dir, sysroot.as_std_path());
                cargo_probe_wave().insert_sysroot_rustlib_canon(
                    &sysroot,
                    Some(sysroot.clone()),
                    None,
                );
                let cargo_canon = if bin_non_symlink && !cargo_is_symlink {
                    sysroot
                        .join("bin")
                        .join(exe_name("cargo"))
                        .into_std_path_buf()
                } else {
                    canonicalize_path_cached(&cargo_path).ok()?
                };
                let rustc_canon = if bin_non_symlink && !rustc_is_symlink {
                    sysroot
                        .join("bin")
                        .join(exe_name("rustc"))
                        .into_std_path_buf()
                } else {
                    canonicalize_path_cached(&rustc_path).ok()?
                };
                if is_rustup_proxy_path(&cargo_canon) || is_rustup_proxy_path(&rustc_canon) {
                    return None;
                }
                let dir_stats =
                    if let (Some(sysroot_stat), Some(bin_dir_stat), Some(rustlib_dir_stat)) =
                        (tc_stat, bin_stat, rustlib_stat)
                    {
                        Some(toolchain::PrecomputedDirStats {
                            sysroot_stat,
                            bin_dir_stat,
                            rustlib_dir_stat,
                            cargo_stat,
                            rustc_stat,
                        })
                    } else {
                        None
                    };
                let resolved = ResolvedDirectToolchainCore {
                    sysroot,
                    toolchain_name: dir_name,
                    cargo_bin: cargo_canon.into_os_string(),
                    rustc_bin: rustc_canon.into_os_string(),
                    dir_stats,
                    exact_was_absent: !exact_exists,
                };
                if let Some(now_ts) = now
                    && direct_toolchain_core_is_cacheable(&resolved, now_ts)
                {
                    let mut guard = direct_toolchain_cache()
                        .write()
                        .unwrap_or_else(|e| e.into_inner());
                    if guard.len() >= MAX_DIRECT_TOOLCHAIN_CACHE_ENTRIES
                        && !guard.contains_key(&cache_key)
                    {
                        guard.clear();
                    }
                    guard.insert(cache_key.clone(), resolved.clone());
                }
                Some(resolved)
            })();
            cargo_probe_wave().insert_direct_toolchain_core(cache_key.clone(), computed.clone());
            computed
        })?;

        Some(DirectToolchain {
            sysroot: core.sysroot,
            toolchain_name: core.toolchain_name,
            toolchain_source,
            cargo_bin: core.cargo_bin,
            rustc_bin: core.rustc_bin,
            cargo_id: OnceLock::new(),
            rustc_id: OnceLock::new(),
            dir_stats: core.dir_stats,
        })
    }
}

fn hash_str(hasher: &mut impl HashSink, tag: &str, val: &str) {
    hasher.write_bytes(tag.as_bytes());
    hasher.write_bytes(b"=");
    hasher.write_bytes(&(val.len() as u64).to_le_bytes());
    hasher.write_bytes(val.as_bytes());
    hasher.write_bytes(b"\0");
}

fn hash_stat_opt(hasher: &mut impl HashSink, tag: &str, path: &Path) -> Option<()> {
    hasher.write_bytes(tag.as_bytes());
    match stat_fingerprint(path) {
        Some(fp) => {
            hasher.write_bytes(b"\x01");
            hasher.write_bytes(&serde_json::to_vec(&fp).ok()?);
        }
        None => {
            if path.symlink_metadata().is_ok() {
                return None;
            }
            hasher.write_bytes(b"\x00");
        }
    }
    hasher.write_bytes(b"\0");
    Some(())
}

/// XDG-first cache directories for portable Cargo adapter caches:
/// 1. Explicit `$XDG_CACHE_HOME/vci/<bucket>` (when set and outside working tree),
///    OR `$HOME/.cache/vci/<bucket>` (`$LOCALAPPDATA/vci/<bucket>` on Windows)
///    when `XDG_CACHE_HOME` is unset and outside working tree.
/// 2. `<git-common-dir>/vci/<bucket>` fallback.
fn cargo_xdg_cache_dirs(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    env: &ChildEnv,
    bucket: &str,
) -> Vec<Utf8PathBuf> {
    let mut dirs = probe_cache_dirs(project_dir, raw_project_dir, env, bucket);
    let explicit_xdg_dir = env_var_pub(env, "XDG_CACHE_HOME").and_then(|v| {
        let p = PathBuf::from(v);
        if p.is_absolute() {
            Utf8PathBuf::from_path_buf(p)
                .ok()
                .map(|u| u.join("vci").join(bucket))
        } else {
            None
        }
    });
    let default_user_dir = {
        #[cfg(windows)]
        let base = env_var_pub(env, "LOCALAPPDATA").map(PathBuf::from);
        #[cfg(not(windows))]
        let base = env_var_pub(env, "HOME").map(|h| PathBuf::from(h).join(".cache"));
        base.filter(|p| p.is_absolute())
            .and_then(|p| Utf8PathBuf::from_path_buf(p).ok())
            .map(|u| u.join("vci").join(bucket))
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

/// Fast check when `canon_path` is already canonicalized (`project_dir` and
/// `repo_root` are canonical, so no filesystem `canonicalize` call is needed).
fn is_canon_inside_clone(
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

fn is_clean_abs_prefix_of_canon(path: &Path, canon: &Path) -> bool {
    path.is_absolute()
        && path.components().all(|c| {
            matches!(
                c,
                std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
                    | std::path::Component::Normal(_)
            )
        })
        && canon.starts_with(path)
}

fn is_inside_clone(
    path: &Path,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    repo_root: &Utf8Path,
) -> bool {
    if is_canon_inside_clone(path, project_dir, raw_project_dir, repo_root) {
        return true;
    }
    if let Ok(canon) = canonicalize_path_cached(path)
        && is_canon_inside_clone(&canon, project_dir, raw_project_dir, repo_root)
    {
        return true;
    }
    false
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

fn is_clean_portable_ws_root(root: &Utf8Path) -> bool {
    #[cfg(unix)]
    {
        let s = root.as_str();
        s.starts_with('/')
            && !s.ends_with('/')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
    }
    #[cfg(not(unix))]
    {
        let _ = root;
        false
    }
}

fn path_starts_with_override(project: &Path, override_path: &Path) -> bool {
    if project.starts_with(override_path) {
        return true;
    }
    if let Ok(canon_ov) = canonicalize_path_cached(override_path)
        && project.starts_with(&canon_ov)
    {
        return true;
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        if let (Some(p_str), Some(ov_str)) = (project.to_str(), override_path.to_str()) {
            let p_low = p_str.to_ascii_lowercase();
            let ov_low = ov_str.to_ascii_lowercase();
            if Path::new(&p_low).starts_with(Path::new(&ov_low)) {
                return true;
            }
        }
    }
    false
}

fn hash_toml_value(hasher: &mut impl HashSink, val: &toml::Value) {
    match val {
        toml::Value::String(s) => {
            hasher.write_bytes(b"S");
            hasher.write_bytes(&(s.len() as u64).to_le_bytes());
            hasher.write_bytes(s.as_bytes());
        }
        toml::Value::Integer(n) => {
            hasher.write_bytes(b"I");
            hasher.write_bytes(&n.to_le_bytes());
        }
        toml::Value::Float(f) => {
            hasher.write_bytes(b"F");
            hasher.write_bytes(&f.to_bits().to_le_bytes());
        }
        toml::Value::Boolean(b) => {
            hasher.write_bytes(if *b { b"B1" } else { b"B0" });
        }
        toml::Value::Datetime(dt) => {
            let s = dt.to_string();
            hasher.write_bytes(b"D");
            hasher.write_bytes(&(s.len() as u64).to_le_bytes());
            hasher.write_bytes(s.as_bytes());
        }
        toml::Value::Array(arr) => {
            hasher.write_bytes(b"A");
            hasher.write_bytes(&(arr.len() as u64).to_le_bytes());
            for item in arr {
                hash_toml_value(hasher, item);
            }
        }
        toml::Value::Table(tab) => {
            hasher.write_bytes(b"T");
            let sorted: BTreeMap<&str, &toml::Value> =
                tab.iter().map(|(k, v)| (k.as_str(), v)).collect();
            hasher.write_bytes(&(sorted.len() as u64).to_le_bytes());
            for (k, v) in sorted {
                hasher.write_bytes(&(k.len() as u64).to_le_bytes());
                hasher.write_bytes(k.as_bytes());
                hash_toml_value(hasher, v);
            }
        }
    }
    hasher.write_bytes(b"\0");
}

/// Stack buffer size (64 KiB) for single-`read` small-file fast paths
/// (manifests, lockfiles, toolchain files, and workspace cache envelopes).
#[cfg(unix)]
pub(super) const FAST_SMALL_FILE_READ_BUF: usize = 65_536;

/// Read a non-symlink regular file from an already-open descriptor `fd` using a
/// single 64 KiB uninitialized stack `pread(fd, buf, 65536, 0)` for small files.
///
/// When `!need_stat`, `fstat` is elided for any non-empty file `< 64 KiB`
/// regardless of whether the caller had a `DT_REG` hint: `O_NOFOLLOW` rejects
/// symlinks at `open`/`openat`, and `pread(..., 0)` atomically rejects
/// directories (`EISDIR`) and non-seekable special files such as FIFOs, pipes,
/// sockets, and ttys (`ESPIPE`) even when a FIFO has an open writer with
/// buffered bytes. Boundary results (`n == 0`, e.g. empty file or `/dev/null`;
/// or `n == 64 KiB`, e.g. `>= 64 KiB` regular file or `/dev/zero`/block device)
/// fall back to `fstat` to enforce `S_IFREG` and seek/drain any remainder.
#[cfg(unix)]
pub(super) fn read_opened_regular_fd_fast(
    file: &mut std::fs::File,
    need_stat: bool,
    known_regular: bool,
) -> std::io::Result<(Vec<u8>, Option<StatFingerprint>)> {
    read_opened_regular_fd_fast_inner(file, need_stat, None, known_regular)
}

#[cfg(unix)]
pub(super) fn read_opened_regular_fd_fast_with_prestat(
    file: &mut std::fs::File,
    need_stat: bool,
    pre_stat: Option<StatFingerprint>,
) -> std::io::Result<(Vec<u8>, Option<StatFingerprint>)> {
    read_opened_regular_fd_fast_inner(file, need_stat, pre_stat, false)
}

#[cfg(unix)]
pub(super) fn read_opened_regular_fd_fast_with_prestat_known_regular(
    file: &mut std::fs::File,
    need_stat: bool,
    pre_stat: Option<StatFingerprint>,
    known_regular: bool,
) -> std::io::Result<(Vec<u8>, Option<StatFingerprint>)> {
    read_opened_regular_fd_fast_inner(file, need_stat, pre_stat, known_regular)
}

#[cfg(unix)]
fn read_opened_regular_fd_fast_inner(
    file: &mut std::fs::File,
    need_stat: bool,
    pre_stat: Option<StatFingerprint>,
    known_regular: bool,
) -> std::io::Result<(Vec<u8>, Option<StatFingerprint>)> {
    use std::os::unix::io::AsRawFd as _;

    let fd = file.as_raw_fd();
    let valid_pre_stat = pre_stat.filter(|st| {
        !cargo_wave_disabled() && {
            #[cfg(target_os = "linux")]
            {
                (st.mode & libc::S_IFMT) == libc::S_IFREG
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = st;
                true
            }
        }
    });
    let mut stat_opt = if let Some(st) = valid_pre_stat {
        Some(st)
    } else if need_stat {
        let Some((stat, is_file, _)) = fstat_file_with_kind(file) else {
            return Err(std::io::Error::other("fstat failed"));
        };
        if !is_file {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        Some(stat)
    } else {
        None
    };

    // Short-circuit empty regular files when `stat` is already known so we
    // avoid a redundant `pread64` syscall returning `0`.
    if stat_opt.as_ref().is_some_and(|s| s.size == 0) {
        return Ok((Vec::new(), need_stat.then_some(stat_opt).flatten()));
    }

    let mut stack_buf = std::mem::MaybeUninit::<[u8; FAST_SMALL_FILE_READ_BUF]>::uninit();
    let ptr = stack_buf.as_mut_ptr().cast::<libc::c_void>();
    let n = loop {
        // SAFETY: `fd` is a valid open descriptor and `ptr` points to a
        // writable 32 KiB buffer.
        let r = unsafe { libc::pread(fd, ptr, FAST_SMALL_FILE_READ_BUF, 0) };
        if r >= 0 {
            break r as usize;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if matches!(err.raw_os_error(), Some(libc::EISDIR | libc::ESPIPE)) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        return Err(err);
    };
    // SAFETY: kernel initialized `n <= FAST_SMALL_FILE_READ_BUF` bytes.
    let prefix = unsafe { std::slice::from_raw_parts(stack_buf.as_ptr().cast::<u8>(), n) };
    if n > 0 && n < FAST_SMALL_FILE_READ_BUF {
        if need_stat && stat_opt.as_ref().is_some_and(|s| s.size != n as u64) {
            let Some((stat, is_file, _)) = fstat_file_with_kind(file) else {
                return Err(std::io::Error::other("fstat failed"));
            };
            if !is_file {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "not a regular file",
                ));
            }
            stat_opt = Some(stat);
        }
        return Ok((prefix.to_vec(), need_stat.then_some(stat_opt).flatten()));
    }

    if stat_opt.is_none() && (need_stat || !known_regular) {
        let Some((stat, is_file, _)) = fstat_file_with_kind(file) else {
            return Err(std::io::Error::other("fstat failed"));
        };
        if !is_file {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        stat_opt = Some(stat);
    }
    if n == 0 {
        return Ok((Vec::new(), need_stat.then_some(stat_opt).flatten()));
    }
    if stat_opt
        .as_ref()
        .is_some_and(|s| s.size == FAST_SMALL_FILE_READ_BUF as u64)
    {
        return Ok((prefix.to_vec(), need_stat.then_some(stat_opt).flatten()));
    }
    // `pread` does not advance the descriptor offset; seek past `n` before
    // draining the remainder with `read_to_end`.
    // SAFETY: `fd` is a verified `S_IFREG` descriptor.
    if unsafe { libc::lseek(fd, n as libc::off_t, libc::SEEK_SET) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let cap = stat_opt
        .as_ref()
        .and_then(|s| usize::try_from(s.size).ok())
        .unwrap_or(FAST_SMALL_FILE_READ_BUF * 2)
        .max(FAST_SMALL_FILE_READ_BUF * 2);
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(prefix);
    file.read_to_end(&mut out)?;
    Ok((out, need_stat.then_some(stat_opt).flatten()))
}

#[cfg(target_os = "linux")]
pub(super) fn read_file_at_no_symlink_with_stat(
    dir_fd: std::os::unix::io::RawFd,
    name: &std::ffi::CStr,
    need_stat: bool,
    known_regular: bool,
) -> std::io::Result<(Vec<u8>, Option<StatFingerprint>)> {
    use std::os::unix::io::FromRawFd as _;

    let fd = loop {
        // SAFETY: `dir_fd` is a valid open directory fd and `name` is NUL-terminated.
        let r = unsafe {
            libc::openat(
                dir_fd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if r >= 0 {
            break r;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    };
    // SAFETY: `fd` was just returned by `openat` and is uniquely owned here.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    read_opened_regular_fd_fast(&mut file, need_stat, known_regular)
}

/// Like [`read_file_at_no_symlink_with_stat`], forwarding an already-known
/// regular-file `pre_stat` into [`read_opened_regular_fd_fast_with_prestat`] so
/// callers that already hold metadata (or only need bytes on bounded `< 32 KiB`
/// files) never pay a redundant `fstat`.
#[cfg(unix)]
pub(super) fn read_file_at_no_symlink_with_prestat(
    dir_fd: std::os::unix::io::RawFd,
    name: &std::ffi::CStr,
    need_stat: bool,
    pre_stat: Option<StatFingerprint>,
) -> std::io::Result<(Vec<u8>, Option<StatFingerprint>)> {
    read_file_at_no_symlink_with_prestat_known_regular(dir_fd, name, need_stat, pre_stat, false)
}

#[cfg(unix)]
pub(super) fn read_file_at_no_symlink_with_prestat_known_regular(
    dir_fd: std::os::unix::io::RawFd,
    name: &std::ffi::CStr,
    need_stat: bool,
    pre_stat: Option<StatFingerprint>,
    known_regular: bool,
) -> std::io::Result<(Vec<u8>, Option<StatFingerprint>)> {
    use std::os::unix::io::FromRawFd as _;

    let fd = loop {
        // SAFETY: `dir_fd` is a valid directory fd and `name` is NUL-terminated.
        let r = unsafe {
            libc::openat(
                dir_fd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if r >= 0 {
            break r;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    };
    // SAFETY: `fd` was just returned by `openat` and is uniquely owned here.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    read_opened_regular_fd_fast_with_prestat_known_regular(
        &mut file,
        need_stat,
        pre_stat,
        known_regular,
    )
}

/// Look up an already-verified wave-owned or process-wave regular-file
/// [`StatFingerprint`] without issuing a fresh syscall (returns `None` when
/// neither a wave nor a read-only plan snapshot is active, or under
/// `VCI_PLAN_RECHECK=1`).
pub(super) fn lookup_wave_stamp_regular_file(path: &Path) -> Option<StatFingerprint> {
    if !cargo_probe_wave().has_active_scope_fast() && !cargo_snapshot_wave_active() {
        return None;
    }
    match cargo_probe_wave().lookup_stamp_lstat_kind(path) {
        WaveStampKindLookup::Hit(WaveLstatKind::RegularFile(fp)) => Some(fp),
        _ => None,
    }
}

/// Look up an already-verified wave-owned or process-wave non-symlink
/// directory [`StatFingerprint`] without issuing a fresh syscall (returns
/// `None` when neither a wave nor a read-only plan snapshot is active, or
/// under `VCI_PLAN_RECHECK=1`).
pub(super) fn lookup_wave_stamp_dir(path: &Path) -> Option<StatFingerprint> {
    if !cargo_probe_wave().has_active_scope_fast() && !cargo_snapshot_wave_active() {
        return None;
    }
    match cargo_probe_wave().lookup_stamp_lstat_kind(path) {
        WaveStampKindLookup::Hit(WaveLstatKind::Dir(fp)) => Some(fp),
        _ => None,
    }
}

/// Look up an already-verified wave-owned or process-wave [`WaveStampLstat`]
/// (`RegularFile`, `Dir`, `NotFound`, or `Other`) without issuing a fresh
/// syscall (returns `None` on miss, when neither a wave nor a read-only plan
/// snapshot is active, or under `VCI_PLAN_RECHECK=1`).
#[cfg(target_os = "linux")]
pub(super) fn lookup_wave_stamp_lstat(path: &Path) -> Option<WaveStampLstat> {
    if !cargo_probe_wave().has_active_scope_fast() && !cargo_snapshot_wave_active() {
        return None;
    }
    match cargo_probe_wave().lookup_stamp_lstat_kind(path) {
        WaveStampKindLookup::Hit(kind) => Some(kind.to_stamp_lstat()),
        WaveStampKindLookup::OwnedMiss | WaveStampKindLookup::Unowned => None,
    }
}

/// Batch-seed verified [`WaveStampLstat`] entries into the active wave stamp
/// cache (and process-wave / `PlanSnapshotLstat` during read-only `vci plan`)
/// under a single write lock so sibling workspaces reuse cold-scan
/// `fstat`/directory observations with zero extra `newfstatat` syscalls.
pub(super) fn seed_wave_stamp_lstats_batch(entries: &[(PathBuf, WaveStampLstat)]) {
    if entries.is_empty() || cargo_wave_disabled() {
        return;
    }
    let plan_snapshot = cargo_snapshot_wave_active();
    if !cargo_probe_wave().has_active_scope_fast() && !plan_snapshot {
        return;
    }
    {
        let mut st = cargo_probe_wave().stamp_write();
        if st.scopes.is_empty() && !plan_snapshot {
            return;
        }
        for (path, lstat) in entries {
            let kind = WaveLstatKind::from_stamp_lstat(lstat);
            if st.scopes.iter().any(|s| s.owns_stamp_path(path)) {
                if st.stamp_lstats.len() >= MAX_WAVE_STAMP_LSTATS
                    && !st.stamp_lstats.contains_key(path)
                {
                    st.stamp_lstats.clear();
                }
                st.stamp_lstats
                    .entry(path.clone())
                    .or_insert_with(|| kind.clone());
            }
            if plan_snapshot {
                if st.process_wave_lstats.len() >= MAX_WAVE_STAMP_LSTATS
                    && !st.process_wave_lstats.contains_key(path)
                {
                    st.process_wave_lstats.clear();
                }
                st.process_wave_lstats.entry(path.clone()).or_insert(kind);
            }
        }
    }
    if plan_snapshot {
        for (path, lstat) in entries {
            seed_plan_snapshot_lstat_kind(path, &WaveLstatKind::from_stamp_lstat(lstat), true);
        }
    }
}

/// Read a regular file using a single 32 KiB stack `read` syscall when the file
/// is smaller than 32 KiB (eliminating `fstat` and `std::fs::read`'s trailing
/// `read() -> 0` EOF syscall on small manifests, lockfiles, and config files).
fn read_file_fast(path: &Path) -> std::io::Result<Vec<u8>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        use std::os::unix::io::AsRawFd as _;

        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        let fd = file.as_raw_fd();
        let mut stack_buf = std::mem::MaybeUninit::<[u8; FAST_SMALL_FILE_READ_BUF]>::uninit();
        let ptr = stack_buf.as_mut_ptr().cast::<libc::c_void>();
        let n = loop {
            // SAFETY: `fd` is a valid open descriptor and `ptr` points to a
            // writable 32 KiB buffer.
            let r = unsafe { libc::read(fd, ptr, FAST_SMALL_FILE_READ_BUF) };
            if r >= 0 {
                break r as usize;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == std::io::ErrorKind::WouldBlock {
                // Non-regular stream/FIFO: reopen without `O_NONBLOCK` and fall
                // back to standard blocking read.
                return std::fs::read(path);
            }
            return Err(err);
        };
        // SAFETY: kernel initialized `n <= FAST_SMALL_FILE_READ_BUF` bytes.
        let prefix = unsafe { std::slice::from_raw_parts(stack_buf.as_ptr().cast::<u8>(), n) };
        if n < FAST_SMALL_FILE_READ_BUF {
            return Ok(prefix.to_vec());
        }
        let cap = fstat_file_with_kind(&file)
            .filter(|(_, is_file, _)| *is_file)
            .and_then(|(s, _, _)| usize::try_from(s.size).ok())
            .unwrap_or(FAST_SMALL_FILE_READ_BUF * 2)
            .max(FAST_SMALL_FILE_READ_BUF * 2);
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(prefix);
        file.read_to_end(&mut out)?;
        Ok(out)
    }
    #[cfg(not(unix))]
    {
        std::fs::read(path)
    }
}

/// Read a file like [`read_file_fast`] while optionally returning a
/// [`StatFingerprint`] when `need_stat` is true and `path` is a non-symlink
/// regular file. When `!need_stat`, bounded `< 32 KiB` regular-file `pread64`
/// reads elide `fstat` completely while falling back to `fstat` on `0` /
/// `32 KiB` boundaries and symlinks (`ELOOP`).
fn read_file_fast_opt_stat(
    path: &Path,
    need_stat: bool,
) -> std::io::Result<(Vec<u8>, Option<StatFingerprint>)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(mut file) => {
                if !need_stat {
                    let pre_stat = lookup_wave_stamp_regular_file(path);
                    match read_opened_regular_fd_fast_with_prestat(&mut file, false, pre_stat) {
                        Ok((bytes, _)) => return Ok((bytes, None)),
                        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
                            let mut out = Vec::new();
                            file.read_to_end(&mut out)?;
                            return Ok((out, None));
                        }
                        Err(e) => return Err(e),
                    }
                }
                if let Some(pre_stat) = lookup_wave_stamp_regular_file(path) {
                    let (bytes, stat) =
                        read_opened_regular_fd_fast_with_prestat(&mut file, true, Some(pre_stat))?;
                    if let Some(ref fp) = stat {
                        seed_wave_stamp_lstat(path, WaveStampLstat::RegularFile(fp.clone()));
                    }
                    return Ok((bytes, stat));
                }
                if let Some((stat, is_file, _)) = fstat_file_with_kind(&file)
                    && is_file
                {
                    seed_wave_stamp_lstat(path, WaveStampLstat::RegularFile(stat.clone()));
                    let (bytes, _) = read_opened_regular_fd_fast_with_prestat(
                        &mut file,
                        false,
                        Some(stat.clone()),
                    )?;
                    return Ok((bytes, Some(stat)));
                }
                let mut out = Vec::new();
                file.read_to_end(&mut out)?;
                Ok((out, None))
            }
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => Ok((read_file_fast(path)?, None)),
            Err(e) => Err(e),
        }
    }
    #[cfg(not(unix))]
    {
        let stat = need_stat
            .then(|| {
                std::fs::symlink_metadata(path)
                    .ok()
                    .filter(|m| m.file_type().is_file())
                    .map(|m| stat_fingerprint_from_meta(&m))
            })
            .flatten();
        Ok((std::fs::read(path)?, stat))
    }
}

#[derive(Deserialize)]
struct CheckedCargoCacheEnvelope {
    version: u32,
    sha256: String,
    payload: String,
}

/// Fast single-`pread64` checked-cache reader for Cargo probe/workspace cache
/// buckets. Uses an uninitialized 32 KiB stack buffer with zero `fstat`
/// syscalls when `0 < n < 32 KiB`, falling back to `fstat` + `S_IFREG` check
/// and `lseek`/`read_to_end` on `n == 0` or `n == 32 KiB` while preserving
/// exact envelope version and SHA-256 verification.
pub(super) fn read_checked_cargo_cache_entry_fast<T: for<'de> Deserialize<'de>>(
    dir: &Utf8Path,
    key: &str,
) -> Option<T> {
    let path = dir.join(format!("{key}.json"));
    #[cfg(unix)]
    let (stack_buf, stack_len, heap_buf) = {
        use std::os::unix::fs::OpenOptionsExt as _;
        use std::os::unix::io::AsRawFd as _;

        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path.as_std_path())
            .ok()?;
        let fd = file.as_raw_fd();
        let mut buf = std::mem::MaybeUninit::<[u8; FAST_SMALL_FILE_READ_BUF]>::uninit();
        let ptr = buf.as_mut_ptr().cast::<libc::c_void>();
        let n = loop {
            // SAFETY: `fd` is open and `ptr` points to a writable 32 KiB buffer.
            let r = unsafe { libc::pread(fd, ptr, FAST_SMALL_FILE_READ_BUF, 0) };
            if r >= 0 {
                break r as usize;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        };
        if n > 0 && n < FAST_SMALL_FILE_READ_BUF {
            (buf, n, None)
        } else if n == 0 {
            return None;
        } else {
            let (stat, is_file, _) = fstat_file_with_kind(&file)?;
            if !is_file {
                return None;
            }
            if stat.size == FAST_SMALL_FILE_READ_BUF as u64 {
                (buf, n, None)
            } else {
                // SAFETY: `fd` is a verified `S_IFREG` descriptor; advance past `n`.
                if unsafe { libc::lseek(fd, n as libc::off_t, libc::SEEK_SET) } < 0 {
                    return None;
                }
                // SAFETY: kernel initialized `n == FAST_SMALL_FILE_READ_BUF` bytes.
                let prefix = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n) };
                let cap = usize::try_from(stat.size)
                    .ok()
                    .unwrap_or(FAST_SMALL_FILE_READ_BUF * 2)
                    .max(FAST_SMALL_FILE_READ_BUF * 2);
                let mut out = Vec::with_capacity(cap);
                out.extend_from_slice(prefix);
                file.read_to_end(&mut out).ok()?;
                (buf, 0, Some(out))
            }
        }
    };
    #[cfg(unix)]
    let bytes: &[u8] = match heap_buf.as_deref() {
        Some(v) => v,
        // SAFETY: kernel initialized `stack_len` bytes in `stack_buf`.
        None => unsafe { std::slice::from_raw_parts(stack_buf.as_ptr().cast::<u8>(), stack_len) },
    };
    #[cfg(not(unix))]
    let bytes_owned = std::fs::read(path.as_std_path()).ok()?;
    #[cfg(not(unix))]
    let bytes: &[u8] = &bytes_owned;

    let env = serde_json::from_slice::<CheckedCargoCacheEnvelope>(bytes).ok()?;
    if env.version != PROBE_CACHE_ENVELOPE_VERSION {
        return None;
    }
    let actual = hex::encode(Sha256::digest(env.payload.as_bytes()));
    if actual != env.sha256 {
        return None;
    }
    serde_json::from_str::<T>(&env.payload).ok()
}

fn read_checked_cargo_cache_fast<T: for<'de> Deserialize<'de>>(
    dirs: &[Utf8PathBuf],
    key: &str,
) -> Option<T> {
    for dir in dirs {
        if let Some(entry) = read_checked_cargo_cache_entry_fast::<T>(dir, key) {
            return Some(entry);
        }
    }
    None
}

fn read_optional_for_cache(path: &Path, portable: &mut bool) -> Option<Option<Vec<u8>>> {
    read_optional_for_cache_inner(path, portable, false).map(|(bytes, _)| bytes)
}

fn read_optional_for_cache_inner(
    path: &Path,
    portable: &mut bool,
    need_stat: bool,
) -> Option<(Option<Vec<u8>>, Option<StatFingerprint>)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(mut file) => {
                let pre_stat = need_stat
                    .then(|| lookup_wave_stamp_regular_file(path))
                    .flatten();
                let (bytes, stat) =
                    read_opened_regular_fd_fast_with_prestat(&mut file, need_stat, pre_stat)
                        .ok()?;
                if let Some(ref fp) = stat {
                    seed_wave_stamp_lstat(path, WaveStampLstat::RegularFile(fp.clone()));
                }
                Some((Some(bytes), stat))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                seed_wave_stamp_lstat(path, WaveStampLstat::NotFound);
                Some((None, None))
            }
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                *portable = false;
                let bytes = read_file_fast(path).ok()?;
                Some((Some(bytes), None))
            }
            Err(_) => None,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = need_stat;
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                let is_symlink = meta.file_type().is_symlink();
                if is_symlink {
                    *portable = false;
                }
                let stat =
                    (!is_symlink && meta.is_file()).then(|| stat_fingerprint_from_meta(&meta));
                let bytes = std::fs::read(path).ok()?;
                Some((Some(bytes), stat))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some((None, None)),
            Err(_) => None,
        }
    }
}

fn hash_opt_bytes(hasher: &mut impl HashSink, label: &str, bytes: Option<&[u8]>) {
    hasher.write_bytes(label.as_bytes());
    hasher.write_bytes(b"\0");
    match bytes {
        Some(b) => {
            hasher.write_bytes(b"F");
            hasher.write_bytes(&(b.len() as u64).to_le_bytes());
            hasher.write_bytes(b);
            hasher.write_bytes(b"\0");
        }
        None => hasher.write_bytes(b"A\0"),
    }
}

fn relativize_pkg_id(id: &str, old_root: &Utf8Path) -> Option<String> {
    let needle = format!("path+file://{old_root}");
    let pos = id.find(&needle)?;
    let after = &id[pos + needle.len()..];
    if !after.is_empty()
        && !after.starts_with('/')
        && !after.starts_with('#')
        && !after.starts_with(')')
    {
        return None;
    }
    if id[..pos].contains(old_root.as_str()) || after.contains(old_root.as_str()) {
        return None;
    }
    let mut out = String::with_capacity(id.len());
    out.push_str(&id[..pos]);
    out.push_str("path+file://");
    out.push_str(WORKSPACE_ROOT_TOKEN);
    out.push_str(after);
    Some(out)
}

fn rebase_pkg_id(tpl: &str, new_root: &Utf8Path) -> Option<String> {
    let token = format!("path+file://{WORKSPACE_ROOT_TOKEN}");
    let pos = tpl.find(&token)?;
    let after = &tpl[pos + token.len()..];
    if after.contains(WORKSPACE_ROOT_TOKEN) {
        return None;
    }
    let mut out = String::with_capacity(tpl.len() + new_root.as_str().len());
    out.push_str(&tpl[..pos]);
    out.push_str("path+file://");
    out.push_str(new_root.as_str());
    out.push_str(after);
    Some(out)
}

fn relativize_metadata(
    meta: &Metadata,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    repo_root: &Utf8Path,
) -> Option<(Metadata, TargetDirSpec)> {
    let td = Utf8Path::new(&meta.target_directory);
    if matches!(
        stat_stamp_kind_shared(td.as_std_path()),
        WaveLstatKind::Symlink(_)
    ) {
        return None;
    }
    let target_spec = if let Ok(rel) = td.strip_prefix(project_dir) {
        TargetDirSpec::Rel(rel.to_string())
    } else if !is_inside_clone(td.as_std_path(), project_dir, raw_project_dir, repo_root) {
        TargetDirSpec::Abs(td.to_string())
    } else {
        return None;
    };

    let mut workspace_members = Vec::with_capacity(meta.workspace_members.len());
    for m in &meta.workspace_members {
        let rel = relativize_pkg_id(m, project_dir)?;
        if contains_clone_path(&rel, project_dir, raw_project_dir, repo_root) {
            return None;
        }
        workspace_members.push(rel);
    }

    let mut packages = Vec::with_capacity(meta.packages.len());
    for pkg in &meta.packages {
        let id = relativize_pkg_id(&pkg.id, project_dir)?;
        if contains_clone_path(&id, project_dir, raw_project_dir, repo_root) {
            return None;
        }
        let manifest_path = Utf8Path::new(&pkg.manifest_path)
            .strip_prefix(project_dir)
            .ok()?
            .to_string();
        let mut dependencies = Vec::with_capacity(pkg.dependencies.len());
        for dep in &pkg.dependencies {
            let mut dep = dep.clone();
            if let Some(p) = &dep.path {
                dep.path = Some(Utf8Path::new(p).strip_prefix(project_dir).ok()?.to_string());
            }
            dependencies.push(dep);
        }
        let opt_fields = [
            pkg.description.as_deref(),
            pkg.homepage.as_deref(),
            pkg.repository.as_deref(),
            pkg.license.as_deref(),
            pkg.license_file.as_deref(),
            pkg.rust_version.as_deref(),
            pkg.readme.as_deref(),
        ];
        if contains_clone_path(&pkg.name, project_dir, raw_project_dir, repo_root)
            || contains_clone_path(&pkg.version, project_dir, raw_project_dir, repo_root)
            || pkg
                .authors
                .iter()
                .any(|a| contains_clone_path(a, project_dir, raw_project_dir, repo_root))
            || opt_fields
                .into_iter()
                .flatten()
                .any(|s| contains_clone_path(s, project_dir, raw_project_dir, repo_root))
        {
            return None;
        }
        packages.push(Package {
            id,
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            manifest_path,
            targets: pkg.targets.clone(),
            features: pkg.features.clone(),
            dependencies,
            authors: pkg.authors.clone(),
            description: pkg.description.clone(),
            homepage: pkg.homepage.clone(),
            repository: pkg.repository.clone(),
            license: pkg.license.clone(),
            license_file: pkg.license_file.clone(),
            rust_version: pkg.rust_version.clone(),
            readme: pkg.readme.clone(),
        });
    }

    Some((
        Metadata {
            packages,
            workspace_members,
            workspace_root: WORKSPACE_ROOT_TOKEN.to_owned(),
            target_directory: String::new(),
        },
        target_spec,
    ))
}

fn rebase_metadata(
    meta: Metadata,
    target_spec: &TargetDirSpec,
    new_root: &Utf8Path,
) -> Option<Metadata> {
    let target_directory = match target_spec {
        TargetDirSpec::Rel(rel) => {
            if rel.is_empty() {
                new_root.to_string()
            } else {
                new_root.join(rel).to_string()
            }
        }
        TargetDirSpec::Abs(abs) => abs.clone(),
    };
    let mut workspace_members = Vec::with_capacity(meta.workspace_members.len());
    for m in &meta.workspace_members {
        workspace_members.push(rebase_pkg_id(m, new_root)?);
    }
    let mut packages = Vec::with_capacity(meta.packages.len());
    for mut pkg in meta.packages {
        pkg.id = rebase_pkg_id(&pkg.id, new_root)?;
        pkg.manifest_path = new_root.join(&pkg.manifest_path).to_string();
        for dep in &mut pkg.dependencies {
            if let Some(rel) = &dep.path {
                dep.path = Some(if rel.is_empty() {
                    new_root.to_string()
                } else {
                    new_root.join(rel).to_string()
                });
            }
        }
        packages.push(pkg);
    }
    Some(Metadata {
        packages,
        workspace_members,
        workspace_root: new_root.to_string(),
        target_directory,
    })
}

impl RustupFast {
    fn compute(project_dir: &Utf8Path, raw_project_dir: &Utf8Path, env: &ChildEnv) -> Option<Self> {
        let Some(rh) = rustup_home(env) else {
            return Some(Self {
                rh: None,
                settings_bytes: None,
                settings: SettingsState::Absent,
                tc_dir: None,
                installed_names: OnceLock::new(),
            });
        };

        let settings_path = rh.join("settings.toml");
        let (settings_bytes, settings) =
            read_rustup_settings_cached(&settings_path, project_dir, raw_project_dir)?;

        let tc_dir = rh.join("toolchains");
        Some(Self {
            rh: Some(rh),
            settings_bytes,
            settings,
            tc_dir: Some(tc_dir),
            installed_names: OnceLock::new(),
        })
    }
}

#[derive(Debug, Clone)]
enum RawRustupSettings {
    Absent,
    Present {
        bytes: Vec<u8>,
        parsed: ParsedRustupSettingsRaw,
    },
}

fn rustup_settings_single_flight() -> &'static ValueSingleFlight<PathBuf, Option<RawRustupSettings>>
{
    static SF: OnceLock<ValueSingleFlight<PathBuf, Option<RawRustupSettings>>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

/// Stat-validated, single-flighted process-wide reader for
/// `$RUSTUP_HOME/settings.toml`.
///
/// - On a cold process miss, coalesces concurrent threads via singleflight,
///   opens with `O_NOFOLLOW | O_NONBLOCK`, verifies a regular file via `fstat`,
///   and reads into a single 8 KiB stack buffer (zero extra `statx` and zero
///   trailing `read() -> 0` syscall). Non-racy regular files are memoized in
///   `rustup_settings_cache()` using the already-fetched `fstat` fingerprint.
/// - On subsequent calls within the same process, validates via one `statx`
///   against `(stat, non-racy)` and reuses the parsed settings + raw bytes.
fn read_rustup_settings_cached(
    settings_path: &Path,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
) -> Option<(Option<Vec<u8>>, SettingsState)> {
    if let Some(wave_raw) = cargo_probe_wave().get_rustup_settings(settings_path) {
        return match wave_raw? {
            RawRustupSettings::Absent => Some((None, SettingsState::Absent)),
            RawRustupSettings::Present { bytes, parsed } => {
                let state = settings_state_for_project(&parsed, project_dir, raw_project_dir);
                Some((Some(bytes), state))
            }
        };
    }
    let now = now_unix_timespec();
    let cached = rustup_settings_cache()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(settings_path)
        .cloned();
    if let (Some(entry), Some(now_ts)) = (cached, now) {
        if let WaveStampLstat::RegularFile(cur_stat) = stat_stamp_path_shared_direct(settings_path)
            && cur_stat == entry.stat
            && dir_stat_is_non_racy(&cur_stat, now_ts)
        {
            cargo_probe_wave().insert_rustup_settings(
                settings_path,
                &Some(RawRustupSettings::Present {
                    bytes: entry.bytes.clone(),
                    parsed: entry.parsed.clone(),
                }),
            );
            let state = settings_state_for_project(&entry.parsed, project_dir, raw_project_dir);
            return Some((Some(entry.bytes), state));
        }
        rustup_settings_cache()
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(settings_path);
    }

    let raw = rustup_settings_single_flight().run_or_wait(settings_path.to_path_buf(), || {
        if let Some(wave_raw) = cargo_probe_wave().get_rustup_settings(settings_path) {
            return wave_raw;
        }
        let computed = (|| -> Option<RawRustupSettings> {
            #[cfg(unix)]
            let (bytes_opt, cacheable_stat) = {
                use std::os::unix::fs::OpenOptionsExt as _;
                match std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(settings_path)
                {
                    Ok(mut file) => {
                        let need_stat = !cargo_probe_wave().has_active_scope_fast()
                            && now.is_some()
                            && !cargo_wave_recheck_active();
                        let pre_stat = need_stat
                            .then(|| lookup_wave_stamp_regular_file(settings_path))
                            .flatten();
                        let (bytes, stat) = read_opened_regular_fd_fast_with_prestat(
                            &mut file, need_stat, pre_stat,
                        )
                        .ok()?;
                        if let Some(ref fp) = stat {
                            seed_wave_stamp_lstat(
                                settings_path,
                                WaveStampLstat::RegularFile(fp.clone()),
                            );
                        }
                        (Some(bytes), stat)
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        seed_wave_stamp_lstat(settings_path, WaveStampLstat::NotFound);
                        (None, None)
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                        let bytes = std::fs::read(settings_path).ok()?;
                        (Some(bytes), None)
                    }
                    Err(_) => return None,
                }
            };
            #[cfg(not(unix))]
            let (bytes_opt, cacheable_stat) = match std::fs::read(settings_path) {
                Ok(bytes) => (Some(bytes), None),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, None),
                Err(_) => return None,
            };

            let Some(bytes) = bytes_opt else {
                return Some(RawRustupSettings::Absent);
            };
            let parsed = parse_rustup_settings_raw(&bytes);
            if let (Some(stat), Some(now_ts)) = (cacheable_stat, now)
                && dir_stat_is_non_racy(&stat, now_ts)
            {
                let mut guard = rustup_settings_cache()
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                if guard.len() >= MAX_RUSTUP_SETTINGS_CACHE_ENTRIES
                    && !guard.contains_key(settings_path)
                {
                    guard.clear();
                }
                guard.insert(
                    settings_path.to_path_buf(),
                    RustupSettingsCacheEntry {
                        stat,
                        bytes: bytes.clone(),
                        parsed: parsed.clone(),
                    },
                );
            }
            Some(RawRustupSettings::Present { bytes, parsed })
        })();
        cargo_probe_wave().insert_rustup_settings(settings_path, &computed);
        computed
    })?;

    match raw {
        RawRustupSettings::Absent => Some((None, SettingsState::Absent)),
        RawRustupSettings::Present { bytes, parsed } => {
            let state = settings_state_for_project(&parsed, project_dir, raw_project_dir);
            Some((Some(bytes), state))
        }
    }
}

impl RustupCtx {
    #[cfg(test)]
    fn compute(
        project_dir: &Utf8Path,
        raw_project_dir: &Utf8Path,
        repo_root: &Utf8Path,
        fast: &RustupFast,
    ) -> Option<Self> {
        Self::compute_with_scan(project_dir, raw_project_dir, repo_root, fast, None)
    }

    fn compute_with_scan(
        project_dir: &Utf8Path,
        raw_project_dir: &Utf8Path,
        repo_root: &Utf8Path,
        fast: &RustupFast,
        shared: Option<&SharedEnvCtx>,
    ) -> Option<Self> {
        let can_early_stop = match &fast.settings {
            SettingsState::Absent => true,
            SettingsState::Parsed {
                matched_overrides, ..
            } => matched_overrides.is_empty(),
            SettingsState::Malformed => false,
        };
        let mut portable = true;
        let mut hash_buf: Vec<u8> = Vec::with_capacity(512);
        hash_buf.write_bytes(b"rust-toolchains:\0");
        for (depth, d) in project_dir.ancestors().enumerate() {
            let (toml_bytes, plain_bytes) = if let Some(s) = shared {
                let tc_files = s.toolchain_files_at(depth, d)?;
                portable &= tc_files.portable;
                (tc_files.toml_bytes, tc_files.plain_bytes)
            } else {
                let toml_bytes = read_optional_for_cache(
                    d.join("rust-toolchain.toml").as_std_path(),
                    &mut portable,
                )?;
                let plain_bytes =
                    read_optional_for_cache(d.join("rust-toolchain").as_std_path(), &mut portable)?;
                (toml_bytes, plain_bytes)
            };
            if toml_bytes.is_none() && plain_bytes.is_none() {
                continue;
            }
            hash_buf.write_bytes(b"dir\0");
            hash_opt_bytes(&mut hash_buf, "rust-toolchain.toml", toml_bytes.as_deref());
            hash_opt_bytes(&mut hash_buf, "rust-toolchain", plain_bytes.as_deref());
            // Once an unambiguous, non-symlink, valid toolchain file matches
            // with no active rustup directory overrides, rustup stops walking
            // upward and never consults `rust-toolchain{.toml}` in higher
            // ancestors.
            if can_early_stop
                && portable
                && match (&toml_bytes, &plain_bytes) {
                    (Some(b), None) => parse_toolchain_file(true, b).is_some(),
                    (None, Some(b)) => parse_toolchain_file(false, b).is_some(),
                    _ => false,
                }
            {
                break;
            }
        }
        hash_buf.write_bytes(b"end-rust-toolchains\0");

        let Some(rh) = fast.rh.as_ref() else {
            hash_buf.write_bytes(b"rustup-home=none\0");
            return Some(Self {
                hash_bytes: hash_buf,
                portable,
            });
        };
        let rh_already_canon = shared
            .and_then(|s| s.direct_tc.get())
            .and_then(|o| o.as_ref())
            .is_some_and(|d| is_clean_abs_prefix_of_canon(rh, d.sysroot.as_std_path()));
        let rh_inside = if rh_already_canon {
            is_canon_inside_clone(rh, project_dir, raw_project_dir, repo_root)
        } else {
            is_inside_clone(rh, project_dir, raw_project_dir, repo_root)
        };
        if rh_inside {
            portable = false;
        }

        match fast.settings_bytes.as_deref() {
            None => {
                hash_buf.write_bytes(b"rustup-settings=absent\0");
                hash_str(&mut hash_buf, "rustup-override", "none");
            }
            Some(bytes) => match std::str::from_utf8(bytes)
                .ok()
                .and_then(|s| toml::from_str::<toml::Table>(s).ok())
            {
                None => {
                    // Fail closed: unparseable settings.toml forces project-scoped key.
                    portable = false;
                    hash_buf.write_bytes(b"rustup-settings=raw\0");
                    hash_buf.write_bytes(&(bytes.len() as u64).to_le_bytes());
                    hash_buf.write_bytes(bytes);
                    hash_buf.write_bytes(b"\0");
                    hash_str(&mut hash_buf, "rustup-override", "unparseable");
                }
                Some(mut table) => {
                    let overrides = table.remove("overrides");
                    hash_buf.write_bytes(b"rustup-settings=parsed\0");
                    hash_toml_value(&mut hash_buf, &toml::Value::Table(table));
                    match (&overrides, &fast.settings) {
                        (None, _) => {
                            hash_str(&mut hash_buf, "rustup-override", "none");
                        }
                        (Some(_), SettingsState::Malformed) => {
                            portable = false;
                            hash_buf.write_bytes(b"rustup-settings-raw=");
                            hash_buf.write_bytes(&(bytes.len() as u64).to_le_bytes());
                            hash_buf.write_bytes(bytes);
                            hash_buf.write_bytes(b"\0");
                            hash_str(&mut hash_buf, "rustup-override", "malformed");
                        }
                        (
                            Some(_),
                            SettingsState::Parsed {
                                matched_overrides, ..
                            },
                        ) if matched_overrides.is_empty() => {
                            hash_str(&mut hash_buf, "rustup-override", "none");
                        }
                        (
                            Some(_),
                            SettingsState::Parsed {
                                matched_overrides, ..
                            },
                        ) => {
                            portable = false;
                            hash_str(&mut hash_buf, "rustup-override", "matched");
                            for (k, v) in matched_overrides {
                                hash_str(&mut hash_buf, "ov-path", k);
                                hash_str(&mut hash_buf, "ov-tc", v);
                            }
                        }
                        (Some(_), SettingsState::Absent) => unreachable!(),
                    }
                }
            },
        }

        let (tc_dir_exists, installed_names) = fast.installed_toolchains()?;
        if tc_dir_exists && let Some(tc_dir) = fast.tc_dir.as_ref() {
            hash_buf.write_bytes(b"rustup-toolchains:");
            for name in installed_names {
                hash_str(&mut hash_buf, "tc", name);
                let bin = tc_dir.join(name).join("bin");
                hash_stat_opt(&mut hash_buf, "tc-cargo", &bin.join(exe_name("cargo")))?;
                hash_stat_opt(&mut hash_buf, "tc-rustc", &bin.join(exe_name("rustc")))?;
            }
            hash_buf.write_bytes(b"\0");
        } else {
            hash_buf.write_bytes(b"rustup-toolchains=absent\0");
        }

        Some(Self {
            hash_bytes: hash_buf,
            portable,
        })
    }
}

struct ConfigCollector {
    portable: bool,
    hash_ok: bool,
    hash_buf: Vec<u8>,
    ch_canon_files: BTreeSet<PathBuf>,
    hash_seen: BTreeSet<PathBuf>,
    files_seen: BTreeSet<Utf8PathBuf>,
    files: Vec<config::ConfigFile>,
}

impl ConfigCollector {
    fn visit(
        &mut self,
        p: &Path,
        utf8_p: Option<Utf8PathBuf>,
        inside: bool,
        depth: Option<usize>,
        name: &str,
    ) {
        let meta = match std::fs::symlink_metadata(p) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) => {
                self.hash_ok = false;
                return;
            }
        };
        self.visit_with_meta(p, meta, utf8_p, inside, depth, name);
    }

    fn visit_with_meta(
        &mut self,
        p: &Path,
        meta: std::fs::Metadata,
        utf8_p: Option<Utf8PathBuf>,
        inside: bool,
        depth: Option<usize>,
        name: &str,
    ) {
        let is_symlink = meta.file_type().is_symlink();
        let is_file = meta.is_file();
        let stat = (!is_symlink && is_file).then(|| stat_fingerprint_from_meta(&meta));
        self.visit_with_probe(
            p,
            is_symlink,
            is_file,
            stat.as_ref(),
            utf8_p,
            inside,
            depth,
            name,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_with_probe(
        &mut self,
        p: &Path,
        is_symlink: bool,
        is_file: bool,
        stat: Option<&StatFingerprint>,
        utf8_p: Option<Utf8PathBuf>,
        inside: bool,
        depth: Option<usize>,
        name: &str,
    ) {
        if is_symlink {
            self.portable = false;
        }
        let is_regular_file = if is_symlink {
            std::fs::metadata(p).is_ok_and(|m| m.is_file())
        } else {
            is_file
        };
        let (bytes_res, parsed_table, canon_path) =
            read_cargo_config_from_probe(p, is_symlink, is_file, stat);

        if self.hash_ok {
            match (&bytes_res, &canon_path) {
                (Ok(bytes), Some(canon)) => {
                    if self.hash_seen.insert(canon.clone()) {
                        let has_include = match &parsed_table {
                            Ok(t) => t.contains_key("include"),
                            Err(_) => true,
                        };
                        if has_include {
                            self.portable = false;
                        }
                        if let Some(d) = depth {
                            if inside {
                                self.hash_buf.write_bytes(b"in\0");
                                self.hash_buf.write_bytes(&(d as u64).to_le_bytes());
                            } else if self.ch_canon_files.contains(canon) {
                                self.hash_buf.write_bytes(b"cargo-home\0");
                            } else {
                                self.hash_buf.write_bytes(b"outside\0");
                                hash_str(&mut self.hash_buf, "path", &canon.to_string_lossy());
                            }
                        } else {
                            self.hash_buf.write_bytes(b"cargo-home\0");
                        }
                        hash_str(&mut self.hash_buf, name, "");
                        self.hash_buf
                            .write_bytes(&(bytes.len() as u64).to_le_bytes());
                        self.hash_buf.write_bytes(bytes);
                        self.hash_buf.write_bytes(b"\0");
                    }
                }
                _ => {
                    self.hash_ok = false;
                }
            }
        }

        if is_regular_file && let Some(up) = utf8_p {
            let canon_utf8 = canon_path
                .and_then(|c| Utf8PathBuf::from_path_buf(c).ok())
                .unwrap_or_else(|| normalise(&up));
            if self.files_seen.insert(canon_utf8) {
                self.files.push(config::ConfigFile {
                    path: up,
                    inside,
                    table: parsed_table,
                });
            }
        }
    }

    fn visit_scanned(&mut self, f: &AncestorDotCargoFile) {
        if f.is_symlink {
            self.portable = false;
        }
        if self.hash_ok {
            match (&f.bytes_res, &f.canon_path) {
                (Ok(bytes), Some(canon)) => {
                    if self.hash_seen.insert(canon.clone()) {
                        let has_include = match &f.parsed_table {
                            Ok(t) => t.contains_key("include"),
                            Err(_) => true,
                        };
                        if has_include {
                            self.portable = false;
                        }
                        if f.inside {
                            self.hash_buf.write_bytes(b"in\0");
                            self.hash_buf.write_bytes(&(f.depth as u64).to_le_bytes());
                        } else if self.ch_canon_files.contains(canon) {
                            self.hash_buf.write_bytes(b"cargo-home\0");
                        } else {
                            self.hash_buf.write_bytes(b"outside\0");
                            hash_str(&mut self.hash_buf, "path", &canon.to_string_lossy());
                        }
                        hash_str(&mut self.hash_buf, f.name, "");
                        self.hash_buf
                            .write_bytes(&(bytes.len() as u64).to_le_bytes());
                        self.hash_buf.write_bytes(bytes);
                        self.hash_buf.write_bytes(b"\0");
                    }
                }
                _ => {
                    self.hash_ok = false;
                }
            }
        }

        if f.is_regular_file {
            let canon_utf8 = f
                .canon_path
                .as_ref()
                .and_then(|c| Utf8PathBuf::from_path_buf(c.clone()).ok())
                .unwrap_or_else(|| normalise(&f.path));
            if self.files_seen.insert(canon_utf8) {
                self.files.push(config::ConfigFile {
                    path: f.path.clone(),
                    inside: f.inside,
                    table: f.parsed_table.clone(),
                });
            }
        }
    }
}

impl CargoConfigsCtx {
    #[cfg(test)]
    fn compute(
        project_dir: &Utf8Path,
        raw_project_dir: &Utf8Path,
        repo_root: &Utf8Path,
        env: &ChildEnv,
    ) -> Self {
        Self::compute_with_ancestors(
            project_dir,
            raw_project_dir,
            Some(repo_root.to_owned()),
            None,
            env,
            None,
        )
    }

    fn compute_with_ancestors(
        project_dir: &Utf8Path,
        raw_project_dir: &Utf8Path,
        repo_root_override: Option<Utf8PathBuf>,
        ancestors: Option<Arc<AncestorProbeCache>>,
        env: &ChildEnv,
        ancestor_scan: Option<&AncestorDotCargoScan>,
    ) -> Self {
        let ch = cargo_home(env);
        let ch_entries = ch
            .as_ref()
            .map(|h| probe_cargo_home_configs_lean(h, ancestor_scan))
            .unwrap_or_default();
        let ch_canon_files: BTreeSet<PathBuf> = ch_entries
            .iter()
            .filter_map(|(_, p, probe)| {
                matches!(probe, CargoHomeConfigProbe::Present { .. })
                    .then(|| canonicalize_path_cached(p).ok())
                    .flatten()
            })
            .collect();

        let mut col = ConfigCollector {
            portable: true,
            hash_ok: true,
            hash_buf: Vec::with_capacity(256),
            ch_canon_files,
            hash_seen: BTreeSet::new(),
            files_seen: BTreeSet::new(),
            files: Vec::new(),
        };
        col.hash_buf.write_bytes(b"cargo-configs:\0");

        if let Some(scan) = ancestor_scan {
            col.portable &= scan.portable;
            col.hash_ok &= scan.hash_ok;
            for f in &scan.files {
                col.visit_scanned(f);
            }
        } else {
            let mut resolved_rr: Option<Utf8PathBuf> = None;
            for (depth, d) in project_dir.ancestors().enumerate() {
                match probe_dot_cargo_dir_shared(d) {
                    DotCargoDirProbe::Absent | DotCargoDirProbe::NotDir => continue,
                    DotCargoDirProbe::Error => {
                        col.hash_ok = false;
                        continue;
                    }
                    DotCargoDirProbe::SymlinkDir => {
                        col.portable = false;
                    }
                    DotCargoDirProbe::Dir => {}
                }
                let dot_cargo = d.join(".cargo");
                let rr = resolved_rr.get_or_insert_with(|| {
                    if let Some(anc) = &ancestors {
                        anc.repo_root().to_owned()
                    } else {
                        repo_root_override
                            .clone()
                            .unwrap_or_else(|| repo_root_of(project_dir))
                    }
                });
                let inside = d.starts_with(rr.as_path());
                for name in ["config.toml", "config"] {
                    let p = dot_cargo.join(name);
                    col.visit(p.as_std_path(), Some(p.clone()), inside, Some(depth), name);
                }
            }
        }
        if let Some(ref ch_path) = ch {
            let ch_utf8 = Utf8PathBuf::from_path_buf(ch_path.clone()).ok();
            for (name, p, probe) in ch_entries {
                match probe {
                    CargoHomeConfigProbe::NotFound => continue,
                    CargoHomeConfigProbe::Error => {
                        col.hash_ok = false;
                    }
                    CargoHomeConfigProbe::Present {
                        is_symlink,
                        is_file,
                        stat,
                    } => {
                        let up = ch_utf8.as_ref().map(|h| h.join(name));
                        col.visit_with_probe(
                            &p,
                            is_symlink,
                            is_file,
                            stat.as_ref(),
                            up,
                            false,
                            None,
                            name,
                        );
                    }
                }
            }
        }
        col.hash_buf.write_bytes(b"end-cargo-configs\0");
        Self {
            files: col.files,
            hash_buf: col.hash_ok.then_some(col.hash_buf),
            base_portable: col.portable,
            ch_path: ch,
            project_dir: project_dir.to_owned(),
            raw_project_dir: raw_project_dir.to_owned(),
            ancestors,
            repo_root_override,
            ch_inside: OnceLock::new(),
        }
    }
}

#[cfg(test)]
fn hash_rustup_context(hasher: &mut Sha256, project_dir: &Utf8Path, env: &ChildEnv) -> Option<()> {
    if let Some(shared) = ReceiptSharedGuard::current_for(project_dir, env) {
        let rctx = shared.rustup_ctx(env)?;
        hasher.update(&rctx.hash_bytes);
        return Some(());
    }
    let repo_root = repo_root_of(project_dir);
    let fast = RustupFast::compute(project_dir, project_dir, env)?;
    let rctx = RustupCtx::compute(project_dir, project_dir, &repo_root, &fast)?;
    hasher.update(&rctx.hash_bytes);
    Some(())
}

#[cfg(test)]
fn hash_cargo_configs(hasher: &mut Sha256, project_dir: &Utf8Path, env: &ChildEnv) -> Option<()> {
    if let Some(shared) = ReceiptSharedGuard::current_for(project_dir, env) {
        let (bytes, _) = shared
            .cargo_configs(env)
            .hash_material(shared.cargo_canon_if_resolved())?;
        hasher.update(bytes);
        return Some(());
    }
    let repo_root = repo_root_of(project_dir);
    let cctx = CargoConfigsCtx::compute(project_dir, project_dir, &repo_root, env);
    let (bytes, _) = cctx.hash_material(None)?;
    hasher.update(bytes);
    Some(())
}

fn sha256_file_hex(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    Some(hex::encode(Sha256::digest(&bytes)))
}

fn hash_workspace_glob_space(
    hasher: &mut Sha256,
    project_dir: &Utf8Path,
    pattern: &str,
) -> Option<()> {
    if pattern.contains("**") {
        return None;
    }
    let parts: Vec<&str> = pattern
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.is_empty() || parts.contains(&"..") {
        return None;
    }
    let mut visited = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = vec![(project_dir.as_std_path().to_path_buf(), 0)];
    let mut records: Vec<(String, bool)> = Vec::new();
    while let Some((dir, depth)) = stack.pop() {
        if depth == parts.len() {
            let rel = dir
                .strip_prefix(project_dir.as_std_path())
                .ok()?
                .to_str()?
                .to_owned();
            let has_manifest = dir.join("Cargo.toml").is_file();
            records.push((rel, has_manifest));
            continue;
        }
        let seg = parts[depth];
        let is_glob = seg.contains('*') || seg.contains('?') || seg.contains('[');
        if !is_glob {
            let next = dir.join(seg);
            match std::fs::symlink_metadata(&next) {
                Ok(m) if m.file_type().is_symlink() => return None,
                Ok(m) if m.is_dir() => {
                    visited += 1;
                    if visited > CARGO_MAX_GLOB_ENTRIES {
                        return None;
                    }
                    stack.push((next, depth + 1));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return None,
            }
        } else {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                return None;
            };
            let mut entries: Vec<(String, PathBuf, std::fs::FileType)> = Vec::new();
            for ent in rd {
                let ent = ent.ok()?;
                let name = ent.file_name().to_str()?.to_owned();
                if name == ".git" || name == "target" {
                    continue;
                }
                let ft = ent.file_type().ok()?;
                if ft.is_symlink() {
                    return None;
                }
                visited += 1;
                if visited > CARGO_MAX_GLOB_ENTRIES {
                    return None;
                }
                entries.push((name, ent.path(), ft));
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (_, path, ft) in entries {
                if ft.is_dir() {
                    stack.push((path, depth + 1));
                }
            }
        }
    }
    records.sort();
    hash_str(hasher, "glob-pattern", pattern);
    for (rel, has_manifest) in records {
        hash_str(hasher, "glob-dir", &rel);
        hasher.update(if has_manifest { b"1" } else { b"0" });
    }
    hasher.update(b"\0");
    Some(())
}

/// Digest of all filesystem locations Cargo inspects for auto-discovered
/// targets (`src/lib.rs`, `src/main.rs`, `build.rs`, `src/bin`, `tests`,
/// `examples`, `benches`) and implicit `package.readme`.
fn member_auto_targets_digest(dir: &Path) -> Option<String> {
    let mut h = Sha256::new();
    h.update(b"vci-cargo-member-auto-v1\0");
    for rel in [
        "src/lib.rs",
        "src/main.rs",
        "build.rs",
        "README.md",
        "README.txt",
        "README",
    ] {
        let p = dir.join(rel);
        h.update(rel.as_bytes());
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_symlink() => return None,
            Ok(m) if m.is_file() => h.update(b"=f\0"),
            Ok(m) if m.is_dir() => h.update(b"=d\0"),
            Ok(_) => h.update(b"=o\0"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => h.update(b"=x\0"),
            Err(_) => return None,
        }
    }
    for sub in ["src/bin", "tests", "examples", "benches"] {
        let sub_path = dir.join(sub);
        h.update(sub.as_bytes());
        match std::fs::symlink_metadata(&sub_path) {
            Ok(m) if m.file_type().is_symlink() => return None,
            Ok(m) if m.is_dir() => {
                h.update(b"=dir[");
                let mut entries: Vec<(String, u8, bool)> = Vec::new();
                for ent in std::fs::read_dir(&sub_path).ok()? {
                    let ent = ent.ok()?;
                    let name = ent.file_name().to_str()?.to_owned();
                    let ft = ent.file_type().ok()?;
                    if ft.is_symlink() {
                        return None;
                    }
                    let (kind, has_main) = if ft.is_file() {
                        (b'f', false)
                    } else if ft.is_dir() {
                        let main_rs = ent.path().join("main.rs");
                        let has = match std::fs::symlink_metadata(&main_rs) {
                            Ok(mm) if mm.file_type().is_symlink() => return None,
                            Ok(mm) => mm.is_file(),
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                            Err(_) => return None,
                        };
                        (b'd', has)
                    } else {
                        (b'o', false)
                    };
                    entries.push((name, kind, has_main));
                }
                entries.sort();
                for (name, kind, has_main) in entries {
                    h.update((name.len() as u64).to_le_bytes());
                    h.update(name.as_bytes());
                    h.update([kind, u8::from(has_main), 0]);
                }
                h.update(b"]\0");
            }
            Ok(_) => h.update(b"=non-dir\0"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => h.update(b"=absent\0"),
            Err(_) => return None,
        }
    }
    Some(hex::encode(h.finalize()))
}

impl CargoAdapter {
    fn cache_bucket_has_dir_with_ctx(
        &self,
        env: &ChildEnv,
        ctx: &SharedEnvCtx,
        bucket: &'static str,
        portable: bool,
    ) -> bool {
        if probe_cache_disabled(env, CARGO_PROBE_CACHE_ENV) {
            return false;
        }
        // Probe candidate cache roots lazily in exact `cache_roots_for`
        // priority order so a hit in the primary XDG root avoids touching
        // `.git/commondir`, `.git/vci`, and `$HOME/.cache/vci`.
        if portable {
            let primary = ctx.primary_xdg_cache_root(env);
            if let Some(root) = primary
                && ctx.cache_dir_existing_for_root(root, bucket).is_some()
            {
                return true;
            }
            if let Some(git_root) = ctx.git_common_cache_root()
                && primary != Some(git_root)
                && ctx.cache_dir_existing_for_root(git_root, bucket).is_some()
            {
                return true;
            }
            false
        } else {
            let explicit = ctx.explicit_xdg_cache_root(env);
            if let Some(root) = explicit
                && ctx.cache_dir_existing_for_root(root, bucket).is_some()
            {
                return true;
            }
            let git_root = ctx.git_common_cache_root();
            if let Some(root) = git_root
                && explicit != Some(root)
                && ctx.cache_dir_existing_for_root(root, bucket).is_some()
            {
                return true;
            }
            if let Some(default_root) = ctx.default_user_cache_root(env)
                && explicit != Some(default_root)
                && git_root != Some(default_root)
                && ctx
                    .cache_dir_existing_for_root(default_root, bucket)
                    .is_some()
            {
                return true;
            }
            false
        }
    }

    fn direct_versions_cache_eligible(
        &self,
        env: &ChildEnv,
        direct: &DirectToolchain,
        ctx: &SharedEnvCtx,
    ) -> bool {
        if probe_cache_disabled(env, CARGO_PROBE_CACHE_ENV) {
            return false;
        }
        if ctx.is_canon_inside_clone_lazy(direct.sysroot.as_std_path()) {
            return false;
        }
        for k in [
            "RUSTC_BOOTSTRAP",
            "LD_LIBRARY_PATH",
            "LD_PRELOAD",
            "DYLD_LIBRARY_PATH",
            "DYLD_FALLBACK_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
        ] {
            if Self::child_var(env, k).is_some() {
                return false;
            }
        }
        true
    }

    fn read_direct_versions_cache(
        &self,
        env: &ChildEnv,
        direct: &DirectToolchain,
        host: &str,
        ctx: &SharedEnvCtx,
    ) -> Option<toolchain::DirectVersions> {
        if !self.direct_versions_cache_eligible(env, direct, ctx) {
            return None;
        }
        // Probe candidate cache roots lazily in priority order: primary user
        // XDG root first (skipping `$HOME/.cache/vci` when explicit
        // `$XDG_CACHE_HOME` is valid), and `.git/vci` only on a miss so a warm
        // XDG hit never runs `.git` discovery or stats `.git/vci`.
        let primary = ctx.primary_xdg_cache_root(env);
        if let Some(root) = primary
            && let Some(dir) =
                ctx.cache_dir_existing_for_root(root, CARGO_DIRECT_VERSIONS_CACHE_BUCKET)
            && let Some(hit) = read_direct_versions_cache_shared(
                &dir,
                &direct.sysroot,
                &direct.toolchain_name,
                host,
                direct.dir_stats.as_ref(),
            )
        {
            return Some(hit);
        }
        if let Some(git_root) = ctx.git_common_cache_root()
            && primary != Some(git_root)
            && let Some(dir) =
                ctx.cache_dir_existing_for_root(git_root, CARGO_DIRECT_VERSIONS_CACHE_BUCKET)
            && let Some(hit) = read_direct_versions_cache_shared(
                &dir,
                &direct.sysroot,
                &direct.toolchain_name,
                host,
                direct.dir_stats.as_ref(),
            )
        {
            return Some(hit);
        }
        None
    }

    fn write_direct_versions_cache(
        &self,
        env: &ChildEnv,
        ctx: &SharedEnvCtx,
        entry: &toolchain::DirectVersionsCacheEntry,
    ) -> bool {
        let Some(direct) = ctx.direct_toolchain(env) else {
            return false;
        };
        if !self.direct_versions_cache_eligible(env, direct, ctx) {
            return false;
        }
        if entry.versions.plain_cfg.as_deref().is_some_and(|cfgs| {
            cfgs.iter().any(|c| {
                contains_clone_path(c, &self.project_dir, &self.raw_project_dir, ctx.repo_root())
            })
        }) || contains_clone_path(
            &entry.versions.cargo_vv,
            &self.project_dir,
            &self.raw_project_dir,
            ctx.repo_root(),
        ) || contains_clone_path(
            &entry.versions.rustc_vv,
            &self.project_dir,
            &self.raw_project_dir,
            ctx.repo_root(),
        ) {
            return false;
        }
        let p = &entry.proof;
        let key = toolchain::direct_versions_cache_key(
            Utf8Path::new(&p.sysroot),
            &p.toolchain_name,
            &p.host,
        );
        // Write to the primary XDG cache root first so cold runs never touch
        // `.git/commondir` or `.git/vci` when the primary root succeeds.
        let primary = ctx.primary_xdg_cache_root(env);
        if let Some(root) = primary
            && let Some(dir) =
                ctx.cache_dir_for_root_write(root, CARGO_DIRECT_VERSIONS_CACHE_BUCKET)
            && write_direct_versions_cache_shared(std::slice::from_ref(&dir), &key, entry)
        {
            return true;
        }
        if let Some(git_root) = ctx.git_common_cache_root()
            && primary != Some(git_root)
            && let Some(dir) =
                ctx.cache_dir_for_root_write(git_root, CARGO_DIRECT_VERSIONS_CACHE_BUCKET)
        {
            return write_direct_versions_cache_shared(std::slice::from_ref(&dir), &key, entry);
        }
        false
    }

    #[cfg(test)]
    fn probe_cache_key(&self, env: &ChildEnv, rustc: &OsStr) -> Option<CargoCacheKey> {
        let mut ctx =
            SharedEnvCtx::compute(&self.project_dir, &self.raw_project_dir, &self.cargo, env);
        let bins = ctx.bin_info();
        if bins.rustc.as_os_str() != rustc {
            let cargo_path = bins.cargo_path.clone();
            let cargo_canon = bins.cargo_canon.clone();
            let rustc_path = resolve_executable_path(rustc, env);
            let rustc_canon = rustc_path.as_deref().and_then(|p| {
                (!has_shims_component(p) && is_executable_file(p))
                    .then(|| canonicalize_path_cached(p).ok())
                    .flatten()
            });
            ctx.bin_info = OnceLock::from(SharedBinInfo {
                cargo_path,
                cargo_canon,
                rustc: rustc.to_os_string(),
                rustc_path,
                rustc_canon,
            });
            ctx.rustc_id = OnceLock::new();
        }
        self.probe_cache_key_with_ctx(env, &ctx)
    }

    fn probe_cache_key_with_ctx(
        &self,
        env: &ChildEnv,
        ctx: &SharedEnvCtx,
    ) -> Option<CargoCacheKey> {
        if probe_cache_disabled(env, CARGO_PROBE_CACHE_ENV) {
            return None;
        }
        let cargo_id = ctx.cargo_id()?;
        let rustc_id = ctx.rustc_id()?;
        let repo_root = ctx.repo_root();

        let mut portable = !is_canon_inside_clone(
            Path::new(&cargo_id.canonical_path),
            &self.project_dir,
            &self.raw_project_dir,
            repo_root,
        ) && !is_canon_inside_clone(
            Path::new(&rustc_id.canonical_path),
            &self.project_dir,
            &self.raw_project_dir,
            repo_root,
        );

        let mut hasher = Sha256::new();
        hasher.update(b"vci-cargo-probe-v2\0");
        hash_str(&mut hasher, "os", std::env::consts::OS);
        hash_str(&mut hasher, "arch", std::env::consts::ARCH);
        hasher.update(serde_json::to_vec(cargo_id).ok()?);
        hasher.update(b"\0");
        hasher.update(serde_json::to_vec(rustc_id).ok()?);
        hasher.update(b"\0");

        if is_rustup_proxy(cargo_id) || is_rustup_proxy(rustc_id) {
            let rctx = ctx.rustup_ctx(env)?;
            hasher.update(&rctx.hash_bytes);
            portable &= rctx.portable;
        }
        let (cfg_bytes, cfg_portable) = ctx
            .cargo_configs(env)
            .hash_material(ctx.cargo_canon_if_resolved())?;
        hasher.update(cfg_bytes);
        portable &= cfg_portable;
        hash_env_matching(&mut hasher, env, cargo_probe_env_relevant);

        if portable {
            hash_str(&mut hasher, "scope", "portable");
        } else {
            hash_str(&mut hasher, "scope", "project");
            hash_str(&mut hasher, "project", self.project_dir.as_str());
            hash_str(&mut hasher, "raw-project", self.raw_project_dir.as_str());
            hash_str(&mut hasher, "repo", repo_root.as_str());
        }
        Some(CargoCacheKey {
            key: hex::encode(hasher.finalize()),
            portable,
        })
    }

    #[cfg(test)]
    fn read_probe_cache(&self, key: &CargoCacheKey, env: &ChildEnv) -> Option<Probe> {
        let ctx = self.shared_ctx(env);
        self.read_probe_cache_with_ctx(key, env, &ctx)
    }

    fn read_probe_cache_with_ctx(
        &self,
        key: &CargoCacheKey,
        env: &ChildEnv,
        ctx: &SharedEnvCtx,
    ) -> Option<Probe> {
        let load_from_dir = |bucket_dir: &Utf8PathBuf| -> Option<Probe> {
            let entry =
                read_checked_cargo_cache_entry_fast::<CargoProbeCacheEntry>(bucket_dir, &key.key)?;
            if ctx.sysroot_stat(Utf8Path::new(&entry.sysroot))? != entry.sysroot_stat {
                return None;
            }
            let direct = ctx
                .direct_toolchain(env)
                .filter(|d| d.sysroot.as_str() == entry.sysroot);
            let rustc_ok =
                ctx.sysroot_binary_id(&entry.sysroot, "rustc", direct) == Some(entry.sysroot_rustc);
            if !rustc_ok {
                return None;
            }
            let cargo_ok = match &entry.sysroot_cargo {
                Some(expected) => {
                    ctx.sysroot_binary_id(&entry.sysroot, "cargo", direct)
                        .as_ref()
                        == Some(expected)
                }
                None => !sysroot_bin(&entry.sysroot, "cargo").exists(),
            };
            if !cargo_ok {
                return None;
            }
            Some(Probe {
                versions: ToolVersions {
                    runner: entry.runner,
                    cargo: entry.cargo,
                    rust_host: entry.rust_host,
                    rust_cfg: entry.rust_cfg,
                    ..Default::default()
                },
                sysroot: Utf8PathBuf::from(entry.sysroot),
                rustflags: entry.rustflags,
            })
        };

        let active_wave = cargo_wave_active();
        let try_root = |root: &Utf8Path| -> Option<Probe> {
            let dir = ctx.cache_dir_existing_for_root(root, CARGO_PROBE_CACHE_BUCKET)?;
            if !active_wave {
                load_from_dir(&dir)
            } else if let Some(hit) = cargo_probe_wave().get_probe_cache_read(&dir, &key.key) {
                hit
            } else {
                probe_cache_read_single_flight().run_or_wait((dir.clone(), key.key.clone()), || {
                    if let Some(hit) = cargo_probe_wave().get_probe_cache_read(&dir, &key.key) {
                        return hit;
                    }
                    let val = load_from_dir(&dir);
                    cargo_probe_wave().insert_probe_cache_read(&dir, &key.key, val.clone());
                    val
                })
            }
        };

        // Probe candidate cache roots lazily in exact `cache_roots_for`
        // priority order so a warm hit in the primary XDG root avoids touching
        // `.git/commondir`, `.git/vci`, and `$HOME/.cache/vci`.
        if key.portable {
            let primary = ctx.primary_xdg_cache_root(env);
            if let Some(root) = primary
                && let Some(hit) = try_root(root)
            {
                return Some(hit);
            }
            if let Some(git_root) = ctx.git_common_cache_root()
                && primary != Some(git_root)
                && let Some(hit) = try_root(git_root)
            {
                return Some(hit);
            }
            None
        } else {
            let explicit = ctx.explicit_xdg_cache_root(env);
            if let Some(root) = explicit
                && let Some(hit) = try_root(root)
            {
                return Some(hit);
            }
            let git_root = ctx.git_common_cache_root();
            if let Some(root) = git_root
                && explicit != Some(root)
                && let Some(hit) = try_root(root)
            {
                return Some(hit);
            }
            if let Some(default_root) = ctx.default_user_cache_root(env)
                && explicit != Some(default_root)
                && git_root != Some(default_root)
                && let Some(hit) = try_root(default_root)
            {
                return Some(hit);
            }
            None
        }
    }

    #[cfg(test)]
    fn write_probe_cache(&self, key: &CargoCacheKey, env: &ChildEnv, probe: &Probe) {
        let ctx = SharedEnvCtx::compute(&self.project_dir, &self.raw_project_dir, &self.cargo, env);
        self.write_probe_cache_with_ctx(key, env, probe, &ctx, None, false);
    }

    fn write_probe_cache_with_ctx(
        &self,
        key: &CargoCacheKey,
        env: &ChildEnv,
        probe: &Probe,
        ctx: &SharedEnvCtx,
        direct: Option<&DirectToolchain>,
        already_claimed: bool,
    ) {
        if !already_claimed {
            let primary_dir = if key.portable {
                ctx.primary_xdg_cache_root(env)
                    .map(|r| r.join(CARGO_PROBE_CACHE_BUCKET))
            } else {
                ctx.explicit_xdg_cache_root(env)
                    .map(|r| r.join(CARGO_PROBE_CACHE_BUCKET))
            };
            if let Some(dir) = primary_dir
                && cargo_probe_wave().has_probe_cache_written(std::slice::from_ref(&dir), &key.key)
            {
                return;
            }
        }
        if key.portable {
            let repo_root = ctx.repo_root();
            let sysroot_inside = if direct.is_some_and(|d| d.sysroot == probe.sysroot) {
                is_canon_inside_clone(
                    probe.sysroot.as_std_path(),
                    &self.project_dir,
                    &self.raw_project_dir,
                    repo_root,
                )
            } else {
                is_inside_clone(
                    probe.sysroot.as_std_path(),
                    &self.project_dir,
                    &self.raw_project_dir,
                    repo_root,
                )
            };
            if sysroot_inside {
                return;
            }
            if probe.rustflags.iter().any(|f| {
                f.starts_with('@')
                    || contains_clone_path(f, &self.project_dir, &self.raw_project_dir, repo_root)
            }) {
                return;
            }
            if probe.versions.rust_cfg.iter().any(|c| {
                contains_clone_path(c, &self.project_dir, &self.raw_project_dir, repo_root)
            }) || contains_clone_path(
                &probe.versions.runner,
                &self.project_dir,
                &self.raw_project_dir,
                repo_root,
            ) || contains_clone_path(
                &probe.versions.cargo,
                &self.project_dir,
                &self.raw_project_dir,
                repo_root,
            ) {
                return;
            }
        }
        let Some(sysroot_stat) = ctx.sysroot_stat(&probe.sysroot) else {
            return;
        };
        let Some(sysroot_rustc) = ctx.sysroot_binary_id(probe.sysroot.as_str(), "rustc", direct)
        else {
            return;
        };
        let sysroot_cargo =
            if let Some(id) = ctx.sysroot_binary_id(probe.sysroot.as_str(), "cargo", direct) {
                Some(id)
            } else if sysroot_bin(probe.sysroot.as_str(), "cargo").exists() {
                return;
            } else {
                None
            };
        let entry = CargoProbeCacheEntry {
            runner: probe.versions.runner.clone(),
            cargo: probe.versions.cargo.clone(),
            rust_host: probe.versions.rust_host.clone(),
            rust_cfg: probe.versions.rust_cfg.clone(),
            sysroot: probe.sysroot.to_string(),
            rustflags: probe.rustflags.clone(),
            sysroot_stat,
            sysroot_rustc,
            sysroot_cargo,
        };
        let try_write_root = |root: &Utf8Path| -> bool {
            let Some(dir) = ctx.cache_dir_for_root_write(root, CARGO_PROBE_CACHE_BUCKET) else {
                return false;
            };
            if write_checked_cache_wave_fast(&dir, &key.key, &entry).is_some() {
                cargo_probe_wave().record_probe_cache_written(&dir, &key.key);
                true
            } else {
                false
            }
        };
        // Persist lazily in exact `cache_roots_for` priority order so a
        // successful primary XDG write avoids `.git/commondir` and fallback
        // cache directory probes.
        if key.portable {
            let primary = ctx.primary_xdg_cache_root(env);
            if let Some(root) = primary
                && try_write_root(root)
            {
                return;
            }
            if let Some(git_root) = ctx.git_common_cache_root()
                && primary != Some(git_root)
            {
                let _ = try_write_root(git_root);
            }
        } else {
            let explicit = ctx.explicit_xdg_cache_root(env);
            if let Some(root) = explicit
                && try_write_root(root)
            {
                return;
            }
            let git_root = ctx.git_common_cache_root();
            if let Some(root) = git_root
                && explicit != Some(root)
                && try_write_root(root)
            {
                return;
            }
            if let Some(default_root) = ctx.default_user_cache_root(env)
                && explicit != Some(default_root)
                && git_root != Some(default_root)
            {
                let _ = try_write_root(default_root);
            }
        }
    }

    fn direct_tc_cache_key(
        &self,
        env: &ChildEnv,
        direct: &DirectToolchain,
        ctx: &SharedEnvCtx,
    ) -> Option<(String, StatFingerprint)> {
        if probe_cache_disabled(env, CARGO_PROBE_CACHE_ENV) {
            return None;
        }
        if is_canon_inside_clone(
            direct.sysroot.as_std_path(),
            &self.project_dir,
            &self.raw_project_dir,
            ctx.repo_root(),
        ) {
            return None;
        }
        for k in [
            "RUSTC_BOOTSTRAP",
            "LD_LIBRARY_PATH",
            "LD_PRELOAD",
            "DYLD_LIBRARY_PATH",
            "DYLD_FALLBACK_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
        ] {
            if Self::child_var(env, k).is_some() {
                return None;
            }
        }
        let sysroot_stat = ctx.sysroot_stat(&direct.sysroot)?;
        let rustc_id = direct.rustc_id()?;
        let cargo_id = direct.cargo_id()?;
        let mut hasher = Sha256::new();
        hasher.update(b"vci-cargo-direct-tc-v1\0");
        hash_str(&mut hasher, "os", std::env::consts::OS);
        hash_str(&mut hasher, "arch", std::env::consts::ARCH);
        hash_str(&mut hasher, "sysroot", direct.sysroot.as_str());
        hasher.update(serde_json::to_vec(&sysroot_stat).ok()?);
        hasher.update(b"\0");
        hasher.update(serde_json::to_vec(rustc_id).ok()?);
        hasher.update(b"\0");
        hasher.update(serde_json::to_vec(cargo_id).ok()?);
        hasher.update(b"\0");
        Some((hex::encode(hasher.finalize()), sysroot_stat))
    }

    fn in_target_tc_dir(&self, env: &ChildEnv, ctx: &SharedEnvCtx) -> Option<Utf8PathBuf> {
        if probe_cache_disabled(env, CARGO_PROBE_CACHE_ENV) || receipt::build_cache_disabled(env) {
            return None;
        }
        let target_dir = self
            .workspace
            .get()
            .and_then(|r| r.as_ref().ok())
            .map(|ws| ws.target_dir.clone())
            .or_else(|| ctx.target_dir(env).map(Utf8Path::to_owned))?;
        Some(
            target_dir
                .join(VCI_TARGET_SUBDIR)
                .join(receipt::RECEIPT_TC_DIR_REL),
        )
    }

    /// Read-side check for `<target>/vci/.vci-receipts/v1/tc` that skips
    /// `statx` when [`workspace::resolve_target_dir_with_exists`] already
    /// observed `ENOENT` for the resolved target directory.
    fn in_target_tc_dir_existing(&self, env: &ChildEnv, ctx: &SharedEnvCtx) -> Option<Utf8PathBuf> {
        if probe_cache_disabled(env, CARGO_PROBE_CACHE_ENV) || receipt::build_cache_disabled(env) {
            return None;
        }
        let target_dir = if let Some(Ok(ws)) = self.workspace.get() {
            if ctx.is_target_dir_known_absent(&ws.target_dir) {
                return None;
            }
            ws.target_dir.clone()
        } else {
            let (td, exists) = ctx.target_dir_with_exists(env)?;
            if !exists {
                return None;
            }
            td.to_owned()
        };
        let p = target_dir
            .join(VCI_TARGET_SUBDIR)
            .join(receipt::RECEIPT_TC_DIR_REL);
        p.is_dir().then_some(p)
    }

    fn read_direct_tc_cache(
        &self,
        env: &ChildEnv,
        direct: &DirectToolchain,
        ctx: &SharedEnvCtx,
    ) -> Option<DirectTcHit> {
        let mut dirs = ctx.cache_dirs_existing(env, CARGO_DIRECT_TC_CACHE_BUCKET, true);
        if let Some(in_target) = self.in_target_tc_dir_existing(env, ctx) {
            dirs.push(in_target);
        }
        if dirs.is_empty() {
            return None;
        }
        let (key, sysroot_stat) = self.direct_tc_cache_key(env, direct, ctx)?;
        let entry = read_checked_cargo_cache_fast::<CargoDirectTcCacheEntry>(&dirs, &key)?;
        let rustc_id = direct.rustc_id()?;
        let cargo_id = direct.cargo_id()?;
        if entry.sysroot != direct.sysroot.as_str()
            || entry.sysroot_stat != sysroot_stat
            || &entry.rustc_id != rustc_id
            || &entry.cargo_id != cargo_id
        {
            return None;
        }
        Some(DirectTcHit {
            cargo_vv: entry.cargo_vv,
            rustc_vv: entry.rustc_vv,
            sysroot: Utf8PathBuf::from(entry.sysroot),
            plain_cfg: entry.plain_cfg,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn build_direct_tc_cache_entry(
        &self,
        env: &ChildEnv,
        direct: &DirectToolchain,
        ctx: &SharedEnvCtx,
        cargo_vv: &str,
        rustc_vv: &str,
        sysroot: &Utf8Path,
        plain_cfg: &[String],
    ) -> Option<(String, CargoDirectTcCacheEntry)> {
        if sysroot != direct.sysroot {
            return None;
        }
        let (key, sysroot_stat) = self.direct_tc_cache_key(env, direct, ctx)?;
        let (rustc_id, cargo_id) = (direct.rustc_id()?, direct.cargo_id()?);
        if plain_cfg.iter().any(|c| {
            contains_clone_path(c, &self.project_dir, &self.raw_project_dir, ctx.repo_root())
        }) || contains_clone_path(
            cargo_vv,
            &self.project_dir,
            &self.raw_project_dir,
            ctx.repo_root(),
        ) || contains_clone_path(
            rustc_vv,
            &self.project_dir,
            &self.raw_project_dir,
            ctx.repo_root(),
        ) {
            return None;
        }
        Some((
            key,
            CargoDirectTcCacheEntry {
                cargo_vv: cargo_vv.to_owned(),
                rustc_vv: rustc_vv.to_owned(),
                sysroot: sysroot.to_string(),
                plain_cfg: plain_cfg.to_vec(),
                sysroot_stat,
                rustc_id: rustc_id.clone(),
                cargo_id: cargo_id.clone(),
            },
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn write_direct_tc_cache(
        &self,
        env: &ChildEnv,
        direct: &DirectToolchain,
        ctx: &SharedEnvCtx,
        cargo_vv: &str,
        rustc_vv: &str,
        sysroot: &Utf8Path,
        plain_cfg: &[String],
    ) {
        let Some((key, entry)) = self
            .build_direct_tc_cache_entry(env, direct, ctx, cargo_vv, rustc_vv, sysroot, plain_cfg)
        else {
            return;
        };
        let mut dirs = ctx.cache_dirs(env, CARGO_DIRECT_TC_CACHE_BUCKET, true);
        if let Some(in_target) = self.in_target_tc_dir(env, ctx)
            && in_target.parent().is_some_and(Utf8Path::is_dir)
        {
            dirs.push(in_target);
        }
        let _ = write_checked_cache_wave_fast_dirs(&dirs, &key, &entry);
    }

    /// Persist a live-verified `CargoDirectTcCacheEntry` inside
    /// `<target_dir>/.vci-receipts/v1/tc/` when receipts exist there, so a
    /// subsequent run with an empty or different `XDG_CACHE_HOME` reuses the
    /// warm target directory with zero `rustc`/`cargo` probe spawns.
    fn write_in_target_direct_tc(&self, env: &ChildEnv, ctx: &RunCtx) {
        if probe_cache_disabled(env, CARGO_PROBE_CACHE_ENV) || receipt::build_cache_disabled(env) {
            return;
        }
        if !ctx.target_dir.join(receipt::RECEIPT_DIR_REL).is_dir() {
            return;
        }
        let Some(direct) = ctx.shared_ctx.direct_toolchain(env) else {
            return;
        };
        let tc_dir = ctx.target_dir.join(receipt::RECEIPT_TC_DIR_REL);
        let Some((key, sysroot_stat)) = self.direct_tc_cache_key(env, direct, &ctx.shared_ctx)
        else {
            return;
        };
        if tc_dir.join(format!("{key}.json")).is_file() {
            return;
        }
        let Some(hit) = ctx
            .shared_ctx
            .direct_tc_hit
            .get()
            .cloned()
            .or_else(|| self.read_direct_tc_cache(env, direct, &ctx.shared_ctx))
        else {
            return;
        };
        if hit.sysroot != direct.sysroot {
            return;
        }
        let (Some(rustc_id), Some(cargo_id)) = (direct.rustc_id(), direct.cargo_id()) else {
            return;
        };
        if hit.plain_cfg.iter().any(|c| {
            contains_clone_path(
                c,
                &self.project_dir,
                &self.raw_project_dir,
                ctx.shared_ctx.repo_root(),
            )
        }) || contains_clone_path(
            &hit.cargo_vv,
            &self.project_dir,
            &self.raw_project_dir,
            ctx.shared_ctx.repo_root(),
        ) || contains_clone_path(
            &hit.rustc_vv,
            &self.project_dir,
            &self.raw_project_dir,
            ctx.shared_ctx.repo_root(),
        ) {
            return;
        }
        let entry = CargoDirectTcCacheEntry {
            cargo_vv: hit.cargo_vv,
            rustc_vv: hit.rustc_vv,
            sysroot: hit.sysroot.to_string(),
            plain_cfg: hit.plain_cfg,
            sysroot_stat,
            rustc_id: rustc_id.clone(),
            cargo_id: cargo_id.clone(),
        };
        let _ = write_checked_cache_wave_fast(&tc_dir, &key, &entry);
    }

    /// Mirror live-verified `.crate` archive tree manifests into
    /// `<target_dir>/.vci-receipts/v1/crates/` when receipts exist there, so a
    /// subsequent run with an empty or different `XDG_CACHE_HOME` verifies
    /// extracted `$CARGO_HOME` registry crates against their `.crate` SHA-256
    /// without re-spawning `tar -xzf` / `gzip -d`.
    fn write_in_target_crate_trees(&self, env: &ChildEnv, ctx: &RunCtx) {
        if probe_cache_disabled(env, CARGO_PROBE_CACHE_ENV) || receipt::build_cache_disabled(env) {
            return;
        }
        if !ctx.target_dir.join(receipt::RECEIPT_DIR_REL).is_dir() {
            return;
        }
        let checksums: Vec<String> = lock(&ctx.caches.verified_crate_checksums)
            .iter()
            .cloned()
            .collect();
        if checksums.is_empty() {
            return;
        }
        let dst = ctx.target_dir.join(receipt::RECEIPT_CRATES_DIR_REL);
        let src_dirs = ctx.crate_tree_cache_dirs();
        for sum in checksums {
            sources::mirror_crate_tree_cache(src_dirs, &dst, &sum);
        }
    }

    fn direct_proxy_env(
        &self,
        env: &ChildEnv,
        sysroot: &Utf8Path,
        ctx: &SharedEnvCtx,
    ) -> Option<Vec<(String, String)>> {
        let cargo_id = ctx.cargo_id()?;
        if !is_rustup_proxy(cargo_id) {
            return None;
        }
        let direct = ctx.direct_toolchain(env)?;
        if direct.sysroot != sysroot {
            return None;
        }
        let cap_cache_dirs = if probe_cache_disabled(env, CARGO_PROBE_CACHE_ENV) {
            vec![]
        } else {
            ctx.cache_dirs(env, CARGO_RUSTUP_CAP_CACHE_BUCKET, true)
        };
        let var = |k: &str| Self::child_var(env, k);
        let raw = |k: &str| Self::child_var_raw(env, k);
        exec::direct_proxy_env_with_cache(
            cargo_id,
            &direct.toolchain_name,
            direct.toolchain_source,
            &var,
            &raw,
            &cap_cache_dirs,
        )
    }

    #[cfg(test)]
    fn proxy_env_cache_key(&self, env: &ChildEnv, sysroot: &Utf8Path) -> Option<CargoCacheKey> {
        let ctx = SharedEnvCtx::compute(&self.project_dir, &self.raw_project_dir, &self.cargo, env);
        self.proxy_env_cache_key_with_ctx(env, sysroot, &ctx)
    }

    fn proxy_env_cache_key_with_ctx(
        &self,
        env: &ChildEnv,
        sysroot: &Utf8Path,
        ctx: &SharedEnvCtx,
    ) -> Option<CargoCacheKey> {
        if probe_cache_disabled(env, CARGO_PROBE_CACHE_ENV) {
            return None;
        }
        let cargo_id = ctx.cargo_id()?;
        let sysroot_stat = ctx.sysroot_stat(sysroot)?;
        let repo_root = ctx.repo_root();
        let mut portable = !is_inside_clone(
            Path::new(&cargo_id.canonical_path),
            &self.project_dir,
            &self.raw_project_dir,
            repo_root,
        ) && !is_inside_clone(
            sysroot.as_std_path(),
            &self.project_dir,
            &self.raw_project_dir,
            repo_root,
        );

        let mut hasher = Sha256::new();
        hasher.update(b"vci-cargo-proxy-env-v2\0");
        hash_str(&mut hasher, "os", std::env::consts::OS);
        hash_str(&mut hasher, "arch", std::env::consts::ARCH);
        hasher.update(serde_json::to_vec(cargo_id).ok()?);
        hasher.update(b"\0");
        hash_str(&mut hasher, "sysroot", sysroot.as_str());
        hasher.update(serde_json::to_vec(&sysroot_stat).ok()?);
        hasher.update(b"\0");
        let cargo_bin = sysroot_bin(sysroot.as_str(), "cargo");
        if let Some(direct) = ctx.direct_toolchain(env)
            && direct.sysroot == sysroot
        {
            hasher.update(serde_json::to_vec(direct.cargo_id()?).ok()?);
            hasher.update(b"\0");
        } else if cargo_bin.exists() {
            let id = native_binary_identity_at(&cargo_bin)?;
            hasher.update(serde_json::to_vec(&id).ok()?);
            hasher.update(b"\0");
        }
        let rctx = ctx.rustup_ctx(env)?;
        hasher.update(&rctx.hash_bytes);
        portable &= rctx.portable;
        hash_env_matching(&mut hasher, env, |k| {
            matches!(
                k,
                "PATH"
                    | "HOME"
                    | "USERPROFILE"
                    | "RUST_RECURSION_COUNT"
                    | "LD_LIBRARY_PATH"
                    | "DYLD_LIBRARY_PATH"
                    | "DYLD_FALLBACK_LIBRARY_PATH"
            ) || k.starts_with("RUSTUP_")
                || k.starts_with("CARGO_")
        });
        if portable {
            hash_str(&mut hasher, "scope", "portable");
        } else {
            hash_str(&mut hasher, "scope", "project");
            hash_str(&mut hasher, "project", self.project_dir.as_str());
            hash_str(&mut hasher, "raw-project", self.raw_project_dir.as_str());
            hash_str(&mut hasher, "repo", repo_root.as_str());
        }
        Some(CargoCacheKey {
            key: hex::encode(hasher.finalize()),
            portable,
        })
    }

    #[cfg(test)]
    fn proxy_env_cached(&self, env: &ChildEnv, sysroot: &Utf8Path) -> Vec<(String, String)> {
        let ctx = self.shared_ctx(env);
        self.proxy_env_cached_with_ctx(env, sysroot, &ctx)
    }

    fn resolve_proxy_env<'a>(&self, env: &ChildEnv, ctx: &'a RunCtx) -> &'a [(String, String)] {
        ctx.proxy_env
            .get_or_init(|| {
                if !ctx.cargo_exe.1 {
                    vec![]
                } else if let Some(direct) =
                    self.direct_proxy_env(env, &ctx.probe.sysroot, &ctx.shared_ctx)
                {
                    direct
                } else {
                    self.proxy_env_cached_with_ctx(env, &ctx.probe.sysroot, &ctx.shared_ctx)
                }
            })
            .as_slice()
    }

    fn proxy_env_cached_with_ctx(
        &self,
        env: &ChildEnv,
        sysroot: &Utf8Path,
        ctx: &SharedEnvCtx,
    ) -> Vec<(String, String)> {
        let key = self.proxy_env_cache_key_with_ctx(env, sysroot, ctx);
        if let Some(ref k) = key {
            let dirs = ctx.cache_dirs_existing(env, CARGO_PROXY_ENV_CACHE_BUCKET, k.portable);
            if let Some(entry) =
                read_checked_cargo_cache_fast::<CargoProxyEnvCacheEntry>(&dirs, &k.key)
                && entry.sysroot == sysroot.as_str()
                && ctx.sysroot_stat(Utf8Path::new(&entry.sysroot)).as_ref()
                    == Some(&entry.sysroot_stat)
            {
                return entry.proxy_env;
            }
        }
        let out = if let Some(direct_vars) = {
            let _s = vci_core::span!(info, "vci.cargo.proxy_env", direct = true);
            self.direct_proxy_env(env, sysroot, ctx)
        } {
            direct_vars
        } else {
            let _s = vci_core::span!(info, "vci.cargo.proxy_env", direct = false);
            let raw_path = Self::child_var_raw(env, "PATH");
            exec::proxy_env(self.cargo_cmd(env), raw_path)
        };
        if let Some(ref k) = key
            && let Some(sysroot_stat) = ctx.sysroot_stat(sysroot)
        {
            let repo_root = ctx.repo_root();
            let leaks_clone = k.portable
                && out.iter().any(|(_, v)| {
                    contains_clone_path(v, &self.project_dir, &self.raw_project_dir, repo_root)
                });
            if !leaks_clone {
                let dirs = ctx.cache_dirs(env, CARGO_PROXY_ENV_CACHE_BUCKET, k.portable);
                let entry = CargoProxyEnvCacheEntry {
                    sysroot: sysroot.to_string(),
                    sysroot_stat,
                    proxy_env: out.clone(),
                };
                let _ = write_checked_cache_wave_fast_dirs(&dirs, &k.key, &entry);
            }
        }
        out
    }

    #[cfg(test)]
    fn workspace_cache_key(&self, env: &ChildEnv) -> Option<CargoCacheKey> {
        let ctx = SharedEnvCtx::compute(&self.project_dir, &self.raw_project_dir, &self.cargo, env);
        self.workspace_cache_key_with_ctx(env, &ctx)
    }

    fn workspace_cache_key_with_ctx(
        &self,
        env: &ChildEnv,
        ctx: &SharedEnvCtx,
    ) -> Option<CargoCacheKey> {
        if probe_cache_disabled(env, CARGO_PROBE_CACHE_ENV) {
            return None;
        }
        let cargo_id = ctx.cargo_id()?;
        let repo_root = ctx.repo_root();

        let mut portable = is_clean_portable_ws_root(&self.project_dir)
            && !is_inside_clone(
                Path::new(&cargo_id.canonical_path),
                &self.project_dir,
                &self.raw_project_dir,
                repo_root,
            );

        let mut hasher = Sha256::new();
        hasher.update(b"vci-cargo-workspace-v2\0");
        hash_str(&mut hasher, "os", std::env::consts::OS);
        hash_str(&mut hasher, "arch", std::env::consts::ARCH);
        hasher.update(serde_json::to_vec(cargo_id).ok()?);
        hasher.update(b"\0");

        if is_rustup_proxy(cargo_id) {
            let rctx = ctx.rustup_ctx(env)?;
            hasher.update(&rctx.hash_bytes);
            portable &= rctx.portable;
        }
        let (cfg_bytes, cfg_portable) = ctx
            .cargo_configs(env)
            .hash_material(ctx.cargo_canon_if_resolved())?;
        hasher.update(cfg_bytes);
        portable &= cfg_portable;
        hash_env_matching(&mut hasher, env, cargo_probe_env_relevant);

        let root_manifest = self.project_dir.join("Cargo.toml");
        let root_bytes = std::fs::read(&root_manifest).ok()?;
        hasher.update(b"root-cargo-toml\0F");
        hasher.update((root_bytes.len() as u64).to_le_bytes());
        hasher.update(&root_bytes);
        hasher.update(b"\0");
        let lock_bytes = self.lock_bytes().ok()?;
        hasher.update(b"root-cargo-lock\0F");
        hasher.update((lock_bytes.len() as u64).to_le_bytes());
        hasher.update(lock_bytes.as_slice());
        hasher.update(b"\0");

        let root_text = std::str::from_utf8(&root_bytes).ok()?;
        let root_table: toml::Table = toml::from_str(root_text).ok()?;
        if let Some(ws) = root_table.get("workspace").and_then(toml::Value::as_table) {
            if let Some(members) = ws.get("members").and_then(toml::Value::as_array) {
                for m in members {
                    let pat = m.as_str()?;
                    if pat.contains('*') || pat.contains('?') || pat.contains('[') {
                        hash_workspace_glob_space(&mut hasher, &self.project_dir, pat)?;
                    }
                }
            }
        } else {
            let mut found_ancestor = false;
            hasher.update(b"ancestor-cargo-tomls:\0");
            for ancestor in self.project_dir.ancestors().skip(1) {
                let p = ancestor.join("Cargo.toml");
                if let Some(bytes) = read_optional_for_cache(p.as_std_path(), &mut portable)? {
                    found_ancestor = true;
                    portable = false;
                    hash_opt_bytes(&mut hasher, "ancestor-cargo-toml", Some(&bytes));
                }
            }
            if !found_ancestor {
                hasher.update(b"none\0");
            }
            hasher.update(b"end-ancestor-cargo-tomls\0");
        }

        if portable {
            hash_str(&mut hasher, "scope", "portable");
        } else {
            hash_str(&mut hasher, "scope", "project");
            hash_str(&mut hasher, "project", self.project_dir.as_str());
            hash_str(&mut hasher, "raw-project", self.raw_project_dir.as_str());
            hash_str(&mut hasher, "repo", repo_root.as_str());
        }

        Some(CargoCacheKey {
            key: hex::encode(hasher.finalize()),
            portable,
        })
    }

    fn read_workspace_cache(&self, key: &CargoCacheKey, env: &ChildEnv) -> Option<Workspace> {
        if !self.has_lock_file() {
            return None;
        }
        let ctx = self.shared_ctx(env);
        let dirs = ctx.cache_dirs_existing(env, CARGO_WORKSPACE_CACHE_BUCKET, key.portable);
        let entry = read_checked_cargo_cache_fast::<CargoWorkspaceCacheEntry>(&dirs, &key.key)?;
        let meta = if key.portable {
            if entry.fixed_root.is_some() || !is_clean_portable_ws_root(&self.project_dir) {
                return None;
            }
            rebase_metadata(entry.meta, &entry.target_dir, &self.project_dir)?
        } else {
            if entry.fixed_root.as_deref() != Some(self.project_dir.as_str()) {
                return None;
            }
            entry.meta
        };
        for check in &entry.member_checks {
            let mdir = if check.rel_dir.is_empty() {
                self.project_dir.clone()
            } else {
                self.project_dir.join(&check.rel_dir)
            };
            if sha256_file_hex(mdir.join("Cargo.toml").as_std_path())? != check.manifest_sha256 {
                return None;
            }
            if member_auto_targets_digest(mdir.as_std_path())? != check.auto_targets_digest {
                return None;
            }
        }
        let target_dir = canonical(Utf8Path::new(&meta.target_directory));
        Some(Workspace {
            meta,
            root: self.project_dir.clone(),
            target_dir,
            root_manifest_bytes: None,
            member_manifest_bytes: BTreeMap::new(),
            members_canonical: false,
        })
    }

    #[cfg(test)]
    fn write_workspace_cache(&self, key: &CargoCacheKey, env: &ChildEnv, ws: &Workspace) {
        let ctx = SharedEnvCtx::compute(&self.project_dir, &self.raw_project_dir, &self.cargo, env);
        self.write_workspace_cache_with_ctx(key, env, ws, &ctx);
    }

    fn write_workspace_cache_with_ctx(
        &self,
        key: &CargoCacheKey,
        env: &ChildEnv,
        ws: &Workspace,
        ctx: &SharedEnvCtx,
    ) {
        let member_ids: BTreeSet<&str> = ws
            .meta
            .workspace_members
            .iter()
            .map(String::as_str)
            .collect();
        let mut member_checks: Vec<CargoMemberCheck> = Vec::new();
        for pkg in &ws.meta.packages {
            if !member_ids.contains(pkg.id.as_str()) {
                continue;
            }
            let manifest = Utf8Path::new(&pkg.manifest_path);
            let Some(mdir) = manifest.parent() else {
                return;
            };
            let Ok(rel_dir) = mdir.strip_prefix(&self.project_dir) else {
                return;
            };
            let Some(manifest_sha256) = sha256_file_hex(manifest.as_std_path()) else {
                return;
            };
            let Some(auto_targets_digest) = member_auto_targets_digest(mdir.as_std_path()) else {
                return;
            };
            member_checks.push(CargoMemberCheck {
                rel_dir: rel_dir.to_string(),
                manifest_sha256,
                auto_targets_digest,
            });
        }
        let entry = if key.portable {
            let repo_root = ctx.repo_root();
            let Some((meta, target_dir)) = relativize_metadata(
                &ws.meta,
                &self.project_dir,
                &self.raw_project_dir,
                repo_root,
            ) else {
                return;
            };
            CargoWorkspaceCacheEntry {
                fixed_root: None,
                meta,
                target_dir,
                member_checks,
            }
        } else {
            CargoWorkspaceCacheEntry {
                fixed_root: Some(ws.root.to_string()),
                meta: ws.meta.clone(),
                target_dir: TargetDirSpec::Abs(ws.meta.target_directory.clone()),
                member_checks,
            }
        };
        let ctx = self.shared_ctx(env);
        let dirs = ctx.cache_dirs(env, CARGO_WORKSPACE_CACHE_BUCKET, key.portable);
        let _ = write_checked_cache_wave_fast_dirs(&dirs, &key.key, &entry);
    }
}

impl Adapter for CargoAdapter {
    fn name(&self) -> &'static str {
        "cargo"
    }

    fn project_dir(&self) -> &Utf8Path {
        &self.project_dir
    }

    /// Units of the workspace members (`cargo metadata --no-deps`). Any
    /// error (no Cargo.lock, not the workspace root) is an error, so
    /// `vci plan` runs everything.
    fn list_test_files(&self, env: &ChildEnv) -> Result<Vec<ListedFile>, AdapterError> {
        let ws = self.workspace(env)?;
        let mut files: Vec<ListedFile> = Vec::new();
        for (dir, kind) in units(&ws.meta) {
            let dir = if ws.members_canonical {
                dir
            } else {
                canonical(&dir)
            };
            if !dir.starts_with(&self.project_dir) {
                return Err(AdapterError::Parse {
                    what: "cargo metadata".into(),
                    detail: format!(
                        "workspace member {dir} is outside the project dir {}",
                        self.project_dir
                    ),
                });
            }
            files.push(ListedFile {
                abs: Utf8PathBuf::from(format!("{dir}#{}", kind.id())),
                project: String::new(),
            });
        }
        files.sort_by(|a, b| a.abs.cmp(&b.abs));
        files.dedup();
        Ok(files)
    }

    fn tool_versions(&self) -> Result<ToolVersions, AdapterError> {
        self.tool_versions_with_env(&None)
    }

    fn tool_versions_with_env(&self, env: &ChildEnv) -> Result<ToolVersions, AdapterError> {
        Ok(self.probe(env)?.versions)
    }

    fn builtin_ignore(&self) -> &'static [&'static str] {
        CARGO_IGNORE
    }

    fn builtin_hash(&self) -> &'static [&'static str] {
        CARGO_HASH
    }

    fn loose_hash(&self) -> &'static [&'static str] {
        CARGO_LOOSE_HASH
    }

    /// Every package Cargo.lock pins: name -> `version source checksum`.
    fn installed_externals(
        &self,
        _env: &ChildEnv,
    ) -> Result<Option<InstalledExternals>, AdapterError> {
        let lock = self.lock().map_err(|e| AdapterError::Parse {
            what: "Cargo.lock".into(),
            detail: e,
        })?;
        let mut out: InstalledExternals = BTreeMap::new();
        for l in lock.into_iter().filter(|l| !l.source.is_empty()) {
            out.entry(l.name.clone()).or_default().push(external_id(
                &l.version,
                &l.source,
                &l.checksum,
            ));
        }
        Ok(Some(out))
    }

    fn canonical_argv(&self, _project_dir_rel_to_repo: &str, project_rel: &str) -> Vec<String> {
        match parse_unit(project_rel) {
            Some((dir, kind)) => {
                let mut v: Vec<String> = vec![
                    "cargo".into(),
                    "test".into(),
                    "--locked".into(),
                    "--manifest-path".into(),
                    manifest_arg(&dir),
                ];
                v.extend(kind.selector());
                v
            }
            None => vec![
                "cargo".into(),
                "test".into(),
                format!("<not a unit: {project_rel}>"),
            ],
        }
    }

    fn config_candidates(&self) -> Vec<Utf8PathBuf> {
        ["Cargo.toml", "Cargo.lock"]
            .iter()
            .map(|n| self.project_dir.join(n))
            .collect()
    }

    fn snapshot_candidates(&self, _test_abs: &Utf8Path) -> Vec<Utf8PathBuf> {
        vec![]
    }

    /// Every unit built alone by the cargo lane (`cargo test <unit> --no-run
    /// --message-format=json`, after one warm-up build), its test executable
    /// run by the execution pool with the environment `cargo test` gives it
    /// and a fresh TMPDIR, several units at once (see [`lane`]). Doctests:
    /// `cargo test --doc` in the lane.
    fn run_collect(&self, files: &[String], env: &ChildEnv) -> Result<RunOutput, AdapterError> {
        let _s = vci_core::span!(info, "vci.cargo.run_collect", units = files.len());
        // Evict any read-only process-wave lstats before `vci run` mutates the
        // workspace or target directory. Keep a wave scope live strictly across
        // read-only `run_ctx` + `resolve_proxy_env` so parallel workspaces share
        // `rustup` binary identity, `cargo-rustup-cap-v1` bucket probes, and
        // `WaveStampLstat` entries, then drop it before any receipt removal or
        // build/test execution mutates the filesystem.
        evict_cargo_process_wave_lstats();
        let read_only_wave = CargoWaveGuard::enter(&self.project_dir, &self.cargo, env);
        let ctx = self.run_ctx(env)?;
        // Clean only the workspace members named by `files` and their
        // transitive in-repo dependencies (normal, build, and root dev-deps).
        // Any other in-repo package unexpectedly reused is caught by the lane
        // retry and analysis taint checks.
        let pkgs = lane::clean_packages_for_units(files, &self.project_dir, &ctx);
        let mut pre_warmed = None;
        let mut verified_pkgs = BTreeSet::new();
        let mut dirty_to_clean = BTreeSet::new();
        if !target_dir_needs_clean(&ctx.target_dir, ctx.has_build_dir) {
            drop(read_only_wave);
            lock(&ctx.cleaned).extend(pkgs.iter().cloned());
        } else if let Some(plan) = {
            let needs_proxy = ctx.cargo_exe.1 && ctx.proxy_env.get().is_none();
            let fast_direct_proxy = needs_proxy
                && ctx
                    .shared_ctx
                    .direct_toolchain(env)
                    .is_some_and(|d| d.sysroot == ctx.probe.sysroot);
            if fast_direct_proxy {
                let _ = self.resolve_proxy_env(env, &ctx);
                drop(read_only_wave);
                let _guard = ReceiptSharedGuard::enter(&self.project_dir, env, &ctx.shared_ctx);
                receipt::plan_receipts(self, files, env, &ctx, &pkgs)
            } else if needs_proxy {
                let plan = std::thread::scope(|sc| {
                    let pe = sc.spawn(|| {
                        let _ = self.resolve_proxy_env(env, &ctx);
                    });
                    let plan = {
                        let _guard =
                            ReceiptSharedGuard::enter(&self.project_dir, env, &ctx.shared_ctx);
                        receipt::plan_receipts(self, files, env, &ctx, &pkgs)
                    };
                    let _ = pe.join();
                    plan
                });
                drop(read_only_wave);
                plan
            } else {
                drop(read_only_wave);
                let _guard = ReceiptSharedGuard::enter(&self.project_dir, env, &ctx.shared_ctx);
                receipt::plan_receipts(self, files, env, &ctx, &pkgs)
            }
        } {
            for key in &plan.stale_keys {
                receipt::remove_receipt(&ctx.target_dir, key);
            }
            lock(&ctx.cleaned).extend(plan.verified_pkgs.iter().cloned());
            verified_pkgs = plan.verified_pkgs;
            dirty_to_clean = plan.dirty_pkgs;
            pre_warmed = Some(plan.verified_warmed);
        } else {
            dirty_to_clean = pkgs;
        }
        let mut fresh_records = Vec::new();
        let results = self.run_units(
            files,
            env,
            &ctx,
            true,
            pre_warmed,
            &verified_pkgs,
            &dirty_to_clean,
            Some(&mut fresh_records),
        )?;
        if !fresh_records.is_empty() {
            // Only persist receipts for packages whose every analysed unit in
            // this run passed cleanly without taints.
            let mut pkg_ok: BTreeMap<Utf8PathBuf, bool> = BTreeMap::new();
            for (code, o) in &results {
                let Some((pkg_rel, _)) = parse_unit(&o.test_id) else {
                    continue;
                };
                let dir = ctx.canon(&self.project_dir.join(&pkg_rel));
                let ok = *code == Some(0) && o.taints.is_empty();
                pkg_ok.entry(dir).and_modify(|v| *v &= ok).or_insert(ok);
            }
            let clean_pkg_dirs: BTreeSet<Utf8PathBuf> = pkg_ok
                .iter()
                .filter_map(|(d, &ok)| ok.then_some(d.clone()))
                .collect();
            let failed_pkg_dirs: BTreeSet<Utf8PathBuf> = pkg_ok
                .into_iter()
                .filter_map(|(d, ok)| (!ok).then_some(d))
                .collect();
            let _guard = ReceiptSharedGuard::enter(&self.project_dir, env, &ctx.shared_ctx);
            receipt::write_fresh_receipts(
                self,
                env,
                &ctx,
                &fresh_records,
                &clean_pkg_dirs,
                &failed_pkg_dirs,
                &verified_pkgs,
            );
            self.write_in_target_direct_tc(env, &ctx);
            self.write_in_target_crate_trees(env, &ctx);
        }
        let exit = fold_exit(results.iter().map(|(c, _)| *c));
        Ok(RunOutput {
            exit_code: exit,
            files: results.into_iter().map(|(_, o)| o).collect(),
        })
    }

    /// With units: each built by the cargo lane and run by the execution
    /// pool like [`Adapter::run_collect`] (the selection and features the
    /// attestations were made with), without analysis. Without: `cargo test
    /// --locked --workspace`. Output goes to stderr, one block per unit.
    fn run_plain(&self, files: &[String], env: &ChildEnv) -> Result<Option<i32>, AdapterError> {
        if files.is_empty() {
            return self.run_plain_serial(files, env);
        }
        if let Some(f) = files.iter().find(|f| parse_unit(f).is_none()) {
            return Err(AdapterError::NotFound(format!("{f:?} is not a cargo unit")));
        }
        let ctx = match self.run_ctx(env) {
            Ok(c) => c,
            Err(e) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "vci: {e}; running each unit with its own `cargo test`"
                );
                return self.run_plain_serial(files, env);
            }
        };
        let empty = BTreeSet::new();
        let results = self.run_units(files, env, &ctx, false, None, &empty, &empty, None)?;
        Ok(fold_exit(results.iter().map(|(c, _)| *c)))
    }

    fn scratch_dirs(&self) -> Vec<Utf8PathBuf> {
        match self.workspace.get() {
            Some(Ok(ws)) => vec![ws.target_dir.clone()],
            _ => vec![],
        }
    }

    fn scratch_dirs_with_env(&self, env: &ChildEnv) -> Vec<Utf8PathBuf> {
        let mut dirs = self.scratch_dirs();
        let raw = |k: &str| Self::child_var_raw(env, k);
        dirs.extend(cargo_home_inside(
            &canonical(self.ancestor_cache().repo_root()),
            &raw,
        ));
        dirs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn the_first_cargo_runs_alone_so_a_toolchain_installs_once() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("log");
        let fake = d.path().join("cargo");
        std::fs::write(
            &fake,
            format!(
                "#!/bin/sh\necho start >> {log}\nsleep 0.3\necho end >> {log}\n",
                log = log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let a = CargoAdapter {
            raw_project_dir: Utf8PathBuf::from_path_buf(d.path().to_owned()).unwrap(),
            project_dir: Utf8PathBuf::from_path_buf(d.path().to_owned()).unwrap(),
            cargo: fake.into_os_string(),
            probe: OnceLock::new(),
            workspace: OnceLock::new(),
            warmed: OnceLock::new(),
            lock_bytes: OnceLock::new(),
            lock_parsed: OnceLock::new(),
            shared_ctx: Memo::default(),
            bg_cache_writer: CargoBgCacheWriter::default(),
        };
        std::thread::scope(|s| {
            s.spawn(|| a.warm(&None));
            s.spawn(|| a.warm(&None));
        });
        a.warm(&None);
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "start\nend\n");
    }

    #[test]
    fn unit_ids_round_trip_and_select_targets() {
        for (id, sel) in [
            ("crates/a#lib", vec!["--lib"]),
            ("crates/a#doc", vec!["--doc"]),
            ("b#test:b", vec!["--test", "b"]),
            (".#bin:vci", vec!["--bin", "vci"]),
            ("x#example:demo", vec!["--example", "demo"]),
            ("x#bench:speed", vec!["--bench", "speed"]),
        ] {
            let (dir, k) = parse_unit(id).unwrap();
            assert_eq!(format!("{dir}#{}", k.id()), id);
            assert_eq!(k.selector(), sel);
        }
        assert!(parse_unit("crates/a").is_none());
        assert!(parse_unit("crates/a#test:").is_none());
        assert!(parse_unit("crates/a#wat").is_none());
        let a = CargoAdapter::new(Utf8Path::new("/nonexistent/ws"));
        assert_eq!(
            a.canonical_argv(".", "crates/a#test:e2e"),
            [
                "cargo",
                "test",
                "--locked",
                "--manifest-path",
                "crates/a/Cargo.toml",
                "--test",
                "e2e"
            ]
        );
        assert_eq!(
            a.canonical_argv(".", ".#lib")[4],
            "Cargo.toml",
            "a package at the workspace root"
        );
        assert_eq!(
            unit_package_dir(Utf8Path::new("/r/crates/a#test:x")),
            Utf8PathBuf::from("/r/crates/a")
        );
    }

    #[test]
    fn libtest_summaries_decide_the_result() {
        let ok = "running 3 tests\ntest a ... ok\n\ntest result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s\n";
        let r = unit_result(ok, true, 5);
        assert!(r.is_pass(), "{r:?}");
        assert_eq!((r.tests, r.failed, r.skipped), (3, 0, 0));
        let failed = "test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n";
        assert_eq!(unit_result(failed, false, 0).state, "failed");
        assert_eq!(unit_result(ok, false, 0).state, "failed", "exit code wins");
        let zero = "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n";
        let z = unit_result(zero, true, 0);
        assert!(
            z.is_pass() && z.tests == 0,
            "a target without tests passes: {z:?}"
        );
        assert_eq!(unit_result(zero, false, 0).state, "failed");
        let all_ignored = "test result: ok. 0 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 0.00s\n";
        assert!(!unit_result(all_ignored, true, 0).is_pass());
        assert_eq!(
            unit_result("custom harness output\n", true, 0).state,
            "no-tests"
        );
        let filtered = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out; finished in 0.00s\n";
        assert_eq!(unit_result(filtered, true, 0).state, "filtered");
        // Doctests (merged) print the same summary.
        let doc = "running 1 test\ntest a/src/lib.rs - add (line 3) ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n\nall doctests ran in 0.95s; merged doctests compilation took 0.51s\n";
        assert!(unit_result(doc, true, 0).is_pass());
    }

    #[test]
    fn messages_are_separated_from_test_output() {
        let out = r#"{"reason":"compiler-artifact","package_id":"path+file:///w/a#0.1.0","target":{"kind":["lib"],"name":"a"},"filenames":["/t/deps/liba-1.rlib"],"features":["x"],"fresh":true}
{"reason":"build-script-executed","package_id":"path+file:///w/c#0.1.0","linked_libs":[],"linked_paths":[],"cfgs":[],"env":[],"out_dir":"/t/build/c-2/out"}
{"reason":"build-finished","success":true}

running 1 test
{"not":"a message"}
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
"#;
        let (arts, runs, text) = split_messages(out);
        assert_eq!(arts.len(), 1);
        assert_eq!(arts[0].kind, ["lib"]);
        assert_eq!(arts[0].features, ["x"]);
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].out_dir, Utf8PathBuf::from("/t/build/c-2/out"));
        assert!(text.contains("{\"not\":\"a message\"}"));
        assert!(text.contains("test result: ok."));
    }

    #[test]
    fn build_script_output_supports_classic_and_new_cargo_layouts() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8Path::from_path(t.path()).unwrap();

        let classic_out = root.join("classic/out");
        std::fs::create_dir_all(&classic_out).unwrap();
        std::fs::write(root.join("classic/output"), "cargo::rerun-if-changed=a").unwrap();
        assert_eq!(
            build_script_output(&classic_out),
            Some(root.join("classic/output"))
        );

        let new_out = root.join("new/out");
        std::fs::create_dir_all(&new_out).unwrap();
        std::fs::create_dir_all(root.join("new/run")).unwrap();
        std::fs::write(root.join("new/run/stdout"), "cargo::rerun-if-changed=b").unwrap();
        assert_eq!(
            build_script_output(&new_out),
            Some(root.join("new/run/stdout"))
        );
    }

    #[test]
    fn units_follow_cargo_test_defaults() {
        let meta: Metadata = serde_json::from_str(
            r#"{"workspace_root":"/w","target_directory":"/w/target","workspace_members":["m"],"packages":[
            {"id":"m","manifest_path":"/w/m/Cargo.toml",
             "features":{"default":["fast"],"fast":[],"slow":[]},
             "targets":[
               {"name":"m","kind":["lib"],"test":true,"doctest":true},
               {"name":"m","kind":["bin"],"test":true,"doctest":false},
               {"name":"it","kind":["test"],"test":true,"doctest":false},
               {"name":"needs-slow","kind":["test"],"test":true,"doctest":false,"required-features":["slow"]},
               {"name":"needs-fast","kind":["test"],"test":true,"doctest":false,"required-features":["fast"]},
               {"name":"ex","kind":["example"],"test":false,"doctest":false},
               {"name":"build-script-build","kind":["custom-build"],"test":false,"doctest":false}
             ]},
            {"id":"dep","manifest_path":"/reg/dep/Cargo.toml",
             "targets":[{"name":"dep","kind":["lib"],"test":true,"doctest":true}]}
            ]}"#,
        )
        .unwrap();
        let ids: Vec<String> = units(&meta)
            .into_iter()
            .map(|(d, k)| format!("{d}#{}", k.id()))
            .collect();
        assert_eq!(
            ids,
            [
                "/w/m#lib",
                "/w/m#doc",
                "/w/m#bin:m",
                "/w/m#test:it",
                "/w/m#test:needs-fast"
            ]
        );
    }

    #[test]
    fn the_rustc_cargo_used_is_read_from_its_cache() {
        let vv = "rustc 1.96.0 (ac68faa20 2026-05-25)\nbinary: rustc\ncommit-hash: ac68\ncommit-date: 2026-05-25\nhost: aarch64-apple-darwin\nrelease: 1.96.0\nLLVM version: 22.1.6\n";
        assert_eq!(rustc_id(vv).as_deref(), Some("1.96.0 ac68 LLVM 22.1.6"));
        let t = tempfile::tempdir().unwrap();
        let d = Utf8PathBuf::from_path_buf(t.path().to_path_buf()).unwrap();
        assert_eq!(rustc_used(&d), None);
        std::fs::write(
            d.join(".rustc_info.json"),
            serde_json::json!({"rustc_fingerprint": 1, "outputs": {
                "1": {"success": true, "status": "", "code": 0, "stdout": "___\nlib___.rlib\n", "stderr": ""},
                "2": {"success": true, "status": "", "code": 0, "stdout": vv, "stderr": ""}
            }, "successes": {}})
            .to_string(),
        )
        .unwrap();
        assert_eq!(rustc_used(&d).as_deref(), Some("1.96.0 ac68 LLVM 22.1.6"));
    }

    /// The sysroot of the rustc cargo used (rustup's proxied cargo can find
    /// Homebrew's rustc first on PATH): from the `--print=sysroot` line of
    /// its cache, for the library search path of the tests.
    #[test]
    fn the_sysroot_cargo_used_is_read_from_its_cache() {
        let t = tempfile::tempdir().unwrap();
        let d = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        assert_eq!(rustc_sysroot(&d, None), None);
        let sysroot = d.join("brew/rust/1.96.0");
        std::fs::create_dir_all(sysroot.join("lib/rustlib")).unwrap();
        let info = |sysroots: &[&Utf8Path]| {
            let outputs: serde_json::Map<String, Value> = sysroots
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    let out = format!("___\nlib___.rlib\n{s}\noff\n___\ndebug_assertions\n");
                    (
                        i.to_string(),
                        serde_json::json!({"success": true, "stdout": out}),
                    )
                })
                .collect();
            serde_json::json!({"rustc_fingerprint": 1, "outputs": outputs}).to_string()
        };
        std::fs::write(d.join(".rustc_info.json"), info(&[&sysroot])).unwrap();
        assert_eq!(rustc_sysroot(&d, None), Some(sysroot.clone()));
        assert_eq!(rustc_sysroot(&d, Some(&sysroot)), Some(sysroot.clone()));
        let other = d.join("rustup/toolchains/stable");
        std::fs::create_dir_all(other.join("lib/rustlib")).unwrap();
        std::fs::write(d.join(".rustc_info.json"), info(&[&sysroot, &other])).unwrap();
        assert_eq!(rustc_sysroot(&d, None), None, "two rustcs: not known which");
        assert_eq!(
            rustc_sysroot(&d, Some(&sysroot)),
            None,
            "two rustcs with known_sysroot: still fails closed"
        );
    }

    /// The run-wide caches compute each key once, also when the execution
    /// pool's threads ask at the same time.
    #[test]
    fn memo_computes_each_key_once() {
        let memo: Memo<Utf8PathBuf, usize> = Memo::default();
        let calls = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for k in ["a", "b"] {
                        let v = memo.get(Utf8Path::new(k), || {
                            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            std::thread::sleep(std::time::Duration::from_millis(20));
                            k.len()
                        });
                        assert_eq!(v, 1);
                    }
                });
            }
        });
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn package_ids_parse() {
        assert_eq!(
            parse_pkgid("path+file:///w/a#0.1.0"),
            Some(PkgId {
                name: "a".into(),
                version: "0.1.0".into(),
                source: None
            })
        );
        assert_eq!(
            parse_pkgid("path+file:///w/crates/core#vci-core@0.1.0")
                .unwrap()
                .name,
            "vci-core"
        );
        let r =
            parse_pkgid("registry+https://github.com/rust-lang/crates.io-index#hex@0.4.3").unwrap();
        assert_eq!(
            (r.name.as_str(), r.version.as_str(), r.source.as_deref()),
            (
                "hex",
                "0.4.3",
                Some("registry+https://github.com/rust-lang/crates.io-index")
            )
        );
        let g = parse_pkgid("git+https://example.com/g?branch=main#g@0.2.0").unwrap();
        assert_eq!(
            g.source.as_deref(),
            Some("git+https://example.com/g?branch=main")
        );
        assert!(parse_pkgid("nonsense").is_none());
    }

    #[test]
    fn cargo_lock_entries_identify_externals() {
        let lock = parse_lock(
            "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"hex\"\nversion = \"0.4.3\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"7f24\"\n\n[[package]]\nname = \"g\"\nversion = \"0.2.0\"\nsource = \"git+https://example.com/g?branch=main#abc123\"\n",
        )
        .unwrap();
        assert_eq!(lock.len(), 3);
        assert_eq!(lock[1].checksum, "7f24");
        assert_eq!(
            external_id(&lock[1].version, &lock[1].source, &lock[1].checksum),
            "0.4.3 registry+https://github.com/rust-lang/crates.io-index 7f24"
        );
        assert_eq!(
            external_id(&lock[2].version, &lock[2].source, &lock[2].checksum),
            "0.2.0 git+https://example.com/g?branch=main#abc123 -"
        );
        assert!(parse_lock("[[package]]\nname = \"x\"\n").is_err());
    }

    /// No built-in ignore name is matched by a built-in hash pattern (built-in
    /// hash would win, and cargo's locations would re-run every unit).
    #[test]
    fn dep_info_paths_through_symlinked_directories_resolve_to_the_target() {
        let t = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(t.path()).unwrap());
        std::fs::create_dir_all(root.join("jj/docs")).unwrap();
        std::fs::create_dir_all(root.join("jj/cli")).unwrap();
        std::fs::write(root.join("jj/docs/b.md"), "x").unwrap();
        std::os::unix::fs::symlink("../docs", root.join("jj/cli/docs")).unwrap();
        let (links, real) = through_links(&root.join("jj/cli/docs/b.md"), &root);
        assert_eq!(links, [root.join("jj/cli/docs")]);
        assert_eq!(real, root.join("jj/docs/b.md"));
        let plain = root.join("jj/docs/b.md");
        assert_eq!(through_links(&plain, &root), (vec![], plain));
        std::os::unix::fs::symlink("/", root.join("jj/cli/out")).unwrap();
        let outside = root.join("jj/cli/out/etc/hosts");
        assert_eq!(through_links(&outside, &root), (vec![], outside));
    }

    #[test]
    fn ignore_and_hash_lists_are_disjoint() {
        let m = |pat: &str, name: &str| match pat.split_once('*') {
            Some((a, b)) => {
                name.starts_with(a) && name.ends_with(b) && name.len() >= a.len() + b.len()
            }
            None => pat == name,
        };
        for p in CARGO_IGNORE {
            let name = p.trim_end_matches('*');
            assert!(!CARGO_HASH.iter().any(|h| m(h, name)), "{p}");
        }
    }

    #[test]
    fn outside_config_is_checked_inside_config_mostly_hashed() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = root.join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join(".cargo")).unwrap();
        std::fs::create_dir_all(root.join(".cargo")).unwrap();
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let a = CargoAdapter::new(&repo);
        let env: ChildEnv = Some(vec![("CARGO_HOME".into(), home.as_str().into())]);
        std::fs::write(
            repo.join(".cargo/config.toml"),
            "[build]\nrustflags = [\"-Dwarnings\"]\n",
        )
        .unwrap();
        std::fs::write(
            root.join(".cargo/config.toml"),
            "[net]\ngit-fetch-with-cli = true\n[build]\njobs = 4\n",
        )
        .unwrap();
        std::fs::write(
            home.join("config.toml"),
            "[registries.x]\nindex = \"sparse+https://x\"\n",
        )
        .unwrap();
        assert!(
            a.config_problems(&env).is_empty(),
            "{:?}",
            a.config_problems(&env)
        );
        std::fs::write(
            root.join(".cargo/config.toml"),
            "[build]\nrustflags = [\"-Ctarget-cpu=native\"]\n",
        )
        .unwrap();
        std::fs::write(home.join("config.toml"), "[env]\nX = \"1\"\n").unwrap();
        let p = a.config_problems(&env);
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(p.iter().any(|x| x.contains("build.rustflags")), "{p:?}");
        assert!(p.iter().any(|x| x.contains("[env]")), "{p:?}");
        std::fs::remove_file(root.join(".cargo/config.toml")).unwrap();
        std::fs::remove_file(home.join("config.toml")).unwrap();
        std::fs::write(
            repo.join(".cargo/config.toml"),
            "[build]\ntarget = \"wasm32-unknown-unknown\"\n",
        )
        .unwrap();
        assert_eq!(a.config_problems(&env).len(), 1);
    }

    #[test]
    fn cargo_probe_and_workspace_caches_hit_and_invalidate_soundly() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().to_owned()).unwrap();
        let ws = root.join("ws");
        let cache = root.join("xdg-cache");
        std::fs::create_dir_all(ws.join("crates/a/src")).unwrap();
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\"]\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("crates/a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/a/src/lib.rs"), "#[test] fn ok() {}\n").unwrap();
        assert!(
            Command::new("cargo")
                .args(["generate-lockfile", "--offline"])
                .current_dir(&ws)
                .status()
                .unwrap()
                .success()
        );

        let mut base_vars: Vec<(OsString, OsString)> = vec![
            ("XDG_CACHE_HOME".into(), cache.as_str().into()),
            ("CARGO_NET_OFFLINE".into(), "true".into()),
            (workspace::CARGO_DIRECT_WORKSPACE_ENV.into(), "0".into()),
        ];
        for k in [
            "PATH",
            "HOME",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                base_vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(base_vars.clone());

        // Cold run populates both caches.
        let a1 = CargoAdapter::new(&ws);
        let tv1 = a1.tool_versions_with_env(&env).unwrap();
        let files1 = a1.list_test_files(&env).unwrap();
        assert_eq!(files1.len(), 2);
        a1.flush_pending_cache_writes();

        // Warm run hits BOTH caches without ever running `warm()` (zero cargo spawns).
        let a2 = CargoAdapter::new(&ws);
        let tv2 = a2.tool_versions_with_env(&env).unwrap();
        let files2 = a2.list_test_files(&env).unwrap();
        assert_eq!(tv1, tv2);
        assert_eq!(files1, files2);
        assert!(
            a2.warmed.get().is_none(),
            "warm cargo probe + workspace cache should spawn zero cargo processes"
        );
        assert!(
            !a2.bg_cache_writer.has_spawned_worker(),
            "warm cargo probe + workspace cache hit must spawn zero background cache threads"
        );

        // Opt-out disables both caches.
        let mut disabled_vars = base_vars.clone();
        disabled_vars.push(("VCI_CARGO_PROBE_CACHE".into(), "0".into()));
        let disabled_env: ChildEnv = Some(disabled_vars);
        assert!(
            a2.probe_cache_key(&disabled_env, &a2.rustc_for(&disabled_env))
                .is_none()
        );
        assert!(a2.workspace_cache_key(&disabled_env).is_none());

        // RUSTFLAGS env change invalidates probe key.
        let k_probe_0 = a2.probe_cache_key(&env, &a2.rustc_for(&env)).unwrap();
        let mut rf_vars = base_vars.clone();
        rf_vars.push(("RUSTFLAGS".into(), "--cfg vci_test_flag".into()));
        let rf_env: ChildEnv = Some(rf_vars);
        let k_probe_1 = a2.probe_cache_key(&rf_env, &a2.rustc_for(&rf_env)).unwrap();
        assert_ne!(k_probe_0, k_probe_1);

        // Adding an integration test file invalidates workspace cache via auto-targets digest.
        let k_ws_0 = a2.workspace_cache_key(&env).unwrap();
        assert!(a2.read_workspace_cache(&k_ws_0, &env).is_some());
        std::fs::create_dir_all(ws.join("crates/a/tests")).unwrap();
        std::fs::write(ws.join("crates/a/tests/extra.rs"), "#[test] fn e() {}\n").unwrap();
        assert!(a2.read_workspace_cache(&k_ws_0, &env).is_none());
        let a3 = CargoAdapter::new(&ws);
        let files3 = a3.list_test_files(&env).unwrap();
        assert_eq!(files3.len(), 3, "{files3:?}");

        // Adding a new crate matched by `workspace.members = ["crates/*"]` invalidates workspace key.
        let k_ws_1 = a3.workspace_cache_key(&env).unwrap();
        std::fs::create_dir_all(ws.join("crates/b/src")).unwrap();
        std::fs::write(
            ws.join("crates/b/Cargo.toml"),
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/b/src/lib.rs"), "#[test] fn ok_b() {}\n").unwrap();
        let k_ws_2 = a3.workspace_cache_key(&env).unwrap();
        assert_ne!(k_ws_1, k_ws_2);

        // Proxy env cache key tracks PATH / RUSTUP_TOOLCHAIN and respects VCI_CARGO_PROBE_CACHE=0.
        let probe = a3.probe(&env).unwrap();
        let pk0 = a3.proxy_env_cache_key(&env, &probe.sysroot).unwrap();
        let mut path_vars = base_vars.clone();
        path_vars.push((
            OsString::from("RUSTUP_TOOLCHAIN"),
            OsString::from("nightly"),
        ));
        let path_env: ChildEnv = Some(path_vars);
        let pk1 = a3.proxy_env_cache_key(&path_env, &probe.sysroot).unwrap();
        assert_ne!(pk0, pk1);
        let mut off_vars = base_vars;
        off_vars.push((OsString::from("VCI_CARGO_PROBE_CACHE"), OsString::from("0")));
        let off_env: ChildEnv = Some(off_vars);
        assert!(a3.proxy_env_cache_key(&off_env, &probe.sysroot).is_none());
    }

    #[test]
    fn cargo_xdg_cache_dirs_prefers_xdg_and_home_over_git_common_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let repo = base.join("repo");
        let home = base.join("home");
        let xdg = base.join("custom-xdg");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();

        // Without XDG_CACHE_HOME: $HOME/.cache/vci/<bucket> precedes .git/vci/<bucket>.
        let env_home: ChildEnv = Some(vec![("HOME".into(), home.as_str().into())]);
        let dirs_home = cargo_xdg_cache_dirs(&repo, &repo, &env_home, CARGO_PROBE_CACHE_BUCKET);
        assert_eq!(
            dirs_home.first().unwrap(),
            &home.join(".cache/vci").join(CARGO_PROBE_CACHE_BUCKET)
        );
        assert_eq!(
            dirs_home.get(1).unwrap(),
            &repo.join(".git/vci").join(CARGO_PROBE_CACHE_BUCKET)
        );

        // With explicit XDG_CACHE_HOME: XDG comes first, git-common-dir second,
        // and $HOME/.cache is omitted per XDG spec.
        let env_xdg: ChildEnv = Some(vec![
            ("HOME".into(), home.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
        ]);
        let dirs_xdg = cargo_xdg_cache_dirs(&repo, &repo, &env_xdg, CARGO_PROBE_CACHE_BUCKET);
        assert_eq!(
            dirs_xdg.first().unwrap(),
            &xdg.join("vci").join(CARGO_PROBE_CACHE_BUCKET)
        );
        assert_eq!(
            dirs_xdg.get(1).unwrap(),
            &repo.join(".git/vci").join(CARGO_PROBE_CACHE_BUCKET)
        );
        assert!(
            !dirs_xdg.contains(&home.join(".cache/vci").join(CARGO_PROBE_CACHE_BUCKET)),
            "explicit XDG_CACHE_HOME must supersede $HOME/.cache: {dirs_xdg:?}"
        );

        // XDG_CACHE_HOME inside working tree is rejected and falls back to $HOME/.cache first.
        let env_inside: ChildEnv = Some(vec![
            ("HOME".into(), home.as_str().into()),
            (
                "XDG_CACHE_HOME".into(),
                repo.join("inside-xdg").as_str().into(),
            ),
        ]);
        let dirs_inside = cargo_xdg_cache_dirs(&repo, &repo, &env_inside, CARGO_PROBE_CACHE_BUCKET);
        assert_eq!(
            dirs_inside.first().unwrap(),
            &home.join(".cache/vci").join(CARGO_PROBE_CACHE_BUCKET)
        );
    }

    #[cfg(unix)]
    #[test]
    fn cargo_probe_and_workspace_caches_hit_across_fresh_clones_zero_spawns() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let clone_a = root.join("clone-a");
        // Intentionally nested deeper to test ancestor-depth invariance.
        let clone_b = root.join("deep/nested/clone-b");
        let xdg = root.join("xdg-cache");
        let home = root.join("home");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let make_clone = |dir: &Utf8Path| {
            std::fs::create_dir_all(dir.join(".git")).unwrap();
            std::fs::create_dir_all(dir.join("a/src")).unwrap();
            std::fs::create_dir_all(dir.join("d/src")).unwrap();
            std::fs::write(
                dir.join("Cargo.toml"),
                "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"d\"]\n",
            )
            .unwrap();
            std::fs::write(
                dir.join("a/Cargo.toml"),
                "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .unwrap();
            std::fs::write(dir.join("a/src/lib.rs"), "#[test] fn ok() {}\n").unwrap();
            std::fs::write(
                dir.join("d/Cargo.toml"),
                "[package]\nname = \"d\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\na = { path = \"../a\" }\n",
            )
            .unwrap();
            std::fs::write(dir.join("d/src/lib.rs"), "#[test] fn ok_d() {}\n").unwrap();
        };
        make_clone(&clone_a);
        make_clone(&clone_b);
        assert!(
            Command::new("cargo")
                .args(["generate-lockfile", "--offline"])
                .current_dir(&clone_a)
                .status()
                .unwrap()
                .success()
        );
        std::fs::copy(clone_a.join("Cargo.lock"), clone_b.join("Cargo.lock")).unwrap();

        let mut base_vars: Vec<(OsString, OsString)> = vec![
            ("HOME".into(), home.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
            ("CARGO_NET_OFFLINE".into(), "true".into()),
            (workspace::CARGO_DIRECT_WORKSPACE_ENV.into(), "0".into()),
        ];
        for k in ["PATH", "CARGO_HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN"] {
            if let Some(v) = std::env::var_os(k) {
                base_vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(base_vars.clone());

        // Cold run on clone_a populates portable XDG probe + workspace + proxy_env caches.
        let a = CargoAdapter::new(&clone_a);
        let pk_a = a.probe_cache_key(&env, &a.rustc_for(&env)).unwrap();
        let wk_a = a.workspace_cache_key(&env).unwrap();
        assert!(pk_a.portable, "clone_a probe key should be portable");
        assert!(wk_a.portable, "clone_a workspace key should be portable");
        let tv_a = a.tool_versions_with_env(&env).unwrap();
        let files_a = a.list_test_files(&env).unwrap();
        let probe_a = a.probe(&env).unwrap();
        let ws_a = a.workspace(&env).unwrap();
        let pek_a = a.proxy_env_cache_key(&env, &probe_a.sysroot).unwrap();
        assert!(pek_a.portable, "clone_a proxy_env key should be portable");
        let pe_a = a.proxy_env_cached(&env, &probe_a.sysroot);
        a.flush_pending_cache_writes();

        // Verify portable XDG cache entries exist and contain zero clone_a paths.
        let ctx_a = a.shared_ctx(&env);
        let probe_cache_file = if let Some(direct) = ctx_a.direct_toolchain(&env)
            && let Some(host) = a.direct_versions_cache_host(direct, &env, &ctx_a)
        {
            let dv_key =
                toolchain::direct_versions_cache_key(&direct.sysroot, &direct.toolchain_name, host);
            xdg.join("vci")
                .join(CARGO_DIRECT_VERSIONS_CACHE_BUCKET)
                .join(format!("{dv_key}.json"))
        } else {
            xdg.join("vci")
                .join(CARGO_PROBE_CACHE_BUCKET)
                .join(format!("{}.json", pk_a.key))
        };
        let ws_cache_file = xdg
            .join("vci")
            .join(CARGO_WORKSPACE_CACHE_BUCKET)
            .join(format!("{}.json", wk_a.key));
        let pe_cache_file = xdg
            .join("vci")
            .join(CARGO_PROXY_ENV_CACHE_BUCKET)
            .join(format!("{}.json", pek_a.key));
        for f in [&probe_cache_file, &ws_cache_file, &pe_cache_file] {
            let json = std::fs::read_to_string(f).unwrap();
            assert!(
                !json.contains(clone_a.as_str()),
                "portable cache {f} must not embed clone path: {json}"
            );
        }

        // Fresh clone_b at a different depth must hit all XDG caches without warming cargo.
        let b = CargoAdapter::new(&clone_b);
        let pk_b = b.probe_cache_key(&env, &b.rustc_for(&env)).unwrap();
        let wk_b = b.workspace_cache_key(&env).unwrap();
        let pek_b = b.proxy_env_cache_key(&env, &probe_a.sysroot).unwrap();
        assert_eq!(pk_a, pk_b);
        assert_eq!(wk_a, wk_b);
        assert_eq!(pek_a, pek_b);
        let tv_b = b.tool_versions_with_env(&env).unwrap();
        let files_b = b.list_test_files(&env).unwrap();
        let ws_b = b.workspace(&env).unwrap();
        let pe_b = b.proxy_env_cached(&env, &probe_a.sysroot);
        assert_eq!(tv_a, tv_b);
        assert_eq!(pe_a, pe_b);
        assert_eq!(files_a.len(), files_b.len());
        assert!(
            files_b.iter().all(|f| f.abs.starts_with(&clone_b)),
            "rebased test files must point into clone_b: {files_b:?}"
        );
        assert_eq!(ws_b.root, clone_b);
        assert_eq!(ws_b.target_dir, clone_b.join("target"));
        let pkg_d = ws_b.meta.packages.iter().find(|p| p.name == "d").unwrap();
        assert_eq!(pkg_d.manifest_path, clone_b.join("d/Cargo.toml").as_str());
        assert_eq!(
            pkg_d.dependencies[0].path.as_deref(),
            Some(clone_b.join("a").as_str())
        );
        assert!(
            b.warmed.get().is_none(),
            "fresh clone XDG hit should not warm cargo"
        );

        // Poisoned native binaries (any spawn fails): proves strictly ZERO cargo/rustc spawns on clone_b.
        let poison_dir = root.join("poison-bin");
        let poison_xdg = root.join("poison-xdg");
        std::fs::create_dir_all(&poison_dir).unwrap();
        std::fs::create_dir_all(&poison_xdg).unwrap();
        let self_exe = std::env::current_exe().unwrap();
        let poison_cargo = poison_dir.join("cargo");
        let poison_rustc = poison_dir.join("rustc");
        std::fs::copy(&self_exe, &poison_cargo).unwrap();
        std::fs::copy(&self_exe, &poison_rustc).unwrap();
        let poison_env: ChildEnv = Some(vec![
            ("HOME".into(), home.as_str().into()),
            ("XDG_CACHE_HOME".into(), poison_xdg.as_str().into()),
            ("RUSTC".into(), poison_rustc.as_str().into()),
            (
                "CARGO_HOME".into(),
                root.join("no-cargo-home").as_str().into(),
            ),
        ]);
        let pa = CargoAdapter {
            raw_project_dir: clone_a.clone(),
            project_dir: clone_a.clone(),
            cargo: poison_cargo.clone().into_os_string(),
            probe: OnceLock::new(),
            workspace: OnceLock::new(),
            warmed: OnceLock::new(),
            lock_bytes: OnceLock::new(),
            lock_parsed: OnceLock::new(),
            shared_ctx: Memo::default(),
            bg_cache_writer: CargoBgCacheWriter::default(),
        };
        let pb = CargoAdapter {
            raw_project_dir: clone_b.clone(),
            project_dir: clone_b.clone(),
            cargo: poison_cargo.into_os_string(),
            probe: OnceLock::new(),
            workspace: OnceLock::new(),
            warmed: OnceLock::new(),
            lock_bytes: OnceLock::new(),
            lock_parsed: OnceLock::new(),
            shared_ctx: Memo::default(),
            bg_cache_writer: CargoBgCacheWriter::default(),
        };
        let ppk_a = pa
            .probe_cache_key(&poison_env, &pa.rustc_for(&poison_env))
            .unwrap();
        let pwk_a = pa.workspace_cache_key(&poison_env).unwrap();
        assert!(ppk_a.portable && pwk_a.portable);
        pa.write_probe_cache(&ppk_a, &poison_env, &probe_a);
        pa.write_workspace_cache(&pwk_a, &poison_env, &ws_a);
        // Any spawn of poison_cargo/poison_rustc would fail immediately with AdapterError.
        assert_eq!(pb.tool_versions_with_env(&poison_env).unwrap(), tv_a);
        assert_eq!(
            pb.list_test_files(&poison_env).unwrap().len(),
            files_a.len()
        );
        assert!(pb.warmed.get().is_none());

        // Without XDG_CACHE_HOME, $HOME/.cache/vci/ is preferred over .git/vci/ so fresh clones hit.
        let env_no_xdg: ChildEnv = Some(
            base_vars
                .into_iter()
                .filter(|(k, _)| k != "XDG_CACHE_HOME")
                .collect(),
        );
        let a_home = CargoAdapter::new(&clone_a);
        let _ = a_home.tool_versions_with_env(&env_no_xdg).unwrap();
        let _ = a_home.list_test_files(&env_no_xdg).unwrap();
        a_home.flush_pending_cache_writes();
        let b_home = CargoAdapter::new(&clone_b);
        assert_eq!(b_home.tool_versions_with_env(&env_no_xdg).unwrap(), tv_a);
        assert_eq!(
            b_home.list_test_files(&env_no_xdg).unwrap().len(),
            files_a.len()
        );
        assert!(
            b_home.warmed.get().is_none(),
            "unset XDG_CACHE_HOME must share $HOME/.cache across clones without spawning cargo"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cargo_probe_cache_fails_closed_on_rustup_overrides_and_malformed_settings() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let clone_a = root.join("parent-a/clone-a");
        let clone_b = root.join("clone-b");
        let rustup_home = root.join("rustup-home");
        let bin_dir = root.join("rustup-bin");
        std::fs::create_dir_all(clone_a.join(".git")).unwrap();
        std::fs::create_dir_all(clone_b.join(".git")).unwrap();
        std::fs::create_dir_all(rustup_home.join("toolchains/stable/bin")).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();

        // Create a native rustup proxy binary (canonical file stem == "rustup") with symlinks.
        let self_exe = std::env::current_exe().unwrap();
        let rustup_bin = bin_dir.join("rustup");
        std::fs::copy(&self_exe, &rustup_bin).unwrap();
        std::os::unix::fs::symlink(&rustup_bin, bin_dir.join("cargo")).unwrap();
        std::os::unix::fs::symlink(&rustup_bin, bin_dir.join("rustc")).unwrap();
        std::fs::copy(&self_exe, rustup_home.join("toolchains/stable/bin/cargo")).unwrap();
        std::fs::copy(&self_exe, rustup_home.join("toolchains/stable/bin/rustc")).unwrap();

        let make_adapter = |dir: &Utf8Path| CargoAdapter {
            raw_project_dir: dir.to_owned(),
            project_dir: dir.to_owned(),
            cargo: bin_dir.join("cargo").into_os_string(),
            probe: OnceLock::new(),
            workspace: OnceLock::new(),
            warmed: OnceLock::new(),
            lock_bytes: OnceLock::new(),
            lock_parsed: OnceLock::new(),
            shared_ctx: Memo::default(),
            bg_cache_writer: CargoBgCacheWriter::default(),
        };
        let a = make_adapter(&clone_a);
        let b = make_adapter(&clone_b);
        let rustc = bin_dir.join("rustc").into_os_string();
        let env: ChildEnv = Some(vec![
            ("RUSTUP_HOME".into(), rustup_home.as_str().into()),
            ("CARGO_HOME".into(), root.join("cargo-home").as_str().into()),
            ("HOME".into(), root.join("home").as_str().into()),
        ]);

        // 1. Absent settings.toml -> both clones share the exact same portable key.
        let ka_absent = a.probe_cache_key(&env, &rustc).unwrap();
        let kb_absent = b.probe_cache_key(&env, &rustc).unwrap();
        assert!(ka_absent.portable && kb_absent.portable);
        assert_eq!(ka_absent, kb_absent);

        // 2. Unrelated [overrides] entry -> both clones still share the exact same portable key.
        let settings = rustup_home.join("settings.toml");
        std::fs::write(
            &settings,
            "version = \"12\"\ndefault_toolchain = \"stable\"\n\n[overrides]\n\"/some/other/dir\" = \"nightly\"\n",
        )
        .unwrap();
        let ka_unrel = a.probe_cache_key(&env, &rustc).unwrap();
        let kb_unrel = b.probe_cache_key(&env, &rustc).unwrap();
        assert!(ka_unrel.portable && kb_unrel.portable);
        assert_eq!(ka_unrel, kb_unrel);

        // 3. Matching [overrides] on clone_a's ancestor -> clone_a fails closed (non-portable),
        //    clone_b stays portable, and their keys differ.
        std::fs::write(
            &settings,
            format!(
                "version = \"12\"\ndefault_toolchain = \"stable\"\n\n[overrides]\n\"{}\" = \"nightly\"\n",
                root.join("parent-a")
            ),
        )
        .unwrap();
        let ka_ov = a.probe_cache_key(&env, &rustc).unwrap();
        let kb_ov = b.probe_cache_key(&env, &rustc).unwrap();
        assert!(
            !ka_ov.portable,
            "matching ancestor override must fail closed"
        );
        assert!(kb_ov.portable, "non-matching clone stays portable");
        assert_ne!(ka_ov.key, kb_ov.key);
        // Unrelated override change does not churn clone_b's portable key!
        assert_eq!(kb_ov, kb_unrel);

        // 4. Exact matching [overrides] on clone_a -> clone_a fails closed.
        std::fs::write(
            &settings,
            format!(
                "version = \"12\"\ndefault_toolchain = \"stable\"\n\n[overrides]\n\"{clone_a}\" = \"nightly\"\n"
            ),
        )
        .unwrap();
        let ka_exact = a.probe_cache_key(&env, &rustc).unwrap();
        assert!(!ka_exact.portable);
        assert_ne!(ka_exact.key, kb_ov.key);

        // 5. Malformed TOML in settings.toml -> BOTH clones fail closed with distinct keys.
        std::fs::write(&settings, "default_toolchain = [unclosed").unwrap();
        let ka_bad = a.probe_cache_key(&env, &rustc).unwrap();
        let kb_bad = b.probe_cache_key(&env, &rustc).unwrap();
        assert!(!ka_bad.portable && !kb_bad.portable);
        assert_ne!(ka_bad.key, kb_bad.key);

        // 6. Non-table [overrides], non-string override value, and relative override path -> fail closed.
        for bad_settings in [
            "overrides = \"not-a-table\"\n",
            "[overrides]\n\"/tmp/x\" = 123\n",
            "[overrides]\n\"relative/dir\" = \"nightly\"\n",
        ] {
            std::fs::write(&settings, bad_settings).unwrap();
            let ka_m = a.probe_cache_key(&env, &rustc).unwrap();
            let kb_m = b.probe_cache_key(&env, &rustc).unwrap();
            assert!(!ka_m.portable && !kb_m.portable, "{bad_settings}");
            assert_ne!(ka_m.key, kb_m.key, "{bad_settings}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn cargo_probe_cache_invalidates_on_toolchain_config_rustflags_and_rustc_stat() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let repo = root.join("repo");
        let rustup_home = root.join("rustup-home");
        let bin_dir = root.join("rustup-bin");
        let xdg = root.join("xdg");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(rustup_home.join("toolchains/stable/bin")).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();

        let self_exe = std::env::current_exe().unwrap();
        let rustup_bin = bin_dir.join("rustup");
        std::fs::copy(&self_exe, &rustup_bin).unwrap();
        std::os::unix::fs::symlink(&rustup_bin, bin_dir.join("cargo")).unwrap();
        std::os::unix::fs::symlink(&rustup_bin, bin_dir.join("rustc")).unwrap();
        let tc_cargo = rustup_home.join("toolchains/stable/bin/cargo");
        let tc_rustc = rustup_home.join("toolchains/stable/bin/rustc");
        std::fs::copy(&self_exe, &tc_cargo).unwrap();
        std::fs::copy(&self_exe, &tc_rustc).unwrap();

        let a = CargoAdapter {
            raw_project_dir: repo.clone(),
            project_dir: repo.clone(),
            cargo: bin_dir.join("cargo").into_os_string(),
            probe: OnceLock::new(),
            workspace: OnceLock::new(),
            warmed: OnceLock::new(),
            lock_bytes: OnceLock::new(),
            lock_parsed: OnceLock::new(),
            shared_ctx: Memo::default(),
            bg_cache_writer: CargoBgCacheWriter::default(),
        };
        let rustc = bin_dir.join("rustc").into_os_string();
        let base_vars: Vec<(OsString, OsString)> = vec![
            ("RUSTUP_HOME".into(), rustup_home.as_str().into()),
            ("CARGO_HOME".into(), root.join("cargo-home").as_str().into()),
            ("HOME".into(), root.join("home").as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
        ];
        let env: ChildEnv = Some(base_vars.clone());

        let k0 = a.probe_cache_key(&env, &rustc).unwrap();
        assert!(k0.portable);

        // 1. rust-toolchain.toml change invalidates key.
        std::fs::write(
            repo.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.95.0\"\n",
        )
        .unwrap();
        let k_tc1 = a.probe_cache_key(&env, &rustc).unwrap();
        assert!(k_tc1.portable);
        assert_ne!(k0.key, k_tc1.key);
        std::fs::write(
            repo.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.96.0\"\n",
        )
        .unwrap();
        let k_tc2 = a.probe_cache_key(&env, &rustc).unwrap();
        assert_ne!(k_tc1.key, k_tc2.key);

        // 2. .cargo/config.toml change invalidates key, and inside vs outside repo differ.
        std::fs::create_dir_all(repo.join(".cargo")).unwrap();
        let cfg_bytes = "[build]\nrustflags = [\"-Dwarnings\"]\n";
        std::fs::write(repo.join(".cargo/config.toml"), cfg_bytes).unwrap();
        let k_cfg_in = a.probe_cache_key(&env, &rustc).unwrap();
        assert!(k_cfg_in.portable);
        assert_ne!(k_tc2.key, k_cfg_in.key);

        // Move the exact same config outside the repo -> key must differ (config_problems differs!).
        std::fs::remove_file(repo.join(".cargo/config.toml")).unwrap();
        std::fs::create_dir_all(root.join(".cargo")).unwrap();
        std::fs::write(root.join(".cargo/config.toml"), cfg_bytes).unwrap();
        let k_cfg_out = a.probe_cache_key(&env, &rustc).unwrap();
        assert_ne!(k_cfg_in.key, k_cfg_out.key);
        std::fs::remove_file(root.join(".cargo/config.toml")).unwrap();

        // Config with `include = [...]` fails closed to non-portable.
        std::fs::write(
            repo.join(".cargo/config.toml"),
            "include = [\"extra.toml\"]\n",
        )
        .unwrap();
        let k_inc = a.probe_cache_key(&env, &rustc).unwrap();
        assert!(!k_inc.portable, "config with include must fail closed");
        std::fs::remove_file(repo.join(".cargo/config.toml")).unwrap();

        // Symlinked .cargo/config.toml fails closed to non-portable.
        std::fs::write(root.join("shared-cfg.toml"), cfg_bytes).unwrap();
        std::os::unix::fs::symlink(
            root.join("shared-cfg.toml"),
            repo.join(".cargo/config.toml"),
        )
        .unwrap();
        let k_sym = a.probe_cache_key(&env, &rustc).unwrap();
        assert!(!k_sym.portable, "symlinked config must fail closed");
        std::fs::remove_file(repo.join(".cargo/config.toml")).unwrap();

        // 3. RUSTFLAGS env change invalidates key.
        let mut rf_vars = base_vars.clone();
        rf_vars.push(("RUSTFLAGS".into(), "--cfg extra_flag".into()));
        let rf_env: ChildEnv = Some(rf_vars);
        let k_rf = a.probe_cache_key(&rf_env, &rustc).unwrap();
        assert_ne!(k_tc2.key, k_rf.key);

        // 4. rustc binary stat change invalidates BOTH probe_cache_key AND read_probe_cache.
        let probe = Probe {
            versions: ToolVersions {
                runner: "1.95.0 abc LLVM 20".into(),
                cargo: "1.95.0 def".into(),
                rust_host: "x86_64-unknown-linux-gnu".into(),
                rust_cfg: vec!["unix".into()],
                ..Default::default()
            },
            sysroot: rustup_home.join("toolchains/stable"),
            rustflags: vec![],
        };
        a.write_probe_cache(&k_tc2, &env, &probe);
        assert!(a.read_probe_cache(&k_tc2, &env).is_some());

        // Response-file rustflags (@args) must never be written to a portable entry.
        let rsp_probe = Probe {
            rustflags: vec!["@flags.rsp".into()],
            ..probe.clone()
        };
        let rsp_key = CargoCacheKey {
            key: "rsp-test-key".into(),
            portable: true,
        };
        a.write_probe_cache(&rsp_key, &env, &rsp_probe);
        assert!(a.read_probe_cache(&rsp_key, &env).is_none());

        // Mutate rustc binary (append bytes -> size & stat fingerprint change while staying valid ELF/Mach-O).
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&tc_rustc)
                .unwrap();
            f.write_all(b"v2-stat-bump").unwrap();
        }
        let k_after_rustc = a.probe_cache_key(&env, &rustc).unwrap();
        assert_ne!(k_tc2.key, k_after_rustc.key);
        assert!(
            a.read_probe_cache(&k_tc2, &env).is_none(),
            "read_probe_cache must reject stale entry after rustc binary stat change"
        );
    }

    #[cfg(unix)]
    #[test]
    fn direct_sysroot_resolution_follows_rustup_precedence_and_fails_closed() {
        use std::os::unix::fs::PermissionsExt as _;

        let Some(host) = compile_host_triple() else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let parent = root.join("parent");
        let proj = parent.join("proj");
        let rustup_home = root.join("rustup-home");
        let proxy_bin = root.join("proxy-bin");
        let non_rustup_bin = root.join("other-bin");
        std::fs::create_dir_all(proj.join(".git")).unwrap();
        std::fs::create_dir_all(&proxy_bin).unwrap();
        std::fs::create_dir_all(&non_rustup_bin).unwrap();

        let self_exe = std::env::current_exe().unwrap();
        let rustup_exe = proxy_bin.join("rustup");
        std::fs::copy(&self_exe, &rustup_exe).unwrap();
        std::os::unix::fs::symlink(&rustup_exe, proxy_bin.join("cargo")).unwrap();
        std::os::unix::fs::symlink(&rustup_exe, proxy_bin.join("rustc")).unwrap();

        // Non-rustup native cargo/rustc (for PATH ordering test).
        std::fs::copy(&self_exe, non_rustup_bin.join("cargo")).unwrap();
        std::fs::copy(&self_exe, non_rustup_bin.join("rustc")).unwrap();

        let install_tc = |name: &str| {
            let tc = rustup_home.join("toolchains").join(name);
            std::fs::create_dir_all(tc.join("bin")).unwrap();
            std::fs::create_dir_all(tc.join("lib/rustlib")).unwrap();
            std::fs::copy(&self_exe, tc.join("bin/cargo")).unwrap();
            std::fs::copy(&self_exe, tc.join("bin/rustc")).unwrap();
            tc
        };
        let tc_stable = install_tc(&format!("stable-{host}"));
        let tc_195 = install_tc(&format!("1.95.0-{host}"));
        let tc_183 = install_tc(&format!("1.83.0-{host}"));
        let tc_custom = install_tc("custom-linked");

        let settings = rustup_home.join("settings.toml");
        std::fs::write(
            &settings,
            format!("version = \"12\"\ndefault_toolchain = \"stable-{host}\"\n"),
        )
        .unwrap();

        let base_env = |extra: &[(&str, &str)]| -> ChildEnv {
            let mut vars: Vec<(OsString, OsString)> = vec![
                ("PATH".into(), proxy_bin.as_str().into()),
                ("RUSTUP_HOME".into(), rustup_home.as_str().into()),
                ("CARGO_HOME".into(), root.join("cargo-home").as_str().into()),
                ("HOME".into(), root.join("home").as_str().into()),
            ];
            for (k, v) in extra {
                vars.push(((*k).into(), (*v).into()));
            }
            Some(vars)
        };
        let resolve = |dir: &Utf8Path, env: &ChildEnv| -> Option<DirectToolchain> {
            let ctx = SharedEnvCtx::compute(dir, dir, OsStr::new("cargo"), env);
            ctx.direct_toolchain(env).cloned()
        };

        // 1. Default toolchain in settings.toml.
        let env0 = base_env(&[]);
        assert_eq!(resolve(&proj, &env0).unwrap().sysroot, tc_stable);

        // 2. rust-toolchain.toml overrides default_toolchain (and components are allowed).
        std::fs::write(
            proj.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.95.0\"\ncomponents = [\"rustfmt\"]\n",
        )
        .unwrap();
        assert_eq!(resolve(&proj, &env0).unwrap().sysroot, tc_195);

        // 3. Parent [overrides] is beaten by closer child rust-toolchain.toml.
        std::fs::write(
            &settings,
            format!(
                "version = \"12\"\ndefault_toolchain = \"stable-{host}\"\n\n[overrides]\n\"{parent}\" = \"1.83.0-{host}\"\n"
            ),
        )
        .unwrap();
        assert_eq!(resolve(&proj, &env0).unwrap().sysroot, tc_195);

        // 4. Same-directory [overrides] beats rust-toolchain.toml at the same directory.
        std::fs::write(
            &settings,
            format!(
                "version = \"12\"\ndefault_toolchain = \"stable-{host}\"\n\n[overrides]\n\"{proj}\" = \"1.83.0-{host}\"\n"
            ),
        )
        .unwrap();
        assert_eq!(resolve(&proj, &env0).unwrap().sysroot, tc_183);

        // 5. RUSTUP_TOOLCHAIN beats [overrides] and rust-toolchain.toml; empty is ignored.
        let env_tc = base_env(&[("RUSTUP_TOOLCHAIN", "custom-linked")]);
        assert_eq!(resolve(&proj, &env_tc).unwrap().sysroot, tc_custom);
        let env_empty_tc = base_env(&[("RUSTUP_TOOLCHAIN", "")]);
        assert_eq!(resolve(&proj, &env_empty_tc).unwrap().sysroot, tc_183);

        // 6. Fail-closed: custom RUSTC, CARGO, RUSTUP_FORCE_ARG0, +toolchain, path-like RUSTUP_TOOLCHAIN.
        assert!(
            resolve(
                &proj,
                &base_env(&[("RUSTC", non_rustup_bin.join("rustc").as_str())])
            )
            .is_none()
        );
        assert!(
            resolve(
                &proj,
                &base_env(&[("CARGO", non_rustup_bin.join("cargo").as_str())])
            )
            .is_none()
        );
        assert!(resolve(&proj, &base_env(&[("RUSTUP_FORCE_ARG0", "cargo")])).is_none());
        assert!(resolve(&proj, &base_env(&[("RUSTUP_TOOLCHAIN", "+stable")])).is_none());
        assert!(resolve(&proj, &base_env(&[("RUSTUP_TOOLCHAIN", "/abs/tc")])).is_none());

        // 7. Fail-closed: non-rustup cargo earlier on PATH wins.
        let env_path_order: ChildEnv = Some(vec![
            (
                "PATH".into(),
                format!("{non_rustup_bin}:{proxy_bin}").into(),
            ),
            ("RUSTUP_HOME".into(), rustup_home.as_str().into()),
            ("CARGO_HOME".into(), root.join("cargo-home").as_str().into()),
            ("HOME".into(), root.join("home").as_str().into()),
        ]);
        assert!(resolve(&proj, &env_path_order).is_none());

        // 8. Fail-closed: uninstalled toolchain (must let rustup warm/install it).
        assert!(resolve(&proj, &base_env(&[("RUSTUP_TOOLCHAIN", "1.99.0")])).is_none());

        // 9. Fail-closed: both rust-toolchain.toml and rust-toolchain in same dir.
        std::fs::write(
            &settings,
            format!("version = \"12\"\ndefault_toolchain = \"stable-{host}\"\n"),
        )
        .unwrap();
        std::fs::write(proj.join("rust-toolchain"), "1.83.0\n").unwrap();
        assert!(resolve(&proj, &env0).is_none());

        // Legacy plain rust-toolchain works alone.
        std::fs::remove_file(proj.join("rust-toolchain.toml")).unwrap();
        assert_eq!(resolve(&proj, &env0).unwrap().sysroot, tc_183);

        // Fail-closed: custom `path` in rust-toolchain.toml.
        std::fs::remove_file(proj.join("rust-toolchain")).unwrap();
        std::fs::write(
            proj.join("rust-toolchain.toml"),
            format!("[toolchain]\npath = \"{tc_custom}\"\n"),
        )
        .unwrap();
        assert!(resolve(&proj, &env0).is_none());
        std::fs::remove_file(proj.join("rust-toolchain.toml")).unwrap();

        // 10. Fail-closed: malformed settings.toml.
        std::fs::write(&settings, "default_toolchain = [broken").unwrap();
        assert!(resolve(&proj, &env0).is_none());

        // 11. Fail-closed: non-executable toolchain binary or missing lib/rustlib.
        std::fs::write(
            &settings,
            format!("version = \"12\"\ndefault_toolchain = \"stable-{host}\"\n"),
        )
        .unwrap();
        std::fs::set_permissions(
            tc_custom.join("bin/cargo"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(resolve(&proj, &env_tc).is_none());
        std::fs::set_permissions(
            tc_custom.join("bin/cargo"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        assert_eq!(resolve(&proj, &env_tc).unwrap().sysroot, tc_custom);
        std::fs::remove_dir_all(tc_custom.join("lib/rustlib")).unwrap();
        assert!(resolve(&proj, &env_tc).is_none());
    }

    #[test]
    fn parse_sysroot_and_cfg_validates_and_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let sys = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        std::fs::create_dir_all(sys.join("lib/rustlib")).unwrap();

        let good = format!("{sys}\nunix\ntarget_os=\"linux\"\ndebug_assertions\n\n");
        let (parsed_sys, parsed_cfg) = parse_sysroot_and_cfg(&good).unwrap();
        assert_eq!(parsed_sys, sys);
        assert_eq!(
            parsed_cfg,
            vec![
                "debug_assertions".to_owned(),
                "target_os=\"linux\"".to_owned(),
                "unix".to_owned()
            ]
        );

        // Missing cfg lines -> fail closed.
        assert!(parse_sysroot_and_cfg(&format!("{sys}\n")).is_none());
        // Empty -> fail closed.
        assert!(parse_sysroot_and_cfg("").is_none());
        // Relative sysroot -> fail closed.
        assert!(parse_sysroot_and_cfg("relative/sysroot\nunix\n").is_none());
        // Directory without lib/rustlib -> fail closed.
        let no_rustlib = sys.join("empty");
        std::fs::create_dir_all(&no_rustlib).unwrap();
        assert!(parse_sysroot_and_cfg(&format!("{no_rustlib}\nunix\n")).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn combined_rustc_print_falls_back_cleanly_when_rustc_rejects_multiple_prints() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        let bin = root.join("bin");
        let sysroot = root.join("fake-sysroot");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(sysroot.join("lib/rustlib")).unwrap();

        let fake_cargo = bin.join("cargo");
        std::fs::write(
            &fake_cargo,
            "#!/bin/sh\nif [ \"$1\" = \"-vV\" ]; then\n  printf 'cargo 1.95.0 (abc 2026-01-01)\\nrelease: 1.95.0\\ncommit-hash: abc123\\n'\n  exit 0\nfi\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake_cargo, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Rejects `--print sysroot --print cfg` (more than 2 args), handles single `--print`.
        let fake_rustc = bin.join("rustc");
        std::fs::write(
            &fake_rustc,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"-vV\" ]; then\n  printf 'rustc 1.95.0 (def 2026-01-01)\\nrelease: 1.95.0\\ncommit-hash: def456\\nhost: x86_64-unknown-linux-gnu\\nLLVM version: 20.0.0\\n'\n  exit 0\nfi\nif [ \"$#\" -gt 2 ]; then\n  echo 'multiple --print unsupported' >&2\n  exit 1\nfi\nif [ \"$1\" = \"--print\" ] && [ \"$2\" = \"sysroot\" ]; then\n  printf '{sysroot}\\n'\n  exit 0\nfi\nif [ \"$1\" = \"--print\" ] && [ \"$2\" = \"cfg\" ]; then\n  printf 'unix\\ntarget_os=\"linux\"\\n'\n  exit 0\nfi\nexit 1\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_rustc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let adapter = CargoAdapter {
            raw_project_dir: ws.clone(),
            project_dir: ws.clone(),
            cargo: fake_cargo.into_os_string(),
            probe: OnceLock::new(),
            workspace: OnceLock::new(),
            warmed: OnceLock::new(),
            lock_bytes: OnceLock::new(),
            lock_parsed: OnceLock::new(),
            shared_ctx: Memo::default(),
            bg_cache_writer: CargoBgCacheWriter::default(),
        };
        let env: ChildEnv = Some(vec![
            ("RUSTC".into(), fake_rustc.as_str().into()),
            ("HOME".into(), root.join("home").as_str().into()),
            ("VCI_CARGO_PROBE_CACHE".into(), "0".into()),
        ]);
        let probe = adapter.probe(&env).unwrap();
        assert_eq!(probe.sysroot, sysroot);
        assert_eq!(probe.versions.runner, "1.95.0 def456 LLVM 20.0.0");
        assert_eq!(probe.versions.cargo, "1.95.0 abc123");
        assert_eq!(probe.versions.rust_cfg, vec!["target_os=\"linux\"", "unix"]);
    }

    #[cfg(unix)]
    #[test]
    fn direct_sysroot_cold_probe_matches_proxied_probe_byte_for_byte_and_skips_warm() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        let xdg_direct = root.join("xdg-direct");
        let xdg_proxy = root.join("xdg-proxy");
        std::fs::create_dir_all(ws.join("a/src")).unwrap();
        std::fs::create_dir_all(&xdg_direct).unwrap();
        std::fs::create_dir_all(&xdg_proxy).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"a\"]\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("a/src/lib.rs"), "#[test] fn ok() {}\n").unwrap();
        assert!(
            Command::new("cargo")
                .args(["generate-lockfile", "--offline"])
                .current_dir(&ws)
                .status()
                .unwrap()
                .success()
        );

        let mut base_vars: Vec<(OsString, OsString)> =
            vec![("CARGO_NET_OFFLINE".into(), "true".into())];
        for k in [
            "PATH",
            "HOME",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                base_vars.push((k.into(), v));
            }
        }

        let mut direct_vars = base_vars.clone();
        direct_vars.push(("XDG_CACHE_HOME".into(), xdg_direct.as_str().into()));
        let direct_env: ChildEnv = Some(direct_vars);

        let mut proxy_vars = base_vars;
        proxy_vars.push(("XDG_CACHE_HOME".into(), xdg_proxy.as_str().into()));
        // Forces fail-closed fallback through the rustup proxy without changing tool behavior.
        proxy_vars.push(("CARGO".into(), "cargo".into()));
        let proxy_env: ChildEnv = Some(proxy_vars);

        let a_direct = CargoAdapter::new(&ws);
        let ctx = a_direct.shared_ctx(&direct_env);
        let is_direct = ctx.direct_toolchain(&direct_env).is_some();

        let (tv_direct, files_direct) = std::thread::scope(|sc| {
            let t = sc.spawn(|| a_direct.tool_versions_with_env(&direct_env).unwrap());
            let f = a_direct.list_test_files(&direct_env).unwrap();
            (t.join().unwrap(), f)
        });

        let a_proxy = CargoAdapter::new(&ws);
        let tv_proxy = a_proxy.tool_versions_with_env(&proxy_env).unwrap();
        let files_proxy = a_proxy.list_test_files(&proxy_env).unwrap();

        assert_eq!(tv_direct, tv_proxy);
        assert_eq!(files_direct, files_proxy);
        if is_direct {
            assert!(
                a_direct.warmed.get().is_none(),
                "direct-sysroot cold probe must skip the serial warm() gate"
            );
            assert!(
                a_proxy.warmed.get().is_some(),
                "fallback proxy path must still execute warm()"
            );
        }
        // Verify SharedEnvCtx memoization deduplicates across load_workspace and run_probe.
        assert!(Arc::ptr_eq(&ctx, &a_direct.shared_ctx(&direct_env)));
    }

    #[cfg(unix)]
    #[test]
    fn cargo_vv_strips_path_on_unix_and_falls_back_fail_closed() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        let trap_bin = root.join("trap-bin");
        let trap_marker = root.join("lsb_release_was_called");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&trap_bin).unwrap();

        // Put a decoy `lsb_release` at the front of PATH.
        let decoy = trap_bin.join("lsb_release");
        std::fs::write(
            &decoy,
            format!("#!/bin/sh\ntouch {trap_marker}\necho 'Distributor ID: Decoy'\n"),
        )
        .unwrap();
        std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o755)).unwrap();

        let orig_path = std::env::var("PATH").unwrap_or_default();
        let trap_path = format!("{trap_bin}:{orig_path}");
        let mut vars: Vec<(OsString, OsString)> = vec![("PATH".into(), trap_path.into())];
        for k in ["HOME", "CARGO_HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN"] {
            if let Some(v) = std::env::var_os(k) {
                vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(vars);

        // 1. Direct native cargo binary must NOT spawn `lsb_release` and must
        //    match full-PATH `release` and `commit-hash` byte-for-byte.
        let adapter = CargoAdapter::new(&ws);
        let ctx = adapter.shared_ctx(&env);
        let native_bin: Option<OsString> = ctx
            .direct_toolchain(&env)
            .map(|d| d.cargo_bin.clone())
            .or_else(|| {
                ctx.cargo_id()
                    .filter(|id| !is_rustup_proxy(id))
                    .map(|id| OsString::from(&id.canonical_path))
            });
        if let Some(ref bin) = native_bin {
            let stripped = adapter.cargo_vv(bin, Some(bin), &env).unwrap();
            assert!(
                !trap_marker.exists(),
                "PATH-stripped cargo -vV must never execute lsb_release from PATH"
            );
            let full = adapter.cargo_vv(bin, None, &env).unwrap();
            let s_kv = parse_vv_kv(&stripped);
            let f_kv = parse_vv_kv(&full);
            assert_eq!(s_kv.get("release"), f_kv.get("release"));
            assert_eq!(s_kv.get("commit-hash"), f_kv.get("commit-hash"));
            assert!(cargo_vv_has_identity(&stripped));
        }

        // 2. Fail-closed fallback: if the stripped invocation fails (or omits
        //    release/commit-hash when PATH=/dev/null), `cargo_vv` falls back
        //    to `cargo_bin` with full PATH.
        let fake_cargo = root.join("fake-cargo");
        std::fs::write(
            &fake_cargo,
            "#!/bin/sh\nif [ \"$PATH\" = \"/dev/null\" ]; then exit 1; fi\necho 'release: 1.99.0'\necho 'commit-hash: deadbeef'\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake_cargo, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fallback_out = adapter
            .cargo_vv(
                fake_cargo.as_str().as_ref(),
                Some(fake_cargo.as_str().as_ref()),
                &env,
            )
            .unwrap();
        let fb_kv = parse_vv_kv(&fallback_out);
        assert_eq!(fb_kv.get("release").map(String::as_str), Some("1.99.0"));
        assert_eq!(
            fb_kv.get("commit-hash").map(String::as_str),
            Some("deadbeef")
        );
    }

    #[test]
    fn target_dir_needs_clean_skips_absent_and_metadata_only_dirs_and_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let td = root.join("target/vci");

        // Absent target dir: no clean needed unless build-dir is configured.
        assert!(!target_dir_needs_clean(&td, false));
        assert!(target_dir_needs_clean(&td, true));

        // Empty target dir: no clean needed.
        std::fs::create_dir_all(&td).unwrap();
        assert!(!target_dir_needs_clean(&td, false));

        // Metadata-only target dir: no clean needed.
        std::fs::write(td.join(".cargo-lock"), "").unwrap();
        std::fs::write(td.join(".rustc_info.json"), "{}").unwrap();
        std::fs::write(
            td.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        std::fs::create_dir_all(td.join(".vci-receipts/v1")).unwrap();
        assert!(!target_dir_needs_clean(&td, false));

        // Unknown file/dir: fail-closed (needs clean).
        std::fs::create_dir_all(td.join("custom-profile")).unwrap();
        assert!(target_dir_needs_clean(&td, false));
        std::fs::remove_dir(td.join("custom-profile")).unwrap();
        assert!(!target_dir_needs_clean(&td, false));

        // Standard debug/ dir: needs clean.
        std::fs::create_dir_all(td.join("debug")).unwrap();
        assert!(target_dir_needs_clean(&td, false));
    }

    #[test]
    fn early_direct_probe_overlaps_workspace_load_and_direct_tc_cache_reuses_across_rustflags() {
        let Some(ws_src) = std::env::current_dir().ok().and_then(|d| {
            d.ancestors()
                .map(|a| a.join("demo/cargo-app"))
                .find(|p| p.join("Cargo.toml").is_file())
        }) else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let xdg = root.join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        let ws = Utf8PathBuf::from_path_buf(ws_src).unwrap();

        let mut base_vars: Vec<(OsString, OsString)> = vec![
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
            ("CARGO_NET_OFFLINE".into(), "true".into()),
        ];
        for k in [
            "PATH",
            "HOME",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                base_vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(base_vars.clone());
        let a_direct = CargoAdapter::new(&ws);
        let shared_direct = a_direct.shared_ctx(&env);
        let Some(direct) = shared_direct.direct_toolchain(&env) else {
            return;
        };

        // Direct Cargo.toml workspace discovery resolves demo/cargo-app without
        // spawning `cargo metadata` or triggering early probe spawns from load_workspace.
        let direct_files = a_direct.list_test_files(&env).unwrap();
        assert!(!direct_files.is_empty());
        assert!(
            !shared_direct.early_probe_claimed.load(Ordering::Acquire),
            "direct Cargo.toml discovery should not spawn cargo metadata or early probes"
        );

        // On the fallback path (`VCI_CARGO_DIRECT_WORKSPACE=0`), calling list_test_files
        // first on empty XDG triggers early direct probe spawns concurrently with cargo
        // metadata; subsequent tool_versions_with_env reaps them.
        let mut fallback_vars = base_vars.clone();
        fallback_vars.push((workspace::CARGO_DIRECT_WORKSPACE_ENV.into(), "0".into()));
        let fallback_env: ChildEnv = Some(fallback_vars);
        let a = CargoAdapter::new(&ws);
        let shared = a.shared_ctx(&fallback_env);
        let files = a.list_test_files(&fallback_env).unwrap();
        assert_eq!(files, direct_files);
        assert!(
            shared.early_probe_claimed.load(Ordering::Acquire),
            "fallback load_workspace should claim early direct probe on cold XDG"
        );
        let tv = a.tool_versions_with_env(&fallback_env).unwrap();
        a.flush_pending_cache_writes();
        let dv_host = a.direct_versions_cache_host(direct, &fallback_env, &shared);
        if let Some(host) = dv_host {
            assert!(
                a.read_direct_versions_cache(&fallback_env, direct, host, &shared)
                    .is_some(),
                "run_probe should populate cargo-direct-versions-v1 XDG cache"
            );
        } else {
            assert!(
                a.read_direct_tc_cache(&fallback_env, direct, &shared)
                    .is_some(),
                "run_probe should populate cargo-direct-tc-v1 XDG cache"
            );
        }

        // Uncached reference run must match byte-for-byte.
        let mut off_vars = base_vars.clone();
        off_vars.push((CARGO_PROBE_CACHE_ENV.into(), "0".into()));
        let off_env: ChildEnv = Some(off_vars);
        let a_off = CargoAdapter::new(&ws);
        assert_eq!(tv, a_off.tool_versions_with_env(&off_env).unwrap());
        assert!(
            a_off
                .read_direct_tc_cache(&off_env, direct, &a_off.shared_ctx(&off_env))
                .is_none(),
            "direct-tc cache must respect VCI_CARGO_PROBE_CACHE=0"
        );
        if let Some(host) = dv_host {
            assert!(
                a_off
                    .read_direct_versions_cache(&off_env, direct, host, &a_off.shared_ctx(&off_env))
                    .is_none(),
                "direct-versions cache must respect VCI_CARGO_PROBE_CACHE=0"
            );
        }

        // Second adapter with custom RUSTFLAGS hits cargo-direct-versions-v1
        // (or cargo-direct-tc-v1 on non-Linux/x86_64) and still computes the
        // exact flag-adjusted cfg set without spawning any background cache thread.
        let mut flag_vars = base_vars.clone();
        flag_vars.push(("RUSTFLAGS".into(), "--cfg vci_direct_tc_test".into()));
        let flag_env: ChildEnv = Some(flag_vars);
        let a_flag = CargoAdapter::new(&ws);
        let tv_flag = a_flag.tool_versions_with_env(&flag_env).unwrap();
        assert_eq!(tv_flag.runner, tv.runner);
        assert_eq!(tv_flag.cargo, tv.cargo);
        assert!(
            tv_flag.rust_cfg.iter().any(|c| c == "vci_direct_tc_test"),
            "custom RUSTFLAGS must still re-query rustc --print cfg: {:?}",
            tv_flag.rust_cfg
        );
        if dv_host.is_some() {
            assert!(
                !a_flag.bg_cache_writer.has_spawned_worker(),
                "warm cargo-direct-versions-v1 hit must spawn zero background cache threads"
            );
        }

        // ReceiptSharedGuard must produce byte-for-byte identical hashes to unguarded helpers.
        let mut h_unguarded = Sha256::new();
        hash_rustup_context(&mut h_unguarded, &a.project_dir, &env).unwrap();
        hash_cargo_configs(&mut h_unguarded, &a.project_dir, &env).unwrap();
        let d_unguarded = hex::encode(h_unguarded.finalize());

        let mut h_guarded = Sha256::new();
        {
            let _guard = ReceiptSharedGuard::enter(&a.project_dir, &env, &shared);
            hash_rustup_context(&mut h_guarded, &a.project_dir, &env).unwrap();
            hash_cargo_configs(&mut h_guarded, &a.project_dir, &env).unwrap();
        }
        let d_guarded = hex::encode(h_guarded.finalize());
        assert_eq!(d_guarded, d_unguarded);

        // Direct proxy_env must match real cargo vci-proxy-env when derived on Linux.
        let probe = a.probe(&env).unwrap();
        if let Some(direct_pe) = a.direct_proxy_env(&env, &probe.sysroot, &shared) {
            let raw_path = CargoAdapter::child_var_raw(&env, "PATH");
            let real_pe = exec::proxy_env(a.cargo_cmd(&env), raw_path);
            assert_eq!(
                direct_pe, real_pe,
                "direct_proxy_env parity on demo/cargo-app"
            );
        }
    }

    #[test]
    fn shared_ctx_and_direct_toolchain_stay_stat_only_and_probe_first_claims_early_probe() {
        let Some(ws_src) = std::env::current_dir().ok().and_then(|d| {
            d.ancestors()
                .map(|a| a.join("demo/cargo-app"))
                .find(|p| p.join("Cargo.toml").is_file())
        }) else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let xdg = root.join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        let ws = Utf8PathBuf::from_path_buf(ws_src).unwrap();

        let mut base_vars: Vec<(OsString, OsString)> = vec![
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
            ("CARGO_NET_OFFLINE".into(), "true".into()),
        ];
        for k in [
            "PATH",
            "HOME",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                base_vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(base_vars.clone());
        let a = CargoAdapter::new(&ws);
        let shared = a.shared_ctx(&env);
        assert!(
            shared.cargo_id.get().is_none() && shared.rustc_id.get().is_none(),
            "SharedEnvCtx::compute must stay stat-only without hashing cargo/rustc binaries"
        );
        let Some(direct) = shared.direct_toolchain(&env) else {
            return;
        };
        assert!(
            shared.cargo_id.get().is_none()
                && shared.rustc_id.get().is_none()
                && shared.rustup.get().is_none(),
            "direct_toolchain must resolve via RustupFast without hashing binaries or full RustupCtx"
        );

        // Probe-first order (as in live CI `resolve_toolchain` beating `probe_project`):
        // must claim `early_probe_claimed`, populate the fast XDG cache, and match uncached output.
        let tv = a.tool_versions_with_env(&env).unwrap();
        a.flush_pending_cache_writes();
        assert!(
            shared.early_probe_claimed.load(Ordering::Acquire),
            "probe-first cold run must claim early_probe_claimed"
        );
        if let Some(host) = a.direct_versions_cache_host(direct, &env, &shared) {
            assert!(
                a.read_direct_versions_cache(&env, direct, host, &shared)
                    .is_some(),
                "probe-first cold run must populate cargo-direct-versions-v1"
            );
            assert!(
                a.read_direct_tc_cache(&env, direct, &shared).is_none(),
                "eligible direct-versions cold run must skip redundant cargo-direct-tc-v1 write"
            );
        } else {
            assert!(
                a.read_direct_tc_cache(&env, direct, &shared).is_some(),
                "probe-first cold run must populate cargo-direct-tc-v1"
            );
        }
        let files = a.list_test_files(&env).unwrap();
        assert!(!files.is_empty());

        let mut off_vars = base_vars;
        off_vars.push((CARGO_PROBE_CACHE_ENV.into(), "0".into()));
        let off_env: ChildEnv = Some(off_vars);
        let a_off = CargoAdapter::new(&ws);
        assert_eq!(tv, a_off.tool_versions_with_env(&off_env).unwrap());
    }

    #[test]
    fn direct_version_inspection_eligibility_fails_closed_on_wrappers_flags_and_configs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::create_dir_all(ws.join("p/src")).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"p\"]\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("p/Cargo.toml"),
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("p/src/lib.rs"), "").unwrap();

        let mut base_vars: Vec<(OsString, OsString)> = Vec::new();
        for k in [
            "PATH",
            "HOME",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                base_vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(base_vars.clone());
        let a = CargoAdapter::new(&ws);
        let ctx = a.shared_ctx(&env);
        let Some(direct) = ctx.direct_toolchain(&env) else {
            return;
        };

        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if let Some(host) = compile_host_triple()
            && direct.toolchain_name.ends_with(&format!("-{host}"))
        {
            assert_eq!(
                a.direct_version_inspection_eligible(direct, &env, &ctx),
                Some(host),
                "clean Linux x86_64 direct rustup toolchain should be eligible"
            );
        }

        // Every wrapper, loader override, bootstrap flag, or rustflags env var
        // must fail closed (`None`) back to live subprocess probing.
        for (k, v) in [
            ("RUSTC_WRAPPER", "sccache"),
            ("RUSTC_WORKSPACE_WRAPPER", "clippy-driver"),
            ("CARGO_BUILD_RUSTC", "/usr/bin/env"),
            ("CARGO_BUILD_RUSTC_WRAPPER", "sccache"),
            ("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", "clippy-driver"),
            ("RUSTC_BOOTSTRAP", "1"),
            ("CARGO_BUILD_TARGET", "x86_64-unknown-linux-gnu"),
            ("LD_LIBRARY_PATH", "/tmp"),
            ("LD_PRELOAD", "/tmp/libfoo.so"),
            ("RUSTFLAGS", "--cfg foo"),
            ("CARGO_ENCODED_RUSTFLAGS", "--cfg\x1ffoo"),
            ("CARGO_BUILD_RUSTFLAGS", "--cfg foo"),
            (
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
                "--cfg foo",
            ),
        ] {
            let mut vars = base_vars.clone();
            vars.push((k.into(), v.into()));
            let e: ChildEnv = Some(vars);
            let c = a.shared_ctx(&e);
            assert!(
                a.direct_version_inspection_eligible(direct, &e, &c)
                    .is_none(),
                "{k} must disable direct version inspection"
            );
        }

        // `CARGO` or `RUSTC` env override disables `direct_toolchain` itself.
        for k in ["CARGO", "RUSTC"] {
            let mut vars = base_vars.clone();
            vars.push((k.into(), "/usr/bin/env".into()));
            let e: ChildEnv = Some(vars);
            let c = a.shared_ctx(&e);
            assert!(
                c.direct_toolchain(&e).is_none(),
                "{k} must disable direct_toolchain"
            );
        }

        // `.cargo/config.toml` setting `[build] rustflags`, `rustc-wrapper`, or
        // `target` must fail closed (`None`).
        std::fs::create_dir_all(ws.join(".cargo")).unwrap();
        for cfg_toml in [
            "[build]\nrustflags = [\"--cfg\", \"custom\"]\n",
            "[build]\nrustc-wrapper = \"sccache\"\n",
            "[build]\ntarget = \"x86_64-unknown-linux-gnu\"\n",
            "[target.'cfg(unix)']\nrustflags = [\"--cfg\", \"custom\"]\n",
            "not valid = [ toml\n",
        ] {
            std::fs::write(ws.join(".cargo/config.toml"), cfg_toml).unwrap();
            let a_cfg = CargoAdapter::new(&ws);
            let c_cfg = a_cfg.shared_ctx(&env);
            if let Some(d_cfg) = c_cfg.direct_toolchain(&env) {
                assert!(
                    a_cfg
                        .direct_version_inspection_eligible(d_cfg, &env, &c_cfg)
                        .is_none(),
                    "cargo config {cfg_toml:?} must disable direct version inspection"
                );
            }
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn zero_spawn_cold_probe_matches_live_rustc_and_cargo_byte_for_byte() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        let xdg = root.join("xdg");
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::create_dir_all(ws.join("p/src")).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"p\"]\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("p/Cargo.toml"),
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("p/src/lib.rs"), "").unwrap();

        let mut base_vars: Vec<(OsString, OsString)> = Vec::new();
        for k in ["PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME"] {
            if let Some(v) = std::env::var_os(k) {
                base_vars.push((k.into(), v));
            }
        }
        base_vars.push(("XDG_CACHE_HOME".into(), xdg.as_str().into()));

        let env: ChildEnv = Some(base_vars.clone());
        let a = CargoAdapter::new(&ws);
        let ctx = a.shared_ctx(&env);
        let Some(direct) = ctx.direct_toolchain(&env) else {
            return;
        };
        let Some(host) = a.direct_version_inspection_eligible(direct, &env, &ctx) else {
            return;
        };
        let inspected = toolchain::inspect_direct_toolchain_versions(
            &direct.sysroot,
            &direct.toolchain_name,
            host,
        )
        .expect("verified Linux x86_64 toolchain inspection");
        if inspected.plain_cfg.is_some() {
            let spawned = a.spawn_direct_probe(direct, &env, &ctx, true, true);
            assert!(
                spawned.cargo_vv.is_none()
                    && spawned.rustc_vv.is_none()
                    && spawned.sysroot_cfg.is_none(),
                "verified toolchain must spawn zero children on cold direct probe"
            );
            assert!(spawned.inspected.is_some());
        }

        // Compare cold direct probe (zero-spawn when verified) against live
        // `rustc --print sysroot --print cfg` output.
        let probe = a.run_probe(&env).unwrap();
        let live_syscfg = Command::new(&direct.rustc_bin)
            .args(["--print", "sysroot", "--print", "cfg"])
            .env_remove("RUSTC_BOOTSTRAP")
            .output()
            .unwrap();
        assert!(live_syscfg.status.success());
        let (live_sysroot, live_cfg) =
            parse_sysroot_and_cfg(&String::from_utf8(live_syscfg.stdout).unwrap()).unwrap();
        assert_eq!(probe.sysroot, live_sysroot);
        assert_eq!(probe.versions.rust_cfg, live_cfg);
    }

    #[test]
    fn fast_clean_removes_exact_artifacts_catches_older_mtime_and_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let ws = root.join("ws");
        let xdg = root.join("xdg");
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::create_dir_all(ws.join("core_dep/src")).unwrap();
        std::fs::create_dir_all(ws.join("app/src")).unwrap();
        std::fs::create_dir_all(ws.join("app/tests")).unwrap();
        std::fs::create_dir_all(ws.join("unrelated/src")).unwrap();
        std::fs::create_dir_all(ws.join("with_build/src")).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();

        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"core_dep\", \"app\", \"unrelated\", \"with_build\"]\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("core_dep/Cargo.toml"),
            "[package]\nname = \"core_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("core_dep/src/lib.rs"),
            "pub fn answer() -> u32 { 42 }\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore_dep = { path = \"../core_dep\" }\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("app/src/lib.rs"),
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok() { assert_eq!(core_dep::answer(), 42); }\n}\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("app/tests/integ.rs"),
            "#[test]\nfn integ_ok() { assert_eq!(core_dep::answer(), 42); }\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("unrelated/Cargo.toml"),
            "[package]\nname = \"unrelated\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("unrelated/src/lib.rs"),
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn u() { assert_eq!(1 + 1, 2); }\n}\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("with_build/Cargo.toml"),
            "[package]\nname = \"with_build\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("with_build/build.rs"),
            "fn main() { println!(\"cargo:rerun-if-changed=build.rs\"); }\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("with_build/src/lib.rs"),
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn wb() { assert!(true); }\n}\n",
        )
        .unwrap();

        assert!(
            Command::new("cargo")
                .args(["generate-lockfile", "--manifest-path"])
                .arg(ws.join("Cargo.toml").as_str())
                .status()
                .unwrap()
                .success()
        );

        let mut base_vars: Vec<(OsString, OsString)> = Vec::new();
        for k in ["PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME"] {
            if let Some(v) = std::env::var_os(k) {
                base_vars.push((k.into(), v));
            }
        }
        base_vars.push(("XDG_CACHE_HOME".into(), xdg.as_str().into()));
        // Disable build receipts so every run exercises clean() + rebuild.
        base_vars.push(("VCI_CARGO_BUILD_CACHE".into(), "0".into()));
        let env: ChildEnv = Some(base_vars.clone());

        let a = CargoAdapter::new(&ws);
        // 1) Initial build populates target/vci/debug for all packages.
        let out1 = a
            .run_collect(
                &[
                    "app#lib".into(),
                    "app#test:integ".into(),
                    "unrelated#lib".into(),
                    "with_build#lib".into(),
                ],
                &env,
            )
            .unwrap();
        assert_eq!(out1.exit_code, Some(0));

        // 2) Fast clean removes app + core_dep artifacts while preserving unrelated.
        let ctx = a.run_ctx(&env).unwrap();
        let target_pkgs: BTreeSet<(String, String)> = [
            ("app".into(), "0.1.0".into()),
            ("core_dep".into(), "0.1.0".into()),
        ]
        .into_iter()
        .collect();
        let block = a
            .try_fast_clean(&target_pkgs, &env, &ctx)
            .expect("simple lib+test packages must use in-process fast clean");
        assert!(
            String::from_utf8_lossy(&block).contains("clean (in-process)"),
            "expected in-process clean marker, got: {}",
            String::from_utf8_lossy(&block)
        );
        // Verify zero app/core_dep/integ entries remain across whichever layout
        // Cargo used (classic `.fingerprint`+`deps` or build-dir-v2 `build/<pkg>`),
        // while unrelated artifacts remain intact.
        let debug = ctx.target_dir.join("debug");
        let mut saw_unrelated = false;
        for sub in [".fingerprint", "deps", "build", "incremental"] {
            let sub_path = debug.join(sub);
            if !sub_path.is_dir() {
                continue;
            }
            let names: Vec<String> = std::fs::read_dir(&sub_path)
                .unwrap()
                .filter_map(|e| e.ok()?.file_name().into_string().ok())
                .collect();
            for n in &names {
                assert!(
                    n != "app"
                        && n != "core_dep"
                        && !n.starts_with("app-")
                        && !n.starts_with("libapp-")
                        && !n.starts_with("core_dep-")
                        && !n.starts_with("libcore_dep-")
                        && !n.starts_with("integ-"),
                    "stale entry {n} survived fast clean in {sub}"
                );
            }
            if names.iter().any(|n| n.contains("unrelated")) {
                saw_unrelated = true;
            }
        }
        assert!(
            saw_unrelated,
            "unrelated artifacts must survive scoped fast clean"
        );

        // 3) Fail-closed guards:
        //    a) Package with custom-build (build.rs) fails closed to None.
        let wb_pkgs: BTreeSet<(String, String)> = [("with_build".into(), "0.1.0".into())]
            .into_iter()
            .collect();
        assert!(
            a.try_fast_clean(&wb_pkgs, &env, &ctx).is_none(),
            "package with build.rs must fail closed"
        );
        //    b) CARGO_BUILD_TARGET set fails closed.
        let mut cross_vars = base_vars.clone();
        cross_vars.push((
            "CARGO_BUILD_TARGET".into(),
            "x86_64-unknown-linux-gnu".into(),
        ));
        let cross_env: ChildEnv = Some(cross_vars);
        assert!(
            a.try_fast_clean(&target_pkgs, &cross_env, &ctx).is_none(),
            "CARGO_BUILD_TARGET must fail closed"
        );
        //    c) Unexpected file in debug/ fails closed.
        let stray = debug.join("unexpected-artifact");
        std::fs::write(&stray, b"stray").unwrap();
        assert!(
            a.try_fast_clean(&target_pkgs, &env, &ctx).is_none(),
            "unexpected entry in debug/ must fail closed"
        );
        std::fs::remove_file(&stray).unwrap();
        //    d) Symlink inside artifact dir fails closed WITHOUT deleting any other file.
        #[cfg(unix)]
        {
            let unrelated_pkgs: BTreeSet<(String, String)> =
                [("unrelated".into(), "0.1.0".into())].into_iter().collect();
            let art_dir = if debug.join("deps").is_dir() {
                debug.join("deps")
            } else {
                debug.join("build")
            };
            let sym = art_dir.join("stray-symlink");
            std::os::unix::fs::symlink(ws.join("Cargo.toml"), &sym).unwrap();
            assert!(
                a.try_fast_clean(&unrelated_pkgs, &env, &ctx).is_none(),
                "symlink in artifact dir must fail closed"
            );
            std::fs::remove_file(&sym).unwrap();
            assert!(
                std::fs::read_dir(&art_dir)
                    .unwrap()
                    .filter_map(|e| e.ok()?.file_name().into_string().ok())
                    .any(|n| n.contains("unrelated")),
                "fail-closed scan must not partially delete unrelated artifacts"
            );
        }

        // 4) Cryptographic soundness: rebuild after clean, then mutate core_dep with an
        //    OLDER mtime (`touch -t 202001010000`); run_collect MUST rebuild and fail.
        let out2 = a
            .run_collect(&["app#lib".into(), "app#test:integ".into()], &env)
            .unwrap();
        assert_eq!(out2.exit_code, Some(0));

        let core_lib = ws.join("core_dep/src/lib.rs");
        std::fs::write(&core_lib, "pub fn answer() -> u32 { 99 }\n").unwrap();
        assert!(
            Command::new("touch")
                .args(["-t", "202001010000", core_lib.as_str()])
                .status()
                .unwrap()
                .success()
        );
        let a2 = CargoAdapter::new(&ws);
        let out3 = a2.run_collect(&["app#lib".into()], &env).unwrap();
        assert_ne!(
            out3.exit_code,
            Some(0),
            "app#lib must fail after older-mtime edit to core_dep under fast clean"
        );
    }

    #[test]
    fn ancestor_probe_cache_memoizes_across_child_envs_and_preserves_fail_closed_semantics() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo = root.join("repo");
        let proj = repo.join("sub/app");
        let ch1 = root.join("cargo-home-1");
        let ch2 = root.join("cargo-home-2");
        let rh = root.join("rustup-home");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join(".cargo")).unwrap();
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&ch1).unwrap();
        std::fs::create_dir_all(&ch2).unwrap();
        std::fs::create_dir_all(rh.join("toolchains")).unwrap();

        std::fs::write(repo.join(".cargo/config.toml"), "[net]\noffline = true\n").unwrap();
        std::fs::write(
            proj.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.95.0\"\n",
        )
        .unwrap();
        std::fs::write(ch1.join("config.toml"), "[build]\njobs = 2\n").unwrap();
        std::fs::write(ch2.join("config.toml"), "[build]\njobs = 4\n").unwrap();

        let adapter = CargoAdapter::new(&proj);
        let env1: ChildEnv = Some(vec![
            ("CARGO_HOME".into(), ch1.as_str().into()),
            ("RUSTUP_HOME".into(), rh.as_str().into()),
        ]);
        let env2: ChildEnv = Some(vec![
            ("CARGO_HOME".into(), ch2.as_str().into()),
            ("RUSTUP_HOME".into(), rh.as_str().into()),
        ]);

        let ctx1 = adapter.shared_ctx(&env1);
        let ctx2 = adapter.shared_ctx(&env2);
        assert!(
            Arc::ptr_eq(&ctx1.ancestors, &ctx2.ancestors),
            "distinct ChildEnvs on one CargoAdapter must share AncestorProbeCache"
        );

        // First access populates ancestor `.cargo` + `rust-toolchain` caches.
        let cfg1 = ctx1.cargo_configs(&env1);
        assert_eq!(cfg1.files.len(), 2);
        assert_eq!(cfg1.files[0].path, repo.join(".cargo/config.toml"));
        assert_eq!(cfg1.files[1].path, ch1.join("config.toml"));
        let tc1 = ctx1.toolchain_files_at(0, &proj).unwrap();
        assert!(tc1.portable);
        assert!(tc1.toml_bytes.is_some());

        // Mutate ancestor files after priming the per-adapter cache:
        // - `ctx2` on the SAME adapter sees the memoized ancestor scan while still
        //   reading its own fresh `CARGO_HOME` (`ch2`).
        // - A fresh adapter observes the on-disk mutations immediately.
        std::fs::write(repo.join(".cargo/config.toml"), "[net]\noffline = false\n").unwrap();
        std::fs::write(
            proj.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.101.0\"\n",
        )
        .unwrap();

        let cfg2 = ctx2.cargo_configs(&env2);
        assert_eq!(cfg2.files.len(), 2);
        assert_eq!(
            cfg2.files[0].table.as_ref().unwrap()["net"]["offline"].as_bool(),
            Some(true),
            "ancestor .cargo scan must be memoized across ChildEnvs on the same adapter"
        );
        assert_eq!(
            cfg2.files[1].path,
            ch2.join("config.toml"),
            "CARGO_HOME must remain scoped to each ChildEnv"
        );
        assert_eq!(
            cfg2.files[1].table.as_ref().unwrap()["build"]["jobs"].as_integer(),
            Some(4)
        );
        let tc2 = ctx2.toolchain_files_at(0, &proj).unwrap();
        assert_eq!(
            tc2.toml_bytes, tc1.toml_bytes,
            "ancestor rust-toolchain scan must be memoized across ChildEnvs on the same adapter"
        );

        let fresh = CargoAdapter::new(&proj);
        let fresh_ctx = fresh.shared_ctx(&env2);
        let fresh_cfg = fresh_ctx.cargo_configs(&env2);
        assert_eq!(
            fresh_cfg.files[0].table.as_ref().unwrap()["net"]["offline"].as_bool(),
            Some(false)
        );
        let fresh_tc = fresh_ctx.toolchain_files_at(0, &proj).unwrap();
        assert_ne!(fresh_tc.toml_bytes, tc1.toml_bytes);

        // Verify parity between `CargoConfigsCtx::compute` (unmemoized) and
        // `CargoConfigsCtx::compute_with_ancestors` (memoized).
        let direct_cfg = CargoConfigsCtx::compute(&proj, &proj, &repo, &env2);
        assert_eq!(
            fresh_cfg.hash_material(None),
            direct_cfg.hash_material(None)
        );
        assert_eq!(fresh_cfg.files.len(), direct_cfg.files.len());

        // Verify `RustupCtx::compute_with_scan` early-stop parity: adding a
        // higher ancestor `rust-toolchain.toml` while `proj/rust-toolchain.toml`
        // is valid & unambiguous produces the exact same hash_bytes (rustup stops
        // at `proj`), and removing `proj/rust-toolchain.toml` falls through to
        // hash the parent toolchain file.
        let fast = RustupFast::compute(&proj, &proj, &env2).unwrap();
        let rc_before = RustupCtx::compute_with_scan(&proj, &proj, &repo, &fast, None).unwrap();
        std::fs::write(
            repo.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.83.0\"\n",
        )
        .unwrap();
        let rc_with_parent =
            RustupCtx::compute_with_scan(&proj, &proj, &repo, &fast, None).unwrap();
        assert_eq!(rc_before.hash_bytes, rc_with_parent.hash_bytes);
        assert!(rc_with_parent.portable);

        std::fs::remove_file(proj.join("rust-toolchain.toml")).unwrap();
        let rc_parent_active =
            RustupCtx::compute_with_scan(&proj, &proj, &repo, &fast, None).unwrap();
        assert_ne!(rc_before.hash_bytes, rc_parent_active.hash_bytes);

        // Symlink fail-closed check: symlinked `.cargo/config.toml` and
        // symlinked `rust-toolchain.toml` must mark `portable = false`.
        #[cfg(unix)]
        {
            let ext_cfg = root.join("external-config.toml");
            std::fs::write(&ext_cfg, "[net]\noffline = true\n").unwrap();
            std::fs::remove_file(repo.join(".cargo/config.toml")).unwrap();
            std::os::unix::fs::symlink(&ext_cfg, repo.join(".cargo/config.toml")).unwrap();

            let ext_tc = root.join("external-toolchain.toml");
            std::fs::write(&ext_tc, "[toolchain]\nchannel = \"1.95.0\"\n").unwrap();
            std::os::unix::fs::symlink(&ext_tc, proj.join("rust-toolchain.toml")).unwrap();

            let sym_adapter = CargoAdapter::new(&proj);
            let sym_ctx = sym_adapter.shared_ctx(&env2);
            let (_, cfg_portable) = sym_ctx.cargo_configs(&env2).hash_material(None).unwrap();
            assert!(
                !cfg_portable,
                "symlinked ancestor .cargo/config.toml must fail closed (portable=false)"
            );
            let sym_tc = sym_ctx.toolchain_files_at(0, &proj).unwrap();
            assert!(
                !sym_tc.portable,
                "symlinked rust-toolchain.toml must fail closed (portable=false)"
            );
            let sym_rc = sym_ctx.rustup_ctx(&env2).unwrap();
            assert!(
                !sym_rc.portable,
                "RustupCtx must stay fail-closed (portable=false) on symlinked toolchain file"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn cargo_bin_cache_singleflight_and_stat_invalidation() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::sync::Barrier;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let missing = root.join("missing");
        let dir_a = root.join("dir-a");
        let dir_b = root.join("dir-b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        let bin_b = dir_b.join("cargo");
        std::fs::write(&bin_b, b"#!/bin/sh\necho b\n").unwrap();
        std::fs::set_permissions(&bin_b, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Non-executable file in `dir_a` verifies `require_executable=false` vs `true`.
        let non_exec_a = dir_a.join("cargo");
        std::fs::write(&non_exec_a, b"not-executable").unwrap();
        std::fs::set_permissions(&non_exec_a, std::fs::Permissions::from_mode(0o644)).unwrap();

        let cache = CargoBinCache::default();
        let path_ab = format!("{missing}:{dir_a}:{dir_b}");
        let stable_now = Some((i64::MAX / 2, 0));

        // 1. Concurrent singleflight on cold cache triggers only 1 `$PATH` scan.
        let barrier = Arc::new(Barrier::new(6));
        let cache = Arc::new(cache);
        let mut handles = Vec::new();
        for _ in 0..6 {
            let b = Arc::clone(&barrier);
            let c = Arc::clone(&cache);
            let p = path_ab.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                c.resolve_with_now(OsStr::new("cargo"), Some(&p), true, stable_now)
                    .unwrap()
                    .resolved
            }));
        }
        for h in handles {
            assert_eq!(h.join().unwrap(), bin_b.as_std_path());
        }
        assert_eq!(
            cache.miss_count.load(Ordering::Relaxed),
            1,
            "concurrent cold lookups must coalesce into a single $PATH scan"
        );

        // 2. Subsequent hit with stable timestamp reuses cached entry with 0 misses.
        let hit = cache
            .resolve_with_now(OsStr::new("cargo"), Some(&path_ab), true, stable_now)
            .unwrap();
        assert_eq!(hit.resolved, bin_b.as_std_path());
        assert_eq!(cache.miss_count.load(Ordering::Relaxed), 1);

        // 3. `require_executable=false` keeps its own key and finds `dir_a/cargo`.
        let hit_non_exec = cache
            .resolve_with_now(OsStr::new("cargo"), Some(&path_ab), false, stable_now)
            .unwrap();
        assert_eq!(hit_non_exec.resolved, non_exec_a.as_std_path());
        assert!(!hit_non_exec.is_executable);
        assert_eq!(cache.miss_count.load(Ordering::Relaxed), 2);

        // 4. Racy timestamp (`now == target_stat.mtime`) refuses stale cache hit.
        let racy_now = Some((hit.target_stat.mtime_sec, hit.target_stat.mtime_nsec));
        let racy = cache
            .resolve_with_now(OsStr::new("cargo"), Some(&path_ab), true, racy_now)
            .unwrap();
        assert_eq!(racy.resolved, bin_b.as_std_path());
        assert_eq!(cache.miss_count.load(Ordering::Relaxed), 3);

        // 5. Mutating `$PATH` immediately misses and picks up the new directory.
        let dir_c = root.join("dir-c");
        std::fs::create_dir_all(&dir_c).unwrap();
        let bin_c = dir_c.join("cargo");
        std::fs::write(&bin_c, b"#!/bin/sh\necho c\n").unwrap();
        std::fs::set_permissions(&bin_c, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path_cab = format!("{dir_c}:{path_ab}");
        let hit_c = cache
            .resolve_with_now(OsStr::new("cargo"), Some(&path_cab), true, stable_now)
            .unwrap();
        assert_eq!(hit_c.resolved, bin_c.as_std_path());
        assert_eq!(cache.miss_count.load(Ordering::Relaxed), 4);

        // 6. Modifying binary size/mode (`chmod -x`) or deleting it invalidates immediately.
        std::fs::set_permissions(&bin_c, std::fs::Permissions::from_mode(0o644)).unwrap();
        let after_chmod = cache
            .resolve_with_now(OsStr::new("cargo"), Some(&path_cab), true, stable_now)
            .unwrap();
        assert_eq!(
            after_chmod.resolved,
            bin_b.as_std_path(),
            "chmod -x on cached binary must fall through to next executable on $PATH"
        );
        assert_eq!(cache.miss_count.load(Ordering::Relaxed), 5);

        // 7. Symlink retargeting invalidates cached canonical target & link_target.
        let dir_sym = root.join("dir-sym");
        std::fs::create_dir_all(&dir_sym).unwrap();
        let target1 = root.join("rustup-v1");
        let target2 = root.join("rustup-v2");
        std::fs::write(&target1, b"#!/bin/sh\necho 1\n").unwrap();
        std::fs::write(&target2, b"#!/bin/sh\necho 2\n").unwrap();
        std::fs::set_permissions(&target1, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&target2, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sym_cargo = dir_sym.join("cargo");
        std::os::unix::fs::symlink(&target1, &sym_cargo).unwrap();
        let sym_path = dir_sym.as_str();
        let s1 = cache
            .resolve_with_now(OsStr::new("cargo"), Some(sym_path), true, stable_now)
            .unwrap();
        assert_eq!(s1.canonical.as_deref(), Some(target1.as_std_path()));
        assert_eq!(s1.link_target.as_deref(), Some(target1.as_std_path()));

        std::fs::remove_file(&sym_cargo).unwrap();
        std::os::unix::fs::symlink(&target2, &sym_cargo).unwrap();
        let s2 = cache
            .resolve_with_now(OsStr::new("cargo"), Some(sym_path), true, stable_now)
            .unwrap();
        assert_eq!(s2.canonical.as_deref(), Some(target2.as_std_path()));
        assert_eq!(s2.link_target.as_deref(), Some(target2.as_std_path()));
    }

    #[test]
    fn config_and_ancestor_dedup_parity() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo = root.join("repo");
        let proj = repo.join("crates/app");
        let xdg = root.join("xdg");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&proj).unwrap();

        // 1. `find_git_repo_from_canonical` matches `find_git_repo` on regular repo and non-git dir.
        let fast_git = find_git_repo_from_canonical(&proj).unwrap();
        let full_git = find_git_repo(&proj).unwrap();
        assert_eq!(fast_git.root, full_git.root);
        assert_eq!(fast_git.raw_root, full_git.raw_root);
        assert_eq!(fast_git.common_dir, full_git.common_dir);

        let non_git = root.join("outside");
        std::fs::create_dir_all(&non_git).unwrap();
        assert_eq!(
            find_git_repo_from_canonical(&non_git).is_some(),
            find_git_repo(&non_git).is_some()
        );

        // 2. `read_optional_for_cache` parity: regular, missing, directory, symlink.
        let reg = proj.join("rust-toolchain.toml");
        std::fs::write(&reg, "[toolchain]\nchannel = \"1.95.0\"\n").unwrap();
        let mut portable = true;
        assert_eq!(
            read_optional_for_cache(reg.as_std_path(), &mut portable),
            Some(Some(b"[toolchain]\nchannel = \"1.95.0\"\n".to_vec()))
        );
        assert!(portable);
        assert_eq!(
            read_optional_for_cache(proj.join("rust-toolchain").as_std_path(), &mut portable),
            Some(None)
        );
        assert!(portable);
        let dir_as_file = proj.join("dir-entry");
        std::fs::create_dir_all(&dir_as_file).unwrap();
        assert_eq!(
            read_optional_for_cache(dir_as_file.as_std_path(), &mut portable),
            None
        );

        #[cfg(unix)]
        {
            let sym = proj.join("rust-toolchain-sym");
            std::os::unix::fs::symlink(&reg, &sym).unwrap();
            let mut sym_portable = true;
            assert_eq!(
                read_optional_for_cache(sym.as_std_path(), &mut sym_portable),
                Some(Some(b"[toolchain]\nchannel = \"1.95.0\"\n".to_vec()))
            );
            assert!(!sym_portable);
        }

        // 3. `native_binary_identity_from_canonical` matches `native_binary_identity_at`.
        if let Ok(exe) = std::env::current_exe()
            && let Ok(canon) = std::fs::canonicalize(&exe)
        {
            assert_eq!(
                native_binary_identity_from_canonical(&exe, &canon),
                native_binary_identity_at(&exe)
            );
        }

        // 4. `SharedEnvCtx` cache-root gating skips missing roots on read and
        // discovers newly written buckets after `cache_dirs` marks roots written.
        let env: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
            ("HOME".into(), root.as_str().into()),
        ]);
        let adapter = CargoAdapter::new(&proj);
        let ctx = adapter.shared_ctx(&env);
        assert!(
            ctx.cache_dirs_existing(&env, CARGO_PROBE_CACHE_BUCKET, true)
                .is_empty()
        );
        let write_dirs = ctx.cache_dirs(&env, CARGO_PROBE_CACHE_BUCKET, true);
        assert!(!write_dirs.is_empty());
        std::fs::create_dir_all(&write_dirs[0]).unwrap();
        assert_eq!(
            ctx.cache_dirs_existing(&env, CARGO_PROBE_CACHE_BUCKET, true),
            vec![write_dirs[0].clone()]
        );
    }

    #[test]
    fn dot_cargo_dir_cache_memoizes_enoent_and_invalidates_on_stat_change() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();

        // Use a future clock (+10s) so the freshly created tempdir is non-racy
        // without sleeping in unit tests.
        let now = now_unix_timespec().unwrap();
        let future = Some((now.0 + 10, now.1));

        // 1. Cold miss -> Absent (ENOENT) stored in cache; second call hits cache.
        let hits_before = DOT_CARGO_CACHE_HITS.load(Ordering::Relaxed);
        assert_eq!(
            probe_dot_cargo_dir_at(&sub, future),
            DotCargoDirProbe::Absent
        );
        assert_eq!(
            probe_dot_cargo_dir_at(&sub, future),
            DotCargoDirProbe::Absent
        );
        assert!(
            DOT_CARGO_CACHE_HITS.load(Ordering::Relaxed) > hits_before,
            "second probe on unchanged non-racy dir must hit DOT_CARGO_DIR_CACHE"
        );

        // 2. Creating `<sub/.cargo>` bumps `<sub`'s mtime/ctime -> invalidates immediately.
        std::fs::create_dir(sub.join(".cargo")).unwrap();
        let future2 = Some((now.0 + 20, now.1));
        assert_eq!(probe_dot_cargo_dir_at(&sub, future2), DotCargoDirProbe::Dir);
        let hits_dir = DOT_CARGO_CACHE_HITS.load(Ordering::Relaxed);
        assert_eq!(probe_dot_cargo_dir_at(&sub, future2), DotCargoDirProbe::Dir);
        assert!(
            DOT_CARGO_CACHE_HITS.load(Ordering::Relaxed) > hits_dir,
            "Dir entry must also be memoized on unchanged non-racy dir"
        );

        // 3. Removing `<sub/.cargo>` invalidates back to Absent.
        std::fs::remove_dir(sub.join(".cargo")).unwrap();
        let future3 = Some((now.0 + 30, now.1));
        assert_eq!(
            probe_dot_cargo_dir_at(&sub, future3),
            DotCargoDirProbe::Absent
        );

        // 4. Symlinked `<sub/.cargo>` invalidates Absent once mtime ticks and is never cached.
        #[cfg(unix)]
        {
            std::thread::sleep(std::time::Duration::from_millis(20));
            let ext = root.join("ext-cargo");
            std::fs::create_dir(&ext).unwrap();
            std::os::unix::fs::symlink(&ext, sub.join(".cargo")).unwrap();
            let future4 = Some((now.0 + 40, now.1));
            let misses_before = DOT_CARGO_CACHE_MISSES.load(Ordering::Relaxed);
            assert_eq!(
                probe_dot_cargo_dir_at(&sub, future4),
                DotCargoDirProbe::SymlinkDir
            );
            assert_eq!(
                probe_dot_cargo_dir_at(&sub, future4),
                DotCargoDirProbe::SymlinkDir
            );
            assert!(
                DOT_CARGO_CACHE_MISSES.load(Ordering::Relaxed) >= misses_before + 2,
                "symlinked .cargo must never be cached"
            );
        }
    }

    #[test]
    fn cargo_bin_cache_cross_reuses_require_executable_and_dedups_duplicate_path_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let dir1 = tmp.path().join("d1");
        let dir2 = tmp.path().join("d2");
        let dir3 = tmp.path().join("d3");
        std::fs::create_dir_all(&dir1).unwrap();
        std::fs::create_dir_all(&dir2).unwrap();
        std::fs::create_dir_all(&dir3).unwrap();

        let exe_bin = dir2.join("fake-cargo");
        std::fs::write(&exe_bin, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&exe_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let now = now_unix_timespec().unwrap();
        let future = Some((now.0 + 10, now.1));
        let sep = if cfg!(windows) { ";" } else { ":" };
        // Duplicate `dir1` entries + executable in `dir2`.
        let path_dup = format!(
            "{}{sep}{}{sep}{}",
            dir1.display(),
            dir1.display(),
            dir2.display()
        );

        // 1. `require_executable = false` populates cache; `require_executable = true`
        // reuses it with 0 extra misses.
        let cache = CargoBinCache::default();
        let e_false = cache
            .resolve_with_now(OsStr::new("fake-cargo"), Some(&path_dup), false, future)
            .unwrap();
        assert_eq!(e_false.resolved, exe_bin);
        assert!(e_false.is_executable);
        assert_eq!(cache.miss_count.load(Ordering::Relaxed), 1);

        let e_true = cache
            .resolve_with_now(OsStr::new("fake-cargo"), Some(&path_dup), true, future)
            .unwrap();
        assert_eq!(e_true.resolved, exe_bin);
        assert_eq!(
            cache.miss_count.load(Ordering::Relaxed),
            1,
            "require_executable=true must reuse fresh executable require_executable=false entry"
        );

        // 2. Reverse direction (`true` -> `false`) also reuses when no
        // non-executable file was skipped ahead of the executable.
        let cache_rev = CargoBinCache::default();
        let r_true = cache_rev
            .resolve_with_now(OsStr::new("fake-cargo"), Some(&path_dup), true, future)
            .unwrap();
        let r_false = cache_rev
            .resolve_with_now(OsStr::new("fake-cargo"), Some(&path_dup), false, future)
            .unwrap();
        assert_eq!(r_true.resolved, r_false.resolved);
        assert_eq!(cache_rev.miss_count.load(Ordering::Relaxed), 1);

        // 3. Fail-closed: when an earlier dir holds a NON-executable regular file,
        // `require_executable = false` and `true` must return different binaries
        // and must NOT cross-reuse each other.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let non_exe = dir3.join("shadow-cargo");
            std::fs::write(&non_exe, "not executable").unwrap();
            std::fs::set_permissions(&non_exe, std::fs::Permissions::from_mode(0o644)).unwrap();
            let real_exe = dir2.join("shadow-cargo");
            std::fs::write(&real_exe, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&real_exe, std::fs::Permissions::from_mode(0o755)).unwrap();

            let path_shadow = format!("{}{sep}{}", dir3.display(), dir2.display());
            let cache_s = CargoBinCache::default();
            let s_false = cache_s
                .resolve_with_now(
                    OsStr::new("shadow-cargo"),
                    Some(&path_shadow),
                    false,
                    future,
                )
                .unwrap();
            assert_eq!(s_false.resolved, non_exe);
            assert!(!s_false.is_executable);

            let s_true = cache_s
                .resolve_with_now(OsStr::new("shadow-cargo"), Some(&path_shadow), true, future)
                .unwrap();
            assert_eq!(s_true.resolved, real_exe);
            assert!(s_true.is_executable);
            assert_eq!(cache_s.miss_count.load(Ordering::Relaxed), 2);

            // And reverse (`true` first, then `false`) must also return distinct entries.
            let cache_s2 = CargoBinCache::default();
            let s2_true = cache_s2
                .resolve_with_now(OsStr::new("shadow-cargo"), Some(&path_shadow), true, future)
                .unwrap();
            let s2_false = cache_s2
                .resolve_with_now(
                    OsStr::new("shadow-cargo"),
                    Some(&path_shadow),
                    false,
                    future,
                )
                .unwrap();
            assert_eq!(s2_true.resolved, real_exe);
            assert_eq!(s2_false.resolved, non_exe);
            assert_eq!(cache_s2.miss_count.load(Ordering::Relaxed), 2);
        }
    }

    #[test]
    fn cargo_home_config_absence_cache_memoizes_and_invalidates_on_edit() {
        let tmp = tempfile::tempdir().unwrap();
        let ch = tmp.path().join("cargo-home");
        std::fs::create_dir_all(&ch).unwrap();

        let now = now_unix_timespec().unwrap();
        let future = Some((now.0 + 10, now.1));

        // 1. First probe observes both config.toml and config absent and caches.
        let entries1 = probe_cargo_home_configs_at(&ch, future);
        assert!(
            entries1
                .iter()
                .all(|(_, _, r)| matches!(r, Err(e) if e.kind() == std::io::ErrorKind::NotFound))
        );
        let hits_before = CARGO_HOME_CONFIG_CACHE_HITS.load(Ordering::Relaxed);
        let entries2 = probe_cargo_home_configs_at(&ch, future);
        assert!(entries2.is_empty());
        assert!(
            CARGO_HOME_CONFIG_CACHE_HITS.load(Ordering::Relaxed) > hits_before,
            "unchanged non-racy CARGO_HOME must hit absence cache"
        );

        // 2. Creating `$CARGO_HOME/config.toml` bumps dir mtime/ctime -> invalidates immediately.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(ch.join("config.toml"), "[build]\nrustflags = []\n").unwrap();
        let future2 = Some((now.0 + 20, now.1));
        let entries3 = probe_cargo_home_configs_at(&ch, future2);
        assert!(
            entries3
                .iter()
                .any(|(n, _, r)| *n == "config.toml" && r.is_ok()),
            "creating config.toml in CARGO_HOME must invalidate absence cache"
        );

        // 3. Absent `<parent>/.cargo` reuses `probe_dot_cargo_dir_at` with 0 config ENOENTs.
        let parent = Utf8PathBuf::from_path_buf(tmp.path().join("home-no-dot-cargo")).unwrap();
        std::fs::create_dir_all(&parent).unwrap();
        let absent_ch = parent.join(".cargo");
        let misses_before = CARGO_HOME_CONFIG_CACHE_MISSES.load(Ordering::Relaxed);
        let entries4 = probe_cargo_home_configs_at(absent_ch.as_std_path(), future2);
        assert!(entries4.is_empty());
        assert_eq!(
            CARGO_HOME_CONFIG_CACHE_MISSES.load(Ordering::Relaxed),
            misses_before,
            "absent <home>/.cargo should short-circuit via dot_cargo_dir_cache"
        );
    }

    #[test]
    fn dot_cargo_dir_cache_singleflight_coalesces_concurrent_threads() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = Utf8PathBuf::from_path_buf(tmp.path().join("sf-dir")).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let now = now_unix_timespec().unwrap();
        let future = Some((now.0 + 10, now.1));

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let results: Vec<DotCargoDirProbe> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    let b = std::sync::Arc::clone(&barrier);
                    let d = dir.clone();
                    s.spawn(move || {
                        b.wait();
                        probe_dot_cargo_dir_at(&d, future)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(results.iter().all(|r| *r == DotCargoDirProbe::Absent));
    }

    #[cfg(unix)]
    #[test]
    fn direct_toolchain_skips_toolchains_readdir_and_fails_closed_on_ambiguity() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let rustup_home = root.join("rustup");
        let bin_dir = root.join("bin");
        let proj = root.join("repo/app");
        std::fs::create_dir_all(root.join("repo/.git")).unwrap();
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();

        // Fake rustup proxy with symlinked `cargo` and `rustc`.
        let rustup_bin = bin_dir.join("rustup");
        std::fs::write(&rustup_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&rustup_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("rustup", bin_dir.join("cargo")).unwrap();
        std::os::unix::fs::symlink("rustup", bin_dir.join("rustc")).unwrap();

        // Install `1.95.0-x86_64-unknown-linux-gnu` plus a second unrelated toolchain.
        let tc_name = "1.95.0-x86_64-unknown-linux-gnu";
        let tc_root = rustup_home.join("toolchains").join(tc_name);
        std::fs::create_dir_all(tc_root.join("bin")).unwrap();
        std::fs::create_dir_all(tc_root.join("lib/rustlib")).unwrap();
        for tool in ["cargo", "rustc"] {
            let p = tc_root.join("bin").join(tool);
            std::fs::write(&p, b"#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(
            rustup_home.join("settings.toml"),
            "version = \"12\"\ndefault_toolchain = \"1.101.0-x86_64-unknown-linux-gnu\"\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.95.0\"\n",
        )
        .unwrap();

        let env: ChildEnv = Some(vec![
            (OsString::from("PATH"), OsString::from(bin_dir.as_str())),
            (
                OsString::from("RUSTUP_HOME"),
                OsString::from(rustup_home.as_str()),
            ),
            (
                OsString::from("CARGO_HOME"),
                OsString::from(root.join("cargo-home").as_str()),
            ),
        ]);
        let adapter = CargoAdapter::new(&proj);
        let ctx = adapter.shared_ctx(&env);

        // 1. Direct toolchain resolves `1.95.0-x86_64-unknown-linux-gnu` WITHOUT
        // triggering lazy `read_dir(toolchains/)`, and populates `PrecomputedDirStats`
        // including `cargo_stat` and `rustc_stat`.
        let direct = ctx
            .direct_toolchain(&env)
            .expect("pinned installed channel must resolve directly");
        assert_eq!(direct.toolchain_name, tc_name);
        assert!(
            ctx.rustup_fast(&env)
                .unwrap()
                .installed_names
                .get()
                .is_none(),
            "resolving pinned channel with known host must not scan toolchains/"
        );
        let stats = direct
            .dir_stats
            .as_ref()
            .expect("direct toolchain must populate PrecomputedDirStats");
        assert!(stats.cargo_stat.is_some());
        assert!(stats.rustc_stat.is_some());

        // 2. Ambiguity fail-closed: if BOTH `toolchains/1.95.0` AND
        // `toolchains/1.95.0-x86_64-unknown-linux-gnu` exist, return `None`.
        let exact_tc = rustup_home.join("toolchains/1.95.0");
        std::fs::create_dir_all(exact_tc.join("bin")).unwrap();
        let adapter2 = CargoAdapter::new(&proj);
        assert!(
            adapter2.shared_ctx(&env).direct_toolchain(&env).is_none(),
            "existence of both exact `1.95.0` and `1.95.0-<host>` must fail closed"
        );
        std::fs::remove_dir_all(&exact_tc).unwrap();

        // 3. Malformed `settings.toml` must fail closed immediately (not reuse stale cache).
        std::fs::write(rustup_home.join("settings.toml"), "[[[invalid toml\n").unwrap();
        let adapter3 = CargoAdapter::new(&proj);
        assert!(
            adapter3.shared_ctx(&env).direct_toolchain(&env).is_none(),
            "malformed settings.toml must fail closed"
        );
    }

    #[test]
    fn lazy_cargo_configs_hash_material_matches_unmemoized_for_inside_and_outside_cargo_home() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo = root.join("repo");
        let proj = repo.join("app");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&proj).unwrap();

        // Outside clone: portable = true.
        let ch_out = root.join("cargo-home");
        std::fs::create_dir_all(&ch_out).unwrap();
        let env_out: ChildEnv = Some(vec![(
            OsString::from("CARGO_HOME"),
            OsString::from(ch_out.as_str()),
        )]);
        let adapter_out = CargoAdapter::new(&proj);
        let ctx_out = adapter_out.shared_ctx(&env_out);
        let cfg_out = ctx_out.cargo_configs(&env_out);
        let direct_out = CargoConfigsCtx::compute(&proj, &proj, &repo, &env_out);
        assert_eq!(cfg_out.hash_material(None), direct_out.hash_material(None));
        assert!(cfg_out.hash_material(None).unwrap().1);

        // Inside clone: portable = false.
        let ch_in = repo.join(".cargo-inside");
        std::fs::create_dir_all(&ch_in).unwrap();
        let env_in: ChildEnv = Some(vec![(
            OsString::from("CARGO_HOME"),
            OsString::from(ch_in.as_str()),
        )]);
        let adapter_in = CargoAdapter::new(&proj);
        let ctx_in = adapter_in.shared_ctx(&env_in);
        let cfg_in = ctx_in.cargo_configs(&env_in);
        let direct_in = CargoConfigsCtx::compute(&proj, &proj, &repo, &env_in);
        assert_eq!(cfg_in.hash_material(None), direct_in.hash_material(None));
        assert!(!cfg_in.hash_material(None).unwrap().1);
    }

    #[test]
    fn value_single_flight_coalesces_concurrent_callers_and_recovers_on_panic() {
        use std::sync::Barrier;
        use std::sync::atomic::AtomicUsize;

        let sf: ValueSingleFlight<String, usize> = ValueSingleFlight::new();
        // Uncontended fast path (zero waiters).
        assert_eq!(sf.run_or_wait("solo".to_owned(), || 42), 42);

        // Concurrent coalescing: 4 threads share a key -> compute runs once.
        let calls = AtomicUsize::new(0);
        let started = Barrier::new(2);
        let release = Barrier::new(2);
        std::thread::scope(|s| {
            let leader = s.spawn(|| {
                sf.run_or_wait("shared".to_owned(), || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    started.wait();
                    release.wait();
                    99
                })
            });
            started.wait();
            let waiters: Vec<_> = (0..3)
                .map(|_| {
                    s.spawn(|| {
                        sf.run_or_wait("shared".to_owned(), || {
                            calls.fetch_add(1, Ordering::SeqCst);
                            123
                        })
                    })
                })
                .collect();
            // Wait deterministically until all 3 waiters have attached to the
            // in-flight slot before releasing the leader.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while sf.waiter_count(&"shared".to_owned()) < 3 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for singleflight waiters to attach"
                );
                std::thread::yield_now();
            }
            release.wait();
            assert_eq!(leader.join().unwrap(), 99);
            for w in waiters {
                assert_eq!(w.join().unwrap(), 99);
            }
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Panic recovery: if the leader panics, waiters wake and fall back cleanly.
        let started_p = Barrier::new(2);
        let release_p = Barrier::new(2);
        std::thread::scope(|s| {
            let leader = s.spawn(|| {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    sf.run_or_wait("panic-key".to_owned(), || {
                        started_p.wait();
                        release_p.wait();
                        panic!("simulated leader failure");
                    })
                }));
            });
            started_p.wait();
            let waiter = s.spawn(|| sf.run_or_wait("panic-key".to_owned(), || 777));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while sf.waiter_count(&"panic-key".to_owned()) < 1 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for panic-recovery waiter to attach"
                );
                std::thread::yield_now();
            }
            release_p.wait();
            leader.join().unwrap();
            assert_eq!(waiter.join().unwrap(), 777);
        });
    }

    #[cfg(unix)]
    #[test]
    fn cargo_config_and_toolchain_caches_invalidate_on_env_edit_delete_and_symlink() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let above_repo = root.join("parent-above-repo");
        let repo = above_repo.join("repo");
        let proj = repo.join("ws");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&proj).unwrap();

        // 1. Ancestor `.cargo/config.toml` ABOVE `repo_root` must still be discovered
        // (preserving Cargo's walk-to-`/` semantics) and invalidate on edit/delete/symlink.
        let above_cfg_dir = above_repo.join(".cargo");
        std::fs::create_dir_all(&above_cfg_dir).unwrap();
        let above_cfg = above_cfg_dir.join("config.toml");
        std::fs::write(
            &above_cfg,
            "[build]\nrustflags = [\"-C\", \"opt-level=1\"]\n",
        )
        .unwrap();

        let ch1 = root.join("cargo-home-1");
        let ch2 = root.join("cargo-home-2");
        std::fs::create_dir_all(&ch1).unwrap();
        std::fs::create_dir_all(&ch2).unwrap();
        std::fs::write(ch2.join("config.toml"), "[build]\njobs = 2\n").unwrap();

        let env_ch1: ChildEnv = Some(vec![(
            OsString::from("CARGO_HOME"),
            OsString::from(ch1.as_str()),
        )]);
        let env_ch2: ChildEnv = Some(vec![(
            OsString::from("CARGO_HOME"),
            OsString::from(ch2.as_str()),
        )]);

        let a1 = CargoAdapter::new(&proj);
        let ctx1 = a1.shared_ctx(&env_ch1);
        let cfg1 = ctx1.cargo_configs(&env_ch1);
        assert!(
            cfg1.files.iter().any(|f| f.path == above_cfg),
            "ancestor .cargo/config.toml above repo_root must be discovered"
        );
        let h1 = cfg1.hash_material(None).unwrap();

        // Editing the ancestor config changes hash_material immediately.
        std::fs::write(
            &above_cfg,
            "[build]\nrustflags = [\"-C\", \"opt-level=2\"]\n",
        )
        .unwrap();
        let a2 = CargoAdapter::new(&proj);
        let ctx2 = a2.shared_ctx(&env_ch1);
        let h2 = ctx2.cargo_configs(&env_ch1).hash_material(None).unwrap();
        assert_ne!(
            h1, h2,
            "edited ancestor .cargo/config.toml must invalidate cache"
        );

        // Switching CARGO_HOME picks up ch2/config.toml immediately.
        let a3 = CargoAdapter::new(&proj);
        let ctx3 = a3.shared_ctx(&env_ch2);
        let cfg_ch2 = ctx3.cargo_configs(&env_ch2);
        assert!(
            cfg_ch2
                .files
                .iter()
                .any(|f| f.path == ch2.join("config.toml"))
        );

        // Replacing ancestor config with a symlink must not reuse the cached regular-file entry.
        let sym_target = root.join("sym-config.toml");
        std::fs::write(
            &sym_target,
            "[build]\nrustflags = [\"-C\", \"opt-level=3\"]\n",
        )
        .unwrap();
        std::fs::remove_file(&above_cfg).unwrap();
        std::os::unix::fs::symlink(&sym_target, &above_cfg).unwrap();
        let a4 = CargoAdapter::new(&proj);
        let ctx4 = a4.shared_ctx(&env_ch1);
        let h4 = ctx4.cargo_configs(&env_ch1).hash_material(None).unwrap();
        assert_ne!(
            h2, h4,
            "symlinked .cargo/config.toml must invalidate cached entry"
        );

        // Deleting ancestor config removes it from discovered configs.
        std::fs::remove_file(&above_cfg).unwrap();
        let a5 = CargoAdapter::new(&proj);
        let ctx5 = a5.shared_ctx(&env_ch1);
        assert!(
            !ctx5
                .cargo_configs(&env_ch1)
                .files
                .iter()
                .any(|f| f.path == above_cfg),
            "deleted .cargo/config.toml must disappear immediately"
        );

        // 2. Direct toolchain cache invalidation across RUSTUP_TOOLCHAIN, RUSTUP_HOME,
        // RUSTC/CARGO env overrides, and rust-toolchain.toml edits.
        let bin_dir = root.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let rustup_bin = bin_dir.join("rustup");
        std::fs::write(&rustup_bin, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&rustup_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("rustup", bin_dir.join("cargo")).unwrap();
        std::os::unix::fs::symlink("rustup", bin_dir.join("rustc")).unwrap();

        let make_tc = |rustup_home: &Utf8Path, name: &str| {
            let tc = rustup_home.join("toolchains").join(name);
            std::fs::create_dir_all(tc.join("bin")).unwrap();
            std::fs::create_dir_all(tc.join("lib/rustlib")).unwrap();
            for tool in ["cargo", "rustc"] {
                let p = tc.join("bin").join(tool);
                std::fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        };

        let rh1 = root.join("rustup-1");
        let rh2 = root.join("rustup-2");
        std::fs::create_dir_all(&rh1).unwrap();
        std::fs::create_dir_all(&rh2).unwrap();
        let host = "x86_64-unknown-linux-gnu";
        std::fs::write(
            rh1.join("settings.toml"),
            format!("version = \"12\"\ndefault_host_triple = \"{host}\"\ndefault_toolchain = \"1.95.0-{host}\"\n"),
        )
        .unwrap();
        std::fs::write(
            rh2.join("settings.toml"),
            format!("version = \"12\"\ndefault_host_triple = \"{host}\"\ndefault_toolchain = \"1.96.0-{host}\"\n"),
        )
        .unwrap();
        make_tc(&rh1, &format!("1.95.0-{host}"));
        make_tc(&rh1, &format!("1.96.0-{host}"));
        make_tc(&rh2, &format!("1.96.0-{host}"));

        std::fs::write(
            proj.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.95.0\"\n",
        )
        .unwrap();

        let base_env: ChildEnv = Some(vec![
            (OsString::from("PATH"), OsString::from(bin_dir.as_str())),
            (OsString::from("RUSTUP_HOME"), OsString::from(rh1.as_str())),
            (OsString::from("CARGO_HOME"), OsString::from(ch1.as_str())),
        ]);
        let ad1 = CargoAdapter::new(&proj);
        let ctx_d1 = ad1.shared_ctx(&base_env);
        let d1 = ctx_d1
            .direct_toolchain(&base_env)
            .expect("1.95.0 must resolve");
        assert_eq!(d1.toolchain_name, format!("1.95.0-{host}"));

        // RUSTUP_TOOLCHAIN override switches immediately.
        let mut override_vars = base_env.clone().unwrap();
        override_vars.push((OsString::from("RUSTUP_TOOLCHAIN"), OsString::from("1.96.0")));
        let env_ov: ChildEnv = Some(override_vars);
        let ad_ov = CargoAdapter::new(&proj);
        let ctx_ov = ad_ov.shared_ctx(&env_ov);
        let d_ov = ctx_ov
            .direct_toolchain(&env_ov)
            .expect("RUSTUP_TOOLCHAIN override must resolve 1.96.0");
        assert_eq!(d_ov.toolchain_name, format!("1.96.0-{host}"));

        // RUSTC env override must disable direct toolchain fail-closed.
        let mut rustc_vars = base_env.clone().unwrap();
        rustc_vars.push((OsString::from("RUSTC"), OsString::from("/usr/bin/rustc")));
        let env_rustc: ChildEnv = Some(rustc_vars);
        let ad_rustc = CargoAdapter::new(&proj);
        assert!(
            ad_rustc
                .shared_ctx(&env_rustc)
                .direct_toolchain(&env_rustc)
                .is_none(),
            "RUSTC override must fail closed"
        );

        // Editing rust-toolchain.toml switches resolved toolchain immediately.
        std::fs::write(
            proj.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.96.0\"\n",
        )
        .unwrap();
        let ad2 = CargoAdapter::new(&proj);
        let ctx_d2 = ad2.shared_ctx(&base_env);
        let d2 = ctx_d2
            .direct_toolchain(&base_env)
            .expect("edited rust-toolchain.toml must resolve 1.96.0");
        assert_eq!(d2.toolchain_name, format!("1.96.0-{host}"));

        // Switching RUSTUP_HOME resolves from rh2.
        let env_rh2: ChildEnv = Some(vec![
            (OsString::from("PATH"), OsString::from(bin_dir.as_str())),
            (OsString::from("RUSTUP_HOME"), OsString::from(rh2.as_str())),
            (OsString::from("CARGO_HOME"), OsString::from(ch1.as_str())),
        ]);
        let ad_rh2 = CargoAdapter::new(&proj);
        let ctx_rh2 = ad_rh2.shared_ctx(&env_rh2);
        let d_rh2 = ctx_rh2
            .direct_toolchain(&env_rh2)
            .expect("rh2 must resolve 1.96.0");
        assert!(d_rh2.sysroot.starts_with(&rh2));
    }

    #[cfg(unix)]
    #[test]
    fn lazy_xdg_cache_root_rejects_inside_clone_dotdot_and_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo = root.join("repo");
        let proj = repo.join("crates/app");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&proj).unwrap();

        let ext_xdg = root.join("ext-xdg");
        std::fs::create_dir_all(&ext_xdg).unwrap();
        let env_ext: ChildEnv = Some(vec![(
            OsString::from("XDG_CACHE_HOME"),
            OsString::from(ext_xdg.as_str()),
        )]);
        let a_ext = CargoAdapter::new(&proj);
        let ctx_ext = a_ext.shared_ctx(&env_ext);
        assert_eq!(
            ctx_ext.primary_xdg_cache_root(&env_ext),
            Some(ext_xdg.join("vci").as_path()),
            "external XDG_CACHE_HOME must be accepted"
        );

        // Direct path inside repo_root must be rejected fail-closed.
        let inside_xdg = repo.join("cache-inside");
        std::fs::create_dir_all(&inside_xdg).unwrap();
        let env_in: ChildEnv = Some(vec![(
            OsString::from("XDG_CACHE_HOME"),
            OsString::from(inside_xdg.as_str()),
        )]);
        let a_in = CargoAdapter::new(&proj);
        assert_eq!(
            a_in.shared_ctx(&env_in).explicit_xdg_cache_root(&env_in),
            None,
            "XDG_CACHE_HOME directly inside repo_root must be rejected"
        );

        // `..` traversal resolving inside repo_root must be rejected fail-closed.
        let dotdot_in = ext_xdg.join("../repo/cache-inside");
        let env_dd: ChildEnv = Some(vec![(
            OsString::from("XDG_CACHE_HOME"),
            OsString::from(dotdot_in.as_str()),
        )]);
        let a_dd = CargoAdapter::new(&proj);
        assert_eq!(
            a_dd.shared_ctx(&env_dd).explicit_xdg_cache_root(&env_dd),
            None,
            "XDG_CACHE_HOME resolving inside repo_root via `..` must be rejected"
        );

        // Symlink pointing inside repo_root (both existing and non-existent leaf) must be rejected.
        let sym_xdg = root.join("sym-to-repo");
        std::os::unix::fs::symlink(&inside_xdg, &sym_xdg).unwrap();
        for cand in [sym_xdg.clone(), sym_xdg.join("missing-subdir")] {
            let env_sym: ChildEnv = Some(vec![(
                OsString::from("XDG_CACHE_HOME"),
                OsString::from(cand.as_str()),
            )]);
            let a_sym = CargoAdapter::new(&proj);
            assert_eq!(
                a_sym.shared_ctx(&env_sym).explicit_xdg_cache_root(&env_sym),
                None,
                "symlinked XDG_CACHE_HOME pointing inside repo_root must be rejected: {cand}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn find_git_repo_direct_matches_canonical_for_plain_worktree_symlink_and_non_git() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();

        // 1. Plain repo
        let plain = root.join("plain");
        let plain_sub = plain.join("a/b");
        std::fs::create_dir_all(plain.join(".git")).unwrap();
        std::fs::create_dir_all(&plain_sub).unwrap();
        assert_eq!(
            find_git_repo_direct(&plain_sub),
            find_git_repo_from_canonical(&plain_sub)
        );
        assert_eq!(find_git_repo_direct(&plain_sub).unwrap().root, plain);

        // 2. Linked worktree (`.git` file + `commondir`)
        let main_git = root.join("main-repo/.git");
        let wt_git = main_git.join("worktrees/wt1");
        std::fs::create_dir_all(&wt_git).unwrap();
        std::fs::write(wt_git.join("commondir"), "../..\n").unwrap();
        let wt = root.join("wt1");
        let wt_sub = wt.join("pkg");
        std::fs::create_dir_all(&wt_sub).unwrap();
        std::fs::write(wt.join(".git"), format!("gitdir: {wt_git}\n")).unwrap();
        assert_eq!(
            find_git_repo_direct(&wt_sub),
            find_git_repo_from_canonical(&wt_sub)
        );

        // 3. Symlinked `.git`
        let real_git = root.join("real-git");
        std::fs::create_dir_all(&real_git).unwrap();
        let sym_repo = root.join("sym-repo");
        let sym_sub = sym_repo.join("sub");
        std::fs::create_dir_all(&sym_sub).unwrap();
        std::os::unix::fs::symlink(&real_git, sym_repo.join(".git")).unwrap();
        assert_eq!(
            find_git_repo_direct(&sym_sub),
            find_git_repo_from_canonical(&sym_sub)
        );

        // 4. Non-git directory (matches canonical lookup)
        let non_git = root.join("no-git/sub");
        std::fs::create_dir_all(&non_git).unwrap();
        assert_eq!(
            find_git_repo_direct(&non_git),
            find_git_repo_from_canonical(&non_git)
        );
    }

    #[cfg(unix)]
    #[test]
    fn ancestor_probe_cache_handles_nested_git_worktrees_symlinks_and_dangling_git() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();

        // 1. Nested `.git` repo inside an outer `.git` repo: containment must
        //    resolve to the innermost nested repo root without missing it, and
        //    paths in the outer repo outside the nested repo must be outside.
        let outer = root.join("outer");
        let nested = outer.join("nested");
        let nested_ws = nested.join("crates/app");
        let outer_sibling = outer.join("other-cache");
        let nested_cache = nested.join("inside-cache");
        std::fs::create_dir_all(outer.join(".git")).unwrap();
        std::fs::create_dir_all(nested.join(".git")).unwrap();
        std::fs::create_dir_all(&nested_ws).unwrap();
        std::fs::create_dir_all(&outer_sibling).unwrap();
        std::fs::create_dir_all(&nested_cache).unwrap();

        let anc_nested = AncestorProbeCache::new(&nested_ws, &nested_ws);
        assert!(
            anc_nested.is_canon_inside_clone_lazy(nested_cache.as_std_path()),
            "path inside nested repo root must be treated as inside clone"
        );
        assert!(
            !anc_nested.is_canon_inside_clone_lazy(outer_sibling.as_std_path()),
            "path in outer repo outside nested repo root must be outside nested clone"
        );
        assert!(
            !anc_nested.is_canon_inside_clone_lazy(Path::new("/usr/local/rustup")),
            "shallow-LCA path outside clone must be outside"
        );
        assert_eq!(anc_nested.repo_root(), nested.as_path());
        // `repo_root()` / `is_canon_inside_clone_lazy()` must not eagerly read `commondir`.
        assert!(anc_nested.git_repo.get().is_none());
        assert_eq!(
            anc_nested.git_repo().unwrap().common_dir,
            nested.join(".git")
        );

        // 2. Linked worktree (`.git` file pointing to `main/.git/worktrees/wt1`):
        //    `repo_root()` resolves to the worktree root and `git_repo().common_dir`
        //    resolves to `main/.git`.
        let main_git = root.join("main-repo/.git");
        let wt_git = main_git.join("worktrees/wt1");
        std::fs::create_dir_all(&wt_git).unwrap();
        std::fs::write(wt_git.join("commondir"), "../..\n").unwrap();
        let wt = root.join("wt1");
        let wt_ws = wt.join("pkg");
        let wt_inside = wt.join("cache-in-wt");
        let wt_outside = root.join("outside-wt");
        std::fs::create_dir_all(&wt_ws).unwrap();
        std::fs::create_dir_all(&wt_inside).unwrap();
        std::fs::create_dir_all(&wt_outside).unwrap();
        std::fs::write(wt.join(".git"), format!("gitdir: {wt_git}\n")).unwrap();

        let anc_wt = AncestorProbeCache::new(&wt_ws, &wt_ws);
        assert!(anc_wt.is_canon_inside_clone_lazy(wt_inside.as_std_path()));
        assert!(!anc_wt.is_canon_inside_clone_lazy(wt_outside.as_std_path()));
        assert_eq!(anc_wt.repo_root(), wt.as_path());
        assert_eq!(anc_wt.git_repo().unwrap().common_dir, main_git);

        // 3. Dangling `.git` symlink inside a real repo must fall back cleanly
        //    to the enclosing real `.git` directory.
        let dangling_repo = root.join("dangling-repo");
        let dangling_sub = dangling_repo.join("sub");
        let dangling_ws = dangling_sub.join("pkg");
        std::fs::create_dir_all(dangling_repo.join(".git")).unwrap();
        std::fs::create_dir_all(&dangling_ws).unwrap();
        std::os::unix::fs::symlink(root.join("does-not-exist"), dangling_sub.join(".git")).unwrap();

        let anc_dangling = AncestorProbeCache::new(&dangling_ws, &dangling_ws);
        assert_eq!(anc_dangling.repo_root(), dangling_repo.as_path());
        assert!(anc_dangling.is_canon_inside_clone_lazy(dangling_repo.join("other").as_std_path()));
        assert!(!anc_dangling.is_canon_inside_clone_lazy(wt_outside.as_std_path()));
    }

    #[cfg(unix)]
    #[test]
    fn probe_wave_memoizes_within_wave_and_evicts_dropped_scopes_for_dot_cargo_and_buckets() {
        let tmp_a = tempfile::tempdir().unwrap();
        let tmp_b = tempfile::tempdir().unwrap();
        let root_a = Utf8PathBuf::from_path_buf(tmp_a.path().canonicalize().unwrap()).unwrap();
        let root_b = Utf8PathBuf::from_path_buf(tmp_b.path().canonicalize().unwrap()).unwrap();

        let repo_a = root_a.join("repo");
        let ws_a1 = repo_a.join("demo/ws1");
        let ws_a2 = repo_a.join("demo/ws2");
        let xdg_a = root_a.join("xdg");
        let xdg_a_vci = xdg_a.join("vci");
        std::fs::create_dir_all(repo_a.join(".git")).unwrap();
        std::fs::create_dir_all(&ws_a1).unwrap();
        std::fs::create_dir_all(&ws_a2).unwrap();
        std::fs::create_dir_all(&xdg_a_vci).unwrap();

        let repo_b = root_b.join("repo");
        let ws_b = repo_b.join("ws");
        let xdg_b = root_b.join("xdg");
        std::fs::create_dir_all(repo_b.join(".git")).unwrap();
        std::fs::create_dir_all(&ws_b).unwrap();
        std::fs::create_dir_all(&xdg_b).unwrap();

        let env_a: ChildEnv = Some(vec![("XDG_CACHE_HOME".into(), xdg_a.as_str().into())]);
        let env_b: ChildEnv = Some(vec![("XDG_CACHE_HOME".into(), xdg_b.as_str().into())]);

        // Hold an unrelated concurrent scope B (simulating a parallel test).
        let guard_b = CargoWaveGuard::enter(&ws_b, OsStr::new("cargo"), &env_b);
        {
            let _guard_a1 = CargoWaveGuard::enter(&ws_a1, OsStr::new("cargo"), &env_a);
            let _guard_a2 = CargoWaveGuard::enter(&ws_a2, OsStr::new("cargo"), &env_a);

            // Within the active wave, shared `.cargo`, `.git`, and cache bucket probes populate wave state.
            assert_eq!(
                probe_dot_cargo_dir_shared(&repo_a),
                DotCargoDirProbe::Absent
            );
            assert!(cargo_probe_wave().contains_dot_cargo(&repo_a));

            assert_eq!(
                probe_dot_git_entry_shared(&repo_a),
                DotGitEntryProbe::PlainDir
            );
            assert!(cargo_probe_wave().contains_dot_git(&repo_a));

            let ctx_a = SharedEnvCtx::compute(&ws_a1, &ws_a1, OsStr::new("cargo"), &env_a);
            assert_eq!(
                ctx_a.cache_dir_existing_for_root(&xdg_a_vci, CARGO_DIRECT_VERSIONS_CACHE_BUCKET),
                None
            );
            assert!(
                cargo_probe_wave()
                    .contains_cache_bucket(&xdg_a_vci, CARGO_DIRECT_VERSIONS_CACHE_BUCKET)
            );

            // `cache_dirs` write path must immediately invalidate cached bucket absence.
            let _ = ctx_a.cache_dirs(&env_a, CARGO_DIRECT_VERSIONS_CACHE_BUCKET, true);
            assert!(
                !cargo_probe_wave()
                    .contains_cache_bucket(&xdg_a_vci, CARGO_DIRECT_VERSIONS_CACHE_BUCKET)
            );
            // Re-populate bucket absence before dropping A's guards.
            assert_eq!(
                ctx_a.cache_dir_existing_for_root(&xdg_a_vci, CARGO_DIRECT_VERSIONS_CACHE_BUCKET),
                None
            );
            assert!(
                cargo_probe_wave()
                    .contains_cache_bucket(&xdg_a_vci, CARGO_DIRECT_VERSIONS_CACHE_BUCKET)
            );
        }

        // Even while unrelated scope B is STILL active, every entry owned only by A
        // must have been evicted immediately upon A's guard drops.
        assert!(!cargo_probe_wave().contains_dot_cargo(&repo_a));
        assert!(!cargo_probe_wave().contains_dot_git(&repo_a));
        assert!(
            !cargo_probe_wave()
                .contains_cache_bucket(&xdg_a_vci, CARGO_DIRECT_VERSIONS_CACHE_BUCKET)
        );

        // Mutating `.cargo` and cache buckets in A after A's wave ends must be
        // observed immediately by the next sequential call (even while B stays active).
        std::fs::create_dir_all(repo_a.join(".cargo")).unwrap();
        std::fs::create_dir_all(xdg_a_vci.join(CARGO_DIRECT_VERSIONS_CACHE_BUCKET)).unwrap();
        {
            let _guard_a_next = CargoWaveGuard::enter(&ws_a1, OsStr::new("cargo"), &env_a);
            assert_eq!(probe_dot_cargo_dir_shared(&repo_a), DotCargoDirProbe::Dir);
            let ctx_next = SharedEnvCtx::compute(&ws_a1, &ws_a1, OsStr::new("cargo"), &env_a);
            assert_eq!(
                ctx_next
                    .cache_dir_existing_for_root(&xdg_a_vci, CARGO_DIRECT_VERSIONS_CACHE_BUCKET),
                Some(xdg_a_vci.join(CARGO_DIRECT_VERSIONS_CACHE_BUCKET))
            );
        }

        // Removing `.cargo` again must also be seen immediately on the next wave.
        std::fs::remove_dir(repo_a.join(".cargo")).unwrap();
        {
            let _guard_a_del = CargoWaveGuard::enter(&ws_a1, OsStr::new("cargo"), &env_a);
            assert_eq!(
                probe_dot_cargo_dir_shared(&repo_a),
                DotCargoDirProbe::Absent
            );
        }
        drop(guard_b);
        assert!(!cargo_probe_wave().contains_dot_cargo(&repo_b));
    }

    #[cfg(unix)]
    #[test]
    fn multi_workspace_concurrent_wave_shares_direct_versions_bucket_and_isolates_rustflags() {
        let Some(ws_src) = std::env::current_dir().ok().and_then(|d| {
            d.ancestors()
                .map(|a| a.join("demo/cargo-app"))
                .find(|p| p.join("Cargo.toml").is_file())
        }) else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let repo = root.join("repo");
        let xdg = root.join("xdg");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();

        fn copy_dir_no_target(src: &Path, dst: &Path) {
            std::fs::create_dir_all(dst).unwrap();
            for entry in std::fs::read_dir(src).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name();
                if name == "target" {
                    continue;
                }
                let src_p = entry.path();
                let dst_p = dst.join(name);
                if entry.file_type().unwrap().is_dir() {
                    copy_dir_no_target(&src_p, &dst_p);
                } else {
                    std::fs::copy(&src_p, &dst_p).unwrap();
                }
            }
        }

        let mut workspaces = Vec::new();
        for idx in 0..4 {
            let ws = repo.join(format!("demo/ws-{idx}"));
            copy_dir_no_target(&ws_src, ws.as_std_path());
            workspaces.push(ws);
        }
        // Give workspace 3 its own `.cargo/config.toml` RUSTFLAGS to prove
        // shared toolchain/bucket probing still isolates per-workspace cfg.
        std::fs::create_dir_all(workspaces[3].join(".cargo")).unwrap();
        std::fs::write(
            workspaces[3].join(".cargo/config.toml"),
            "[build]\nrustflags = [\"--cfg\", \"vci_multi_ws_iso\"]\n",
        )
        .unwrap();

        let mut base_vars: Vec<(OsString, OsString)> = vec![
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
            ("CARGO_NET_OFFLINE".into(), "true".into()),
        ];
        for k in [
            "PATH",
            "HOME",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                base_vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(base_vars);

        // Wave 1 (cold XDG): 3 plain sibling workspaces run concurrently,
        // sharing `.git`/`.cargo`/bucket probes and coalescing the single
        // `cargo-direct-versions-v1` write without creating fallback buckets.
        let barrier1 = std::sync::Barrier::new(3);
        let plain_results: Vec<ToolVersions> = std::thread::scope(|sc| {
            let handles: Vec<_> = workspaces[..3]
                .iter()
                .map(|ws| {
                    let env_ref = &env;
                    let b_ref = &barrier1;
                    sc.spawn(move || {
                        let adapter = CargoAdapter::new(ws);
                        b_ref.wait();
                        let files = adapter.list_test_files(env_ref).unwrap();
                        assert!(!files.is_empty());
                        let tv = adapter.tool_versions_with_env(env_ref).unwrap();
                        adapter.flush_pending_cache_writes();
                        tv
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        for tv in &plain_results[1..] {
            assert_eq!(tv, &plain_results[0]);
        }

        // Eligible Linux x86_64 cold wave populates `cargo-direct-versions-v1`
        // without creating fallback `cargo-probe-v2` / `cargo-direct-tc-v1` dirs.
        let a0 = CargoAdapter::new(&workspaces[0]);
        let ctx0 = a0.shared_ctx(&env);
        let eligible = ctx0.direct_toolchain(&env).is_some_and(|d| {
            a0.direct_version_inspection_eligible(d, &env, &ctx0)
                .is_some()
        });
        if eligible {
            let dv_dir = xdg.join("vci").join(CARGO_DIRECT_VERSIONS_CACHE_BUCKET);
            assert!(
                dv_dir.is_dir(),
                "cold wave must populate cargo-direct-versions-v1"
            );
            assert!(
                !xdg.join("vci").join(CARGO_PROBE_CACHE_BUCKET).exists(),
                "eligible cold wave must not create fallback cargo-probe-v2"
            );
            assert!(
                !xdg.join("vci").join(CARGO_DIRECT_TC_CACHE_BUCKET).exists(),
                "eligible cold wave must not create fallback cargo-direct-tc-v1"
            );
        }

        // Wave 2 (warm XDG): all 4 workspaces run concurrently; workspace 3
        // reuses the shared `cargo-direct-versions-v1` entry while preserving
        // its per-workspace `.cargo/config.toml` RUSTFLAGS isolation.
        let barrier2 = std::sync::Barrier::new(4);
        let results: Vec<ToolVersions> = std::thread::scope(|sc| {
            let handles: Vec<_> = workspaces
                .iter()
                .map(|ws| {
                    let env_ref = &env;
                    let b_ref = &barrier2;
                    sc.spawn(move || {
                        let adapter = CargoAdapter::new(ws);
                        b_ref.wait();
                        let files = adapter.list_test_files(env_ref).unwrap();
                        assert!(!files.is_empty());
                        let tv = adapter.tool_versions_with_env(env_ref).unwrap();
                        adapter.flush_pending_cache_writes();
                        tv
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        for tv in &results[..3] {
            assert_eq!(tv, &plain_results[0]);
        }
        assert_eq!(results[3].runner, results[0].runner);
        assert_eq!(results[3].cargo, results[0].cargo);
        assert_eq!(results[3].rust_host, results[0].rust_host);
        assert!(!results[0].rust_cfg.iter().any(|c| c == "vci_multi_ws_iso"));
        assert!(
            results[3].rust_cfg.iter().any(|c| c == "vci_multi_ws_iso"),
            "workspace 3 must preserve its per-workspace .cargo/config.toml rustflags"
        );
        if eligible {
            assert!(
                !xdg.join("vci").join(CARGO_PROBE_CACHE_BUCKET).exists(),
                "warm custom-RUSTFLAGS wave must reuse cargo-direct-versions-v1 without cargo-probe-v2"
            );
        }

        // After the wave finishes, no wave entries for `repo` or `xdg` remain.
        assert!(!cargo_probe_wave().contains_dot_cargo(&repo));
        assert!(!cargo_probe_wave().contains_dot_cargo_configs(&repo));
        assert!(!cargo_probe_wave().contains_dot_git(&repo));
        assert!(
            !cargo_probe_wave()
                .contains_cache_bucket(&xdg.join("vci"), CARGO_DIRECT_VERSIONS_CACHE_BUCKET)
        );
        assert!(!cargo_probe_wave().contains_direct_versions_read(
            &xdg.join("vci").join(CARGO_DIRECT_VERSIONS_CACHE_BUCKET)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn dot_cargo_ancestor_wave_singleflight_deduplicates_concurrent_and_staggered_probes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let repo_a = root.join("repo-a");
        let repo_b = root.join("repo-b");
        std::fs::create_dir_all(repo_a.join(".git")).unwrap();
        std::fs::create_dir_all(repo_b.join(".git")).unwrap();
        let workspaces: Vec<Utf8PathBuf> = (0..4)
            .map(|i| {
                let ws = repo_a.join(format!("ws-{i}"));
                std::fs::create_dir_all(&ws).unwrap();
                ws
            })
            .collect();
        let ws_b = repo_b.join("ws");
        std::fs::create_dir_all(&ws_b).unwrap();

        let env_a: ChildEnv = Some(vec![(
            "XDG_CACHE_HOME".into(),
            root.join("xdg-a").as_str().into(),
        )]);
        let env_b: ChildEnv = Some(vec![(
            "XDG_CACHE_HOME".into(),
            root.join("xdg-b").as_str().into(),
        )]);

        let guard_b = CargoWaveGuard::enter(&ws_b, OsStr::new("cargo"), &env_b);

        // Wave 1: absent `<repo_a>/.cargo` across 4 concurrent + 1 staggered probe -> exact 1 direct statx.
        {
            let _guards: Vec<_> = workspaces
                .iter()
                .map(|ws| CargoWaveGuard::enter(ws, OsStr::new("cargo"), &env_a))
                .collect();
            let barrier = std::sync::Barrier::new(4);
            let probes: Vec<DotCargoDirProbe> = std::thread::scope(|sc| {
                let handles: Vec<_> = (0..4)
                    .map(|_| {
                        let repo_ref = &repo_a;
                        let b_ref = &barrier;
                        sc.spawn(move || {
                            b_ref.wait();
                            probe_dot_cargo_dir_shared(repo_ref)
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            assert!(probes.iter().all(|p| *p == DotCargoDirProbe::Absent));
            assert_eq!(
                probe_dot_cargo_dir_shared(&repo_a),
                DotCargoDirProbe::Absent
            );
            assert_eq!(
                dot_cargo_direct_probe_count(&repo_a),
                1,
                "4 concurrent + 1 staggered probe inside one wave must issue exactly 1 direct .cargo statx"
            );
            assert!(cargo_probe_wave().contains_dot_cargo(&repo_a));
        }

        // Immediate eviction when wave A drops even while unrelated scope B remains active.
        assert!(!cargo_probe_wave().contains_dot_cargo(&repo_a));
        assert!(!cargo_probe_wave().contains_dot_cargo_configs(&repo_a));

        // Wave 2: create `<repo_a>/.cargo/config.toml` -> observed immediately, shared across all 4 workspaces.
        std::fs::create_dir_all(repo_a.join(".cargo")).unwrap();
        std::fs::write(
            repo_a.join(".cargo/config.toml"),
            "[build]\nrustflags = [\"--cfg\", \"wave_cfg_v1\"]\n",
        )
        .unwrap();
        {
            let _guards: Vec<_> = workspaces
                .iter()
                .map(|ws| CargoWaveGuard::enter(ws, OsStr::new("cargo"), &env_a))
                .collect();
            let barrier = std::sync::Barrier::new(4);
            let scans: Vec<AncestorDotCargoScan> = std::thread::scope(|sc| {
                let handles: Vec<_> = workspaces
                    .iter()
                    .map(|ws| {
                        let repo_ref = &repo_a;
                        let b_ref = &barrier;
                        sc.spawn(move || {
                            b_ref.wait();
                            AncestorDotCargoScan::scan(ws, false, || repo_ref.as_path())
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            assert_eq!(
                dot_cargo_direct_probe_count(&repo_a),
                2,
                "Wave 2 must perform exactly 1 new direct .cargo statx across all 4 workspaces"
            );
            assert!(cargo_probe_wave().contains_dot_cargo_configs(&repo_a));
            for scan in &scans {
                assert!(
                    scan.files
                        .iter()
                        .any(|f| f.path == repo_a.join(".cargo/config.toml") && f.inside),
                    "every sibling workspace must see repo-root .cargo/config.toml"
                );
            }
        }
        assert!(!cargo_probe_wave().contains_dot_cargo(&repo_a));
        assert!(!cargo_probe_wave().contains_dot_cargo_configs(&repo_a));

        // Wave 3: removing `<repo_a>/.cargo` is immediately observed with zero cross-wave leakage.
        std::fs::remove_dir_all(repo_a.join(".cargo")).unwrap();
        {
            let _g = CargoWaveGuard::enter(&workspaces[0], OsStr::new("cargo"), &env_a);
            assert_eq!(
                probe_dot_cargo_dir_shared(&repo_a),
                DotCargoDirProbe::Absent
            );
            assert_eq!(dot_cargo_direct_probe_count(&repo_a), 3);
        }
        assert!(!cargo_probe_wave().contains_dot_cargo(&repo_a));
        drop(guard_b);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn direct_versions_wave_singleflight_deduplicates_warm_reads_and_invalidates_cleanly() {
        let Some(ws_src) = std::env::current_dir().ok().and_then(|d| {
            d.ancestors()
                .map(|a| a.join("demo/cargo-app"))
                .find(|p| p.join("Cargo.toml").is_file())
        }) else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let repo_a = root.join("repo-a");
        let repo_b = root.join("repo-b");
        let xdg_a = root.join("xdg-a");
        let xdg_b = root.join("xdg-b");
        let fake_rustup_b = root.join("rustup-b");
        std::fs::create_dir_all(repo_a.join(".git")).unwrap();
        std::fs::create_dir_all(repo_b.join(".git")).unwrap();
        std::fs::create_dir_all(&xdg_a).unwrap();
        std::fs::create_dir_all(&xdg_b).unwrap();
        std::fs::create_dir_all(&fake_rustup_b).unwrap();

        fn copy_dir_no_target(src: &Path, dst: &Path) {
            std::fs::create_dir_all(dst).unwrap();
            for entry in std::fs::read_dir(src).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name();
                if name == "target" {
                    continue;
                }
                let src_p = entry.path();
                let dst_p = dst.join(name);
                if entry.file_type().unwrap().is_dir() {
                    copy_dir_no_target(&src_p, &dst_p);
                } else {
                    std::fs::copy(&src_p, &dst_p).unwrap();
                }
            }
        }

        let workspaces: Vec<Utf8PathBuf> = (0..4)
            .map(|i| {
                let ws = repo_a.join(format!("ws-{i}"));
                copy_dir_no_target(&ws_src, ws.as_std_path());
                ws
            })
            .collect();
        let ws_b = repo_b.join("ws");
        std::fs::create_dir_all(&ws_b).unwrap();

        let make_env = |xdg: &Utf8Path, extra: &[(&str, &str)]| -> ChildEnv {
            let mut vars: Vec<(OsString, OsString)> = vec![
                ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
                ("CARGO_NET_OFFLINE".into(), "true".into()),
            ];
            for k in [
                "PATH",
                "HOME",
                "CARGO_HOME",
                "RUSTUP_HOME",
                "RUSTUP_TOOLCHAIN",
            ] {
                if extra.iter().any(|(ek, _)| *ek == k) {
                    continue;
                }
                if let Some(v) = std::env::var_os(k) {
                    vars.push((k.into(), v));
                }
            }
            for (k, v) in extra {
                vars.push(((*k).into(), (*v).into()));
            }
            Some(vars)
        };

        // Isolate `RUSTUP_HOME` for wave A so parallel `cargo::tests::*` sharing
        // the host's real `RUSTUP_HOME` cannot hold an overlapping `WaveScope`
        // that legitimately retains host `direct_toolchain_core` / `rustup_settings`
        // entries across wave A's drop.
        let base_env = make_env(&xdg_a, &[]);
        let Some(host_rustup_home) = rustup_home(&base_env) else {
            return;
        };
        let Ok(host_toolchains) = std::fs::canonicalize(host_rustup_home.join("toolchains")) else {
            return;
        };
        if !host_toolchains.is_dir() {
            return;
        }
        let rustup_a = root.join("rustup-a");
        std::fs::create_dir_all(&rustup_a).unwrap();
        std::os::unix::fs::symlink(&host_toolchains, rustup_a.join("toolchains")).unwrap();
        let host_settings = host_rustup_home.join("settings.toml");
        if host_settings.is_file() {
            std::fs::copy(&host_settings, rustup_a.join("settings.toml")).unwrap();
        }

        let make_env_a = |xdg: &Utf8Path, extra: &[(&str, &str)]| -> ChildEnv {
            let mut merged: Vec<(&str, &str)> = Vec::with_capacity(extra.len() + 1);
            merged.push(("RUSTUP_HOME", rustup_a.as_str()));
            merged.extend_from_slice(extra);
            make_env(xdg, &merged)
        };

        let env_a = make_env_a(&xdg_a, &[]);
        let env_b = make_env(&xdg_b, &[("RUSTUP_HOME", fake_rustup_b.as_str())]);

        // Seed `cargo-direct-versions-v1` once on `xdg_a` via a cold probe.
        let seed_adapter = CargoAdapter::new(&workspaces[0]);
        let seed_ctx = seed_adapter.shared_ctx(&env_a);
        let Some(direct) = seed_ctx.direct_toolchain(&env_a) else {
            return;
        };
        let Some(host) = seed_adapter.direct_versions_cache_host(direct, &env_a, &seed_ctx) else {
            return;
        };
        let seed_tv = seed_adapter.tool_versions_with_env(&env_a).unwrap();
        seed_adapter.flush_pending_cache_writes();
        let dv_dir = xdg_a.join("vci").join(CARGO_DIRECT_VERSIONS_CACHE_BUCKET);
        if !dv_dir.is_dir() {
            return;
        }
        let cache_key =
            toolchain::direct_versions_cache_key(&direct.sysroot, &direct.toolchain_name, host);
        let cache_file = dv_dir.join(format!("{cache_key}.json"));
        assert!(cache_file.is_file());
        let valid_json = std::fs::read(&cache_file).unwrap();

        let opens_before = toolchain::direct_versions_disk_open_count(&dv_dir);
        let proofs_before = toolchain::direct_versions_proof_check_count(&dv_dir);

        // Hold an unrelated concurrent scope B with a different XDG + RUSTUP_HOME.
        let guard_b = CargoWaveGuard::enter(&ws_b, OsStr::new("cargo"), &env_b);

        // Wave 1 (warm XDG): 4 concurrent workspaces + 1 staggered read inside the same wave.
        // Singleflight + CargoProbeWave must reduce disk opens and rustup proof checks to exact 1.
        {
            let _guards: Vec<_> = workspaces
                .iter()
                .map(|ws| CargoWaveGuard::enter(ws, OsStr::new("cargo"), &env_a))
                .collect();
            let barrier = std::sync::Barrier::new(4);
            let tvs: Vec<ToolVersions> = std::thread::scope(|sc| {
                let handles: Vec<_> = workspaces
                    .iter()
                    .map(|ws| {
                        let env_ref = &env_a;
                        let b_ref = &barrier;
                        sc.spawn(move || {
                            let a = CargoAdapter::new(ws);
                            b_ref.wait();
                            a.tool_versions_with_env(env_ref).unwrap()
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            for tv in &tvs {
                assert_eq!(tv, &seed_tv);
            }
            // Staggered 5th call inside the same wave hits wave cache directly (0 extra opens/proofs).
            let a_extra = CargoAdapter::new(&workspaces[0]);
            let ctx_extra = a_extra.shared_ctx(&env_a);
            let d_extra = ctx_extra.direct_toolchain(&env_a).unwrap();
            let hit = a_extra
                .read_direct_versions_cache(&env_a, d_extra, host, &ctx_extra)
                .expect("staggered warm read must hit wave cache");
            let ckv = parse_vv_kv(&hit.cargo_vv);
            assert_eq!(
                format!(
                    "{} {}",
                    ckv.get("release").unwrap(),
                    ckv.get("commit-hash").unwrap()
                ),
                seed_tv.cargo
            );
            assert_eq!(
                toolchain::direct_versions_disk_open_count(&dv_dir) - opens_before,
                1,
                "4 concurrent + 1 staggered warm read must open cargo-direct-versions-v1 JSON exactly once"
            );
            assert_eq!(
                toolchain::direct_versions_proof_check_count(&dv_dir) - proofs_before,
                1,
                "4 concurrent + 1 staggered warm read must run rustup proof stat validation exactly once"
            );
            assert!(cargo_probe_wave().contains_direct_versions_read(&dv_dir));
            let rh_a = rustup_home(&env_a).unwrap();
            assert!(cargo_probe_wave().contains_direct_toolchain_core(&rh_a.join("toolchains")));
            assert!(cargo_probe_wave().contains_rustup_settings(&rh_a.join("settings.toml")));

            // Mutated PrecomputedDirStats must NEVER falsely hit the wave cache.
            if let Some(mut bad_pre) = d_extra.dir_stats.clone() {
                bad_pre.sysroot_stat.size = bad_pre.sysroot_stat.size.wrapping_add(1);
                assert!(
                    read_direct_versions_cache_shared(
                        &dv_dir,
                        &d_extra.sysroot,
                        &d_extra.toolchain_name,
                        host,
                        Some(&bad_pre),
                    )
                    .is_none(),
                    "mutated PrecomputedDirStats must bypass wave cache and fail proof validation"
                );
            }

            // Env overrides (`VCI_CARGO_PROBE_CACHE=0`, `RUSTC_WRAPPER`, alternate `XDG_CACHE_HOME`)
            // must not reuse `xdg_a`'s cached entry.
            let env_disabled = make_env_a(&xdg_a, &[("VCI_CARGO_PROBE_CACHE", "0")]);
            let ctx_disabled = a_extra.shared_ctx(&env_disabled);
            assert!(
                a_extra
                    .read_direct_versions_cache(&env_disabled, d_extra, host, &ctx_disabled)
                    .is_none(),
                "VCI_CARGO_PROBE_CACHE=0 must bypass wave-memoized direct versions"
            );
            let env_wrapper = make_env_a(&xdg_a, &[("RUSTC_WRAPPER", "echo")]);
            let ctx_wrapper = a_extra.shared_ctx(&env_wrapper);
            assert!(
                a_extra
                    .direct_versions_cache_host(d_extra, &env_wrapper, &ctx_wrapper)
                    .is_none(),
                "RUSTC_WRAPPER override must disqualify direct-versions cache"
            );
            let xdg_other = root.join("xdg-other");
            std::fs::create_dir_all(&xdg_other).unwrap();
            let env_other = make_env_a(&xdg_other, &[]);
            let ctx_other = a_extra.shared_ctx(&env_other);
            assert!(
                a_extra
                    .read_direct_versions_cache(&env_other, d_extra, host, &ctx_other)
                    .is_none(),
                "different XDG_CACHE_HOME must not hit xdg_a wave entry"
            );
        }

        // Dropping wave A must evict all wave entries for `xdg_a` and `rustup_home` immediately,
        // even while unrelated scope B is still active.
        assert!(!cargo_probe_wave().contains_direct_versions_read(&dv_dir));
        if let Some(rh) = rustup_home(&env_a) {
            assert!(!cargo_probe_wave().contains_direct_toolchain_core(&rh.join("toolchains")));
            assert!(!cargo_probe_wave().contains_rustup_settings(&rh.join("settings.toml")));
        }

        // File mutation between waves (corrupting the JSON) must be observed immediately on Wave 2.
        std::fs::write(&cache_file, b"{corrupt-json").unwrap();
        {
            let _g = CargoWaveGuard::enter(&workspaces[0], OsStr::new("cargo"), &env_a);
            let a = CargoAdapter::new(&workspaces[0]);
            let ctx = a.shared_ctx(&env_a);
            let d = ctx.direct_toolchain(&env_a).unwrap();
            assert!(
                a.read_direct_versions_cache(&env_a, d, host, &ctx)
                    .is_none(),
                "corrupted JSON after wave drop must not serve stale direct versions"
            );
            // Writing / invalidating within the same wave must clear the cached `None` miss so
            // the newly restored file is immediately visible inside the same wave.
            std::fs::write(&cache_file, &valid_json).unwrap();
            cargo_probe_wave()
                .invalidate_cache_bucket(&xdg_a.join("vci"), CARGO_DIRECT_VERSIONS_CACHE_BUCKET);
            assert!(
                a.read_direct_versions_cache(&env_a, d, host, &ctx)
                    .is_some(),
                "cache bucket invalidation must clear wave-cached None miss within active wave"
            );
        }
        assert!(!cargo_probe_wave().contains_direct_versions_read(&dv_dir));
        drop(guard_b);
    }

    #[cfg(unix)]
    #[test]
    fn cargo_probe_wave_deduplicates_shared_ancestor_toolchain_and_enclosing_cargo_toml_and_respects_recheck()
     {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let repo = root.join("repo");
        let ws0 = repo.join("ws0");
        let ws1 = repo.join("ws1");
        let xdg = root.join("xdg");
        let home = root.join("home");
        let cargo_home = root.join("cargo-home");
        let rustup_home = root.join("rustup-home");
        for d in [&ws0, &ws1, &xdg, &home, &cargo_home, &rustup_home] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(
            repo.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.95.0\"\n",
        )
        .unwrap();

        let make_env = |extra: &[(&str, &str)]| {
            let mut pairs: Vec<(&str, &str)> = vec![
                ("XDG_CACHE_HOME", xdg.as_str()),
                ("HOME", home.as_str()),
                ("CARGO_HOME", cargo_home.as_str()),
                ("RUSTUP_HOME", rustup_home.as_str()),
            ];
            pairs.extend_from_slice(extra);
            Some(
                pairs
                    .into_iter()
                    .map(|(k, v)| (OsString::from(k), OsString::from(v)))
                    .collect(),
            )
        };
        let env = make_env(&[]);
        let recheck_env = make_env(&[("VCI_PLAN_RECHECK", "1")]);

        {
            let _g0 = CargoWaveGuard::enter(&ws0, OsStr::new("cargo"), &env);
            let _g1 = CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &env);

            let tc = read_toolchain_dir_files_shared(&repo).unwrap();
            assert!(tc.toml_bytes.is_some());
            assert!(tc.toml_stat.is_some());
            assert!(
                cargo_probe_wave().contains_toolchain_dir_files(&repo),
                "shared ancestor toolchain files must be memoized in active CargoProbeWave"
            );

            assert!(probe_enclosing_cargo_toml_absent_shared(&repo));
            assert!(
                cargo_probe_wave().contains_enclosing_cargo_toml_absent(&repo),
                "shared ancestor Cargo.toml absence must be memoized in active CargoProbeWave"
            );

            // Mutate filesystem while the normal wave is still active, then
            // enter a VCI_PLAN_RECHECK=1 guard on this thread: recheck MUST
            // bypass the wave cache and observe the live Cargo.toml immediately.
            std::fs::write(repo.join("Cargo.toml"), "[workspace]\nmembers = []\n").unwrap();
            {
                let _gr = CargoWaveGuard::enter(&ws0, OsStr::new("cargo"), &recheck_env);
                assert!(
                    !probe_enclosing_cargo_toml_absent_shared(&repo),
                    "VCI_PLAN_RECHECK=1 must bypass CargoProbeWave and observe live Cargo.toml"
                );
            }
        }

        // Dropping wave scopes must immediately evict both entries.
        assert!(!cargo_probe_wave().contains_toolchain_dir_files(&repo));
        assert!(!cargo_probe_wave().contains_enclosing_cargo_toml_absent(&repo));
    }

    #[cfg(unix)]
    #[test]
    fn is_canon_inside_clone_lazy_lca_short_circuit_detects_in_repo_and_skips_ws_git_for_external()
    {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());

        let repo = root.join("repo");
        let ws0 = repo.join("ws0");
        let ext_cache = root.join("ext-cache/vci");
        let in_cache = repo.join("in-cache/vci");
        for d in [
            repo.join(".git"),
            ws0.clone(),
            ext_cache.clone(),
            in_cache.clone(),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }

        let anc = AncestorProbeCache::new(&ws0, &ws0);
        assert!(
            !anc.is_canon_inside_clone_lazy(ext_cache.as_std_path()),
            "cache outside repo must not be treated as inside clone"
        );
        assert!(
            anc.git_root_entry.get().is_none(),
            "LCA short-circuit must avoid probing ws0/.git for external cache roots"
        );
        assert!(
            anc.is_canon_inside_clone_lazy(in_cache.as_std_path()),
            "cache inside repo must still be rejected as inside clone"
        );

        // Nested inner repo inside an outer repo: cache outside inner repo (in
        // outer repo) must not be treated as inside inner repo.
        let outer = root.join("outer");
        let inner = outer.join("inner");
        let inner_ws = inner.join("ws0");
        let outer_cache = outer.join("cache/vci");
        for d in [
            outer.join(".git"),
            inner.join(".git"),
            inner_ws.clone(),
            outer_cache.clone(),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        let anc_inner = AncestorProbeCache::new(&inner_ws, &inner_ws);
        assert!(
            !anc_inner.is_canon_inside_clone_lazy(outer_cache.as_std_path()),
            "inner .git must shield outer cache outside inner repo"
        );
        assert!(
            anc_inner.is_canon_inside_clone_lazy(inner.join("cache/vci").as_std_path()),
            "cache inside inner repo must be rejected"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cargo_probe_wave_coalesces_stamp_lstats_evicts_on_drop_and_respects_recheck_and_rustup_isolation()
     {
        let tmp_a = tempfile::tempdir().unwrap();
        let tmp_b = tempfile::tempdir().unwrap();
        let root_a = Utf8PathBuf::from_path_buf(tmp_a.path().canonicalize().unwrap()).unwrap();
        let root_b = Utf8PathBuf::from_path_buf(tmp_b.path().canonicalize().unwrap()).unwrap();

        let ws_a = root_a.join("ws_a");
        let ws_b = root_b.join("ws_b");
        let rustup_a = root_a.join("rustup_a");
        let rustup_b = root_b.join("rustup_b");
        for d in [
            ws_a.join("src"),
            ws_b.join("src"),
            rustup_a.join("toolchains"),
            rustup_b.join("toolchains"),
        ] {
            std::fs::create_dir_all(&d).unwrap();
        }
        let manifest_a = ws_a.join("Cargo.toml");
        let manifest_b = ws_b.join("Cargo.toml");
        std::fs::write(&manifest_a, "[package]\nname = \"a\"\n").unwrap();
        std::fs::write(&manifest_b, "[package]\nname = \"b\"\n").unwrap();
        std::fs::write(
            rustup_a.join("settings.toml"),
            "version = \"12\"\ndefault_toolchain = \"1.95.0-x86_64-unknown-linux-gnu\"\n",
        )
        .unwrap();
        std::fs::write(
            rustup_b.join("settings.toml"),
            "version = \"12\"\ndefault_toolchain = \"1.101.0-x86_64-unknown-linux-gnu\"\n",
        )
        .unwrap();

        let env_a: ChildEnv = Some(vec![
            ("RUSTUP_HOME".into(), rustup_a.as_str().into()),
            ("XDG_CACHE_HOME".into(), root_a.join("xdg").as_str().into()),
        ]);
        let env_b: ChildEnv = Some(vec![
            ("RUSTUP_HOME".into(), rustup_b.as_str().into()),
            ("XDG_CACHE_HOME".into(), root_b.join("xdg").as_str().into()),
        ]);
        let env_a_recheck: ChildEnv = Some(vec![
            ("RUSTUP_HOME".into(), rustup_a.as_str().into()),
            ("XDG_CACHE_HOME".into(), root_a.join("xdg").as_str().into()),
            ("VCI_PLAN_RECHECK".into(), "1".into()),
        ]);

        let guard_b = CargoWaveGuard::enter(&ws_b, OsStr::new("cargo"), &env_b);
        {
            let _guard_a = CargoWaveGuard::enter(&ws_a, OsStr::new("cargo"), &env_a);

            // Stamp lstats cache inside the owning scope.
            assert!(matches!(
                stat_stamp_path_shared(manifest_a.as_std_path()),
                WaveStampLstat::RegularFile(_)
            ));
            assert!(cargo_probe_wave().contains_stamp_lstat(manifest_a.as_std_path()));

            assert!(matches!(
                stat_stamp_path_shared(manifest_b.as_std_path()),
                WaveStampLstat::RegularFile(_)
            ));
            assert!(cargo_probe_wave().contains_stamp_lstat(manifest_b.as_std_path()));

            // Distinct RUSTUP_HOME settings stay strictly isolated in the wave.
            let (_, state_a) = read_rustup_settings_cached(
                rustup_a.join("settings.toml").as_std_path(),
                &ws_a,
                &ws_a,
            )
            .expect("rustup_a settings");
            let (_, state_b) = read_rustup_settings_cached(
                rustup_b.join("settings.toml").as_std_path(),
                &ws_b,
                &ws_b,
            )
            .expect("rustup_b settings");
            match (state_a, state_b) {
                (
                    SettingsState::Parsed {
                        default_toolchain: da,
                        ..
                    },
                    SettingsState::Parsed {
                        default_toolchain: db,
                        ..
                    },
                ) => {
                    assert_ne!(da, db);
                    assert_eq!(da.as_deref(), Some("1.95.0-x86_64-unknown-linux-gnu"));
                    assert_eq!(db.as_deref(), Some("1.101.0-x86_64-unknown-linux-gnu"));
                }
                other => panic!("expected parsed rustup settings, got {other:?}"),
            }

            // Replacing `manifest_a` with a symlink is immediately observed under
            // `VCI_PLAN_RECHECK=1` even while `_guard_a` is live.
            let other_file = root_a.join("other.toml");
            std::fs::write(&other_file, "[package]\nname = \"other\"\n").unwrap();
            std::fs::remove_file(&manifest_a).unwrap();
            std::os::unix::fs::symlink(&other_file, &manifest_a).unwrap();
            {
                let _recheck = CargoWaveGuard::enter(&ws_a, OsStr::new("cargo"), &env_a_recheck);
                assert_eq!(
                    stat_stamp_path_shared(manifest_a.as_std_path()),
                    WaveStampLstat::Other
                );
            }
        }

        // Dropping `_guard_a` evicts `manifest_a` while keeping `manifest_b`.
        assert!(!cargo_probe_wave().contains_stamp_lstat(manifest_a.as_std_path()));
        assert!(cargo_probe_wave().contains_stamp_lstat(manifest_b.as_std_path()));

        // Post-drop lookup observes the symlinked `manifest_a` immediately.
        assert_eq!(
            stat_stamp_path_shared(manifest_a.as_std_path()),
            WaveStampLstat::Other
        );
        assert!(!cargo_probe_wave().contains_stamp_lstat(manifest_a.as_std_path()));

        drop(guard_b);
        assert!(!cargo_probe_wave().contains_stamp_lstat(manifest_b.as_std_path()));
    }

    #[cfg(unix)]
    #[test]
    fn cargo_wave_stamp_lstat_singleflight_coalesces_concurrent_probes_and_bypasses_recheck() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let member_a = root.join("crates/a");
        let member_b = root.join("crates/b");
        std::fs::create_dir_all(&member_a).unwrap();
        std::fs::create_dir_all(&member_b).unwrap();
        let ws_manifest = root.join("Cargo.toml");
        std::fs::write(
            &ws_manifest,
            "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\n",
        )
        .unwrap();

        let env: ChildEnv = Some(vec![(
            "XDG_CACHE_HOME".into(),
            root.join("xdg").as_str().into(),
        )]);
        let recheck_env: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), root.join("xdg").as_str().into()),
            ("VCI_PLAN_RECHECK".into(), "1".into()),
        ]);

        {
            let _ga = CargoWaveGuard::enter(&member_a, OsStr::new("cargo"), &env);
            let _gb = CargoWaveGuard::enter(&member_b, OsStr::new("cargo"), &env);

            // Disjoint member project_dirs become overlapping once both register
            // their shared workspace root.
            register_wave_workspace_root(&member_a, &root);
            register_wave_workspace_root(&member_b, &root);
            assert!(
                wave_has_overlapping_roots(),
                "sibling workspace members sharing root must enable wave stat sharing"
            );

            // 8 concurrent threads racing on the exact same uncached path coalesce
            // onto a single live probe via ValueSingleFlight.
            let probes = Arc::new(AtomicUsize::new(0));
            let start = Arc::new(Barrier::new(8));
            let results: Vec<WaveStampLstat> = std::thread::scope(|s| {
                let mut handles = Vec::new();
                for _ in 0..8 {
                    let start = Arc::clone(&start);
                    let probes = Arc::clone(&probes);
                    let p = ws_manifest.as_std_path().to_path_buf();
                    handles.push(s.spawn(move || {
                        start.wait();
                        stat_stamp_path_shared_with(&p, |path| {
                            probes.fetch_add(1, Ordering::SeqCst);
                            std::thread::yield_now();
                            WaveStampLstat::probe_live(path)
                        })
                    }));
                }
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            assert_eq!(
                probes.load(Ordering::SeqCst),
                1,
                "8 concurrent WaveStampLstat probes must coalesce to 1 live stat"
            );
            assert!(results.iter().all(|r| r == &results[0]));
            let WaveStampLstat::RegularFile(ref fp) = results[0] else {
                panic!("expected RegularFile stamp, got {:?}", results[0]);
            };
            // Racy-mtime stability guard fails closed when `now` is within the racy window
            // of the wave-coalesced `StatFingerprint` (and passes once past it).
            let racy_now = (fp.mtime_sec, fp.mtime_nsec);
            assert!(
                !stat_is_stable_for_cache(fp, racy_now),
                "racy file stamp must fail closed even when wave-coalesced"
            );
            let stable_now = (fp.mtime_sec + 2, fp.mtime_nsec);
            assert!(
                stat_is_stable_for_cache(fp, stable_now),
                "file stamp past the racy window must validate"
            );

            // VCI_PLAN_RECHECK=1 bypasses both wave cache and singleflight.
            let _gr = CargoWaveGuard::enter(&member_a, OsStr::new("cargo"), &recheck_env);
            let recheck_probes = AtomicUsize::new(0);
            let live = stat_stamp_path_shared_with(ws_manifest.as_std_path(), |path| {
                recheck_probes.fetch_add(1, Ordering::SeqCst);
                WaveStampLstat::probe_live(path)
            });
            assert!(matches!(live, WaveStampLstat::RegularFile(_)));
            assert_eq!(
                recheck_probes.load(Ordering::SeqCst),
                1,
                "VCI_PLAN_RECHECK=1 must bypass WaveStampLstat wave cache"
            );
        }

        // Dropping all guards evicts ws_manifest from the wave immediately.
        assert!(!cargo_probe_wave().contains_stamp_lstat(ws_manifest.as_std_path()));
    }

    #[cfg(unix)]
    #[test]
    fn cargo_wave_stamp_lstat_folds_absent_ancestors_and_parent_dir_fps_with_recheck_bypass() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let src_dir = root.join("crates/a/src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let lib_rs = src_dir.join("lib.rs");
        std::fs::write(&lib_rs, "pub fn x() {}\n").unwrap();
        let absent_bin = src_dir.join("bin");
        let absent_nested = absent_bin.join("tool/main.rs");
        let absent_main = src_dir.join("main.rs");

        let env: ChildEnv = Some(vec![(
            "XDG_CACHE_HOME".into(),
            root.join("xdg").as_str().into(),
        )]);
        let recheck_env: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), root.join("xdg").as_str().into()),
            ("VCI_PLAN_RECHECK".into(), "1".into()),
        ]);

        let src_fp =
            stat_fingerprint_from_meta(&std::fs::symlink_metadata(src_dir.as_std_path()).unwrap());

        {
            let _g = CargoWaveGuard::enter(&root, OsStr::new("cargo"), &env);

            // 1. Recording a verified non-racy parent DirFingerprint folds direct
            //    child Absent and RegularFile checks with zero live probes.
            record_wave_verified_dir_fp(src_dir.as_std_path(), &src_fp);
            assert!(cargo_probe_wave().contains_verified_dir_fp(src_dir.as_std_path()));

            let probes = AtomicUsize::new(0);
            assert!(validate_child_stamp_with_parent_fp_with(
                absent_main.as_std_path(),
                WaveChildStampKind::Absent,
                Some((src_dir.as_std_path(), &src_fp)),
                true,
                |p| {
                    probes.fetch_add(1, Ordering::SeqCst);
                    WaveStampLstat::probe_live(p)
                },
            ));
            assert!(validate_child_stamp_with_parent_fp_with(
                lib_rs.as_std_path(),
                WaveChildStampKind::RegularFile,
                Some((src_dir.as_std_path(), &src_fp)),
                true,
                |p| {
                    probes.fetch_add(1, Ordering::SeqCst);
                    WaveStampLstat::probe_live(p)
                },
            ));
            assert_eq!(
                probes.load(Ordering::SeqCst),
                0,
                "direct child stamps under verified parent DirFingerprint must fold with 0 probes"
            );

            // 2. Probing an absent ancestor (`src/bin`) once folds all nested
            //    descendant probes (`src/bin/tool/main.rs`) to NotFound with 0 probes.
            let anc_probes = AtomicUsize::new(0);
            assert_eq!(
                stat_stamp_path_shared_with(absent_bin.as_std_path(), |p| {
                    anc_probes.fetch_add(1, Ordering::SeqCst);
                    WaveStampLstat::probe_live(p)
                }),
                WaveStampLstat::NotFound
            );
            assert_eq!(anc_probes.load(Ordering::SeqCst), 1);

            let nested_probes = AtomicUsize::new(0);
            assert_eq!(
                stat_stamp_path_shared_with(absent_nested.as_std_path(), |p| {
                    nested_probes.fetch_add(1, Ordering::SeqCst);
                    WaveStampLstat::probe_live(p)
                }),
                WaveStampLstat::NotFound
            );
            assert_eq!(
                nested_probes.load(Ordering::SeqCst),
                0,
                "descendant under cached NotFound ancestor must fold with 0 live probes"
            );

            // 3. Under VCI_PLAN_RECHECK=1, both parent DirFingerprint folding and
            //    absent-ancestor folding are strictly bypassed (live probe observes
            //    newly created `src/main.rs` and `src/bin/tool/main.rs`).
            std::fs::write(&absent_main, "fn main() {}\n").unwrap();
            std::fs::create_dir_all(absent_nested.parent().unwrap()).unwrap();
            std::fs::write(&absent_nested, "fn main() {}\n").unwrap();

            let _gr = CargoWaveGuard::enter(&root, OsStr::new("cargo"), &recheck_env);
            let recheck_probes = AtomicUsize::new(0);
            assert!(
                !validate_child_stamp_with_parent_fp_with(
                    absent_main.as_std_path(),
                    WaveChildStampKind::Absent,
                    Some((src_dir.as_std_path(), &src_fp)),
                    true,
                    |p| {
                        recheck_probes.fetch_add(1, Ordering::SeqCst);
                        WaveStampLstat::probe_live(p)
                    },
                ),
                "VCI_PLAN_RECHECK=1 must bypass parent DirFingerprint folding and observe created file"
            );
            assert_eq!(recheck_probes.load(Ordering::SeqCst), 1);

            let nested_recheck_probes = AtomicUsize::new(0);
            assert!(
                matches!(
                    stat_stamp_path_shared_with(absent_nested.as_std_path(), |p| {
                        nested_recheck_probes.fetch_add(1, Ordering::SeqCst);
                        WaveStampLstat::probe_live(p)
                    }),
                    WaveStampLstat::RegularFile(_)
                ),
                "VCI_PLAN_RECHECK=1 must bypass absent-ancestor folding and observe created nested file"
            );
            assert_eq!(nested_recheck_probes.load(Ordering::SeqCst), 1);
        }

        // Scope drop evicts both verified_dir_fps and stamp_lstats immediately.
        assert!(!cargo_probe_wave().contains_verified_dir_fp(src_dir.as_std_path()));
        assert!(!cargo_probe_wave().contains_stamp_lstat(absent_bin.as_std_path()));
    }

    #[test]
    fn wave_tool_probe_singleflight_coalesces_isolates_and_tears_down() {
        use std::os::unix::process::ExitStatusExt as _;
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::try_from(tmp.path().canonicalize().unwrap()).unwrap();
        let tc_bin = root.join("toolchain/bin");
        std::fs::create_dir_all(&tc_bin).unwrap();
        let fake_rustc = tc_bin.join("rustc");
        std::fs::write(&fake_rustc, b"fake-rustc-binary").unwrap();
        let bin_stat = stat_fingerprint(fake_rustc.as_std_path()).unwrap();

        let base_env: ChildEnv = Some(vec![
            ("PATH".into(), tc_bin.as_str().into()),
            ("XDG_CACHE_HOME".into(), root.join("xdg").as_str().into()),
        ]);
        let recheck_env: ChildEnv = Some(vec![
            ("PATH".into(), tc_bin.as_str().into()),
            ("XDG_CACHE_HOME".into(), root.join("xdg").as_str().into()),
            ("VCI_PLAN_RECHECK".into(), "1".into()),
        ]);

        // 1. Key isolation across relevant env vars & args.
        let base_digest = tool_probe_env_digest(&base_env, &[]);
        for (k, v) in [
            ("RUSTUP_TOOLCHAIN", "nightly"),
            ("RUSTC", "/opt/other/rustc"),
            ("CARGO", "/opt/other/cargo"),
            ("RUSTFLAGS", "-C target-cpu=native"),
            ("CARGO_ENCODED_RUSTFLAGS", "-C\x1ftarget-cpu=native"),
            ("PATH", "/opt/alt/bin"),
        ] {
            let other_digest = tool_probe_env_digest(&base_env, &[(k, Some(v))]);
            assert_ne!(
                base_digest, other_digest,
                "changing {k} must isolate WaveToolProbeKey env_digest"
            );
        }
        // Unrelated env var must not split the key.
        let unrelated_env: ChildEnv = Some(vec![
            ("PATH".into(), tc_bin.as_str().into()),
            ("XDG_CACHE_HOME".into(), root.join("xdg").as_str().into()),
            ("VCI_UNRELATED_TEST_VAR".into(), "xyz".into()),
        ]);
        assert_eq!(base_digest, tool_probe_env_digest(&unrelated_env, &[]));

        // 2. CWD-independent arg allowlist rejects cwd-sensitive / unsafe commands.
        assert!(tool_probe_args_cwd_independent(
            "cargo",
            &[OsString::from("-vV")]
        ));
        assert!(tool_probe_args_cwd_independent(
            "rustc",
            &[
                OsString::from("--print"),
                OsString::from("sysroot"),
                OsString::from("--print"),
                OsString::from("cfg"),
            ]
        ));
        assert!(tool_probe_args_cwd_independent(
            "rustc",
            &[
                OsString::from("--print"),
                OsString::from("cfg"),
                OsString::from("--target"),
                OsString::from("x86_64-unknown-linux-gnu"),
                OsString::from("-C"),
                OsString::from("target-feature=+avx2"),
            ]
        ));
        assert!(!tool_probe_args_cwd_independent(
            "cargo",
            &[OsString::from("metadata")]
        ));
        assert!(!tool_probe_args_cwd_independent(
            "rustc",
            &[
                OsString::from("--print"),
                OsString::from("cfg"),
                OsString::from("@flags.rsp"),
            ]
        ));
        assert!(!tool_probe_args_cwd_independent(
            "rustc",
            &[
                OsString::from("--print"),
                OsString::from("cfg"),
                OsString::from("--target"),
                OsString::from("./custom.json"),
            ]
        ));
        assert!(!tool_probe_args_cwd_independent(
            "rustc",
            &[
                OsString::from("--print"),
                OsString::from("cfg"),
                OsString::from("-C"),
                OsString::from("link-arg=@rel.rsp"),
            ]
        ));

        // 3. Concurrent + sequential coalescing inside an active wave.
        let key = WaveToolProbeKey {
            canonical_bin: fake_rustc.as_std_path().to_path_buf(),
            bin_stat: WaveStatKey::from(&bin_stat),
            args: vec![OsString::from("-vV")],
            env_digest: base_digest,
        };
        let bin_key = WaveBinKey::new(OsStr::new("cargo"), &base_env);
        let spawns = AtomicUsize::new(0);
        let make_ok = || std::process::Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: b"rustc 1.95.0 (test)\nhost: x86_64-unknown-linux-gnu\n".to_vec(),
            stderr: Vec::new(),
        };

        {
            let _g1 = CargoWaveGuard::enter(&root.join("ws1"), OsStr::new("cargo"), &base_env);
            let _g2 = CargoWaveGuard::enter(&root.join("ws2"), OsStr::new("cargo"), &base_env);
            let barrier = Barrier::new(4);
            std::thread::scope(|sc| {
                let mut handles = Vec::new();
                for _ in 0..4 {
                    handles.push(sc.spawn(|| {
                        barrier.wait();
                        run_wave_tool_probe_with(Some(key.clone()), &bin_key, &base_env, || {
                            spawns.fetch_add(1, Ordering::SeqCst);
                            std::thread::sleep(std::time::Duration::from_millis(20));
                            Ok(make_ok())
                        })
                        .unwrap()
                    }));
                }
                for h in handles {
                    let out = h.join().unwrap();
                    assert_eq!(
                        out.stdout,
                        b"rustc 1.95.0 (test)\nhost: x86_64-unknown-linux-gnu\n"
                    );
                }
            });
            assert_eq!(
                spawns.load(Ordering::SeqCst),
                1,
                "4 concurrent workspaces in one wave must spawn identical probe exactly once"
            );
            assert!(cargo_probe_wave().contains_tool_probe_output(&key));

            // Sequential call in the same wave hits cache with 0 spawns.
            let seq_out = run_wave_tool_probe_with(Some(key.clone()), &bin_key, &base_env, || {
                spawns.fetch_add(1, Ordering::SeqCst);
                Ok(make_ok())
            })
            .unwrap();
            assert_eq!(seq_out.stdout, make_ok().stdout);
            assert_eq!(spawns.load(Ordering::SeqCst), 1);

            // Different env digest key is strictly isolated and spawns live.
            let alt_key = WaveToolProbeKey {
                env_digest: tool_probe_env_digest(
                    &base_env,
                    &[("RUSTFLAGS", Some("-C opt-level=3"))],
                ),
                ..key.clone()
            };
            let _ = run_wave_tool_probe_with(Some(alt_key), &bin_key, &base_env, || {
                spawns.fetch_add(1, Ordering::SeqCst);
                Ok(make_ok())
            })
            .unwrap();
            assert_eq!(spawns.load(Ordering::SeqCst), 2);

            // VCI_PLAN_RECHECK=1 bypasses wave cache and executes live.
            let _ = run_wave_tool_probe_with(Some(key.clone()), &bin_key, &recheck_env, || {
                spawns.fetch_add(1, Ordering::SeqCst);
                Ok(make_ok())
            })
            .unwrap();
            assert_eq!(spawns.load(Ordering::SeqCst), 3);

            // Transient errors are never cached in the wave.
            let fail_key = WaveToolProbeKey {
                args: vec![OsString::from("--version")],
                ..key.clone()
            };
            let err_res =
                run_wave_tool_probe_with(Some(fail_key.clone()), &bin_key, &base_env, || {
                    spawns.fetch_add(1, Ordering::SeqCst);
                    Err(AdapterError::Command {
                        cmd: "rustc --version".into(),
                        status: "exit status: 1".into(),
                        stderr: "transient".into(),
                    })
                });
            assert!(err_res.is_err());
            assert!(!cargo_probe_wave().contains_tool_probe_output(&fail_key));
            let ok_after_err =
                run_wave_tool_probe_with(Some(fail_key), &bin_key, &base_env, || {
                    spawns.fetch_add(1, Ordering::SeqCst);
                    Ok(make_ok())
                });
            assert!(ok_after_err.is_ok());
            assert_eq!(spawns.load(Ordering::SeqCst), 5);
        }

        // 4. Wave teardown immediately evicts all cached tool probe outputs.
        assert!(
            !cargo_probe_wave().contains_tool_probe_output(&key),
            "wave drop must evict cached tool probe output"
        );
        let outside = run_wave_tool_probe_with(Some(key), &bin_key, &base_env, || {
            spawns.fetch_add(1, Ordering::SeqCst);
            Ok(make_ok())
        })
        .unwrap();
        assert_eq!(outside.stdout, make_ok().stdout);
        assert_eq!(spawns.load(Ordering::SeqCst), 6);
    }

    #[test]
    fn wave_native_binary_identity_singleflight_coalesces_and_evicts() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::try_from(tmp.path().canonicalize().unwrap()).unwrap();
        let tc_bin = root.join("toolchain/bin");
        std::fs::create_dir_all(&tc_bin).unwrap();
        let fake_elf = tc_bin.join("cargo");
        std::fs::write(&fake_elf, b"\x7fELFfake-cargo-binary").unwrap();
        let fake_stat = stat_fingerprint(fake_elf.as_std_path()).unwrap();
        let expected_id = NativeBinaryIdentity {
            canonical_path: fake_elf.to_string(),
            stat: fake_stat,
            edge_sha256: "00".repeat(32),
        };

        let env: ChildEnv = Some(vec![
            ("PATH".into(), tc_bin.as_str().into()),
            ("XDG_CACHE_HOME".into(), root.join("xdg").as_str().into()),
        ]);
        let recheck_env: ChildEnv = Some(vec![
            ("PATH".into(), tc_bin.as_str().into()),
            ("XDG_CACHE_HOME".into(), root.join("xdg").as_str().into()),
            ("VCI_PLAN_RECHECK".into(), "1".into()),
        ]);

        let probes = AtomicUsize::new(0);
        {
            let _g1 = CargoWaveGuard::enter(&root.join("ws1"), OsStr::new("cargo"), &env);
            let _g2 = CargoWaveGuard::enter(&root.join("ws2"), OsStr::new("cargo"), &env);
            let barrier = Barrier::new(4);
            std::thread::scope(|sc| {
                let mut handles = Vec::new();
                for _ in 0..4 {
                    handles.push(sc.spawn(|| {
                        barrier.wait();
                        native_binary_identity_from_canonical_shared_with(
                            fake_elf.as_std_path(),
                            fake_elf.as_std_path(),
                            |_| {
                                probes.fetch_add(1, Ordering::SeqCst);
                                std::thread::sleep(std::time::Duration::from_millis(20));
                                Some(expected_id.clone())
                            },
                        )
                    }));
                }
                for h in handles {
                    assert_eq!(h.join().unwrap(), Some(expected_id.clone()));
                }
            });
            assert_eq!(
                probes.load(Ordering::SeqCst),
                1,
                "4 concurrent callers must probe canonical native binary identity once"
            );
            assert!(cargo_probe_wave().contains_native_binary_id(fake_elf.as_std_path()));

            // VCI_PLAN_RECHECK=1 bypasses wave cache.
            {
                let _gr =
                    CargoWaveGuard::enter(&root.join("ws3"), OsStr::new("cargo"), &recheck_env);
                let live = native_binary_identity_from_canonical_shared_with(
                    fake_elf.as_std_path(),
                    fake_elf.as_std_path(),
                    |_| {
                        probes.fetch_add(1, Ordering::SeqCst);
                        Some(expected_id.clone())
                    },
                );
                assert_eq!(live, Some(expected_id.clone()));
            }
            assert_eq!(probes.load(Ordering::SeqCst), 2);
        }

        // Wave teardown evicts canonical binary identity immediately.
        assert!(!cargo_probe_wave().contains_native_binary_id(fake_elf.as_std_path()));
        let after = native_binary_identity_from_canonical_shared_with(
            fake_elf.as_std_path(),
            fake_elf.as_std_path(),
            |_| {
                probes.fetch_add(1, Ordering::SeqCst);
                Some(expected_id.clone())
            },
        );
        assert_eq!(after, Some(expected_id));
        assert_eq!(probes.load(Ordering::SeqCst), 3);
    }

    #[cfg(unix)]
    #[test]
    fn cargo_wave_stamp_lstat_dedups_disjoint_sibling_roots_and_bypasses_on_recheck() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws1 = root.join("ws1");
        let ws2 = root.join("ws2");
        std::fs::create_dir_all(ws1.join("a/src")).unwrap();
        std::fs::create_dir_all(ws2.join("a/src")).unwrap();
        let shared_anc = root.as_std_path().to_path_buf();
        let ws1_manifest = ws1.join("a/Cargo.toml");
        std::fs::write(&ws1_manifest, "[package]\nname = \"a\"\n").unwrap();

        let env: ChildEnv = Some(vec![("XDG_CACHE_HOME".into(), root.join("xdg").into())]);
        let recheck_env: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), root.join("xdg").into()),
            ("VCI_PLAN_RECHECK".into(), "1".into()),
        ]);

        let anc_probes = std::sync::atomic::AtomicUsize::new(0);
        let member_probes = std::sync::atomic::AtomicUsize::new(0);

        {
            let _g1 = CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &env);
            let _g2 = CargoWaveGuard::enter(&ws2, OsStr::new("cargo"), &env);
            assert!(
                cargo_wave_active(),
                "disjoint sibling workspaces must still activate wave-wide stamp sharing"
            );
            assert!(
                !ws1.starts_with(&ws2) && !ws2.starts_with(&ws1),
                "test workspaces must be disjoint siblings"
            );

            // Repeated probes of shared ancestor and member manifest coalesce to 1 live stat each.
            let first_anc = stat_stamp_path_shared_with(&shared_anc, |p| {
                anc_probes.fetch_add(1, Ordering::SeqCst);
                WaveStampLstat::probe_live(p)
            });
            let second_anc = stat_stamp_path_shared_with(&shared_anc, |p| {
                anc_probes.fetch_add(1, Ordering::SeqCst);
                WaveStampLstat::probe_live(p)
            });
            assert_eq!(first_anc, second_anc);
            assert_eq!(anc_probes.load(Ordering::SeqCst), 1);

            let first_mem = stat_stamp_path_shared_with(ws1_manifest.as_std_path(), |p| {
                member_probes.fetch_add(1, Ordering::SeqCst);
                WaveStampLstat::probe_live(p)
            });
            let second_mem = stat_stamp_path_shared_with(ws1_manifest.as_std_path(), |p| {
                member_probes.fetch_add(1, Ordering::SeqCst);
                WaveStampLstat::probe_live(p)
            });
            assert_eq!(first_mem, second_mem);
            assert_eq!(member_probes.load(Ordering::SeqCst), 1);
            assert!(cargo_probe_wave().contains_stamp_lstat(ws1_manifest.as_std_path()));

            // VCI_PLAN_RECHECK=1 must bypass wave-shared lstats completely.
            {
                let _gr = CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &recheck_env);
                assert!(!cargo_wave_active());
                let live = stat_stamp_path_shared_with(ws1_manifest.as_std_path(), |p| {
                    member_probes.fetch_add(1, Ordering::SeqCst);
                    WaveStampLstat::probe_live(p)
                });
                assert_eq!(live, first_mem);
                assert_eq!(member_probes.load(Ordering::SeqCst), 2);
            }
        }

        // Exiting both scopes evicts wave entries immediately.
        assert!(!cargo_probe_wave().contains_stamp_lstat(ws1_manifest.as_std_path()));
        assert!(!cargo_probe_wave().contains_stamp_lstat(&shared_anc));
    }

    #[test]
    fn cargo_bg_cache_writer_shares_single_worker_and_flushes_peer_claims_deterministically() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let xdg = root.join("xdg");
        let bucket = xdg.join("vci").join(CARGO_PROBE_CACHE_BUCKET);
        let ws1 = root.join("ws1");
        let ws2 = root.join("ws2");
        std::fs::create_dir_all(&ws1).unwrap();
        std::fs::create_dir_all(&ws2).unwrap();
        std::fs::create_dir_all(&bucket).unwrap();

        let env: ChildEnv = Some(vec![("XDG_CACHE_HOME".into(), xdg.as_str().into())]);

        // 1. Multiple concurrent writers holding the shared worker busy share
        //    a single background worker thread rather than spawning one per writer.
        let (tx_started, rx_started) = std::sync::mpsc::channel::<()>();
        let (tx_release, rx_release) = std::sync::mpsc::channel::<()>();
        let completed = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let w1 = CargoBgCacheWriter::default();
        let w2 = CargoBgCacheWriter::default();
        let w3 = CargoBgCacheWriter::default();
        assert!(!w1.has_spawned_worker());
        assert!(!w2.has_spawned_worker());

        let c1 = Arc::clone(&completed);
        w1.enqueue(move || {
            let _ = tx_started.send(());
            let _ = rx_release.recv();
            c1.fetch_add(1, Ordering::SeqCst);
        });
        rx_started.recv().unwrap();
        let spawns_while_active = CargoBgCacheWriter::shared_worker_spawn_count();

        let c2 = Arc::clone(&completed);
        w2.enqueue(move || {
            c2.fetch_add(1, Ordering::SeqCst);
        });
        let c3 = Arc::clone(&completed);
        w3.enqueue(move || {
            c3.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(
            CargoBgCacheWriter::shared_worker_spawn_count(),
            spawns_while_active,
            "concurrent CargoBgCacheWriter::enqueue must reuse the active shared worker"
        );
        assert!(w1.has_spawned_worker());
        assert!(w2.has_spawned_worker());
        assert!(w3.has_spawned_worker());

        let _ = tx_release.send(());
        drop(w1);
        drop(w2);
        drop(w3);
        assert_eq!(
            completed.load(Ordering::SeqCst),
            3,
            "Drop must deterministically flush every enqueued background write"
        );

        // 2. Wave-scoped atomic claim lets peer adapters skip duplicate writes
        //    while still waiting for the owner's write to land before Drop returns.
        let marker = bucket.join("claimed-entry.json");
        let (tx_w_started, rx_w_started) = std::sync::mpsc::channel::<()>();
        let (tx_w_go, rx_w_go) = std::sync::mpsc::channel::<()>();
        let _g1 = CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &env);
        let _g2 = CargoWaveGuard::enter(&ws2, OsStr::new("cargo"), &env);

        let owner = CargoBgCacheWriter::default();
        let peer = CargoBgCacheWriter::default();
        assert!(matches!(
            cargo_probe_wave().claim_probe_cache_write(&bucket, "k-shared", owner.scope()),
            ProbeWriteClaim::Claimed
        ));
        let marker_w = marker.clone();
        owner.enqueue(move || {
            let _ = tx_w_started.send(());
            let _ = rx_w_go.recv();
            std::fs::write(marker_w.as_std_path(), b"ok").unwrap();
        });
        rx_w_started.recv().unwrap();

        match cargo_probe_wave().claim_probe_cache_write(&bucket, "k-shared", peer.scope()) {
            ProbeWriteClaim::AlreadyWritten(Some(owner_scope)) => {
                peer.attach_peer_scope(owner_scope);
            }
            other => panic!("expected AlreadyWritten with owner scope, got {other:?}"),
        }
        assert!(
            !peer.has_spawned_worker(),
            "peer adapter should skip enqueuing a duplicate write"
        );

        let peer_drop = std::thread::spawn(move || {
            drop(peer);
            assert!(
                marker.exists(),
                "peer Drop must not return before claimed owner write completes"
            );
        });
        let _ = tx_w_go.send(());
        peer_drop.join().unwrap();
        drop(owner);
    }

    #[cfg(unix)]
    #[test]
    fn cargo_probe_cache_lazy_primary_root_skips_git_commondir_on_hit() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let repo = root.join("repo");
        let xdg = root.join("xdg");
        let home = root.join("home");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        let bucket = xdg.join("vci").join(CARGO_PROBE_CACHE_BUCKET);
        std::fs::create_dir_all(&bucket).unwrap();

        let env: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
            ("HOME".into(), home.as_str().into()),
        ]);
        let adapter = CargoAdapter::new(&repo);
        let ctx = adapter.shared_ctx(&env);

        assert!(adapter.cache_bucket_has_dir_with_ctx(&env, &ctx, CARGO_PROBE_CACHE_BUCKET, false));
        assert!(
            ctx.git_common_root.get().is_none(),
            "non-portable bucket hit in explicit XDG must not initialize git_common_cache_root"
        );
        assert!(
            ctx.default_user_root.get().is_none(),
            "non-portable bucket hit in explicit XDG must not initialize default_user_cache_root"
        );
    }

    #[cfg(unix)]
    #[test]
    fn parse_sysroot_and_cfg_wave_sharing_eviction_and_recheck_bypass() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        let sysroot = root.join("fake-toolchain");
        let rustlib = sysroot.join("lib").join("rustlib");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&rustlib).unwrap();

        let stdout = format!("{sysroot}\nunix\ntarget_os=\"linux\"\n");
        let unique_cargo = root.join("fake-cargo");
        let env: ChildEnv = Some(vec![("RUSTUP_HOME".into(), root.as_str().into())]);
        let bin_key = WaveBinKey::new(OsStr::new(unique_cargo.as_str()), &env);

        {
            let _guard = CargoWaveGuard::enter(&ws, OsStr::new(unique_cargo.as_str()), &env);
            let parsed = parse_sysroot_and_cfg_with_wave(&stdout, Some(&bin_key))
                .expect("valid sysroot/lib/rustlib should parse");
            assert_eq!(parsed.0, sysroot);
            assert_eq!(parsed.1, vec!["target_os=\"linux\"", "unix"]);
            assert!(
                cargo_probe_wave()
                    .get_sysroot_rustlib_canon(&sysroot)
                    .is_some(),
                "active wave should memoize sysroot/lib/rustlib verification"
            );

            // Removing lib/rustlib mid-wave must be caught immediately under VCI_PLAN_RECHECK=1.
            std::fs::remove_dir(&rustlib).unwrap();
            let env_recheck: ChildEnv = Some(vec![
                ("RUSTUP_HOME".into(), root.as_str().into()),
                ("VCI_PLAN_RECHECK".into(), "1".into()),
            ]);
            let _recheck_guard =
                CargoWaveGuard::enter(&ws, OsStr::new(unique_cargo.as_str()), &env_recheck);
            assert!(
                parse_sysroot_and_cfg_with_wave(&stdout, Some(&bin_key)).is_none(),
                "VCI_PLAN_RECHECK=1 must bypass wave sysroot/lib/rustlib memoization"
            );
        }

        // After wave drop, the entry must be evicted and the missing lib/rustlib observed.
        assert!(
            cargo_probe_wave()
                .get_sysroot_rustlib_canon(&sysroot)
                .is_none()
        );
        assert!(parse_sysroot_and_cfg(&stdout).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn write_checked_cache_wave_fast_roundtrip_and_midwave_dir_removal_recovery() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        let xdg = root.join("xdg");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        let bucket = xdg.join("vci").join(CARGO_DIRECT_WORKSPACE_CACHE_BUCKET);
        let env: ChildEnv = Some(vec![("XDG_CACHE_HOME".into(), xdg.as_str().into())]);

        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct Entry {
            id: u32,
            label: String,
        }

        {
            let _guard = CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &env);
            let e1 = Entry {
                id: 1,
                label: "first".into(),
            };
            let p1 = write_checked_cache_wave_fast(&bucket, "k1", &e1).unwrap();
            assert_eq!(p1, bucket.join("k1.json"));
            assert!(cargo_probe_wave().is_cache_bucket_created(&bucket));

            let e2 = Entry {
                id: 2,
                label: "second".into(),
            };
            let p2 = write_checked_cache_wave_fast(&bucket, "k2", &e2).unwrap();
            assert_eq!(p2, bucket.join("k2.json"));
            assert_eq!(
                read_checked_cache::<Entry>(std::slice::from_ref(&bucket), "k1"),
                Some(e1)
            );
            assert_eq!(
                read_checked_cache::<Entry>(std::slice::from_ref(&bucket), "k2"),
                Some(e2)
            );

            // Simulate external removal of the bucket dir mid-wave: fast path
            // must fail closed to create_dir_all and recreate the directory.
            std::fs::remove_dir_all(&bucket).unwrap();
            let e3 = Entry {
                id: 3,
                label: "recovered".into(),
            };
            let p3 = write_checked_cache_wave_fast(&bucket, "k3", &e3).unwrap();
            assert_eq!(p3, bucket.join("k3.json"));
            assert_eq!(
                read_checked_cache::<Entry>(std::slice::from_ref(&bucket), "k3"),
                Some(e3)
            );
        }

        assert!(!cargo_probe_wave().is_cache_bucket_created(&bucket));
    }

    #[cfg(unix)]
    #[test]
    fn is_canon_inside_clone_lazy_outermost_inner_git_and_worktree_soundness() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let repo = root.join("repo");
        let ws1 = repo.join("ws1");
        let ws2 = repo.join("ws2");
        let ext_xdg = root.join("xdg").join("vci");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&ws1).unwrap();
        std::fs::create_dir_all(&ws2).unwrap();
        std::fs::create_dir_all(&ext_xdg).unwrap();

        let env: ChildEnv = Some(vec![(
            "XDG_CACHE_HOME".into(),
            root.join("xdg").as_str().into(),
        )]);
        {
            let _g1 = CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &env);
            let _g2 = CargoWaveGuard::enter(&ws2, OsStr::new("cargo"), &env);
            let anc1 = AncestorProbeCache::new(&ws1, &ws1);

            // External XDG path must resolve `false` via outermost `repo/.git`
            // without probing `ws1/.git`.
            assert!(!anc1.is_canon_inside_clone_lazy(ext_xdg.as_std_path()));
            assert!(cargo_probe_wave().contains_dot_git(&repo));
            assert!(!cargo_probe_wave().contains_dot_git(&ws1));

            // Sibling workspace inside the same repo MUST return `true`.
            assert!(anc1.is_canon_inside_clone_lazy(ws2.as_std_path()));
            assert!(anc1.is_canon_inside_clone_lazy(repo.join(".git/vci").as_std_path()));
        }

        // Git worktree (`.git` file = Complex) must also classify accurately.
        let wt = root.join("wt");
        let wt_ws = wt.join("ws");
        std::fs::create_dir_all(&wt_ws).unwrap();
        std::fs::create_dir_all(repo.join(".git/worktrees/wt")).unwrap();
        std::fs::write(
            wt.join(".git").as_std_path(),
            format!("gitdir: {}\n", repo.join(".git/worktrees/wt")),
        )
        .unwrap();
        std::fs::write(
            repo.join(".git/worktrees/wt/commondir").as_std_path(),
            "../..\n",
        )
        .unwrap();
        let wt_anc = AncestorProbeCache::new(&wt_ws, &wt_ws);
        assert!(!wt_anc.is_canon_inside_clone_lazy(ext_xdg.as_std_path()));
        assert!(wt_anc.is_canon_inside_clone_lazy(wt.join("other").as_std_path()));
    }

    #[cfg(unix)]
    #[test]
    fn bin_info_sibling_rustc_regular_and_symlink_soundness() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        let bin_dir = root.join("bin");
        let real_dir = root.join("real");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&real_dir).unwrap();

        let make_exec = |p: &Utf8Path| {
            std::fs::write(p.as_std_path(), b"#!/bin/sh\nexit 0\n").unwrap();
            let mut perms = std::fs::metadata(p.as_std_path()).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(p.as_std_path(), perms).unwrap();
        };

        // Case 1: non-symlink regular sibling `cargo` and `rustc`.
        let cargo_bin = bin_dir.join("cargo");
        let rustc_bin = bin_dir.join("rustc");
        make_exec(&cargo_bin);
        make_exec(&rustc_bin);
        let env: ChildEnv = Some(vec![("PATH".into(), bin_dir.as_str().into())]);
        let ctx = SharedEnvCtx::compute(&ws, &ws, cargo_bin.as_str().as_ref(), &env);
        let info = ctx.bin_info();
        assert_eq!(info.cargo_canon.as_deref(), Some(cargo_bin.as_std_path()));
        assert_eq!(info.rustc_canon.as_deref(), Some(rustc_bin.as_std_path()));

        // Case 2: sibling `rustc` replaced with a symlink to `real/real-rustc`.
        let real_rustc = real_dir.join("real-rustc");
        make_exec(&real_rustc);
        std::fs::remove_file(rustc_bin.as_std_path()).unwrap();
        symlink(real_rustc.as_std_path(), rustc_bin.as_std_path()).unwrap();

        let ctx_sym = SharedEnvCtx::compute(&ws, &ws, cargo_bin.as_str().as_ref(), &env);
        let info_sym = ctx_sym.bin_info();
        assert_eq!(
            info_sym.rustc_canon.as_deref(),
            Some(real_rustc.as_std_path()),
            "symlinked sibling rustc must resolve to its real canonical target"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_vci_cache_dir_canon_shared_missing_nested_parents() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let missing = root.join("not-yet-a").join("not-yet-b").join("vci");
        let res = resolve_vci_cache_dir_canon_shared(&missing);
        assert_eq!(res.exists, Some(false));
        assert_eq!(res.canon.as_deref(), Some(missing.as_std_path()));
    }

    #[cfg(unix)]
    #[test]
    fn pread64_fast_read_boundaries_prestat_and_non_regular_rejection() {
        use std::os::unix::fs::{OpenOptionsExt as _, symlink};
        #[cfg(target_os = "linux")]
        use std::os::unix::io::AsRawFd as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());

        // 1) Exact 32 KiB pread64 boundary sizes across stat-free, stat-needed,
        //    pre-stat, and `read_file_fast_opt_stat`.
        let boundary_sizes = [
            0usize,
            1,
            FAST_SMALL_FILE_READ_BUF - 1,
            FAST_SMALL_FILE_READ_BUF,
            FAST_SMALL_FILE_READ_BUF + 1,
            FAST_SMALL_FILE_READ_BUF * 2 + 17,
        ];
        for (idx, size) in boundary_sizes.iter().copied().enumerate() {
            let p = root.join(format!("boundary_{idx}_{size}.dat"));
            let expected: Vec<u8> = (0..size).map(|i| b'a' + (i % 26) as u8).collect();
            std::fs::write(p.as_std_path(), &expected).unwrap();
            let expected_fp = stat_fingerprint(p.as_std_path()).unwrap();

            for need_stat in [false, true] {
                let mut f = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(p.as_std_path())
                    .unwrap();
                let (got, st) = read_opened_regular_fd_fast(&mut f, need_stat, false).unwrap();
                assert_eq!(got, expected, "size={size} need_stat={need_stat}");
                if need_stat {
                    assert_eq!(st.as_ref(), Some(&expected_fp));
                } else {
                    assert!(st.is_none());
                }

                // Pre-stat path must elide fstat and short-circuit 0-byte and exact 32 KiB files.
                let mut f2 = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(p.as_std_path())
                    .unwrap();
                let (got_pre, st_pre) = read_opened_regular_fd_fast_with_prestat(
                    &mut f2,
                    need_stat,
                    Some(expected_fp.clone()),
                )
                .unwrap();
                assert_eq!(got_pre, expected, "prestat size={size}");
                if need_stat {
                    assert_eq!(st_pre.as_ref(), Some(&expected_fp));
                } else {
                    assert!(st_pre.is_none());
                }

                let (opt_bytes, opt_stat) =
                    read_file_fast_opt_stat(p.as_std_path(), need_stat).unwrap();
                assert_eq!(opt_bytes, expected);
                if need_stat {
                    assert_eq!(opt_stat.as_ref(), Some(&expected_fp));
                } else {
                    assert!(opt_stat.is_none());
                }
            }
        }

        // 2) Fail-closed symlink, directory, FIFO, and /dev/null rejection.
        let target = root.join("target.toml");
        std::fs::write(target.as_std_path(), b"[package]\nname = \"x\"\n").unwrap();
        let link = root.join("link.toml");
        symlink(target.as_std_path(), link.as_std_path()).unwrap();
        #[cfg(target_os = "linux")]
        {
            let dir_f = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(root.as_std_path())
                .unwrap();
            let err =
                read_file_at_no_symlink_with_stat(dir_f.as_raw_fd(), c"link.toml", false, false)
                    .unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
        }

        let sub_dir = root.join("sub_dir");
        std::fs::create_dir(&sub_dir).unwrap();
        let mut sub_dir_f = std::fs::File::open(sub_dir.as_std_path()).unwrap();
        assert_eq!(
            read_opened_regular_fd_fast(&mut sub_dir_f, false, false)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );

        let fifo_path = root.join("pipe.fifo");
        let fifo_c = std::ffi::CString::new(fifo_path.as_str()).unwrap();
        // SAFETY: valid NUL-terminated path in tempdir.
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        let mut fifo_reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(fifo_path.as_std_path())
            .unwrap();
        let mut fifo_writer = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(fifo_path.as_std_path())
            .unwrap();
        std::io::Write::write_all(&mut fifo_writer, b"buffered").unwrap();
        assert_eq!(
            read_opened_regular_fd_fast(&mut fifo_reader, false, false)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput,
            "FIFO with buffered bytes must still fail closed via ESPIPE"
        );
        drop(fifo_writer);

        if let Ok(mut dev_null) = std::fs::File::open("/dev/null") {
            assert_eq!(
                read_opened_regular_fd_fast(&mut dev_null, false, false)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput,
                "/dev/null must fail closed on 0-byte fallback fstat"
            );
        }

        // 3) `read_checked_cargo_cache_entry_fast` handles small, exact 32 KiB,
        //    > 32 KiB, empty, corrupt, and directory entries cleanly.
        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct FastCacheVal {
            body: String,
        }
        let cache_dir = root.join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        for (k, len) in [
            ("small", 16usize),
            ("exact32k", FAST_SMALL_FILE_READ_BUF),
            ("large", FAST_SMALL_FILE_READ_BUF + 4096),
        ] {
            let val = FastCacheVal {
                body: "x".repeat(len),
            };
            write_checked_cache(std::slice::from_ref(&cache_dir), k, &val);
            assert_eq!(
                read_checked_cargo_cache_entry_fast::<FastCacheVal>(&cache_dir, k),
                Some(val),
                "cache key {k} must round-trip"
            );
        }
        // Construct an envelope whose total JSON byte size is literally 32768 bytes.
        let base_val = FastCacheVal {
            body: String::new(),
        };
        write_checked_cache(
            std::slice::from_ref(&cache_dir),
            "probe_overhead",
            &base_val,
        );
        let overhead = std::fs::metadata(cache_dir.join("probe_overhead.json"))
            .unwrap()
            .len() as usize;
        let exact_json_val = FastCacheVal {
            body: "y".repeat(FAST_SMALL_FILE_READ_BUF - overhead),
        };
        write_checked_cache(
            std::slice::from_ref(&cache_dir),
            "exact_envelope_32k",
            &exact_json_val,
        );
        assert_eq!(
            std::fs::metadata(cache_dir.join("exact_envelope_32k.json"))
                .unwrap()
                .len() as usize,
            FAST_SMALL_FILE_READ_BUF
        );
        assert_eq!(
            read_checked_cargo_cache_entry_fast::<FastCacheVal>(&cache_dir, "exact_envelope_32k"),
            Some(exact_json_val)
        );
        std::fs::write(cache_dir.join("empty.json"), b"").unwrap();
        assert_eq!(
            read_checked_cargo_cache_entry_fast::<FastCacheVal>(&cache_dir, "empty"),
            None
        );
        std::fs::create_dir(cache_dir.join("dir_key.json")).unwrap();
        assert_eq!(
            read_checked_cargo_cache_entry_fast::<FastCacheVal>(&cache_dir, "dir_key"),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn wave_parent_fd_ctx_batching_eviction_and_plan_recheck_bypass() {
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws1 = root.join("ws1");
        let ws2 = root.join("ws2");
        std::fs::create_dir_all(ws1.join("a")).unwrap();
        std::fs::create_dir_all(ws2.join("b")).unwrap();
        std::fs::write(ws1.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::write(ws2.join("Cargo.toml"), "[workspace]\n").unwrap();
        symlink(ws1.join("Cargo.toml"), ws1.join("sym.toml")).unwrap();

        let env_normal: ChildEnv = Some(Vec::new());
        let env_recheck: ChildEnv = Some(vec![("VCI_PLAN_RECHECK".into(), "1".into())]);
        let ws1_toml = ws1.join("Cargo.toml");
        let ws2_toml = ws2.join("Cargo.toml");

        {
            let _g1 = CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &env_normal);
            let _g2 = CargoWaveGuard::enter(&ws2, OsStr::new("cargo"), &env_normal);
            register_wave_workspace_root(&ws1, &ws1);
            register_wave_workspace_root(&ws2, &ws2);

            let ctx1 = resolve_wave_stamp_parent_fd_ctx(ws1.as_std_path()).unwrap();
            let ctx2 = resolve_wave_stamp_parent_fd_ctx(ws2.as_std_path()).unwrap();
            assert_eq!(
                ctx1.raw_fd(),
                ctx2.raw_fd(),
                "sibling workspaces must batch onto one shared wave parent dir_fd"
            );

            assert!(matches!(ctx1.probe_rel(""), WaveStampLstat::Dir(_)));
            assert!(matches!(
                ctx1.probe_rel("Cargo.toml"),
                WaveStampLstat::RegularFile(_)
            ));
            assert_eq!(ctx1.probe_rel("missing.toml"), WaveStampLstat::NotFound);
            assert_eq!(
                ctx1.probe_rel("sym.toml"),
                WaveStampLstat::Other,
                "AT_SYMLINK_NOFOLLOW must classify symlinks as Other"
            );

            // Wave-cached live stats deduplicate repeated probes via `stat_stamp_path_shared_with`.
            let probe_calls = AtomicUsize::new(0);
            let first = stat_stamp_path_shared_with(ws1_toml.as_std_path(), |_| {
                probe_calls.fetch_add(1, Ordering::Relaxed);
                ctx1.probe_rel("Cargo.toml")
            });
            let second = stat_stamp_path_shared_with(ws1_toml.as_std_path(), |_| {
                probe_calls.fetch_add(1, Ordering::Relaxed);
                ctx1.probe_rel("Cargo.toml")
            });
            assert_eq!(first, second);
            assert_eq!(probe_calls.load(Ordering::Relaxed), 1);
            assert!(cargo_probe_wave().contains_stamp_lstat(ws1_toml.as_std_path()));

            // Also populate `ws2` stamp in the same wave.
            let _ = stat_stamp_path_shared_with(ws2_toml.as_std_path(), |_| {
                ctx2.probe_rel("Cargo.toml")
            });
            assert!(cargo_probe_wave().contains_stamp_lstat(ws2_toml.as_std_path()));

            // Nested `VCI_PLAN_RECHECK=1` must bypass both `resolve_wave_stamp_parent_fd_ctx`
            // and `stat_stamp_path_shared_with` caching and observe live mutations.
            {
                let _recheck = CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &env_recheck);
                assert!(
                    resolve_wave_stamp_parent_fd_ctx(ws1.as_std_path()).is_none(),
                    "VCI_PLAN_RECHECK=1 must disable batched wave parent_fd reuse"
                );
                let recheck_calls = AtomicUsize::new(0);
                let _ = stat_stamp_path_shared_with(ws1_toml.as_std_path(), |p| {
                    recheck_calls.fetch_add(1, Ordering::Relaxed);
                    WaveStampLstat::probe_live(p)
                });
                let _ = stat_stamp_path_shared_with(ws1_toml.as_std_path(), |p| {
                    recheck_calls.fetch_add(1, Ordering::Relaxed);
                    WaveStampLstat::probe_live(p)
                });
                assert_eq!(
                    recheck_calls.load(Ordering::Relaxed),
                    2,
                    "VCI_PLAN_RECHECK=1 must probe live on every call"
                );
            }
        }

        // Dropping all `CargoWaveGuard`s must evict cached live stats and parent dir_fds.
        assert!(
            !cargo_probe_wave().contains_stamp_lstat(ws1_toml.as_std_path()),
            "ws1 live stamp must be evicted on CargoWaveGuard::drop"
        );
        assert!(
            !cargo_probe_wave().contains_stamp_lstat(ws2_toml.as_std_path()),
            "ws2 live stamp must be evicted on CargoWaveGuard::drop"
        );
        assert!(
            !cargo_probe_wave().has_parent_dir_fd(root.as_std_path()),
            "shared parent dir_fd must be evicted on CargoWaveGuard::drop"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cargo_warm_wave_shares_toolchain_sysroot_registry_lstats_across_disjoint_workspaces() {
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let ws1 = root.join("ws1");
        let ws2 = root.join("ws2");
        let rustup_home = root.join("rustup");
        let cargo_home = root.join("cargo");
        let ext_sysroot = root.join("opt/custom-sysroot");
        let bin_dir = root.join("tools/bin");
        std::fs::create_dir_all(&ws1).unwrap();
        std::fs::create_dir_all(&ws2).unwrap();
        std::fs::create_dir_all(rustup_home.join("toolchains/1.95.0/bin")).unwrap();
        std::fs::create_dir_all(cargo_home.join("registry/index")).unwrap();
        std::fs::create_dir_all(ext_sysroot.join("lib")).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();

        let rustc_bin = rustup_home.join("toolchains/1.95.0/bin/rustc");
        let reg_file = cargo_home.join("registry/index/cache.dat");
        let sysroot_lib = ext_sysroot.join("lib/libLLVM.so");
        let path_cargo = bin_dir.join("cargo");
        let sym_bin = rustup_home.join("toolchains/1.95.0/bin/rustc-link");
        std::fs::write(&rustc_bin, b"elf").unwrap();
        std::fs::write(&reg_file, b"reg").unwrap();
        std::fs::write(&sysroot_lib, b"llvm").unwrap();
        std::fs::write(&path_cargo, b"bin").unwrap();
        symlink(rustc_bin.as_std_path(), sym_bin.as_std_path()).unwrap();

        let env: ChildEnv = Some(vec![
            ("RUSTUP_HOME".into(), rustup_home.as_str().into()),
            ("CARGO_HOME".into(), cargo_home.as_str().into()),
            ("PATH".into(), bin_dir.as_str().into()),
        ]);
        let recheck_env: ChildEnv = Some(vec![
            ("RUSTUP_HOME".into(), rustup_home.as_str().into()),
            ("CARGO_HOME".into(), cargo_home.as_str().into()),
            ("PATH".into(), bin_dir.as_str().into()),
            ("VCI_PLAN_RECHECK".into(), "1".into()),
        ]);

        let g1 = CargoWaveGuard::enter(&ws1, OsStr::new(path_cargo.as_str()), &env);
        let g2 = CargoWaveGuard::enter(&ws2, OsStr::new(path_cargo.as_str()), &env);
        register_wave_sysroot_for(&ws1, ext_sysroot.as_std_path());

        let shared_paths = [
            rustc_bin.as_std_path(),
            reg_file.as_std_path(),
            sysroot_lib.as_std_path(),
            path_cargo.as_std_path(),
        ];
        for p in shared_paths {
            let calls = AtomicUsize::new(0);
            let first = stat_stamp_path_shared_with(p, |path| {
                calls.fetch_add(1, Ordering::Relaxed);
                WaveStampLstat::probe_live(path)
            });
            let second = stat_stamp_path_shared_with(p, |path| {
                calls.fetch_add(1, Ordering::Relaxed);
                WaveStampLstat::probe_live(path)
            });
            assert_eq!(
                calls.load(Ordering::Relaxed),
                1,
                "must share wave lstat for {p:?}"
            );
            assert_eq!(first, second);
            let WaveStampLstat::RegularFile(ref fp) = first else {
                panic!("expected RegularFile for {p:?}, got {first:?}");
            };
            assert!(
                !stat_is_stable_for_cache(fp, (fp.mtime_sec, fp.mtime_nsec)),
                "racy mtime must fail closed even when wave-shared"
            );
            assert!(stat_is_stable_for_cache(
                fp,
                (fp.mtime_sec + 2, fp.mtime_nsec)
            ));
        }

        // Symlink under shared rustup_home must fail closed as `Other` (AT_SYMLINK_NOFOLLOW).
        assert_eq!(
            stat_stamp_path_shared(sym_bin.as_std_path()),
            WaveStampLstat::Other
        );

        // `VCI_PLAN_RECHECK=1` must bypass wave sharing and observe live edits.
        {
            let _gr = CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &recheck_env);
            std::fs::write(&reg_file, b"reg-mutated-bytes").unwrap();
            let recheck_calls = AtomicUsize::new(0);
            let live = stat_stamp_path_shared_with(reg_file.as_std_path(), |p| {
                recheck_calls.fetch_add(1, Ordering::Relaxed);
                WaveStampLstat::probe_live(p)
            });
            assert_eq!(recheck_calls.load(Ordering::Relaxed), 1);
            let WaveStampLstat::RegularFile(fp) = live else {
                panic!("expected RegularFile after mutation");
            };
            assert_eq!(fp.size, b"reg-mutated-bytes".len() as u64);
        }

        // Dropping ws1 while ws2 remains active keeps shared toolchain/sysroot/registry stamps.
        drop(g1);
        for p in shared_paths {
            assert!(
                cargo_probe_wave().contains_stamp_lstat(p),
                "shared stamp {p:?} must remain while ws2 is active"
            );
        }

        // Dropping the last active guard evicts all shared stamps immediately.
        drop(g2);
        for p in shared_paths {
            assert!(
                !cargo_probe_wave().contains_stamp_lstat(p),
                "shared stamp {p:?} must be evicted on last CargoWaveGuard::drop"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stat_free_read_opened_regular_fd_fast_with_prestat_boundaries_and_symlink_rejection() {
        use std::os::unix::fs::{OpenOptionsExt as _, symlink};
        use std::os::unix::io::AsRawFd as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let dir_fd_file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(root.as_std_path())
            .unwrap();

        let sizes = [
            0usize,
            1,
            FAST_SMALL_FILE_READ_BUF - 1,
            FAST_SMALL_FILE_READ_BUF,
            FAST_SMALL_FILE_READ_BUF + 1,
            FAST_SMALL_FILE_READ_BUF * 2 + 13,
        ];
        for sz in sizes {
            let name = format!("f_{sz}.bin");
            let p = root.join(&name);
            let payload: Vec<u8> = (0..sz).map(|i| ((i * 29 + 7) % 251) as u8).collect();
            std::fs::write(&p, &payload).unwrap();
            let expected_fp = stat_fingerprint_from_meta(&std::fs::symlink_metadata(&p).unwrap());

            for need_stat in [false, true] {
                let mut f = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(&p)
                    .unwrap();
                let (got, st) =
                    read_opened_regular_fd_fast_with_prestat(&mut f, need_stat, None).unwrap();
                assert_eq!(got, payload, "size={sz} need_stat={need_stat}");
                if need_stat {
                    assert_eq!(st.as_ref(), Some(&expected_fp));
                } else {
                    assert!(st.is_none());
                }

                let mut f_pre = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(&p)
                    .unwrap();
                let (got_pre, st_pre) = read_opened_regular_fd_fast_with_prestat(
                    &mut f_pre,
                    need_stat,
                    Some(expected_fp.clone()),
                )
                .unwrap();
                assert_eq!(got_pre, payload);
                assert_eq!(st_pre.is_some(), need_stat);
            }
        }

        // Symlink rejection via O_NOFOLLOW (`read_file_at_no_symlink_with_stat` -> ELOOP)
        // and fallback without stat via `read_file_fast_opt_stat`.
        let target = root.join("f_1.bin");
        let link = root.join("sym.bin");
        symlink(target.as_std_path(), link.as_std_path()).unwrap();
        let err =
            read_file_at_no_symlink_with_stat(dir_fd_file.as_raw_fd(), c"sym.bin", false, false)
                .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
        let (sym_bytes, sym_stat) = read_file_fast_opt_stat(link.as_std_path(), true).unwrap();
        assert_eq!(sym_bytes.len(), 1);
        assert!(
            sym_stat.is_none(),
            "symlink must never return a StatFingerprint"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cargo_bin_path_wave_memo_dedups_hits_enoent_misses_and_respects_recheck_and_exec_semantics()
    {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws_a = root.join("ws-a");
        let ws_b = root.join("ws-b");
        let other = root.join("other");
        let bin1 = root.join("bin1");
        let bin2 = root.join("bin2");
        let missing = root.join("missing");
        for d in [&ws_a, &ws_b, &other, &bin1, &bin2] {
            std::fs::create_dir_all(d).unwrap();
        }

        // `bin1/tool` is non-executable; `bin2/tool` is executable.
        let tool_non_exec = bin1.join("tool");
        std::fs::write(&tool_non_exec, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&tool_non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();
        let tool_exec = bin2.join("tool");
        std::fs::write(&tool_exec, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&tool_exec, std::fs::Permissions::from_mode(0o755)).unwrap();

        // `bin1/only_non_exec` exists only as a non-executable regular file.
        let only_non_exec = bin1.join("only_non_exec");
        std::fs::write(&only_non_exec, b"data").unwrap();
        std::fs::set_permissions(&only_non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();

        // Repeated entries in `$PATH` plus missing directory.
        let path_str = format!("{missing}:{bin1}:{bin1}:{bin2}:{bin2}:{missing}");
        let env_wave: ChildEnv = Some(vec![("PATH".into(), path_str.clone().into())]);
        let env_recheck: ChildEnv = Some(vec![
            ("PATH".into(), path_str.clone().into()),
            ("VCI_PLAN_RECHECK".into(), "1".into()),
        ]);
        let other_path = OsString::from(other.as_str());
        let env_other: ChildEnv = Some(vec![("PATH".into(), other_path)]);
        let _guard_other = CargoWaveGuard::enter(&other, OsStr::new("cargo"), &env_other);

        let cache = CargoBinCache::default();
        let miss_key_exec = CargoBinCache::make_key(
            OsStr::new("definitely-missing-vci-bin"),
            Some(path_str.as_str()),
            true,
        );
        let miss_key_any = CargoBinCache::make_key(
            OsStr::new("definitely-missing-vci-bin"),
            Some(path_str.as_str()),
            false,
        );
        let tool_key_exec =
            CargoBinCache::make_key(OsStr::new("tool"), Some(path_str.as_str()), true);

        {
            let _g1 = CargoWaveGuard::enter(&ws_a, OsStr::new("cargo"), &env_wave);
            let _g2 = CargoWaveGuard::enter(&ws_b, OsStr::new("cargo"), &env_wave);

            // 1) Executable lookup skips non-exec in bin1, finds bin2/tool, memoizes per wave.
            let r1 = cache
                .resolve_with_now(OsStr::new("tool"), Some(path_str.as_str()), true, None)
                .expect("executable bin2/tool must resolve");
            assert_eq!(r1.resolved, tool_exec.as_std_path());
            assert!(r1.is_executable);
            assert!(!r1.first_file_was_executable);
            assert_eq!(cache.miss_count.load(Ordering::Relaxed), 1);
            assert!(cargo_probe_wave().contains_bin_path_memo(&tool_key_exec));

            // Second lookup inside the same wave hits `bin_path_memo` without re-probing.
            let r2 = cache
                .resolve_with_now(OsStr::new("tool"), Some(path_str.as_str()), true, None)
                .expect("memoized hit");
            assert_eq!(r2.resolved, tool_exec.as_std_path());
            assert_eq!(cache.miss_count.load(Ordering::Relaxed), 1);

            // Non-executable lookup MUST NOT reuse `bin2/tool` because `bin1/tool` precedes it.
            let r_non_exec = cache
                .resolve_with_now(OsStr::new("tool"), Some(path_str.as_str()), false, None)
                .expect("non-executable bin1/tool must resolve");
            assert_eq!(r_non_exec.resolved, tool_non_exec.as_std_path());
            assert!(!r_non_exec.is_executable);
            assert_eq!(cache.miss_count.load(Ordering::Relaxed), 2);

            // 2) `require_executable == true` ENOENT on non-exec file MUST NOT suppress `false`.
            assert!(
                cache
                    .resolve_with_now(
                        OsStr::new("only_non_exec"),
                        Some(path_str.as_str()),
                        true,
                        None,
                    )
                    .is_none()
            );
            let only_ne_res = cache
                .resolve_with_now(
                    OsStr::new("only_non_exec"),
                    Some(path_str.as_str()),
                    false,
                    None,
                )
                .expect("non-executable lookup must still find only_non_exec");
            assert_eq!(only_ne_res.resolved, only_non_exec.as_std_path());

            // 3) True ENOENT under `false` satisfies BOTH `false` and `true` with 1 probe.
            let before_missing = cache.miss_count.load(Ordering::Relaxed);
            assert!(
                cache
                    .resolve_with_now(
                        OsStr::new("definitely-missing-vci-bin"),
                        Some(path_str.as_str()),
                        false,
                        None,
                    )
                    .is_none()
            );
            assert_eq!(cache.miss_count.load(Ordering::Relaxed), before_missing + 1);
            assert!(cargo_probe_wave().contains_bin_path_memo(&miss_key_any));
            assert!(
                cache
                    .resolve_with_now(
                        OsStr::new("definitely-missing-vci-bin"),
                        Some(path_str.as_str()),
                        true,
                        None,
                    )
                    .is_none()
            );
            assert_eq!(
                cache.miss_count.load(Ordering::Relaxed),
                before_missing + 1,
                "false->None ENOENT memo must satisfy true->None without re-walking PATH"
            );

            // 4) `VCI_PLAN_RECHECK=1` strictly bypasses `bin_path_memo`.
            let before_recheck = cache.miss_count.load(Ordering::Relaxed);
            let _recheck = CargoWaveGuard::enter(&ws_a, OsStr::new("cargo"), &env_recheck);
            let r_recheck = cache
                .resolve_with_now(OsStr::new("tool"), Some(path_str.as_str()), true, None)
                .expect("recheck must probe live");
            assert_eq!(r_recheck.resolved, tool_exec.as_std_path());
            assert_eq!(cache.miss_count.load(Ordering::Relaxed), before_recheck + 1);
            assert!(!cargo_probe_wave().contains_bin_path_memo(&miss_key_exec));
        }

        // Immediate eviction when wave drops, even while unrelated `_guard_other` remains active.
        assert!(!cargo_probe_wave().contains_bin_path_memo(&tool_key_exec));
        assert!(!cargo_probe_wave().contains_bin_path_memo(&miss_key_any));
    }

    #[cfg(unix)]
    #[test]
    fn wave_stamp_scope_shares_ancestor_cargo_probes_and_dot_cargo_direct_across_workspaces() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws1 = root.join("ws1");
        let ws2 = root.join("ws2");
        let unrelated = root.join("unrelated-sibling");
        for d in [&ws1, &ws2, &unrelated] {
            std::fs::create_dir_all(d).unwrap();
        }
        let ancestor_cargo_toml = root.join("Cargo.toml");
        let ancestor_dot_cargo = root.join(".cargo");
        let ancestor_dot_cargo_cfg = ancestor_dot_cargo.join("config.toml");
        let unrelated_file = unrelated.join("secret.txt");
        std::fs::write(&unrelated_file, b"isolated").unwrap();

        {
            let _g1 = CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &None);
            let _g2 = CargoWaveGuard::enter(&ws2, OsStr::new("cargo"), &None);

            // Ancestor Cargo probe filenames are owned and shared across sibling workspaces.
            seed_wave_stamp_lstat(ancestor_cargo_toml.as_std_path(), WaveStampLstat::NotFound);
            seed_wave_stamp_lstat(ancestor_dot_cargo.as_std_path(), WaveStampLstat::NotFound);
            seed_wave_stamp_lstat(
                ancestor_dot_cargo_cfg.as_std_path(),
                WaveStampLstat::NotFound,
            );
            seed_wave_stamp_lstat(unrelated_file.as_std_path(), WaveStampLstat::NotFound);

            assert!(cargo_probe_wave().contains_stamp_lstat(ancestor_cargo_toml.as_std_path()));
            assert!(cargo_probe_wave().contains_stamp_lstat(ancestor_dot_cargo.as_std_path()));
            assert!(cargo_probe_wave().contains_stamp_lstat(ancestor_dot_cargo_cfg.as_std_path()));
            assert!(
                !cargo_probe_wave().contains_stamp_lstat(unrelated_file.as_std_path()),
                "arbitrary sibling paths must remain isolated across parallel tests"
            );

            // `probe_dot_cargo_dir_direct` must reuse the wave-seeded `NotFound` without live stat.
            let before = dot_cargo_direct_probe_count(&root);
            assert_eq!(probe_dot_cargo_dir_direct(&root), DotCargoDirProbe::Absent);
            assert_eq!(
                dot_cargo_direct_probe_count(&root),
                before,
                "wave-seeded .cargo absence must elide live symlink_metadata"
            );
        }

        // Dropping both guards evicts ancestor probes cleanly.
        assert!(!cargo_probe_wave().contains_stamp_lstat(ancestor_cargo_toml.as_std_path()));
        assert!(!cargo_probe_wave().contains_stamp_lstat(ancestor_dot_cargo.as_std_path()));
    }

    #[cfg(unix)]
    #[test]
    fn read_file_at_no_symlink_with_prestat_handles_small_empty_large_and_rejects_symlinks_and_dirs()
     {
        use std::os::unix::fs::symlink;
        use std::os::unix::io::AsRawFd as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let dir_fd = std::fs::File::open(root.as_std_path()).unwrap();

        let small_path = root.join("small.toml");
        let empty_path = root.join("empty.toml");
        let large_path = root.join("large.toml");
        let sub_dir = root.join("subdir");
        let sym_path = root.join("sym.toml");

        let small_data = b"[package]\nname = \"a\"\nversion = \"0.1.0\"\n";
        let large_data = vec![b'x'; FAST_SMALL_FILE_READ_BUF + 1024];
        std::fs::write(&small_path, small_data).unwrap();
        std::fs::write(&empty_path, b"").unwrap();
        std::fs::write(&large_path, &large_data).unwrap();
        std::fs::create_dir(&sub_dir).unwrap();
        symlink(small_path.as_std_path(), sym_path.as_std_path()).unwrap();

        let small_fp = stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(small_path.as_std_path()).unwrap(),
        );
        let empty_fp = stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(empty_path.as_std_path()).unwrap(),
        );
        let large_fp = stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(large_path.as_std_path()).unwrap(),
        );

        let (got_small, st_small) = read_file_at_no_symlink_with_prestat(
            dir_fd.as_raw_fd(),
            c"small.toml",
            false,
            Some(small_fp),
        )
        .unwrap();
        assert_eq!(got_small, small_data);
        assert!(st_small.is_none());

        let (got_empty, st_empty) = read_file_at_no_symlink_with_prestat(
            dir_fd.as_raw_fd(),
            c"empty.toml",
            true,
            Some(empty_fp.clone()),
        )
        .unwrap();
        assert!(got_empty.is_empty());
        assert_eq!(st_empty, Some(empty_fp));

        let (got_large, st_large) = read_file_at_no_symlink_with_prestat(
            dir_fd.as_raw_fd(),
            c"large.toml",
            true,
            Some(large_fp.clone()),
        )
        .unwrap();
        assert_eq!(got_large, large_data);
        assert_eq!(st_large, Some(large_fp));

        // Symlink fails closed with `ELOOP`, directory fails closed with `EISDIR`.
        let err_sym =
            read_file_at_no_symlink_with_prestat(dir_fd.as_raw_fd(), c"sym.toml", false, None)
                .unwrap_err();
        assert_eq!(err_sym.raw_os_error(), Some(libc::ELOOP));

        let err_dir =
            read_file_at_no_symlink_with_prestat(dir_fd.as_raw_fd(), c"subdir", false, None)
                .unwrap_err();
        assert_eq!(err_dir.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn wave_stamp_scope_shares_dot_git_cache_roots_path_bin_dirs_and_invalidates_on_write() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let repo = root.join("repo");
        let ws1 = repo.join("ws1");
        let ws2 = repo.join("ws2");
        let xdg = root.join("xdg");
        let vci_cache = xdg.join("vci");
        let ch = root.join("cargo-home");
        let bin_dir = root.join("bin");

        for d in [
            repo.join(".git"),
            ws1.clone(),
            ws2.clone(),
            xdg.clone(),
            ch.clone(),
            bin_dir.clone(),
        ] {
            std::fs::create_dir_all(&d).unwrap();
        }
        let fake_cargo = bin_dir.join("cargo-wave-test");
        std::fs::write(&fake_cargo, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_cargo, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = Some(vec![
            (
                OsString::from("XDG_CACHE_HOME"),
                OsString::from(xdg.as_str()),
            ),
            (OsString::from("CARGO_HOME"), OsString::from(ch.as_str())),
            (OsString::from("PATH"), OsString::from(bin_dir.as_str())),
        ]);

        let g1 = CargoWaveGuard::enter(&ws1, fake_cargo.as_os_str(), &env);
        let g2 = CargoWaveGuard::enter(&ws2, fake_cargo.as_os_str(), &env);

        // 1) `.git` probe shares across sibling scopes via `CargoProbeWave::dot_git`
        //    and also reuses pre-seeded `WaveStampState` entries.
        assert_eq!(
            probe_dot_git_entry_shared(&repo),
            DotGitEntryProbe::PlainDir
        );
        assert_eq!(probe_dot_git_entry_shared(&ws1), DotGitEntryProbe::Absent);
        assert_eq!(
            cargo_probe_wave().get_dot_git(&repo),
            Some(DotGitEntryProbe::PlainDir)
        );
        assert_eq!(
            cargo_probe_wave().get_dot_git(&ws1),
            Some(DotGitEntryProbe::Absent)
        );

        // 2) `$CARGO_HOME/config{.toml}` probe shares across sibling scopes via wave cache.
        let ch_probes = probe_cargo_home_configs_lean(ch.as_std_path(), None);
        assert_eq!(ch_probes.len(), 2);
        assert!(matches!(ch_probes[0].2, CargoHomeConfigProbe::NotFound));
        assert!(
            cargo_probe_wave()
                .get_cargo_home_configs(ch.as_std_path())
                .is_some()
        );

        // 3) Owned bin_dir lookup seeds `WaveStampState` via `probe_live_kind_reuse_open_fd`.
        let resolved = CargoBinCache::probe_uncached(
            OsStr::new("cargo-wave-test"),
            Some(bin_dir.as_str()),
            true,
        )
        .expect("executable in PATH must resolve");
        assert_eq!(resolved.resolved, fake_cargo.as_std_path());
        assert!(matches!(
            cargo_probe_wave().lookup_stamp_lstat(fake_cargo.as_std_path()),
            WaveStampLookup::Hit(WaveStampLstat::RegularFile(_))
        ));

        // 4) Absent cache root resolution seeds `cache_root_exists=false`,
        //    so `probe_cache_bucket_shared` folds to `Absent` with 0 probes; then
        //    `invalidate_cache_bucket` clears it so creating the dir is seen immediately.
        let canon_res = resolve_vci_cache_dir_canon_shared(&vci_cache);
        assert_eq!(canon_res.exists, Some(false));
        assert_eq!(
            cargo_probe_wave().get_cache_root_exists(&vci_cache),
            Some(false)
        );
        assert!(matches!(
            probe_cache_bucket_shared(&vci_cache, CARGO_DIRECT_WORKSPACE_CACHE_BUCKET),
            WaveBucketProbe::Absent
        ));
        std::fs::create_dir_all(vci_cache.join(CARGO_DIRECT_WORKSPACE_CACHE_BUCKET)).unwrap();
        cargo_probe_wave().invalidate_cache_bucket(&vci_cache, CARGO_DIRECT_WORKSPACE_CACHE_BUCKET);
        assert!(matches!(
            probe_cache_bucket_shared(&vci_cache, CARGO_DIRECT_WORKSPACE_CACHE_BUCKET),
            WaveBucketProbe::Dir
        ));

        // 5) Recheck guard strictly bypasses wave caches.
        {
            let recheck_env = Some(vec![(
                OsString::from("VCI_PLAN_RECHECK"),
                OsString::from("1"),
            )]);
            let _recheck = CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &recheck_env);
            assert_eq!(cargo_probe_wave().get_dot_git(&repo), None);
            assert!(matches!(
                cargo_probe_wave().lookup_stamp_lstat(fake_cargo.as_std_path()),
                WaveStampLookup::Unowned
            ));
        }

        drop(g2);
        drop(g1);
        assert_eq!(cargo_probe_wave().get_dot_git(&repo), None);
        assert!(matches!(
            cargo_probe_wave().lookup_stamp_lstat(fake_cargo.as_std_path()),
            WaveStampLookup::Unowned
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_live_kind_reuse_open_fd_and_prestat_size_mismatch_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        let sub = ws.join("sub");
        let reg = ws.join("file.toml");
        let sym = ws.join("link.toml");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(&reg, b"initial").unwrap();
        std::os::unix::fs::symlink(&reg, &sym).unwrap();

        let env = ChildEnv::default();
        let _g = CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &env);

        assert!(matches!(
            WaveStampLstat::probe_live_kind_reuse_open_fd(reg.as_std_path()),
            WaveLstatKind::RegularFile(_)
        ));
        assert!(matches!(
            WaveStampLstat::probe_live_kind_reuse_open_fd(sub.as_std_path()),
            WaveLstatKind::Dir(_)
        ));
        assert!(matches!(
            WaveStampLstat::probe_live_kind_reuse_open_fd(sym.as_std_path()),
            WaveLstatKind::Symlink(_)
        ));
        assert!(matches!(
            WaveStampLstat::probe_live_kind_reuse_open_fd(ws.join("missing").as_std_path()),
            WaveLstatKind::NotFound
        ));

        // Stale `pre_stat` whose size differs from live bytes must fall back to `fstat`.
        let mut stale_fp = stat_fingerprint_from_meta(&std::fs::symlink_metadata(&reg).unwrap());
        std::fs::write(&reg, b"longer-updated-content").unwrap();
        stale_fp.size = 7;
        let mut f = std::fs::File::open(&reg).unwrap();
        let (bytes, got_stat) =
            read_opened_regular_fd_fast_with_prestat(&mut f, true, Some(stale_fp)).unwrap();
        assert_eq!(bytes, b"longer-updated-content");
        assert_eq!(
            got_stat.unwrap().size,
            b"longer-updated-content".len() as u64
        );
    }

    #[test]
    fn shared_env_ctx_observed_root_hints_reflect_cold_scan_before_lazy_probes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let env = ChildEnv::default();
        let ctx = SharedEnvCtx::compute(&root, &root, OsStr::new("cargo"), &env);

        assert!(!ctx.observed_root_dot_cargo_absent());
        assert_eq!(ctx.observed_root_dot_git(), None);
        assert!(!ctx.observed_default_target_absent());
        assert!(!ctx.observed_default_target_present_non_symlink());

        ctx.seed_root_dot_cargo_absent_with_wave(false);
        ctx.seed_root_dot_git_absent_with_wave(false);
        ctx.seed_root_target_absent();
        assert!(ctx.observed_root_dot_cargo_absent());
        assert_eq!(ctx.observed_root_dot_git(), Some(true));
        assert!(ctx.observed_default_target_absent());
        assert!(!ctx.observed_default_target_present_non_symlink());

        ctx.seed_root_dot_git_plain_dir_with_wave(false);
        ctx.seed_root_target_present_non_symlink();
        assert_eq!(ctx.observed_root_dot_git(), Some(false));
        assert!(!ctx.observed_default_target_absent());
        assert!(ctx.observed_default_target_present_non_symlink());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unified_wave_lstat_kind_process_wave_sharing_symlink_recheck_bypass_and_run_eviction() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws1 = root.join("ws1");
        let ws2 = root.join("ws2");
        let bin_dir = root.join("cargo-home/bin");
        let xdg_vci = root.join("xdg/vci");
        std::fs::create_dir_all(&ws1).unwrap();
        std::fs::create_dir_all(&ws2).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();

        // Real ELF-like binary + symlinked cargo wrapper in CARGO_HOME/bin.
        let real_bin = bin_dir.join("rustup");
        let mut fake_elf = vec![0u8; 256];
        fake_elf[..4].copy_from_slice(b"\x7fELF");
        std::fs::write(&real_bin, &fake_elf).unwrap();
        let sym_cargo = bin_dir.join("cargo");
        std::os::unix::fs::symlink(&real_bin, &sym_cargo).unwrap();

        // 1) Process-wave `WaveLstatKind` shares `.git`, `.cargo`, and symlinked
        //    `bin/cargo` across sequential non-overlapping CargoWaveGuards.
        {
            let _plan_snap = crate::cache_util::TestPlanSnapshotWaveGuard::enter();
            let env: ChildEnv = Some(vec![
                ("CARGO_HOME".into(), root.join("cargo-home").as_str().into()),
                ("XDG_CACHE_HOME".into(), root.join("xdg").as_str().into()),
            ]);
            let recheck_env: ChildEnv = Some(vec![
                ("CARGO_HOME".into(), root.join("cargo-home").as_str().into()),
                ("XDG_CACHE_HOME".into(), root.join("xdg").as_str().into()),
                ("VCI_PLAN_RECHECK".into(), "1".into()),
            ]);

            let probes_ws1 = std::sync::atomic::AtomicUsize::new(0);
            {
                let _g1 = CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &env);
                // Seed `.git`, `.cargo` (absent), symlinked `cargo`, and absent cache bucket.
                let k_git = stat_stamp_kind_shared_with(root.join(".git").as_std_path(), |p| {
                    probes_ws1.fetch_add(1, Ordering::Relaxed);
                    WaveStampLstat::probe_live_kind_reuse_open_fd(p)
                });
                assert!(matches!(k_git, WaveLstatKind::Dir(_)));

                let dot_cargo = probe_dot_cargo_dir_direct(&root);
                assert_eq!(dot_cargo, DotCargoDirProbe::Absent);

                let k_sym = stat_stamp_kind_shared_with(sym_cargo.as_std_path(), |p| {
                    probes_ws1.fetch_add(1, Ordering::Relaxed);
                    WaveStampLstat::probe_live_kind_reuse_open_fd(p)
                });
                assert!(matches!(k_sym, WaveLstatKind::Symlink(_)));

                let k_bucket = stat_stamp_kind_shared_cache_dir_with(
                    xdg_vci
                        .join(CARGO_DIRECT_WORKSPACE_CACHE_BUCKET)
                        .as_std_path(),
                    WaveStampLstat::probe_live_kind_reuse_open_fd,
                );
                assert_eq!(k_bucket, WaveLstatKind::NotFound);
                // Mutable cache bucket ENOENT must NOT leak into `PlanSnapshotLstat`.
                assert!(matches!(
                    crate::cache_util::lookup_plan_snapshot_lstat(
                        xdg_vci
                            .join(CARGO_DIRECT_WORKSPACE_CACHE_BUCKET)
                            .as_std_path()
                    ),
                    crate::cache_util::PlanSnapshotLstat::Miss
                ));
                // Non-symlink `.git` and absent `.cargo` DO seed `PlanSnapshotLstat`;
                // symlinks NEVER seed `PlanSnapshotLstat`.
                assert!(matches!(
                    crate::cache_util::lookup_plan_snapshot_lstat(root.join(".git").as_std_path()),
                    crate::cache_util::PlanSnapshotLstat::NonSymlink(_)
                ));
                assert!(matches!(
                    crate::cache_util::lookup_plan_snapshot_lstat(
                        root.join(".cargo").as_std_path()
                    ),
                    crate::cache_util::PlanSnapshotLstat::Enoent
                ));
                assert!(matches!(
                    crate::cache_util::lookup_plan_snapshot_lstat(sym_cargo.as_std_path()),
                    crate::cache_util::PlanSnapshotLstat::Miss
                ));
            }
            assert_eq!(probes_ws1.load(Ordering::Relaxed), 2);

            // Second sibling workspace after `_g1` dropped: zero live re-probes
            // for `.git`, `.cargo`, and symlinked `bin/cargo`.
            let probes_ws2 = std::sync::atomic::AtomicUsize::new(0);
            {
                let _g2 = CargoWaveGuard::enter(&ws2, OsStr::new("cargo"), &env);
                let k_git = stat_stamp_kind_shared_with(root.join(".git").as_std_path(), |p| {
                    probes_ws2.fetch_add(1, Ordering::Relaxed);
                    WaveStampLstat::probe_live_kind_reuse_open_fd(p)
                });
                assert!(matches!(k_git, WaveLstatKind::Dir(_)));
                let k_sym = stat_stamp_kind_shared_with(sym_cargo.as_std_path(), |p| {
                    probes_ws2.fetch_add(1, Ordering::Relaxed);
                    WaveStampLstat::probe_live_kind_reuse_open_fd(p)
                });
                assert!(matches!(k_sym, WaveLstatKind::Symlink(_)));
                let k_dc = stat_stamp_kind_shared_with(root.join(".cargo").as_std_path(), |p| {
                    probes_ws2.fetch_add(1, Ordering::Relaxed);
                    WaveStampLstat::probe_live_kind_reuse_open_fd(p)
                });
                assert_eq!(k_dc, WaveLstatKind::NotFound);
                assert_eq!(
                    probes_ws2.load(Ordering::Relaxed),
                    0,
                    "process-wave WaveLstatKind must serve .git/.cargo/symlink hits across sequential sibling workspaces"
                );

                // Creating cache bucket + recording creation must evict prior NotFound immediately.
                let bucket_dir = xdg_vci.join(CARGO_DIRECT_WORKSPACE_CACHE_BUCKET);
                std::fs::create_dir_all(&bucket_dir).unwrap();
                cargo_probe_wave().record_cache_bucket_created(&bucket_dir);
                let k_after = stat_stamp_kind_shared_cache_dir_with(
                    bucket_dir.as_std_path(),
                    WaveStampLstat::probe_live_kind_reuse_open_fd,
                );
                assert!(matches!(k_after, WaveLstatKind::Dir(_)));

                // `VCI_PLAN_RECHECK=1` must strictly bypass process-wave cache.
                std::fs::create_dir_all(root.join(".cargo")).unwrap();
                let recheck_kind = {
                    let _gr = CargoWaveGuard::enter(&ws2, OsStr::new("cargo"), &recheck_env);
                    stat_stamp_kind_shared_with(
                        root.join(".cargo").as_std_path(),
                        WaveStampLstat::probe_live_kind_reuse_open_fd,
                    )
                };
                assert!(
                    matches!(recheck_kind, WaveLstatKind::Dir(_)),
                    "VCI_PLAN_RECHECK=1 must bypass process-wave WaveLstatKind and observe live mutations"
                );

                // Native binary identity with wave pre_stat must match live fstat parity.
                let id_live = {
                    let _gr = CargoWaveGuard::enter(&ws2, OsStr::new("cargo"), &recheck_env);
                    native_binary_identity_from_canonical_live(real_bin.as_std_path())
                }
                .expect("live native binary identity");
                let real_fp =
                    stat_fingerprint_from_meta(&std::fs::symlink_metadata(&real_bin).unwrap());
                seed_wave_stamp_lstat(real_bin.as_std_path(), WaveStampLstat::RegularFile(real_fp));
                let id_pre = native_binary_identity_from_canonical_live(real_bin.as_std_path())
                    .expect("pre_stat native binary identity");
                assert_eq!(id_pre, id_live);
            }

            // 2) `vci run` eviction (`evict_cargo_process_wave_lstats`) clears
            //    process-wave entries immediately.
            assert!(matches!(
                cargo_probe_wave().lookup_stamp_lstat_kind(sym_cargo.as_std_path()),
                WaveStampKindLookup::Hit(WaveLstatKind::Symlink(_))
            ));
            evict_cargo_process_wave_lstats();
            assert!(matches!(
                cargo_probe_wave().lookup_stamp_lstat_kind(sym_cargo.as_std_path()),
                WaveStampKindLookup::OwnedMiss
            ));
        }

        // 3) Deterministic atomic temp-file writer (zero tempfile/getrandom)
        //    writes cleanly, overwrites atomically, and leaves no stray temp files.
        let out_dir = root.join("atomic-out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let dest = out_dir.join("entry.json");
        write_atomic_bytes_in_dir(out_dir.as_std_path(), dest.as_std_path(), b"v1-payload")
            .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"v1-payload");
        write_atomic_bytes_in_dir(out_dir.as_std_path(), dest.as_std_path(), b"v2-payload-ok")
            .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"v2-payload-ok");
        let remaining: Vec<_> = std::fs::read_dir(&out_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .collect();
        assert_eq!(remaining, vec![OsString::from("entry.json")]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cargo_bin_symlink_zero_statx_seeds_wave_and_stat_stamp_at_fd_respects_recheck() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::io::AsRawFd as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        let bin_dir = root.join("bin");
        let target_dir = root.join("other");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&target_dir).unwrap();

        let rustup_bin = bin_dir.join("rustup");
        std::fs::write(&rustup_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&rustup_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cargo_sym = bin_dir.join("cargo");
        std::os::unix::fs::symlink("rustup", &cargo_sym).unwrap();

        let nested_real = target_dir.join("real-cargo");
        std::fs::write(&nested_real, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&nested_real, std::fs::Permissions::from_mode(0o755)).unwrap();
        let nested_sym = bin_dir.join("cargo-nested");
        std::os::unix::fs::symlink("../other/real-cargo", &nested_sym).unwrap();

        let dangling_sym = bin_dir.join("cargo-dangling");
        std::os::unix::fs::symlink("no-such-binary", &dangling_sym).unwrap();

        let env: ChildEnv = Some(vec![("PATH".into(), bin_dir.as_str().into())]);
        let recheck_env: ChildEnv = Some(vec![
            ("PATH".into(), bin_dir.as_str().into()),
            ("VCI_PLAN_RECHECK".into(), "1".into()),
        ]);

        {
            let _snap = crate::cache_util::TestPlanSnapshotWaveGuard::enter();
            let _wg = CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &env);

            // Single-component sibling symlink (`cargo -> rustup`) resolves via
            // `stat_fp_and_canonicalize_path_linux` and seeds canonical RegularFile.
            let resolved =
                CargoBinCache::probe_uncached(OsStr::new("cargo"), Some(bin_dir.as_str()), true)
                    .expect("sibling symlink cargo -> rustup must resolve");
            assert_eq!(resolved.resolved, cargo_sym.as_std_path());
            assert_eq!(
                resolved.canonical.as_deref(),
                Some(rustup_bin.as_std_path())
            );
            assert!(resolved.is_executable);
            assert!(matches!(
                cargo_probe_wave().lookup_stamp_lstat_kind(rustup_bin.as_std_path()),
                WaveStampKindLookup::Hit(WaveLstatKind::RegularFile(_))
            ));

            // Multi-component symlink (`../other/real-cargo`) resolves via `stat_follow_fp_linux`.
            let nested = CargoBinCache::probe_uncached(
                OsStr::new(nested_sym.as_str()),
                Some(bin_dir.as_str()),
                true,
            )
            .expect("multi-component symlink must resolve");
            assert_eq!(nested.resolved, nested_sym.as_std_path());
            assert!(nested.is_executable);

            // Dangling symlink fails closed.
            assert!(
                CargoBinCache::probe_uncached(
                    OsStr::new(dangling_sym.as_str()),
                    Some(bin_dir.as_str()),
                    true,
                )
                .is_none()
            );

            // `stat_stamp_path_shared_at_fd` uses relative fstatat, shares across
            // the wave, and observes live mutation under `VCI_PLAN_RECHECK=1`.
            let sub = ws.join("rustlib");
            std::fs::create_dir_all(&sub).unwrap();
            let manifest = sub.join("manifest-rustc");
            std::fs::write(&manifest, b"v1").unwrap();
            let ws_fd = std::fs::File::open(ws.as_std_path()).unwrap();
            let first = stat_stamp_path_shared_at_fd(
                ws_fd.as_raw_fd(),
                "rustlib/manifest-rustc",
                manifest.as_std_path(),
            );
            assert!(matches!(first, WaveStampLstat::RegularFile(_)));
            assert_eq!(
                stat_stamp_path_shared_at_fd(ws_fd.as_raw_fd(), "", manifest.as_std_path()),
                first,
                "wave hit must serve cached stat without re-probing"
            );

            std::fs::remove_file(&manifest).unwrap();
            let recheck_res = {
                let _rg = CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &recheck_env);
                stat_stamp_path_shared_at_fd(
                    ws_fd.as_raw_fd(),
                    "rustlib/manifest-rustc",
                    manifest.as_std_path(),
                )
            };
            assert_eq!(
                recheck_res,
                WaveStampLstat::NotFound,
                "VCI_PLAN_RECHECK=1 must bypass wave cache in stat_stamp_path_shared_at_fd"
            );
            evict_cargo_process_wave_lstats();
        }
    }

    #[test]
    fn wave_register_bin_dir_and_sysroot_share_lstats_across_sibling_workspaces() {
        let td = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
        let ws1 = root.join("ws1");
        let ws2 = root.join("ws2");
        let custom_bin = root.join("custom-bin");
        let sysroot = root.join("custom-sysroot");
        let sysroot_bin = sysroot.join("bin");
        std::fs::create_dir_all(&ws1).unwrap();
        std::fs::create_dir_all(&ws2).unwrap();
        std::fs::create_dir_all(&custom_bin).unwrap();
        std::fs::create_dir_all(&sysroot_bin).unwrap();

        let cargo_exe = custom_bin.join("cargo");
        let rustc_exe = sysroot_bin.join("rustc");
        std::fs::write(&cargo_exe, b"cargo-bin").unwrap();
        std::fs::write(&rustc_exe, b"rustc-bin").unwrap();

        // Both workspaces share the same `bin_key` (relative `"cargo"` + custom `$PATH`)
        // with NO `RUSTUP_HOME` / `CARGO_HOME` pointing at `custom_bin` or `sysroot`.
        let env: ChildEnv = Some(vec![("PATH".into(), custom_bin.as_str().into())]);
        let bin_key = WaveBinKey::new(OsStr::new("cargo"), &env);
        let cargo_fp = stat_fingerprint_from_meta(&std::fs::symlink_metadata(&cargo_exe).unwrap());
        let rustc_fp = stat_fingerprint_from_meta(&std::fs::symlink_metadata(&rustc_exe).unwrap());

        let wg1 = CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &env);
        let wg2 = CargoWaveGuard::enter(&ws2, OsStr::new("cargo"), &env);

        cargo_probe_wave().register_bin_dir_for_bin_key(&bin_key, custom_bin.as_std_path());
        cargo_probe_wave().register_sysroot_for(&ws1, sysroot.as_std_path());

        seed_wave_stamp_lstat(
            cargo_exe.as_std_path(),
            WaveStampLstat::RegularFile(cargo_fp.clone()),
        );
        seed_wave_stamp_lstat(
            rustc_exe.as_std_path(),
            WaveStampLstat::RegularFile(rustc_fp.clone()),
        );

        // Exiting `ws1` must keep both entries alive because sibling `ws2`
        // shares ownership via matching `bin_key`.
        drop(wg1);
        assert!(matches!(
            cargo_probe_wave().lookup_stamp_lstat_kind(cargo_exe.as_std_path()),
            WaveStampKindLookup::Hit(WaveLstatKind::RegularFile(ref fp)) if fp == &cargo_fp
        ));
        assert!(matches!(
            cargo_probe_wave().lookup_stamp_lstat_kind(rustc_exe.as_std_path()),
            WaveStampKindLookup::Hit(WaveLstatKind::RegularFile(ref fp)) if fp == &rustc_fp
        ));

        // Dropping the last sibling scope evicts both entries.
        drop(wg2);
        assert!(matches!(
            cargo_probe_wave().lookup_stamp_lstat_kind(cargo_exe.as_std_path()),
            WaveStampKindLookup::Unowned
        ));
        assert!(matches!(
            cargo_probe_wave().lookup_stamp_lstat_kind(rustc_exe.as_std_path()),
            WaveStampKindLookup::Unowned
        ));
    }

    #[test]
    fn ancestor_probe_cache_equal_depth_plain_repo_linked_worktree_and_recheck_dedup() {
        let _snap = crate::cache_util::TestPlanSnapshotWaveGuard::enter();
        let td = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
        // `base` has depth `lca_depth = base.ancestors().count()`. Build a
        // project directory with `inner_dirs.len() == lca_depth` strictly below `base`.
        let lca_depth = base.ancestors().count();
        let mut plain_proj = base.join("plain-repo");
        std::fs::create_dir_all(plain_proj.join(".git")).unwrap();
        for i in 1..lca_depth {
            plain_proj = plain_proj.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&plain_proj).unwrap();

        let ext_cache = base.join("xdg").join("vci");
        std::fs::create_dir_all(&ext_cache).unwrap();

        let plain_anc = AncestorProbeCache::new(&plain_proj, &plain_proj);
        assert!(
            !plain_anc.is_canon_inside_clone_lazy(ext_cache.as_std_path()),
            "equal-depth plain repo must resolve external cache outside clone"
        );
        // Probing outermost inner dir (`plain-repo/.git`) recorded `PlainDir` in
        // `dot_git_local` without ever needing `lca.ancestors()` (`/.git`).
        {
            let local = lock(&plain_anc.dot_git_local);
            assert_eq!(
                local.get(&base.join("plain-repo")),
                Some(&DotGitEntryProbe::PlainDir)
            );
            assert!(
                !local.contains_key(Utf8Path::new("/")),
                "plain repo at inner_dirs.len() == lca_depth must not walk up to /.git"
            );
        }

        // Linked worktree at equal depth: `<wt>/.git` file is `Complex`, and
        // `is_canon_inside_clone_lazy` must resolve `false` via `lca.ancestors()`
        // WITHOUT eagerly populating `self.repo_root` (`commondir` expansion).
        let mut wt_proj = base.join("wt-repo");
        let real_git = base.join("real-git");
        std::fs::create_dir_all(real_git.join("worktrees/wt")).unwrap();
        std::fs::write(real_git.join("worktrees/wt/commondir"), "../..\n").unwrap();
        std::fs::create_dir_all(&wt_proj).unwrap();
        std::fs::write(
            wt_proj.join(".git"),
            format!("gitdir: {}\n", real_git.join("worktrees/wt")),
        )
        .unwrap();
        for i in 1..lca_depth {
            wt_proj = wt_proj.join(format!("w{i}"));
        }
        std::fs::create_dir_all(&wt_proj).unwrap();

        let wt_anc = AncestorProbeCache::new(&wt_proj, &wt_proj);
        assert!(
            !wt_anc.is_canon_inside_clone_lazy(ext_cache.as_std_path()),
            "equal-depth linked worktree must resolve external cache outside clone"
        );
        assert!(
            wt_anc.repo_root.get().is_none(),
            "equal-depth linked worktree must not eagerly expand repo_root / commondir"
        );

        // Under `VCI_PLAN_RECHECK=1`, repeated calls on the same `AncestorProbeCache`
        // hit `dot_git_local` without re-probing.
        let recheck_env: ChildEnv = Some(vec![("VCI_PLAN_RECHECK".into(), "1".into())]);
        let _rg = CargoWaveGuard::enter(&plain_proj, OsStr::new("cargo"), &recheck_env);
        let recheck_anc = AncestorProbeCache::new(&plain_proj, &plain_proj);
        assert!(!recheck_anc.is_canon_inside_clone_lazy(ext_cache.as_std_path()));
        // Remove `.git` after first probe: second call on the same adapter cache
        // returns `false` from `dot_git_local` and `git_root_entry` reuses it.
        std::fs::remove_dir(base.join("plain-repo").join(".git")).unwrap();
        assert!(!recheck_anc.is_canon_inside_clone_lazy(ext_cache.as_std_path()));
        assert!(matches!(
            recheck_anc.git_root_entry(),
            Some(GitRootEntry::PlainDir(p)) if p == &base.join("plain-repo")
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linked_worktree_shallower_than_lca_skips_repo_root_and_preserves_outer_repo_containment() {
        let td = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
        let real_git = base.join("main-repo/.git");
        std::fs::create_dir_all(real_git.join("worktrees/wt")).unwrap();
        std::fs::write(real_git.join("worktrees/wt/commondir"), "../..\n").unwrap();

        // `wt/cargo-app` has 2 inner dirs below `lca = base`, while `lca` has
        // `>= 3` ancestors (`/tmp/...`), so `inner_dirs.len() < lca_depth`.
        let wt_root = base.join("wt");
        let wt_proj = wt_root.join("cargo-app");
        std::fs::create_dir_all(&wt_proj).unwrap();
        std::fs::write(
            wt_root.join(".git"),
            format!("gitdir: {}\n", real_git.join("worktrees/wt")),
        )
        .unwrap();
        let ext_cache = base.join("xdg/vci");
        std::fs::create_dir_all(&ext_cache).unwrap();

        let _wg = CargoWaveGuard::enter(&wt_proj, OsStr::new("cargo"), &None);
        let anc = AncestorProbeCache::new(&wt_proj, &wt_proj);
        assert!(
            !anc.is_canon_inside_clone_lazy(ext_cache.as_std_path()),
            "external XDG cache must be outside linked worktree"
        );
        assert!(
            anc.repo_root.get().is_none(),
            "linked worktree shallower than LCA must not eagerly expand repo_root/commondir"
        );
        assert!(
            anc.is_canon_inside_clone_lazy(wt_proj.join("src").as_std_path()),
            "path inside project_dir must remain inside clone"
        );

        // If a bogus/dangling `.git` sits inside an outer real repo enclosing
        // both `proj` and `ext_cache`, falling through to `lca.ancestors()`
        // still detects the outer `.git` and reports containment accurately.
        let outer = base.join("outer-repo");
        std::fs::create_dir_all(outer.join(".git")).unwrap();
        let sub_wt = outer.join("sub");
        let sub_proj = sub_wt.join("pkg");
        let sibling_file = outer.join("shared/tool");
        std::fs::create_dir_all(&sub_proj).unwrap();
        std::fs::create_dir_all(sibling_file.parent().unwrap()).unwrap();
        std::fs::write(&sibling_file, b"x").unwrap();
        std::os::unix::fs::symlink(outer.join("nonexistent-gitdir"), sub_wt.join(".git")).unwrap();

        let _wg2 = CargoWaveGuard::enter(&sub_proj, OsStr::new("cargo"), &None);
        let anc2 = AncestorProbeCache::new(&sub_proj, &sub_proj);
        assert!(
            anc2.is_canon_inside_clone_lazy(sibling_file.as_std_path()),
            "dangling inner .git symlink must fall through to enclosing outer repo"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shared_wave_stamp_lstat_seeds_lock_evicts_on_drop_and_bypasses_under_recheck() {
        use std::os::unix::fs::OpenOptionsExt as _;
        use std::os::unix::io::AsRawFd as _;

        let td = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
        let ws1 = base.join("ws1");
        let ws2 = base.join("ws2");
        let rustup_home = base.join("rustup-home");
        std::fs::create_dir_all(&ws1).unwrap();
        std::fs::create_dir_all(&ws2).unwrap();
        std::fs::create_dir_all(&rustup_home).unwrap();
        std::fs::write(ws1.join("Cargo.lock"), "version = 4\n").unwrap();
        let settings_path = rustup_home.join("settings.toml");
        std::fs::write(&settings_path, "default_toolchain = \"1.95.0\"\n").unwrap();

        let env: ChildEnv = Some(vec![("RUSTUP_HOME".into(), rustup_home.as_str().into())]);
        let g1 = CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &env);
        let g2 = CargoWaveGuard::enter(&ws2, OsStr::new("cargo"), &env);

        // `load_lock_bytes_from_root_fd` seeds `ws1/Cargo.lock` into `WaveStampLstat`.
        let ws1_fd = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(ws1.as_std_path())
            .unwrap();
        let adapter1 = CargoAdapter::new(&ws1);
        assert!(adapter1.load_lock_bytes_from_root_fd(ws1_fd.as_raw_fd(), true, true));
        let seeded = lookup_wave_stamp_regular_file(ws1.join("Cargo.lock").as_std_path())
            .expect("load_lock_bytes_from_root_fd must seed Cargo.lock into WaveStampLstat");

        // Shared `RUSTUP_HOME/settings.toml` lstat is shared across sibling workspaces `ws1` & `ws2`.
        let st_s = stat_stamp_path_shared_direct(settings_path.as_std_path());
        assert!(matches!(st_s, WaveStampLstat::RegularFile(_)));
        assert!(
            lookup_wave_stamp_regular_file(settings_path.as_std_path()).is_some(),
            "settings.toml must be cached in WaveStampLstat"
        );

        // Dropping `g1` immediately evicts `ws1/Cargo.lock` while preserving `g2`'s shared `settings.toml`.
        drop(g1);
        assert!(
            lookup_wave_stamp_regular_file(ws1.join("Cargo.lock").as_std_path()).is_none(),
            "ws1/Cargo.lock must be evicted as soon as ws1's guard drops"
        );
        assert!(
            lookup_wave_stamp_regular_file(settings_path.as_std_path()).is_some(),
            "shared settings.toml must remain live while sibling guard g2 holds RUSTUP_HOME"
        );

        // Dropping `g2` evicts `settings.toml` as well.
        drop(g2);
        assert!(lookup_wave_stamp_regular_file(settings_path.as_std_path()).is_none());

        // Under `VCI_PLAN_RECHECK=1`, `lookup_wave_stamp_regular_file` strictly bypasses cache.
        let recheck_env: ChildEnv = Some(vec![
            ("RUSTUP_HOME".into(), rustup_home.as_str().into()),
            ("VCI_PLAN_RECHECK".into(), "1".into()),
        ]);
        let _rg = CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &recheck_env);
        seed_wave_stamp_lstat(
            ws1.join("Cargo.lock").as_std_path(),
            WaveStampLstat::RegularFile(seeded),
        );
        assert!(
            lookup_wave_stamp_regular_file(ws1.join("Cargo.lock").as_std_path()).is_none(),
            "VCI_PLAN_RECHECK=1 must strictly bypass WaveStampLstat"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sibling_wave_inherits_sysroot_and_bin_dir_and_fstat_prestat_validates_mode() {
        use std::os::unix::io::AsRawFd as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let ws1 = root.join("ws1");
        let ws2 = root.join("ws2");
        let rustup_home = root.join("rustup");
        let sysroot = root.join("external-sysroot");
        let bin_dir = root.join("custom-bin");
        std::fs::create_dir_all(&ws1).unwrap();
        std::fs::create_dir_all(&ws2).unwrap();
        std::fs::create_dir_all(&rustup_home).unwrap();
        std::fs::create_dir_all(sysroot.join("lib")).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();
        let driver = sysroot.join("lib/librustc_driver.so");
        let rustc = bin_dir.join("rustc");
        std::fs::write(&driver, b"driver").unwrap();
        std::fs::write(&rustc, b"rustc").unwrap();

        let env: ChildEnv = Some(vec![("RUSTUP_HOME".into(), rustup_home.as_str().into())]);
        let bin_key = WaveBinKey {
            cargo: OsString::from("cargo"),
            path_env: None,
            rustc_env: None,
        };

        // 1) `ws1` enters, registers `sysroot` + `bin_dir`, and seeds shared stamps.
        let g1 = CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &env);
        register_wave_sysroot_for(&ws1, sysroot.as_std_path());
        cargo_probe_wave().register_bin_dir_for_bin_key(&bin_key, bin_dir.as_std_path());
        let driver_fp =
            stat_fingerprint_from_meta(&std::fs::symlink_metadata(driver.as_std_path()).unwrap());
        let rustc_fp =
            stat_fingerprint_from_meta(&std::fs::symlink_metadata(rustc.as_std_path()).unwrap());
        seed_wave_stamp_lstat(
            driver.as_std_path(),
            WaveStampLstat::RegularFile(driver_fp.clone()),
        );
        seed_wave_stamp_lstat(
            rustc.as_std_path(),
            WaveStampLstat::RegularFile(rustc_fp.clone()),
        );

        // 2) `ws2` enters AFTER registration and must inherit `sysroot` + `bin_dir` ownership.
        let g2 = CargoWaveGuard::enter(&ws2, OsStr::new("cargo"), &env);

        // 3) `ws1` exits while `ws2` remains active -> shared sysroot/bin_dir stamps MUST survive.
        drop(g1);
        assert_eq!(
            lookup_wave_stamp_regular_file(driver.as_std_path()),
            Some(driver_fp.clone()),
            "sibling ws2 must retain inherited sysroot WaveStampLstat after ws1 exits"
        );
        assert_eq!(
            lookup_wave_stamp_regular_file(rustc.as_std_path()),
            Some(rustc_fp.clone()),
            "sibling ws2 must retain inherited bin_dir WaveStampLstat after ws1 exits"
        );

        // 4) `fstat_fd_with_mode_or_prestat` honors matching mode, rejects wrong mode,
        //    and bypasses `pre_stat` under `VCI_PLAN_RECHECK=1`.
        let f = std::fs::File::open(driver.as_std_path()).unwrap();
        let mut fake_reg = driver_fp.clone();
        fake_reg.size = 999_999;
        assert_eq!(
            fstat_fd_with_mode_or_prestat(f.as_raw_fd(), Some(fake_reg.clone()), libc::S_IFREG),
            Some(fake_reg),
            "matching S_IFREG pre_stat must short-circuit libc::fstat"
        );
        let dir_fp =
            stat_fingerprint_from_meta(&std::fs::symlink_metadata(sysroot.as_std_path()).unwrap());
        assert_eq!(
            fstat_fd_with_mode_or_prestat(f.as_raw_fd(), Some(dir_fp.clone()), libc::S_IFREG),
            Some(driver_fp.clone()),
            "mismatched S_IFDIR pre_stat on S_IFREG fd must fall back to live fstat"
        );
        assert!(
            fstat_fd_with_mode_or_prestat(f.as_raw_fd(), Some(driver_fp.clone()), libc::S_IFDIR)
                .is_none(),
            "expecting S_IFDIR on regular file fd must fail closed"
        );

        drop(g2);
        assert!(lookup_wave_stamp_regular_file(driver.as_std_path()).is_none());
        assert!(lookup_wave_stamp_regular_file(rustc.as_std_path()).is_none());

        let recheck_env: ChildEnv = Some(vec![
            ("RUSTUP_HOME".into(), rustup_home.as_str().into()),
            ("VCI_PLAN_RECHECK".into(), "1".into()),
        ]);
        let _rg = CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &recheck_env);
        let mut bogus_reg = driver_fp.clone();
        bogus_reg.size = 123_456;
        assert_eq!(
            fstat_fd_with_mode_or_prestat(f.as_raw_fd(), Some(bogus_reg), libc::S_IFREG),
            Some(driver_fp),
            "VCI_PLAN_RECHECK=1 must ignore pre_stat and issue live fstat"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ensure_dir_all_no_statx_handles_nested_existing_symlink_conflict_and_midwave_recovery() {
        use std::os::unix::fs::symlink;

        let td = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
        let ws = base.join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let xdg = base.join("xdg");
        let nested = xdg.join("vci").join("cargo-direct-workspace-v1");
        let env: ChildEnv = Some(vec![("XDG_CACHE_HOME".into(), xdg.as_str().into())]);
        let _guard = CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &env);

        // Seed stale NotFound stamps for parent + bucket before creating via zero-statx helper.
        seed_wave_stamp_lstat(xdg.join("vci").as_std_path(), WaveStampLstat::NotFound);
        seed_wave_stamp_lstat(nested.as_std_path(), WaveStampLstat::NotFound);

        assert!(
            ensure_dir_all_no_statx(nested.as_std_path()).is_ok(),
            "nested creation must succeed with zero statx"
        );
        assert!(nested.as_std_path().is_dir());
        assert!(
            lookup_wave_stamp_lstat(nested.as_std_path()).is_none(),
            "stale NotFound stamp must be evicted upon directory creation"
        );

        // Idempotent on existing directory and on symlink pointing to an existing directory.
        assert!(ensure_dir_all_no_statx(nested.as_std_path()).is_ok());
        let sym_dir = base.join("sym-dir");
        symlink(nested.as_std_path(), sym_dir.as_std_path()).unwrap();
        assert!(
            ensure_dir_all_no_statx(sym_dir.as_std_path()).is_ok(),
            "symlink to existing dir must follow just like create_dir_all"
        );

        // Regular file conflict must fail closed.
        let file_path = base.join("not-a-dir");
        std::fs::write(&file_path, "x").unwrap();
        assert!(
            ensure_dir_all_no_statx(file_path.as_std_path()).is_err(),
            "existing regular file must fail ensure_dir_all_no_statx"
        );

        // Mid-wave directory deletion recovery in `write_checked_cache_wave_fast`:
        // promote memoized bucket dir, delete it on disk, and verify write recreates it.
        assert!(ensure_cache_bucket_dir_wave_fast(&nested));
        assert!(cargo_probe_wave().is_cache_bucket_created(&nested));
        std::fs::remove_dir_all(&nested).unwrap();
        let written = write_checked_cache_wave_fast(&nested, "recovery-key", &"payload-v1");
        assert!(
            written.is_some(),
            "write_checked_cache_wave_fast must recreate mid-wave deleted bucket without statx"
        );
        assert!(nested.as_std_path().is_dir());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn wave_stamp_scope_shares_symlinked_cargo_home_and_repo_cache_without_leaking_xdg() {
        use std::os::unix::fs::symlink;

        let td = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        let ws1 = repo.join("ws1");
        let ws2 = repo.join("ws2");
        let other_ws = base.join("other-repo/ws");
        std::fs::create_dir_all(repo.join(".git/vci")).unwrap();
        std::fs::create_dir_all(&ws1).unwrap();
        std::fs::create_dir_all(&ws2).unwrap();
        std::fs::create_dir_all(&other_ws).unwrap();

        let real_cargo_home = base.join("real-cargo-home");
        let link_cargo_home = base.join("link-cargo-home");
        std::fs::create_dir_all(&real_cargo_home).unwrap();
        symlink(real_cargo_home.as_std_path(), link_cargo_home.as_std_path()).unwrap();
        let cfg_file = real_cargo_home.join("config.toml");
        std::fs::write(&cfg_file, "[net]\noffline = true\n").unwrap();

        let xdg_a = base.join("xdg-a");
        let xdg_b = base.join("xdg-b");
        std::fs::create_dir_all(&xdg_a).unwrap();
        std::fs::create_dir_all(&xdg_b).unwrap();

        let env_a: ChildEnv = Some(vec![
            ("CARGO_HOME".into(), link_cargo_home.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg_a.as_str().into()),
        ]);
        let env_b: ChildEnv = Some(vec![
            ("CARGO_HOME".into(), link_cargo_home.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg_b.as_str().into()),
        ]);

        let g1 = CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &env_a);
        let g2 = CargoWaveGuard::enter(&ws2, OsStr::new("cargo"), &env_a);
        let g_other = CargoWaveGuard::enter(&other_ws, OsStr::new("cargo"), &env_b);

        // Registering canonical CARGO_HOME extends ownership to sibling scopes sharing `link_cargo_home`.
        cargo_probe_wave().insert_cargo_home_canon(
            link_cargo_home.as_std_path(),
            &Some(real_cargo_home.as_std_path().to_path_buf()),
        );
        let cfg_fp =
            stat_fingerprint_from_meta(&std::fs::symlink_metadata(cfg_file.as_std_path()).unwrap());
        seed_wave_stamp_lstat(
            cfg_file.as_std_path(),
            WaveStampLstat::RegularFile(cfg_fp.clone()),
        );

        // Registering repo-common `.git/vci` propagates to sibling `ws2`, NOT `other_ws`.
        let git_cache = repo.join(".git/vci");
        let git_bucket = git_cache.join("cargo-direct-workspace-v1");
        std::fs::create_dir_all(&git_bucket).unwrap();
        let git_bucket_fp = stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(git_bucket.as_std_path()).unwrap(),
        );
        cargo_probe_wave().register_cache_root(&ws1, &git_cache);
        seed_wave_stamp_lstat(
            git_bucket.as_std_path(),
            WaveStampLstat::Dir(git_bucket_fp.clone()),
        );

        // Drop `ws1`: `ws2` MUST retain both canonical `CARGO_HOME` and repo `.git/vci` stamps.
        drop(g1);
        assert_eq!(
            lookup_wave_stamp_regular_file(cfg_file.as_std_path()),
            Some(cfg_fp.clone()),
            "sibling ws2 must retain canonical symlinked CARGO_HOME stamp after ws1 exits"
        );
        assert_eq!(
            lookup_wave_stamp_dir(git_bucket.as_std_path()),
            Some(git_bucket_fp),
            "sibling ws2 must retain repo-common .git/vci stamp after ws1 exits"
        );

        // Drop `ws2`: repo `.git/vci` stamp must be evicted (not leaked to `other_ws`),
        // while `other_ws` still retains `cfg_file` because it shares `link_cargo_home`.
        drop(g2);
        assert!(
            lookup_wave_stamp_dir(git_bucket.as_std_path()).is_none(),
            "repo-common .git/vci stamp must not leak to unrelated scope"
        );
        assert_eq!(
            lookup_wave_stamp_regular_file(cfg_file.as_std_path()),
            Some(cfg_fp),
            "other_ws sharing link_cargo_home must retain canonical CARGO_HOME stamp"
        );

        drop(g_other);
        assert!(lookup_wave_stamp_regular_file(cfg_file.as_std_path()).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_opened_regular_fd_fast_honors_pre_stat_known_regular_and_recheck_bypass() {
        let td = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
        let file_path = base.join("Cargo.toml");
        let empty_path = base.join("empty.toml");
        let content = b"[package]\nname = \"demo\"\n";
        std::fs::write(&file_path, content).unwrap();
        std::fs::write(&empty_path, b"").unwrap();

        let real_fp = stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(file_path.as_std_path()).unwrap(),
        );
        let dir_fp =
            stat_fingerprint_from_meta(&std::fs::symlink_metadata(base.as_std_path()).unwrap());

        // 1) Matching S_IFREG pre_stat with matching byte length skips fstat and returns pre_stat.
        let mut tagged_fp = real_fp.clone();
        tagged_fp.ino ^= 0x55;
        let mut f = std::fs::File::open(file_path.as_std_path()).unwrap();
        let (bytes, st) =
            read_opened_regular_fd_fast_inner(&mut f, true, Some(tagged_fp.clone()), false)
                .unwrap();
        assert_eq!(bytes, content);
        assert_eq!(st, Some(tagged_fp));

        // 2) Stale pre_stat whose size disagrees with bytes read falls back fail-closed to live fstat.
        let mut stale_fp = real_fp.clone();
        stale_fp.size += 7;
        let mut f2 = std::fs::File::open(file_path.as_std_path()).unwrap();
        let (bytes2, st2) =
            read_opened_regular_fd_fast_inner(&mut f2, true, Some(stale_fp), false).unwrap();
        assert_eq!(bytes2, content);
        assert_eq!(
            st2,
            Some(real_fp.clone()),
            "size-mismatched pre_stat must fall back to live fstat"
        );

        // 3) Non-regular (S_IFDIR) pre_stat is rejected and falls back to live fstat.
        let mut f3 = std::fs::File::open(file_path.as_std_path()).unwrap();
        let (bytes3, st3) =
            read_opened_regular_fd_fast_inner(&mut f3, true, Some(dir_fp), false).unwrap();
        assert_eq!(bytes3, content);
        assert_eq!(st3, Some(real_fp.clone()));

        // 4) `need_stat = false, known_regular = true` reads empty & non-empty files with `stat = None`.
        let mut f_empty = std::fs::File::open(empty_path.as_std_path()).unwrap();
        let (eb, est) = read_opened_regular_fd_fast_inner(&mut f_empty, false, None, true).unwrap();
        assert!(eb.is_empty());
        assert_eq!(est, None);

        // 5) Under VCI_PLAN_RECHECK=1, pre_stat is strictly bypassed and live fstat is returned.
        let recheck_env: ChildEnv = Some(vec![("VCI_PLAN_RECHECK".into(), "1".into())]);
        let _rg = CargoWaveGuard::enter(&base, OsStr::new("cargo"), &recheck_env);
        let mut fake_fp = real_fp.clone();
        fake_fp.ino ^= 0xaa;
        let mut f4 = std::fs::File::open(file_path.as_std_path()).unwrap();
        let (bytes4, st4) =
            read_opened_regular_fd_fast_inner(&mut f4, true, Some(fake_fp), false).unwrap();
        assert_eq!(bytes4, content);
        assert_eq!(
            st4,
            Some(real_fp),
            "VCI_PLAN_RECHECK=1 must ignore pre_stat and issue live fstat"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cargo_bin_cache_readlink_first_and_lock_bytes_wave_prestat() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::io::AsRawFd as _;

        let td = tempfile::tempdir().unwrap();
        let repo = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
        let ws = repo.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("Cargo.lock"), b"version = 4\n").unwrap();

        // 1) `CargoBinCache` resolves symlinked `cargo -> rustup` via `readlink`-first
        //    (skipping absent PATH dirs) and invalidates fail-closed on retarget or
        //    replacement with a regular file.
        let missing_dir = repo.join("no-such-bin");
        let bin_dir = repo.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let rustup_a = bin_dir.join("rustup");
        let rustup_b = bin_dir.join("rustup2");
        for p in [&rustup_a, &rustup_b] {
            std::fs::write(p, b"#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let cargo_sym = bin_dir.join("cargo");
        std::os::unix::fs::symlink("rustup", &cargo_sym).unwrap();

        let cache = CargoBinCache::default();
        let path_env = format!("{missing_dir}:{bin_dir}");
        let future_now = Some((i64::MAX / 4, 0u32));
        let r1 = cache
            .resolve_with_now(OsStr::new("cargo"), Some(&path_env), true, future_now)
            .expect("symlinked cargo on PATH must resolve");
        assert_eq!(r1.resolved, cargo_sym.as_std_path());
        assert_eq!(r1.canonical.as_deref(), Some(rustup_a.as_std_path()));
        assert_eq!(r1.link_target.as_deref(), Some(Path::new("rustup")));
        assert_eq!(
            r1.link_stat, None,
            "readlink-first path must elide redundant lstat"
        );
        assert_eq!(cache.miss_count.load(Ordering::Relaxed), 1);

        // Second lookup with unchanged symlink target hits cache via `entry_is_fresh`.
        let r2 = cache
            .resolve_with_now(OsStr::new("cargo"), Some(&path_env), true, future_now)
            .unwrap();
        assert_eq!(r2.canonical.as_deref(), Some(rustup_a.as_std_path()));
        assert_eq!(cache.miss_count.load(Ordering::Relaxed), 1);

        // Retargeting `cargo -> rustup2` must invalidate `entry_is_fresh` fail-closed.
        std::fs::remove_file(&cargo_sym).unwrap();
        std::os::unix::fs::symlink("rustup2", &cargo_sym).unwrap();
        let r3 = cache
            .resolve_with_now(OsStr::new("cargo"), Some(&path_env), true, future_now)
            .unwrap();
        assert_eq!(r3.canonical.as_deref(), Some(rustup_b.as_std_path()));
        assert_eq!(r3.link_target.as_deref(), Some(Path::new("rustup2")));
        assert_eq!(cache.miss_count.load(Ordering::Relaxed), 2);

        // Replacing symlink with a regular executable must also invalidate & resolve via fallback.
        std::fs::remove_file(&cargo_sym).unwrap();
        std::fs::write(&cargo_sym, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&cargo_sym, std::fs::Permissions::from_mode(0o755)).unwrap();
        let r4 = cache
            .resolve_with_now(OsStr::new("cargo"), Some(&path_env), true, future_now)
            .unwrap();
        assert_eq!(r4.canonical.as_deref(), Some(cargo_sym.as_std_path()));
        assert_eq!(r4.link_target, None);
        assert_eq!(cache.miss_count.load(Ordering::Relaxed), 3);

        // 2) `load_lock_bytes_from_root_fd` forwards wave `pre_stat` even when
        //    `need_stat == false` and fails closed when `Cargo.lock` is a symlink.
        let env: ChildEnv = None;
        let lock_path = ws.join("Cargo.lock");
        let lock_fp = stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(lock_path.as_std_path()).unwrap(),
        );
        let _wg2 = CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &env);
        seed_wave_stamp_lstat(
            lock_path.as_std_path(),
            WaveStampLstat::RegularFile(lock_fp),
        );
        let dir_f = std::fs::File::open(ws.as_std_path()).unwrap();
        let adapter = CargoAdapter::new(&ws);
        assert!(adapter.load_lock_bytes_from_root_fd(dir_f.as_raw_fd(), false, false));
        assert_eq!(
            adapter.lock_bytes_opt_stat(false).unwrap().0.as_slice(),
            b"version = 4\n"
        );

        // Symlinked `Cargo.lock` must still fail closed.
        let ws_sym = repo.join("ws_sym");
        std::fs::create_dir_all(&ws_sym).unwrap();
        std::os::unix::fs::symlink(lock_path.as_std_path(), ws_sym.join("Cargo.lock")).unwrap();
        let sym_dir_f = std::fs::File::open(ws_sym.as_std_path()).unwrap();
        let sym_adapter = CargoAdapter::new(&ws_sym);
        assert!(
            !sym_adapter.load_lock_bytes_from_root_fd(sym_dir_f.as_raw_fd(), false, false),
            "symlinked Cargo.lock must fail closed"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recheck_plan_wave_isolates_and_shares_sibling_lstats_and_readlinks_while_plain_recheck_bypasses()
     {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        use std::os::unix::io::AsRawFd as _;

        let td = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
        let repo = root.join("repo");
        let ws_a = repo.join("ws_a");
        let ws_b = repo.join("ws_b");
        let cargo_home_dir = root.join("cargo-home");
        let bin_dir = cargo_home_dir.join("bin");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&ws_a).unwrap();
        std::fs::create_dir_all(&ws_b).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();

        let rustup = bin_dir.join("rustup");
        std::fs::write(&rustup, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&rustup, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cargo_link = bin_dir.join("cargo");
        symlink("rustup", cargo_link.as_std_path()).unwrap();

        let normal_env: ChildEnv = Some(vec![
            (OsString::from("CARGO_HOME"), cargo_home_dir.as_str().into()),
            (OsString::from("PATH"), bin_dir.as_str().into()),
        ]);
        let recheck_env: ChildEnv = Some(vec![
            (OsString::from("CARGO_HOME"), cargo_home_dir.as_str().into()),
            (OsString::from("PATH"), bin_dir.as_str().into()),
            (OsString::from("VCI_PLAN_RECHECK"), OsString::from("1")),
        ]);

        // Seed normal wave with `repo/.git` so we can prove strict isolation from recheck wave.
        let _norm_guard = CargoWaveGuard::enter(&ws_a, OsStr::new("cargo"), &normal_env);
        assert_eq!(
            probe_dot_git_entry_shared(&repo),
            DotGitEntryProbe::PlainDir
        );
        assert_eq!(
            normal_cargo_probe_wave().get_dot_git(&repo),
            Some(DotGitEntryProbe::PlainDir)
        );

        // 1) Plain `VCI_PLAN_RECHECK=1` without `RecheckPlanWaveGuard` strictly disables wave sharing.
        {
            let _plain_rc = CargoWaveGuard::enter(&ws_a, OsStr::new("cargo"), &recheck_env);
            assert!(cargo_wave_disabled());
            assert_eq!(cargo_probe_wave().get_dot_git(&repo), None);
            assert_eq!(
                cargo_probe_wave().lookup_wave_readlink(cargo_link.as_std_path()),
                None
            );
        }

        // 2) Inside `TestRecheckPlanWaveGuard`, sibling workspaces share an isolated
        //    `recheck_cargo_probe_wave` for `WaveStampLstat`, `dot_git`, `readlink`, and `pre_stat`.
        {
            let _recheck_plan = crate::cache_util::TestRecheckPlanWaveGuard::enter();
            let g_a = CargoWaveGuard::enter(&ws_a, OsStr::new("cargo"), &recheck_env);
            let g_b = CargoWaveGuard::enter(&ws_b, OsStr::new("cargo"), &recheck_env);
            assert!(cargo_recheck_plan_wave_active());
            assert!(!cargo_wave_disabled());

            // Normal wave's `repo/.git` must NOT bleed into `recheck_cargo_probe_wave`.
            assert_eq!(recheck_cargo_probe_wave().get_dot_git(&repo), None);
            assert_eq!(
                probe_dot_git_entry_shared(&repo),
                DotGitEntryProbe::PlainDir
            );
            assert_eq!(
                recheck_cargo_probe_wave().get_dot_git(&repo),
                Some(DotGitEntryProbe::PlainDir)
            );

            // `probe_readlink_shared` caches owned symlink target and absent sibling probes.
            assert_eq!(
                probe_readlink_shared(cargo_link.as_std_path()),
                WaveReadlinkProbe::Target(PathBuf::from("rustup"))
            );
            assert_eq!(
                recheck_cargo_probe_wave().lookup_wave_readlink(cargo_link.as_std_path()),
                Some(WaveReadlinkProbe::Target(PathBuf::from("rustup")))
            );
            let missing_bin = bin_dir.join("missing-tool");
            assert_eq!(
                probe_readlink_shared(missing_bin.as_std_path()),
                WaveReadlinkProbe::NotFound
            );
            assert_eq!(
                recheck_cargo_probe_wave().lookup_wave_readlink(missing_bin.as_std_path()),
                Some(WaveReadlinkProbe::NotFound)
            );

            // `pre_stat` forwarding is active inside `recheck_cargo_probe_wave`.
            let f = std::fs::File::open(rustup.as_std_path()).unwrap();
            let sentinel = StatFingerprint {
                dev: 77,
                ino: 88,
                size: 17,
                mtime_sec: 123_456,
                mtime_nsec: 789,
                ctime_sec: 123_456,
                ctime_nsec: 789,
                mode: libc::S_IFREG | 0o755,
            };
            let forwarded =
                fstat_fd_with_mode_or_prestat(f.as_raw_fd(), Some(sentinel.clone()), libc::S_IFREG)
                    .unwrap();
            assert_eq!(forwarded, sentinel);

            drop(g_b);
            drop(g_a);
        }

        // 3) After both recheck guards drop, `recheck_cargo_probe_wave` is completely cleared.
        assert_eq!(recheck_cargo_probe_wave().get_dot_git(&repo), None);
        assert!(
            recheck_cargo_probe_wave()
                .stamp_read()
                .wave_readlinks
                .is_empty()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prestat_and_known_regular_forwarding_elides_fstat_and_fails_closed() {
        use std::os::unix::io::AsRawFd as _;

        let td = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
        let small = root.join("small.toml");
        let empty = root.join("empty.toml");
        let large = root.join("large.lock");
        let sub = root.join("sub");
        std::fs::write(&small, b"hello = true\n").unwrap();
        std::fs::write(&empty, b"").unwrap();
        let large_bytes = vec![b'a'; FAST_SMALL_FILE_READ_BUF + 123];
        std::fs::write(&large, &large_bytes).unwrap();
        std::fs::create_dir_all(&sub).unwrap();

        let real_small_fp = stat_fingerprint(small.as_std_path()).unwrap();

        // 1) Matching `S_IFREG` `pre_stat` elides `fstat` and forwards sentinel fingerprint.
        let mut f_small = std::fs::File::open(small.as_std_path()).unwrap();
        let sentinel = StatFingerprint {
            mtime_sec: 42,
            mtime_nsec: 99,
            ..real_small_fp.clone()
        };
        let (bytes, stat) = read_opened_regular_fd_fast_with_prestat_known_regular(
            &mut f_small,
            true,
            Some(sentinel.clone()),
            true,
        )
        .unwrap();
        assert_eq!(bytes, b"hello = true\n");
        assert_eq!(stat, Some(sentinel));

        // 2) Wrong file type (`S_IFDIR`) in `pre_stat` is rejected and falls back to live `fstat`.
        let mut f_small2 = std::fs::File::open(small.as_std_path()).unwrap();
        let bad_mode = StatFingerprint {
            mode: libc::S_IFDIR | 0o755,
            ..real_small_fp.clone()
        };
        let (_, stat2) = read_opened_regular_fd_fast_with_prestat_known_regular(
            &mut f_small2,
            true,
            Some(bad_mode),
            false,
        )
        .unwrap();
        assert_eq!(stat2, Some(real_small_fp.clone()));

        // 3) Size mismatch in `pre_stat` with `need_stat == true` falls back to live `fstat`.
        let mut f_small3 = std::fs::File::open(small.as_std_path()).unwrap();
        let bad_size = StatFingerprint {
            size: real_small_fp.size + 5,
            ..real_small_fp.clone()
        };
        let (_, stat3) = read_opened_regular_fd_fast_with_prestat_known_regular(
            &mut f_small3,
            true,
            Some(bad_size),
            true,
        )
        .unwrap();
        assert_eq!(stat3, Some(real_small_fp));

        // 4) Empty & `> FAST_SMALL_FILE_READ_BUF` files read cleanly with `known_regular = true`,
        //    and directories fail closed with `InvalidInput`.
        let mut f_empty = std::fs::File::open(empty.as_std_path()).unwrap();
        let (eb, es) =
            read_opened_regular_fd_fast_with_prestat_known_regular(&mut f_empty, false, None, true)
                .unwrap();
        assert!(eb.is_empty());
        assert!(es.is_none());

        let mut f_large = std::fs::File::open(large.as_std_path()).unwrap();
        let (lb, ls) =
            read_opened_regular_fd_fast_with_prestat_known_regular(&mut f_large, false, None, true)
                .unwrap();
        assert_eq!(lb, large_bytes);
        assert!(ls.is_none());

        let mut f_dir = std::fs::File::open(sub.as_std_path()).unwrap();
        assert!(
            fstat_fd_with_mode_or_prestat(f_dir.as_raw_fd(), None, libc::S_IFREG).is_none(),
            "directory fd must fail closed for S_IFREG"
        );
        let err =
            read_opened_regular_fd_fast_with_prestat_known_regular(&mut f_dir, false, None, false)
                .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cold_cache_bucket_root_absence_records_missing_bucket_and_creation_updates_root() {
        let td = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
        let ws = root.join("ws");
        let xdg = root.join("xdg");
        let vci_root = xdg.join("vci");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();

        let env: ChildEnv = Some(vec![(
            OsString::from("XDG_CACHE_HOME"),
            xdg.as_str().into(),
        )]);
        let _wg = CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &env);
        let adapter = CargoAdapter::new(&ws);
        let ctx = adapter.shared_ctx(&env);

        // Seed absent root via canonical resolution.
        let canon = resolve_vci_cache_dir_canon_shared(&vci_root);
        assert_eq!(canon.exists, Some(false));

        // Reading two buckets under the absent root records both in `missing_cache_buckets`.
        assert_eq!(
            ctx.cache_dir_existing_for_root(&vci_root, CARGO_DIRECT_WORKSPACE_CACHE_BUCKET),
            None
        );
        assert_eq!(
            ctx.cache_dir_existing_for_root(&vci_root, CARGO_DIRECT_VERSIONS_CACHE_BUCKET),
            None
        );
        {
            let missing = lock(&ctx.missing_cache_buckets);
            assert!(missing.contains(&vci_root.join(CARGO_DIRECT_WORKSPACE_CACHE_BUCKET)));
            assert!(missing.contains(&vci_root.join(CARGO_DIRECT_VERSIONS_CACHE_BUCKET)));
        }

        // Creating the first bucket updates wave `cache_root_exists` and `vci_cache_dir_canon`.
        let ws_bucket = vci_root.join(CARGO_DIRECT_WORKSPACE_CACHE_BUCKET);
        assert!(ensure_cache_bucket_dir_wave_fast(&ws_bucket));
        assert_eq!(
            cargo_probe_wave().get_cache_root_exists(&vci_root),
            Some(true)
        );
        assert!(cargo_probe_wave().is_cache_bucket_created(&ws_bucket));
    }
}
