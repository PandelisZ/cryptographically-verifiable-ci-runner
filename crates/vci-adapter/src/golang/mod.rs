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

pub(crate) mod dirhash;
pub(crate) mod golist;
pub(crate) mod hooks;
pub(crate) mod scan;
pub(crate) mod testlog;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{BufRead as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};

use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::pytest::{
    NativeBinaryIdentity, env_var_pub, hash_env_matching, hash_optional_file,
    native_binary_identity_at, probe_cache_dirs, probe_cache_disabled, read_checked_cache,
    resolve_native_executable, write_checked_cache,
};
use crate::vitest::{apply_env, describe};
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
struct GoEnv {
    versions: ToolVersions,
    vars: BTreeMap<String, String>,
}

/// The Go adapter.
#[derive(Debug)]
pub struct GoAdapter {
    raw_project_dir: Utf8PathBuf,
    project_dir: Utf8PathBuf,
    go: OsString,
    probe: OnceLock<Result<GoEnv, String>>,
    #[cfg(test)]
    spawns: AtomicUsize,
}

fn utf8_tmp(t: &tempfile::TempDir) -> Result<Utf8PathBuf, AdapterError> {
    let p = t.path().canonicalize()?;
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
        let project_dir = project_dir
            .canonicalize_utf8()
            .unwrap_or_else(|_| project_dir.to_owned());
        let go = std::env::var_os(GO_BIN_ENV)
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "go".into());
        Self {
            raw_project_dir,
            project_dir,
            go,
            probe: OnceLock::new(),
            #[cfg(test)]
            spawns: AtomicUsize::new(0),
        }
    }

    /// `go <args>` in the project dir with `env` applied.
    fn go_cmd(&self, env: &ChildEnv) -> Command {
        let mut c = Command::new(&self.go);
        c.current_dir(&self.project_dir).stdin(Stdio::null());
        apply_env(&mut c, env);
        c.env_remove(TESTLOG_ENV);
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
        self.probe
            .get_or_init(|| self.run_probe(env).map_err(|e| e.to_string()))
            .clone()
            .map_err(|e| AdapterError::Parse {
                what: "go env".into(),
                detail: e,
            })
    }

    fn run_probe(&self, env: &ChildEnv) -> Result<GoEnv, AdapterError> {
        let cache_key = self.go_cache_key(GO_PROBE_CACHE_TAG, env);
        if let Some(key) = &cache_key
            && let Some(cached) = self.read_probe_cache(key, env)
        {
            return Ok(cached);
        }

        let mut cmd = self.go_cmd(env);
        cmd.args(["env", "-json"]).args(GO_ENV_VARS);
        let out = self.output(&mut cmd)?;
        let v: BTreeMap<String, String> =
            serde_json::from_slice(&out.stdout).map_err(|e| AdapterError::Parse {
                what: "go env -json".into(),
                detail: e.to_string(),
            })?;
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
        let same =
            Utf8Path::new(&gomod).canonicalize_utf8().ok().as_deref() == Some(want.as_path());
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
        let go_env_val = GoEnv {
            versions: ToolVersions {
                runner: get("GOVERSION"),
                go_env,
                go_arch_level,
                go_work: work,
                ..Default::default()
            },
            vars: v,
        };
        if let Some(key) = &cache_key {
            self.write_probe_cache(key, env, &go_env_val);
        }
        Ok(go_env_val)
    }

    /// `go list -e -deps -test -json=<DEPS_FIELDS> <patterns>`.
    /// Naming the exact fields of [`golist::GoPackage`] avoids computing
    /// staleness (`Stale`/`StaleReason`), `Target`/`Export`/`BuildID`, and
    /// VCS stamping that vci does not read.
    fn list_deps(
        &self,
        patterns: &[String],
        env: &ChildEnv,
    ) -> Result<Vec<golist::GoPackage>, String> {
        let mut cmd = self.go_cmd(env);
        cmd.args([
            "list",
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
        p.canonicalize_utf8().unwrap_or(p)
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
        let canon = raw_dir
            .canonicalize_utf8()
            .unwrap_or_else(|_| raw_dir.clone());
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
        std::fs::canonicalize(gomodcache).ok()
    };
    let mut record_local = |m: &golist::GoModule| {
        if m.go_mod.is_empty() {
            return;
        }
        let in_cache = cache_canon.as_ref().is_some_and(|c| {
            std::fs::canonicalize(&m.go_mod)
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
const GO_PROBE_CACHE_BUCKET: &str = "go-probe-v2";
const GO_MODULES_CACHE_BUCKET: &str = "go-modules-v2";
const GO_LIST_CACHE_BUCKET: &str = "go-list-v2";
const GO_LIST_MAX_DIRS: usize = 4096;
const GO_LIST_MAX_GO_FILES: usize = 2000;
const GO_LIST_MAX_GO_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct GoCacheKey {
    key: String,
    portable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

fn capture_goroot_check(goroot: &str) -> Option<GoRootCheck> {
    if goroot.is_empty() {
        return None;
    }
    let root = Path::new(goroot);
    let go_bin = native_binary_identity_at(&root.join("bin").join(go_exe_name()))?;
    let go_env_path = root.join("go.env");
    let go_env_sha256 = if go_env_path.exists() {
        Some(sha256_file_hex(&go_env_path)?)
    } else {
        None
    };
    Some(GoRootCheck {
        goroot: goroot.to_owned(),
        go_bin,
        go_env_sha256,
    })
}

fn verify_goroot_check(check: &GoRootCheck) -> bool {
    let root = Path::new(&check.goroot);
    let Some(actual_bin) = native_binary_identity_at(&root.join("bin").join(go_exe_name())) else {
        return false;
    };
    if actual_bin != check.go_bin {
        return false;
    }
    let go_env_path = root.join("go.env");
    match &check.go_env_sha256 {
        Some(expected) => sha256_file_hex(&go_env_path).as_ref() == Some(expected),
        None => !go_env_path.exists(),
    }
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
    if let Some(v) = env_var_pub(env, "GOENV") {
        let s = v.to_string_lossy();
        if s == "off" {
            return None;
        }
        if !s.is_empty() {
            return Some(PathBuf::from(v));
        }
    }
    if cfg!(target_os = "macos") {
        let home = env_var_pub(env, "HOME")?;
        return Some(
            PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("go")
                .join("env"),
        );
    }
    if cfg!(windows) {
        let appdata = env_var_pub(env, "APPDATA")?;
        return Some(PathBuf::from(appdata).join("go").join("env"));
    }
    if let Some(xdg) = env_var_pub(env, "XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("go").join("env"));
    }
    let home = env_var_pub(env, "HOME")?;
    Some(PathBuf::from(home).join(".config").join("go").join("env"))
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
    dir.ancestors()
        .find(|d| d.join(".git").exists())
        .unwrap_or(dir)
        .to_owned()
}

fn is_inside_clone(
    path: &Path,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    repo_root: &Utf8Path,
) -> bool {
    let roots = [
        project_dir.as_std_path(),
        raw_project_dir.as_std_path(),
        repo_root.as_std_path(),
    ];
    if roots.iter().any(|r| path.starts_with(r)) {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(path)
        && roots.iter().any(|r| canon.starts_with(r))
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

/// XDG-first cache directories for portable Go adapter caches:
/// 1. Explicit `$XDG_CACHE_HOME/vci/<bucket>` (when set and outside working tree),
///    OR `$HOME/.cache/vci/<bucket>` (`$LOCALAPPDATA/vci/<bucket>` on Windows)
///    when `XDG_CACHE_HOME` is unset or inside the working tree.
/// 2. `<git-common-dir>/vci/<bucket>` fallback.
fn go_xdg_cache_dirs(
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
    let canon = cur.canonicalize_utf8().ok()?;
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
            | "s"
            | "S"
            | "f"
            | "F"
            | "for"
            | "f90"
    )
}

/// Cryptographic digest of the Go module directory tree for `go-list-v2`:
/// hashes every directory's sorted `(name, file_type)` entries (catching any
/// added/removed/renamed file, embed asset, subdir, or nested `go.mod`) and
/// the full SHA-256 of every `.go` / `go.mod` / `go.sum` / build-constrained
/// C/asm source file (catching build tags, `//go:embed` directives, package
/// names, nested module edits, and syntax errors). Returns `None` on symlinks
/// or oversized trees to fall back to live `go list`.
fn go_module_tree_digest(root: &Utf8Path) -> Option<String> {
    let mut h = Sha256::new();
    h.update(b"vci-go-tree-v2\0");
    let mut stack: Vec<PathBuf> = vec![root.as_std_path().to_path_buf()];
    let mut dirs_seen = 0usize;
    let mut go_files = 0usize;
    let mut go_bytes = 0u64;

    while let Some(dir) = stack.pop() {
        dirs_seen += 1;
        if dirs_seen > GO_LIST_MAX_DIRS {
            return None;
        }
        let rel = dir
            .strip_prefix(root.as_std_path())
            .ok()?
            .to_str()?
            .replace('\\', "/");
        hash_str(&mut h, "dir", &rel);

        let mut entries: Vec<(String, PathBuf, u8)> = Vec::new();
        for ent in std::fs::read_dir(&dir).ok()? {
            let ent = ent.ok()?;
            let name = ent.file_name().to_str()?.to_owned();
            if name == ".git" {
                continue;
            }
            let ft = ent.file_type().ok()?;
            if ft.is_symlink() {
                return None;
            }
            let kind = if ft.is_dir() {
                b'd'
            } else if ft.is_file() {
                b'f'
            } else {
                b'o'
            };
            entries.push((name, ent.path(), kind));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut subdirs: Vec<PathBuf> = Vec::new();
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
                let bytes = std::fs::read(&path).ok()?;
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

    Some(hex::encode(h.finalize()))
}

impl GoAdapter {
    fn cache_dirs_for(&self, env: &ChildEnv, bucket: &str, portable: bool) -> Vec<Utf8PathBuf> {
        if portable {
            go_xdg_cache_dirs(&self.project_dir, &self.raw_project_dir, env, bucket)
        } else {
            probe_cache_dirs(&self.project_dir, &self.raw_project_dir, env, bucket)
        }
    }

    fn go_cache_key(&self, tag: &str, env: &ChildEnv) -> Option<GoCacheKey> {
        if probe_cache_disabled(env, GO_PROBE_CACHE_ENV) {
            return None;
        }
        if let Some(gf) = env_var_pub(env, "GOFLAGS") {
            let s = gf.to_string_lossy();
            if goflags_sets_modfile(&s) {
                return None;
            }
        }
        let go_id = resolve_native_executable(&self.go, env)?;
        let repo_root = repo_root_of(&self.project_dir);

        let go_mod_path = self.project_dir.join("go.mod");
        let go_mod_meta = std::fs::symlink_metadata(&go_mod_path).ok()?;
        if !go_mod_meta.is_file() || go_mod_meta.file_type().is_symlink() {
            return None;
        }
        let go_mod_bytes = std::fs::read(&go_mod_path).ok()?;

        let mut portable = self.project_dir.is_absolute()
            && self.project_dir.canonicalize_utf8().ok().as_deref()
                == Some(self.project_dir.as_path())
            && !is_inside_clone(
                Path::new(&go_id.canonical_path),
                &self.project_dir,
                &self.raw_project_dir,
                &repo_root,
            )
            && !env_has_clone_path(env, &self.project_dir, &self.raw_project_dir, &repo_root);

        if let Some(gf) = env_var_pub(env, "GOFLAGS")
            && unsupported_goflag(&gf.to_string_lossy()).is_some()
        {
            portable = false;
        }
        if let Some(goenv) = env_var_pub(env, "GOENV") {
            let s = goenv.to_string_lossy();
            if !s.is_empty() && s != "off" && !Path::new(&goenv).is_absolute() {
                portable = false;
            }
        }

        let mut h = Sha256::new();
        hash_str(&mut h, "tag", tag);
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
        h.update(b"ancestor-go-work:\0");
        for ancestor in self.project_dir.ancestors() {
            for name in ["go.work", "go.work.sum"] {
                let p = ancestor.join(name);
                match std::fs::symlink_metadata(&p) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Ok(_) => {
                        found_ancestor_work = true;
                        portable = false;
                        hash_str(&mut h, "work-path", p.as_str());
                        hash_optional_file(&mut h, name, p.as_std_path()).ok()?;
                    }
                    Err(_) => return None,
                }
            }
        }
        if !found_ancestor_work {
            h.update(b"none\0");
        }
        h.update(b"end-ancestor-go-work\0");

        if let Some(gowork) = env_var_pub(env, "GOWORK") {
            let s = gowork.to_string_lossy();
            if !s.is_empty() && s != "off" && s != "auto" {
                portable = false;
                let p = PathBuf::from(&gowork);
                let resolved = if p.is_absolute() {
                    p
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
            if is_inside_clone(
                &goenv_path,
                &self.project_dir,
                &self.raw_project_dir,
                &repo_root,
            ) {
                portable = false;
            }
            hash_optional_file(&mut h, "user-go-env", &goenv_path).ok()?;
        } else {
            h.update(b"user-go-env=off\0");
        }

        let vendor_dir = self.project_dir.join("vendor");
        match std::fs::symlink_metadata(&vendor_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    portable = false;
                }
                h.update(if vendor_dir.is_dir() {
                    b"vendor=dir\0".as_slice()
                } else {
                    b"vendor=no\0".as_slice()
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                h.update(b"vendor=no\0");
            }
            Err(_) => return None,
        }
        let vendor_modules =
            read_optional_non_symlink(vendor_dir.join("modules.txt").as_std_path(), &mut portable)?;
        hash_opt_bytes(&mut h, "vendor-modules", vendor_modules.as_deref());

        hash_env_matching(&mut h, env, go_probe_env_relevant);

        if portable {
            hash_str(&mut h, "scope", "portable");
        } else {
            hash_str(&mut h, "scope", "project");
            hash_str(&mut h, "project", self.project_dir.as_str());
            hash_str(&mut h, "raw-project", self.raw_project_dir.as_str());
            hash_str(&mut h, "repo", repo_root.as_str());
        }
        Some(GoCacheKey {
            key: hex::encode(h.finalize()),
            portable,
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
        if !verify_goroot_check(&entry.goroot) {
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
        let Some(goroot_check) = capture_goroot_check(goroot) else {
            return;
        };
        let mut vars = go.vars.clone();
        let fixed_root = if key.portable {
            let repo_root = repo_root_of(&self.project_dir);
            if is_inside_clone(
                Path::new(goroot),
                &self.project_dir,
                &self.raw_project_dir,
                &repo_root,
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
                &repo_root,
            ) || contains_clone_path(
                &go.versions.go_arch_level,
                &self.project_dir,
                &self.raw_project_dir,
                &repo_root,
            ) || contains_clone_path(
                &go.versions.go_work,
                &self.project_dir,
                &self.raw_project_dir,
                &repo_root,
            ) || go.versions.go_env.iter().any(|s| {
                contains_clone_path(s, &self.project_dir, &self.raw_project_dir, &repo_root)
            }) || vars.values().any(|v| {
                contains_clone_path(v, &self.project_dir, &self.raw_project_dir, &repo_root)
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
        if !verify_goroot_check(&entry.goroot) {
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
        let Some(goroot_check) = capture_goroot_check(goroot) else {
            return;
        };
        let repo_root = repo_root_of(&self.project_dir);
        if key.portable {
            if is_inside_clone(
                Path::new(goroot),
                &self.project_dir,
                &self.raw_project_dir,
                &repo_root,
            ) {
                return;
            }
            if !go_work.is_empty() && go_work != "off" {
                return;
            }
            if modules.iter().any(|(k, vs)| {
                contains_clone_path(k, &self.project_dir, &self.raw_project_dir, &repo_root)
                    || vs.iter().any(|v| {
                        contains_clone_path(v, &self.project_dir, &self.raw_project_dir, &repo_root)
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
            let canon = std::fs::canonicalize(p)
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
                        &repo_root,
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
        if !verify_goroot_check(&entry.goroot) {
            return None;
        }
        if go_module_tree_digest(&self.project_dir)? != entry.tree_digest {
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
        let Some(goroot_check) = capture_goroot_check(goroot) else {
            return;
        };
        if key.portable {
            let repo_root = repo_root_of(&self.project_dir);
            if is_inside_clone(
                Path::new(goroot),
                &self.project_dir,
                &self.raw_project_dir,
                &repo_root,
            ) {
                return;
            }
            if !go_work.is_empty() && go_work != "off" {
                return;
            }
        }
        let Some(tree_digest) = go_module_tree_digest(&self.project_dir) else {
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
}

impl Adapter for GoAdapter {
    fn name(&self) -> &'static str {
        "go"
    }

    fn project_dir(&self) -> &Utf8Path {
        &self.project_dir
    }

    /// Packages under the project dir with test files (`go list -json ./...`,
    /// only the fields listing needs: [`LIST_FIELDS`]). Any error (a broken
    /// package, no module) is an error, so `vci plan` runs everything.
    fn list_test_files(&self, env: &ChildEnv) -> Result<Vec<ListedFile>, AdapterError> {
        let cache_key = self.go_cache_key(GO_LIST_CACHE_TAG, env);
        if let Some(key) = &cache_key
            && let Some(cached) = self.read_list_cache(key, env)
        {
            return Ok(cached);
        }

        let mut cmd = self.go_cmd(env);
        cmd.args(["list", &format!("-json={}", LIST_FIELDS.join(",")), "./..."]);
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
            let abs =
                Utf8PathBuf::from(&p.dir)
                    .canonicalize_utf8()
                    .map_err(|e| AdapterError::Parse {
                        what: "go list -json ./...".into(),
                        detail: format!("package dir {}: {e}", p.dir),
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
        if let Some(key) = &cache_key
            && let Ok(go) = self.probe(env)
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
        let cache_key = self.go_cache_key(GO_MODULES_CACHE_TAG, env);
        if let Some(key) = &cache_key
            && let Some(cached) = self.read_modules_cache(key, env)
        {
            return Ok(Some(cached));
        }

        let mut cmd = self.go_cmd(env);
        cmd.args(["list", "-m", "-json", "all"]);
        let out = self.output(&mut cmd)?;
        let go_probe = cache_key.as_ref().and_then(|_| self.probe(env).ok());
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
        if let Some(key) = &cache_key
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
        Ok(Some(modules))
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
        let otmp = tempfile::Builder::new().prefix("vci-overlay-").tempdir()?;
        let odir = utf8_tmp(&otmp)?;
        let src = odir.join("vci_testlog.go");
        std::fs::write(&src, TESTLOG_SRC)?;
        let target = Utf8Path::new(&goroot).join("src/internal/testlog/vci_testlog.go");
        let mut replace = serde_json::Map::new();
        replace.insert(target.to_string(), src.to_string().into());
        let hooks = hooks::write_overlay(Utf8Path::new(&goroot), &odir).map(|entries| {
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

        let patterns: Vec<String> = files.iter().map(|f| pkg_arg(f)).collect();
        let mut unique_patterns: Vec<String> = Vec::with_capacity(patterns.len());
        for p in &patterns {
            if !unique_patterns.contains(p) {
                unique_patterns.push(p.clone());
            }
        }

        let tmp = tempfile::Builder::new().prefix("vci-gotmp-").tempdir()?;
        let tmp_p = utf8_tmp(&tmp)?;
        let logdir = tempfile::Builder::new().prefix("vci-golog-").tempdir()?;
        let logdir_p = utf8_tmp(&logdir)?;
        let logdir_env = format!("{}/", logdir_p.as_str().trim_end_matches('/'));

        let mut cmd = self.go_cmd(env);
        cmd.args(["test", "-count=1", "-json"])
            .arg(format!("-overlay={overlay}"));
        if unique_patterns.len() > 1
            && !goflags_sets_p(&goflags)
            && let Some(jobs) = explicit_vci_jobs()
        {
            cmd.arg(format!("-p={jobs}"));
        }
        cmd.args(&unique_patterns)
            .env("TMPDIR", tmp_p.as_str())
            .env(TESTLOG_ENV, &logdir_env);

        let (out, list_res) = std::thread::scope(|sc| {
            let list_handle = sc.spawn(|| self.list_deps(&unique_patterns, env));
            let test_res = {
                let _s = vci_core::span!(
                    info,
                    "vci.adapter.tool",
                    tool = "go",
                    args = "test -count=1 -json"
                );
                cmd.output().map_err(|e| self.not_installed(e))
            };
            let list_res = list_handle
                .join()
                .unwrap_or_else(|e| std::panic::resume_unwind(e));
            (test_res, list_res)
        });
        let out = out?;

        let modcheck = golist::ModuleCheck::default();
        let per_pkg: Vec<(String, Result<golist::Analysis, String>)> = patterns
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
                            Utf8Path::new(&goroot),
                            &modcheck,
                        )),
                    )
                }
                Err(e) => (String::new(), Err(e.clone())),
            })
            .collect();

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
        let mut cmd = self.go_cmd(env);
        cmd.args(["test", "-count=1", "-json"]);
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

        // Cold run populates all 3 Go caches.
        let a1 = GoAdapter::new(&mod_dir);
        let tv1 = a1.tool_versions_with_env(&env).unwrap();
        let ext1 = a1.installed_externals(&env).unwrap();
        let list1 = a1.list_test_files(&env).unwrap();
        assert_eq!(list1.len(), 1);

        // Warm checks hit all 3 caches with identical results.
        let a2 = GoAdapter::new(&mod_dir);
        let kp = a2.go_cache_key(GO_PROBE_CACHE_TAG, &env).unwrap();
        let km = a2.go_cache_key(GO_MODULES_CACHE_TAG, &env).unwrap();
        let kl = a2.go_cache_key(GO_LIST_CACHE_TAG, &env).unwrap();
        assert!(kp.portable && km.portable && kl.portable);
        assert!(a2.read_probe_cache(&kp, &env).is_some());
        assert!(a2.read_modules_cache(&km, &env).is_some());
        assert!(a2.read_list_cache(&kl, &env).is_some());
        assert_eq!(a2.tool_versions_with_env(&env).unwrap(), tv1);
        assert_eq!(a2.installed_externals(&env).unwrap(), ext1);
        assert_eq!(a2.list_test_files(&env).unwrap(), list1);
        assert_eq!(a2.spawns.load(Ordering::Relaxed), 0);

        // Opt-out disables all 3 caches.
        let mut disabled_vars = base_vars.clone();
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
        assert!(a2.read_list_cache(&kl, &env).is_none());
        let list2 = a2.list_test_files(&env).unwrap();
        assert_eq!(list2.len(), 2, "{list2:?}");

        // Editing go.mod invalidates the base key.
        std::fs::write(
            mod_dir.join("go.mod"),
            "module example.com/testmod\n\ngo 1.23\n",
        )
        .unwrap();
        assert_ne!(kp, a2.go_cache_key(GO_PROBE_CACHE_TAG, &env).unwrap());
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

        // Cold run on clone_a populates all 3 portable XDG caches.
        let a = GoAdapter::new(&clone_a);
        let kp_a = a.go_cache_key(GO_PROBE_CACHE_TAG, &env).unwrap();
        let km_a = a.go_cache_key(GO_MODULES_CACHE_TAG, &env).unwrap();
        let kl_a = a.go_cache_key(GO_LIST_CACHE_TAG, &env).unwrap();
        assert!(kp_a.portable && km_a.portable && kl_a.portable);

        let tv_a = a.tool_versions_with_env(&env).unwrap();
        let ext_a = a.installed_externals(&env).unwrap();
        let list_a = a.list_test_files(&env).unwrap();
        assert_eq!(a.spawns.load(Ordering::Relaxed), 3);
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
            go: poison_go.clone().into_os_string(),
            probe: OnceLock::new(),
            spawns: AtomicUsize::new(0),
        };
        let pb = GoAdapter {
            raw_project_dir: clone_b.clone(),
            project_dir: clone_b.clone(),
            go: poison_go.into_os_string(),
            probe: OnceLock::new(),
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
        let env_no_xdg: ChildEnv = Some(
            base_vars
                .into_iter()
                .filter(|(k, _)| k != "XDG_CACHE_HOME")
                .collect(),
        );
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
}
