//! Running a unit's test executable the way `cargo test` runs it.
//!
//! `cargo test` builds and then runs each test executable with the package
//! directory as working directory and an environment it adds to its own
//! (cargo's `core/compiler/compilation.rs`, `fill_env` and
//! `target_process`). vci builds each unit with `cargo test --no-run` in the
//! cargo lane and runs the executable itself, so that several units run at
//! once (cargo holds the build directory lock for the whole of a
//! `cargo test`). [`TestEnv`] is what cargo adds; checked against cargo
//! 1.96's `cargo test` (Homebrew's and rustup's) by dumping the environment a
//! test sees:
//!
//! * `CARGO` (the cargo binary), `CARGO_MANIFEST_DIR`, `CARGO_MANIFEST_PATH`
//!   and the `CARGO_PKG_*` fields of the package;
//! * `CARGO_BIN_EXE_<name>` for every bin target the unit's build reports,
//!   for integration tests and benches only;
//! * `OUT_DIR` and the `cargo::rustc-env` variables of the package's build
//!   script;
//! * the dynamic library search path (`DYLD_FALLBACK_LIBRARY_PATH` on macOS,
//!   `LD_LIBRARY_PATH` elsewhere, `PATH` on Windows): the build scripts'
//!   `rustc-link-search` directories inside the build output, the profile
//!   directory, its `deps`, the sysroot's target library directory, then
//!   what the environment already had (with macOS's defaults when that is
//!   empty);
//! * the `[env]` table of the cargo configuration (a variable already set
//!   wins unless `force = true`);
//! * when cargo is rustup's proxy, what the proxy set for cargo (and cargo
//!   passes on): `CARGO_HOME`, `RUSTUP_HOME`, `RUSTUP_TOOLCHAIN`,
//!   `RUSTUP_TOOLCHAIN_SOURCE`, `RUST_RECURSION_COUNT` ([`proxy_env`]), and
//!   the toolchain's library directory in the library search path.
//!
//! `CARGO_CRATE_NAME` and `CARGO_TARGET_TMPDIR` are compile-time variables
//! only: `cargo test` does not set them for the test process, so vci does
//! not either.

use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};

use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ChildEnv;
use crate::pytest::{NativeBinaryIdentity, read_checked_cache, write_checked_cache};
use crate::vitest::{apply_env, describe};

/// Env var: how many test executables run at once (default: the number of
/// CPUs).
pub const JOBS_ENV: &str = "VCI_CARGO_JOBS";

fn resolve_available_parallelism(
    affinity_cpus: Option<usize>,
    fallback: impl FnOnce() -> usize,
) -> usize {
    match affinity_cpus {
        Some(n) if n > 0 => n,
        _ => fallback().max(1),
    }
}

#[cfg(target_os = "linux")]
fn linux_sched_getaffinity_cpus() -> Option<usize> {
    // Fast single-syscall CPU affinity check avoids `available_parallelism()`'s
    // `/proc/self/cgroup` + `/sys/fs/cgroup/.../cpu.max` open/read storm on
    // every cold process startup (~27 syscalls).
    // SAFETY: zero-initialized `cpu_set_t` passed to `sched_getaffinity(0, ...)`.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) == 0 {
            let count = usize::try_from(libc::CPU_COUNT(&set)).ok()?;
            (count > 0).then_some(count)
        } else {
            None
        }
    }
}

fn cached_available_parallelism() -> usize {
    static PARALLELISM: OnceLock<usize> = OnceLock::new();
    *PARALLELISM.get_or_init(|| {
        #[cfg(target_os = "linux")]
        let affinity = linux_sched_getaffinity_cpus();
        #[cfg(not(target_os = "linux"))]
        let affinity = None;

        resolve_available_parallelism(affinity, || {
            std::thread::available_parallelism().map_or(1, |n| n.get())
        })
    })
}

fn pool_size_from_override(override_val: Option<&str>) -> usize {
    override_val
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or_else(cached_available_parallelism)
}

/// How many units the execution pool runs at once.
pub(crate) fn pool_size() -> usize {
    pool_size_from_override(std::env::var(JOBS_ENV).ok().as_deref())
}

/// The package fields cargo exports to a test process (`cargo metadata`
/// carries them).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PkgFields {
    pub name: String,
    pub version: String,
    pub authors: Vec<String>,
    pub description: Option<String>,
    pub homepage: Option<String>,
    pub repository: Option<String>,
    pub license: Option<String>,
    pub license_file: Option<String>,
    pub rust_version: Option<String>,
    pub readme: Option<String>,
    /// Absolute `Cargo.toml` path, as cargo spells it.
    pub manifest_path: Utf8PathBuf,
}

/// A variable of the cargo configuration's `[env]` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfigEnv {
    pub name: String,
    pub value: String,
    /// Overrides a variable already in the environment.
    pub force: bool,
}

/// The `[env]` tables of `files` (highest precedence first; the first one
/// that sets a variable wins), with `relative = true` values resolved
/// against the directory holding the file's `.cargo` directory.
pub(crate) fn config_env(files: &[super::config::ConfigFile]) -> Vec<ConfigEnv> {
    let mut out: Vec<ConfigEnv> = Vec::new();
    for c in files {
        let Some(t) = c
            .table
            .as_ref()
            .ok()
            .and_then(|t| t.get("env"))
            .and_then(toml::Value::as_table)
        else {
            continue;
        };
        for (k, v) in t {
            if out.iter().any(|e| &e.name == k) {
                continue;
            }
            let (value, force, relative) = match v {
                toml::Value::String(s) => (s.clone(), false, false),
                toml::Value::Table(t) => {
                    let Some(s) = t.get("value").and_then(toml::Value::as_str) else {
                        continue;
                    };
                    let flag = |n: &str| t.get(n).and_then(toml::Value::as_bool).unwrap_or(false);
                    (s.to_owned(), flag("force"), flag("relative"))
                }
                _ => continue,
            };
            let value = if relative {
                // `<dir>/.cargo/config.toml` -> `<dir>`.
                c.path
                    .parent()
                    .and_then(Utf8Path::parent)
                    .map_or(value.clone(), |d| d.join(&value).into_string())
            } else {
                value
            };
            out.push(ConfigEnv {
                name: k.clone(),
                value,
                force,
            });
        }
    }
    out
}

/// What `cargo test` adds to the environment of one unit's test process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TestEnv {
    /// The cargo binary (`CARGO`).
    pub cargo_exe: String,
    pub pkg: PkgFields,
    /// `CARGO_BIN_EXE_<name>` -> the bin's executable (integration tests and
    /// benches only; empty otherwise).
    pub bins: Vec<(String, Utf8PathBuf)>,
    /// The package's build script output directory (`OUT_DIR`).
    pub out_dir: Option<Utf8PathBuf>,
    /// `cargo::rustc-env` variables of the package's build script.
    pub script_env: Vec<(String, String)>,
    /// `linked_paths` of every build script of the build (`kind=path`).
    pub linked_paths: Vec<String>,
    /// The profile directory (`<target dir>/debug`).
    pub root_output: Utf8PathBuf,
    /// `<sysroot>/lib/rustlib/<host>/lib`.
    pub sysroot_libdir: Utf8PathBuf,
    /// `<sysroot>/lib` when cargo is started through rustup's proxy (rustup
    /// puts it in front of the library search path of what it starts).
    pub rustup_lib: Option<Utf8PathBuf>,
    /// `CARGO_CRATE_NAME` for doctests (compile-time variable that `cargo test --doc`
    /// sets for `rustdoc`; `None` for test executables).
    pub crate_name: Option<String>,
    /// The `[env]` table of the cargo configuration.
    pub config_env: Vec<ConfigEnv>,
    /// What rustup's proxy set for cargo ([`proxy_env`]).
    pub proxy_env: Vec<(String, String)>,
}

/// The library search path variable of `os` (`std::env::consts::OS`).
pub(crate) fn dylib_var(os: &str) -> &'static str {
    match os {
        "macos" | "ios" => "DYLD_FALLBACK_LIBRARY_PATH",
        "windows" => "PATH",
        "aix" => "LIBPATH",
        _ => "LD_LIBRARY_PATH",
    }
}

/// `version` split as semver (`1.2.3-beta.1+meta` -> 1, 2, 3, `beta.1`).
fn version_parts(version: &str) -> (String, String, String, String) {
    let core = version.split_once('+').map_or(version, |(c, _)| c);
    let (nums, pre) = core.split_once('-').unwrap_or((core, ""));
    let mut it = nums.split('.');
    let mut next = || it.next().unwrap_or_default().to_owned();
    let (major, minor, patch) = (next(), next(), next());
    (major, minor, patch, pre.to_owned())
}

impl TestEnv {
    /// The variables to set on top of the child environment, in the order
    /// cargo sets them (a later one wins). `os` is
    /// `std::env::consts::OS`; `var` reads the child environment.
    pub(crate) fn vars(
        &self,
        os: &str,
        var: &dyn Fn(&str) -> Option<String>,
    ) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = self.proxy_env.clone();
        let sep = if os == "windows" { ';' } else { ':' };
        // Library search path: build output first, then what is there.
        let mut search: Vec<String> = Vec::new();
        let mut native: Vec<Utf8PathBuf> = self
            .linked_paths
            .iter()
            .map(|p| Utf8PathBuf::from(p.split_once('=').map_or(p.as_str(), |(_, v)| v)))
            .filter(|p| p.starts_with(&self.root_output))
            .collect();
        native.sort();
        native.dedup();
        search.extend(native.into_iter().map(Utf8PathBuf::into_string));
        search.push(self.root_output.to_string());
        search.push(self.root_output.join("deps").into_string());
        search.push(self.sysroot_libdir.to_string());
        let dylib_var = dylib_var(os);
        let mut existing: Vec<String> = var(dylib_var)
            .map(|v| {
                v.split(sep)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let macos_defaults = || {
            let mut d: Vec<String> = Vec::new();
            if let Some(h) = var("HOME") {
                d.push(Utf8Path::new(&h).join("lib").into_string());
            }
            d.push("/usr/local/lib".into());
            d.push("/usr/lib".into());
            d
        };
        if let Some(lib) = &self.rustup_lib {
            // rustup's proxy: its library directory in front (with macOS's
            // defaults when there was nothing).
            if existing.is_empty() && os == "macos" {
                existing = macos_defaults();
            }
            existing.insert(0, lib.to_string());
        }
        if existing.starts_with(&search) {
            search = existing;
        } else {
            let empty = existing.is_empty();
            search.extend(existing);
            if empty && os == "macos" {
                search.extend(macos_defaults());
            }
        }
        out.push((dylib_var.to_owned(), search.join(&sep.to_string())));
        out.extend(self.script_env.iter().cloned());
        if let Some(d) = &self.out_dir {
            out.push(("OUT_DIR".into(), d.to_string()));
        }
        for (name, exe) in &self.bins {
            out.push((format!("CARGO_BIN_EXE_{name}"), exe.to_string()));
        }
        out.push(("CARGO".into(), self.cargo_exe.clone()));
        if let Some(crate_name) = &self.crate_name {
            out.push(("CARGO_CRATE_NAME".into(), crate_name.clone()));
        }
        let p = &self.pkg;
        let dir = p
            .manifest_path
            .parent()
            .map(Utf8Path::to_string)
            .unwrap_or_default();
        let (major, minor, patch, pre) = version_parts(&p.version);
        let opt = |v: &Option<String>| v.clone().unwrap_or_default();
        out.extend([
            ("CARGO_MANIFEST_DIR".to_owned(), dir),
            (
                "CARGO_MANIFEST_PATH".to_owned(),
                p.manifest_path.to_string(),
            ),
            ("CARGO_PKG_VERSION_MAJOR".to_owned(), major),
            ("CARGO_PKG_VERSION_MINOR".to_owned(), minor),
            ("CARGO_PKG_VERSION_PATCH".to_owned(), patch),
            ("CARGO_PKG_VERSION_PRE".to_owned(), pre),
            ("CARGO_PKG_VERSION".to_owned(), p.version.clone()),
            ("CARGO_PKG_NAME".to_owned(), p.name.clone()),
            ("CARGO_PKG_DESCRIPTION".to_owned(), opt(&p.description)),
            ("CARGO_PKG_HOMEPAGE".to_owned(), opt(&p.homepage)),
            ("CARGO_PKG_REPOSITORY".to_owned(), opt(&p.repository)),
            ("CARGO_PKG_LICENSE".to_owned(), opt(&p.license)),
            ("CARGO_PKG_LICENSE_FILE".to_owned(), opt(&p.license_file)),
            ("CARGO_PKG_AUTHORS".to_owned(), p.authors.join(":")),
            ("CARGO_PKG_RUST_VERSION".to_owned(), opt(&p.rust_version)),
            ("CARGO_PKG_README".to_owned(), opt(&p.readme)),
        ]);
        for e in &self.config_env {
            let set = out.iter().any(|(k, _)| k == &e.name) || var(&e.name).is_some();
            if set && !e.force {
                continue;
            }
            out.push((e.name.clone(), e.value.clone()));
        }
        out
    }
}

/// How to start one unit's test executable (or `rustdoc --test` for doctests).
#[derive(Debug, Clone)]
pub(crate) struct Spec {
    pub exe: Utf8PathBuf,
    /// Arguments passed to `exe` (empty for test executables; `rustdoc` flags
    /// for verified doctests).
    pub args: Vec<String>,
    /// Working directory for `exe` (the package directory for test executables;
    /// the workspace root for `rustdoc --test`).
    pub cwd: Utf8PathBuf,
    /// Set on top of the child environment ([`TestEnv::vars`]).
    pub vars: Vec<(String, String)>,
}

/// What running a test executable gave.
#[derive(Debug)]
pub(crate) struct Ran {
    pub success: bool,
    pub stdout: String,
    pub stderr: Vec<u8>,
    pub elapsed_ms: u64,
    /// `vci: <command> (exit N)`.
    pub header: String,
}

/// Run `spec` with the child environment `env` and a fresh empty TMPDIR.
pub(crate) fn run(spec: &Spec, env: &ChildEnv) -> std::io::Result<Ran> {
    let tmp = tempfile::Builder::new().prefix("vci-cargotmp-").tempdir()?;
    let mut cmd = Command::new(spec.exe.as_std_path());
    cmd.args(&spec.args)
        .current_dir(&spec.cwd)
        .stdin(Stdio::null());
    apply_env(&mut cmd, env);
    for (k, v) in &spec.vars {
        cmd.env(k, v);
    }
    cmd.env("TMPDIR", tmp.path());
    let started = std::time::Instant::now();
    let out = cmd.output()?;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let status = out.status.code();
    Ok(Ran {
        success: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: out.stderr,
        elapsed_ms,
        header: format!(
            "vci: (in {}) {} (exit {})\n",
            spec.cwd,
            describe(&cmd),
            status.map_or_else(|| "signal".to_owned(), |c| c.to_string())
        ),
    })
}

/// The variables rustup's proxy sets for the toolchain binary it starts
/// (besides the library search path, which [`TestEnv::rustup_lib`] covers);
/// cargo passes them on to the tests it runs.
const PROXY_VARS: &[&str] = &[
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "RUSTUP_TOOLCHAIN_SOURCE",
    "RUST_RECURSION_COUNT",
];

/// How rustup selected the active toolchain (mirrors rustup 1.29+'s
/// `RUSTUP_TOOLCHAIN_SOURCE` values).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectToolchainSource {
    Env,
    PathOverride,
    ToolchainFile,
    Default,
}

impl DirectToolchainSource {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::PathOverride => "path-override",
            Self::ToolchainFile => "toolchain-file",
            Self::Default => "default",
        }
    }
}

pub(super) fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let broadcast = LO * u64::from(needle);
    let mut i = 0;
    let (chunks, rem) = haystack.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_ne_bytes(*chunk);
        let x = word ^ broadcast;
        let zero = x.wrapping_sub(LO) & !x & HI;
        if zero != 0 {
            let byte_idx = if cfg!(target_endian = "little") {
                (zero.trailing_zeros() / 8) as usize
            } else {
                (zero.leading_zeros() / 8) as usize
            };
            return Some(i + byte_idx);
        }
        i += 8;
    }
    rem.iter().position(|&b| b == needle).map(|r| i + r)
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    let nlen = needle.len();
    if haystack.len() < nlen {
        return false;
    }
    let first = needle[0];
    let last = needle[nlen - 1];
    let end = haystack.len() - nlen;
    let mut i = 0;
    while i <= end {
        let Some(rel) = find_byte(&haystack[i..=end], first) else {
            return false;
        };
        let pos = i + rel;
        if haystack[pos + nlen - 1] == last && &haystack[pos..pos + nlen] == needle {
            return true;
        }
        i = pos + 1;
    }
    false
}

/// Inspect an ELF64 little-endian `rustup` binary's `.rodata` section to
/// determine whether this rustup build emits `RUSTUP_TOOLCHAIN_SOURCE` with
/// the known source vocabulary (`path-override`, `toolchain-file`).
/// Returns `None` (fail closed to [`proxy_env`]) on non-ELF binaries,
/// unsupported formats, oversized sections, or I/O errors.
#[cfg(unix)]
fn probe_elf_rustup_toolchain_source(path: &Path) -> Option<bool> {
    use std::io::{Read as _, Seek as _, SeekFrom};

    const MAX_SHDRS_BYTES: usize = 1024 * 1024;
    const MAX_SHSTRTAB_BYTES: u64 = 1024 * 1024;
    const MAX_RODATA_BYTES: u64 = 16 * 1024 * 1024;

    let mut f = std::fs::File::open(path).ok()?;
    let mut ehdr = [0u8; 64];
    f.read_exact(&mut ehdr).ok()?;
    if &ehdr[0..4] != b"\x7fELF" || ehdr[4] != 2 || ehdr[5] != 1 {
        return None;
    }
    let e_shoff = u64::from_le_bytes(ehdr[40..48].try_into().ok()?);
    let e_shentsize = usize::from(u16::from_le_bytes(ehdr[58..60].try_into().ok()?));
    let e_shnum = usize::from(u16::from_le_bytes(ehdr[60..62].try_into().ok()?));
    let e_shstrndx = usize::from(u16::from_le_bytes(ehdr[62..64].try_into().ok()?));
    if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 || e_shnum > 4096 || e_shstrndx >= e_shnum {
        return None;
    }
    let shdrs_len = e_shentsize.checked_mul(e_shnum)?;
    if shdrs_len > MAX_SHDRS_BYTES {
        return None;
    }
    f.seek(SeekFrom::Start(e_shoff)).ok()?;
    let mut shdrs = vec![0u8; shdrs_len];
    f.read_exact(&mut shdrs).ok()?;

    let str_hdr = &shdrs[e_shstrndx * e_shentsize..];
    let str_off = u64::from_le_bytes(str_hdr[24..32].try_into().ok()?);
    let str_size = u64::from_le_bytes(str_hdr[32..40].try_into().ok()?);
    if str_size == 0 || str_size > MAX_SHSTRTAB_BYTES {
        return None;
    }
    f.seek(SeekFrom::Start(str_off)).ok()?;
    let mut shstrtab = vec![0u8; str_size as usize];
    f.read_exact(&mut shstrtab).ok()?;

    for i in 0..e_shnum {
        let hdr = &shdrs[i * e_shentsize..];
        let sh_name = u32::from_le_bytes(hdr[0..4].try_into().ok()?) as usize;
        let tail = shstrtab.get(sh_name..)?;
        let end = tail.iter().position(|&b| b == 0)?;
        if &tail[..end] == b".rodata" {
            let off = u64::from_le_bytes(hdr[24..32].try_into().ok()?);
            let size = u64::from_le_bytes(hdr[32..40].try_into().ok()?);
            if size == 0 || size > MAX_RODATA_BYTES {
                return None;
            }
            f.seek(SeekFrom::Start(off)).ok()?;
            const CHUNK: usize = 256 * 1024;
            const OVERLAP: usize = 32;
            let mut buf = vec![0u8; CHUNK + OVERLAP];
            let mut carry = 0usize;
            let mut rem = size as usize;
            let mut has_source = false;
            let mut has_path_override = false;
            let mut has_toolchain_file = false;
            while rem > 0 {
                let to_read = rem.min(CHUNK);
                f.read_exact(&mut buf[carry..carry + to_read]).ok()?;
                let window_len = carry + to_read;
                let window = &buf[..window_len];
                if !has_source && contains_bytes(window, b"RUSTUP_TOOLCHAIN_SOURCE") {
                    has_source = true;
                }
                if !has_path_override && contains_bytes(window, b"path-override") {
                    has_path_override = true;
                }
                if !has_toolchain_file && contains_bytes(window, b"toolchain-file") {
                    has_toolchain_file = true;
                }
                if has_source && has_path_override && has_toolchain_file {
                    return Some(true);
                }
                rem -= to_read;
                if rem > 0 {
                    let keep = window_len.min(OVERLAP);
                    buf.copy_within(window_len - keep..window_len, 0);
                    carry = keep;
                }
            }
            if !has_source {
                return Some(false);
            }
            return (has_path_override && has_toolchain_file).then_some(true);
        }
    }
    None
}

#[cfg(not(unix))]
fn probe_elf_rustup_toolchain_source(_path: &Path) -> Option<bool> {
    None
}

#[derive(Serialize, Deserialize)]
struct RustupCapCacheEntry {
    rustup_id: NativeBinaryIdentity,
    supports_toolchain_source: bool,
}

fn rustup_cap_cache_key(rustup_id: &NativeBinaryIdentity) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-cargo-rustup-cap-v1\0");
    h.update(rustup_id.canonical_path.as_bytes());
    h.update(b"\0");
    h.update(rustup_id.stat.size.to_le_bytes());
    h.update(rustup_id.stat.mtime_sec.to_le_bytes());
    h.update(rustup_id.stat.mtime_nsec.to_le_bytes());
    h.update(rustup_id.edge_sha256.as_bytes());
    hex::encode(h.finalize())
}

fn rustup_supports_toolchain_source(
    rustup_id: &NativeBinaryIdentity,
    cache_dirs: &[Utf8PathBuf],
) -> Option<bool> {
    type ProbeEntry = (NativeBinaryIdentity, Option<bool>);
    static CACHE: OnceLock<Mutex<Vec<ProbeEntry>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(guard) = cache.lock()
        && let Some((_, cached)) = guard.iter().find(|(id, _)| id == rustup_id)
    {
        return *cached;
    }
    let disk_key = (!cache_dirs.is_empty()).then(|| rustup_cap_cache_key(rustup_id));
    let probed = if let Some(key) = disk_key.as_deref()
        && let Some(entry) = read_checked_cache::<RustupCapCacheEntry>(cache_dirs, key)
        && entry.rustup_id == *rustup_id
    {
        Some(entry.supports_toolchain_source)
    } else {
        let live = probe_elf_rustup_toolchain_source(Path::new(&rustup_id.canonical_path));
        if let (Some(key), Some(supports)) = (disk_key.as_deref(), live) {
            let entry = RustupCapCacheEntry {
                rustup_id: rustup_id.clone(),
                supports_toolchain_source: supports,
            };
            write_checked_cache(cache_dirs, key, &entry);
        }
        live
    };
    if let Ok(mut guard) = cache.lock()
        && !guard.iter().any(|(id, _)| id == rustup_id)
    {
        if guard.len() >= 16 {
            guard.remove(0);
        }
        guard.push((rustup_id.clone(), probed));
    }
    probed
}

/// Derive rustup's [`PROXY_VARS`] directly without spawning `cargo
/// vci-proxy-env` when `rustup_id` is a verified native rustup binary,
/// `toolchain_name` / `source` were unambiguously resolved by
/// `resolve_direct_toolchain`, and all home paths / recursion counts are
/// unambiguous. Returns `None` (fail closed to [`proxy_env`]) on any edge case.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn direct_proxy_env(
    rustup_id: &NativeBinaryIdentity,
    toolchain_name: &str,
    source: DirectToolchainSource,
    var: &dyn Fn(&str) -> Option<String>,
    var_raw: &dyn Fn(&str) -> Option<String>,
) -> Option<Vec<(String, String)>> {
    direct_proxy_env_with_cache(rustup_id, toolchain_name, source, var, var_raw, &[])
}

pub(crate) fn direct_proxy_env_with_cache(
    rustup_id: &NativeBinaryIdentity,
    toolchain_name: &str,
    source: DirectToolchainSource,
    var: &dyn Fn(&str) -> Option<String>,
    var_raw: &dyn Fn(&str) -> Option<String>,
    cache_dirs: &[Utf8PathBuf],
) -> Option<Vec<(String, String)>> {
    #[cfg(not(unix))]
    {
        let _ = (rustup_id, toolchain_name, source, var, var_raw, cache_dirs);
        return None;
    }
    #[cfg(unix)]
    {
        if toolchain_name.is_empty() {
            return None;
        }
        let resolve_home = |env_name: &str, dot_dir: &str| -> Option<String> {
            if let Some(v) = var(env_name) {
                return Path::new(&v).is_absolute().then_some(v);
            }
            let home = var("HOME")?;
            let home_p = Path::new(&home);
            if !home_p.is_absolute() {
                return None;
            }
            home_p.join(dot_dir).to_str().map(str::to_owned)
        };
        let cargo_home = resolve_home("CARGO_HOME", ".cargo")?;
        let rustup_home = resolve_home("RUSTUP_HOME", ".rustup")?;
        let recursion_count = match var_raw("RUST_RECURSION_COUNT") {
            None => 1u32,
            Some(s) if s.is_empty() => 1u32,
            Some(s) => match s.parse::<u32>() {
                Ok(n) if n < 19 => n + 1,
                Ok(_) => return None,
                Err(_) => 1u32,
            },
        };
        let supports_source = rustup_supports_toolchain_source(rustup_id, cache_dirs)?;
        if !supports_source && var_raw("RUSTUP_TOOLCHAIN_SOURCE").is_some() {
            return None;
        }
        let mut out = Vec::with_capacity(PROXY_VARS.len());
        out.push(("CARGO_HOME".to_owned(), cargo_home));
        out.push(("RUSTUP_HOME".to_owned(), rustup_home));
        out.push(("RUSTUP_TOOLCHAIN".to_owned(), toolchain_name.to_owned()));
        if supports_source {
            out.push((
                "RUSTUP_TOOLCHAIN_SOURCE".to_owned(),
                source.as_str().to_owned(),
            ));
        }
        out.push((
            "RUST_RECURSION_COUNT".to_owned(),
            recursion_count.to_string(),
        ));
        Some(out)
    }
}

/// The external cargo subcommand [`proxy_env`] runs.
const ENV_SUBCOMMAND: &str = "vci-proxy-env";

/// What rustup's proxy sets ([`PROXY_VARS`]) for the cargo `cmd` starts
/// (`cargo` as the lane starts it, with the child environment): `cmd` runs
/// `cargo vci-proxy-env`, an external subcommand (a script in a temporary
/// directory put in front of `path`, the child's `PATH`) that prints the
/// environment cargo gave it. Empty where that cannot be done (Windows, or
/// it fails): the tests then run without them.
pub(crate) fn proxy_env(mut cmd: Command, path: Option<String>) -> Vec<(String, String)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let Ok(dir) = tempfile::Builder::new().prefix("vci-cargoenv-").tempdir() else {
            return vec![];
        };
        let script = dir.path().join(format!("cargo-{ENV_SUBCOMMAND}"));
        let made = std::fs::write(&script, "#!/bin/sh\nexec /usr/bin/env\n").and_then(|()| {
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
        });
        if made.is_err() {
            return vec![];
        }
        let mut dirs = vec![dir.path().to_path_buf()];
        dirs.extend(path.iter().flat_map(std::env::split_paths));
        let Ok(path) = std::env::join_paths(dirs) else {
            return vec![];
        };
        cmd.arg(ENV_SUBCOMMAND).env("PATH", path);
        match cmd.output() {
            Ok(out) if out.status.success() => {
                parse_proxy_env(&String::from_utf8_lossy(&out.stdout))
            }
            _ => vec![],
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (cmd, path);
        vec![]
    }
}

/// The [`PROXY_VARS`] in `env` output (`NAME=value` lines), in that order.
fn parse_proxy_env(text: &str) -> Vec<(String, String)> {
    PROXY_VARS
        .iter()
        .filter_map(|k| {
            let v = text
                .lines()
                .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))?;
            Some(((*k).to_owned(), v.to_owned()))
        })
        .collect()
}

/// Fast path for [`cargo_exe`] when `SharedEnvCtx` already resolved and
/// canonicalized the `cargo` executable path (without requiring an 8 KiB
/// edge-SHA256 `NativeBinaryIdentity`).
pub(crate) fn cargo_exe_with_canon(
    program: &OsString,
    sysroot: &Utf8Path,
    cargo_canon: Option<&Path>,
    var: &dyn Fn(&str) -> Option<String>,
) -> (String, bool) {
    if let Some(canon) = cargo_canon
        && let Some(real) = Utf8Path::from_path(canon)
    {
        let rustup = real
            .file_stem()
            .is_some_and(|s| s == "rustup" || s == "rustup-init");
        if let Some(c) = var("CARGO") {
            return (c, rustup);
        }
        let in_sysroot = sysroot.join(if cfg!(windows) {
            "bin/cargo.exe"
        } else {
            "bin/cargo"
        });
        if rustup && in_sysroot.is_file() {
            return (in_sysroot.into_string(), true);
        }
        if cfg!(target_os = "linux") {
            return (real.as_str().to_owned(), rustup);
        }
    }
    cargo_exe(program, sysroot, var)
}

/// The `CARGO` value cargo gives its children: `$CARGO` when set, else the
/// binary that runs (rustup's proxy starts the toolchain's own cargo,
/// `<sysroot>/bin/cargo`; Linux reports the resolved path, macOS the path it
/// was started by). `program` is what vci starts (`cargo` or `$VCI_CARGO`).
/// Also whether it is rustup's proxy.
pub(crate) fn cargo_exe(
    program: &OsString,
    sysroot: &Utf8Path,
    var: &dyn Fn(&str) -> Option<String>,
) -> (String, bool) {
    let program_path = Utf8PathBuf::from(program.to_string_lossy().into_owned());
    let (resolved, real) = if program_path.components().count() > 1 {
        if Path::new(program).is_absolute()
            && let Some(entry) = super::resolve_cargo_bin_for_exec(program, None)
        {
            let res = Utf8PathBuf::from_path_buf(entry.resolved)
                .ok()
                .unwrap_or_else(|| program_path.clone());
            let canon = entry
                .canonical
                .and_then(|c| Utf8PathBuf::from_path_buf(c).ok())
                .or_else(|| crate::cache_util::canonicalize_utf8_cached(&res).ok());
            (Some(res), canon)
        } else {
            let real = crate::cache_util::canonicalize_utf8_cached(&program_path).ok();
            (Some(program_path.clone()), real)
        }
    } else if let Some(path) = var("PATH")
        && let Some(entry) = super::resolve_cargo_bin_for_exec(program, Some(&path))
    {
        let res = Utf8PathBuf::from_path_buf(entry.resolved).ok();
        let canon = entry
            .canonical
            .and_then(|c| Utf8PathBuf::from_path_buf(c).ok())
            .or_else(|| {
                res.as_ref()
                    .and_then(|p| crate::cache_util::canonicalize_utf8_cached(p).ok())
            });
        (res, canon)
    } else {
        (None, None)
    };
    let rustup = real
        .as_ref()
        .and_then(|r| r.file_stem())
        .is_some_and(|s| s == "rustup" || s == "rustup-init");
    if let Some(c) = var("CARGO") {
        return (c, rustup);
    }
    let in_sysroot = sysroot.join(if cfg!(windows) {
        "bin/cargo.exe"
    } else {
        "bin/cargo"
    });
    if rustup && in_sysroot.is_file() {
        return (in_sysroot.into_string(), true);
    }
    let shown = if cfg!(target_os = "linux") {
        real.or(resolved)
    } else {
        resolved
    };
    (
        shown.map_or_else(|| program_path.to_string(), Utf8PathBuf::into_string),
        rustup,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> TestEnv {
        TestEnv {
            cargo_exe: "/opt/bin/cargo".into(),
            pkg: PkgFields {
                name: "envprobe".into(),
                version: "1.2.3-beta.1+meta".into(),
                authors: vec!["A <a@x>".into(), "B".into()],
                description: Some("probe".into()),
                license: Some("MIT".into()),
                readme: Some("README.md".into()),
                manifest_path: "/w/p/Cargo.toml".into(),
                ..Default::default()
            },
            bins: vec![],
            out_dir: Some("/t/debug/build/p-1/out".into()),
            script_env: vec![("FROM_BUILD".into(), "yes".into())],
            linked_paths: vec![
                "native=/t/debug/build/p-1/out/nat".into(),
                "/usr/local/opt/x/lib".into(),
                "dependency=/t/debug/build/a-2/out".into(),
            ],
            root_output: "/t/debug".into(),
            sysroot_libdir: "/sys/lib/rustlib/host/lib".into(),
            rustup_lib: None,
            crate_name: None,
            config_env: vec![],
            proxy_env: vec![],
        }
    }

    fn get<'a>(vars: &'a [(String, String)], k: &str) -> Option<&'a str> {
        vars.iter()
            .rev()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }

    /// The environment `cargo test` 1.96 gave a test of a package like this
    /// (see the module doc).
    #[test]
    fn test_env_mirrors_cargo_test() {
        let none = |_: &str| None;
        let vars = base().vars("macos", &none);
        for (k, v) in [
            ("CARGO", "/opt/bin/cargo"),
            ("CARGO_MANIFEST_DIR", "/w/p"),
            ("CARGO_MANIFEST_PATH", "/w/p/Cargo.toml"),
            ("CARGO_PKG_NAME", "envprobe"),
            ("CARGO_PKG_VERSION", "1.2.3-beta.1+meta"),
            ("CARGO_PKG_VERSION_MAJOR", "1"),
            ("CARGO_PKG_VERSION_MINOR", "2"),
            ("CARGO_PKG_VERSION_PATCH", "3"),
            ("CARGO_PKG_VERSION_PRE", "beta.1"),
            ("CARGO_PKG_AUTHORS", "A <a@x>:B"),
            ("CARGO_PKG_DESCRIPTION", "probe"),
            ("CARGO_PKG_HOMEPAGE", ""),
            ("CARGO_PKG_REPOSITORY", ""),
            ("CARGO_PKG_LICENSE", "MIT"),
            ("CARGO_PKG_LICENSE_FILE", ""),
            ("CARGO_PKG_RUST_VERSION", ""),
            ("CARGO_PKG_README", "README.md"),
            ("OUT_DIR", "/t/debug/build/p-1/out"),
            ("FROM_BUILD", "yes"),
        ] {
            assert_eq!(get(&vars, k), Some(v), "{k}");
        }
        // Compile-time only.
        for k in ["CARGO_CRATE_NAME", "CARGO_TARGET_TMPDIR"] {
            assert_eq!(get(&vars, k), None, "{k}");
        }
        assert!(!vars.iter().any(|(k, _)| k.starts_with("CARGO_BIN_EXE_")));
        // Build output inside the target dir first (a search path outside
        // it is not added), the profile dir before its deps, the sysroot,
        // then macOS's defaults for an empty variable.
        assert_eq!(
            get(&vars, "DYLD_FALLBACK_LIBRARY_PATH"),
            Some(
                "/t/debug/build/a-2/out:/t/debug/build/p-1/out/nat:/t/debug:/t/debug/deps:/sys/lib/rustlib/host/lib:/usr/local/lib:/usr/lib"
            )
        );
        let home = |k: &str| (k == "HOME").then(|| "/h".to_owned());
        assert!(
            get(&base().vars("macos", &home), "DYLD_FALLBACK_LIBRARY_PATH")
                .unwrap()
                .ends_with(":/sys/lib/rustlib/host/lib:/h/lib:/usr/local/lib:/usr/lib")
        );
        // Linux: what was there follows; no defaults.
        let existing = |k: &str| (k == "LD_LIBRARY_PATH").then(|| "/opt/l:/opt/m".to_owned());
        let vars = base().vars("linux", &existing);
        assert_eq!(get(&vars, "DYLD_FALLBACK_LIBRARY_PATH"), None);
        assert_eq!(
            get(&vars, "LD_LIBRARY_PATH"),
            Some(
                "/t/debug/build/a-2/out:/t/debug/build/p-1/out/nat:/t/debug:/t/debug/deps:/sys/lib/rustlib/host/lib:/opt/l:/opt/m"
            )
        );
        // Already in front (a test started by a test): not repeated.
        let nested = base().vars("linux", &none);
        let inner = get(&nested, "LD_LIBRARY_PATH").unwrap().to_owned();
        let again = move |k: &str| (k == "LD_LIBRARY_PATH").then(|| inner.clone());
        assert_eq!(
            get(&base().vars("linux", &again), "LD_LIBRARY_PATH"),
            get(&nested, "LD_LIBRARY_PATH")
        );
        // rustup's proxy puts the toolchain's lib dir after cargo's.
        let mut e = base();
        e.rustup_lib = Some("/sys/lib".into());
        assert!(
            get(&e.vars("macos", &home), "DYLD_FALLBACK_LIBRARY_PATH")
                .unwrap()
                .ends_with(":/sys/lib/rustlib/host/lib:/sys/lib:/h/lib:/usr/local/lib:/usr/lib")
        );
        assert_eq!(
            get(&e.vars("windows", &none), "PATH"),
            Some(
                "/t/debug/build/a-2/out;/t/debug/build/p-1/out/nat;/t/debug;/t/debug/deps;/sys/lib/rustlib/host/lib;/sys/lib"
            )
        );
    }

    #[test]
    fn bins_and_config_env() {
        let mut e = base();
        e.bins = vec![("tool".into(), "/t/debug/tool".into())];
        e.config_env = vec![
            ConfigEnv {
                name: "APP_LEVEL".into(),
                value: "3".into(),
                force: false,
            },
            ConfigEnv {
                name: "HOME_SET".into(),
                value: "config".into(),
                force: false,
            },
            ConfigEnv {
                name: "FORCED".into(),
                value: "config".into(),
                force: true,
            },
            ConfigEnv {
                name: "CARGO_PKG_NAME".into(),
                value: "nope".into(),
                force: false,
            },
        ];
        let var = |k: &str| matches!(k, "HOME_SET" | "FORCED").then(|| "env".to_owned());
        let vars = e.vars("linux", &var);
        assert_eq!(get(&vars, "CARGO_BIN_EXE_tool"), Some("/t/debug/tool"));
        assert_eq!(get(&vars, "APP_LEVEL"), Some("3"));
        assert_eq!(get(&vars, "HOME_SET"), None, "set in the environment");
        assert_eq!(get(&vars, "FORCED"), Some("config"));
        assert_eq!(get(&vars, "CARGO_PKG_NAME"), Some("envprobe"));
    }

    #[test]
    fn config_env_tables() {
        let file = |path: &str, text: &str| super::super::config::ConfigFile {
            path: path.into(),
            inside: true,
            table: toml::from_str(text).map_err(|e: toml::de::Error| e.to_string()),
        };
        let files = [
            file(
                "/w/.cargo/config.toml",
                "[env]\nA = \"1\"\nB = { value = \"data\", relative = true }\nC = { value = \"x\", force = true }\n",
            ),
            file("/.cargo/config.toml", "[env]\nA = \"outer\"\nD = \"4\"\n"),
        ];
        let e = config_env(&files);
        let find = |n: &str| e.iter().find(|x| x.name == n).cloned();
        assert_eq!(find("A").unwrap().value, "1", "highest precedence wins");
        assert_eq!(find("B").unwrap().value, "/w/data");
        assert!(find("C").unwrap().force);
        assert_eq!(find("D").unwrap().value, "4");
    }

    /// rustup's proxy: what it set for cargo reaches the test (cargo's own
    /// variables still win), read from `env`'s output.
    #[test]
    fn proxy_env_is_passed_on() {
        let text = "PATH=/x\nRUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin\nCARGO_HOME=/h/.cargo\nRUST_RECURSION_COUNT=1\nRUSTUP_HOME=/h/.rustup\nRUSTUP_TOOLCHAIN_SOURCE=default\nCARGO=/t/cargo\nNOT_RUSTUP_HOME=no\n";
        let vars = parse_proxy_env(text);
        assert_eq!(
            vars,
            [
                ("CARGO_HOME", "/h/.cargo"),
                ("RUSTUP_HOME", "/h/.rustup"),
                ("RUSTUP_TOOLCHAIN", "stable-aarch64-apple-darwin"),
                ("RUSTUP_TOOLCHAIN_SOURCE", "default"),
                ("RUST_RECURSION_COUNT", "1"),
            ]
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
        );
        let mut e = base();
        e.proxy_env = vars;
        e.proxy_env.push(("CARGO".into(), "/proxy/cargo".into()));
        let none = |_: &str| None;
        let out = e.vars("macos", &none);
        assert_eq!(
            get(&out, "RUSTUP_TOOLCHAIN"),
            Some("stable-aarch64-apple-darwin")
        );
        assert_eq!(get(&out, "CARGO_HOME"), Some("/h/.cargo"));
        assert_eq!(
            get(&out, "CARGO"),
            Some("/opt/bin/cargo"),
            "cargo's own wins"
        );
    }

    /// The proxy's variables as `cargo` itself reports them to an external
    /// subcommand (rustup's proxy when `VCI_TEST_RUSTUP_CARGO` names one;
    /// skipped otherwise).
    #[test]
    fn proxy_env_from_a_real_proxy() {
        let Ok(cargo) = std::env::var("VCI_TEST_RUSTUP_CARGO") else {
            return;
        };
        let vars = proxy_env(Command::new(cargo), std::env::var("PATH").ok());
        let names: Vec<&str> = vars.iter().map(|(k, _)| k.as_str()).collect();
        for k in [
            "CARGO_HOME",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
            "RUST_RECURSION_COUNT",
        ] {
            assert!(names.contains(&k), "{k}: {vars:?}");
        }
    }

    #[test]
    fn versions_split_like_semver() {
        assert_eq!(
            version_parts("0.10.2"),
            ("0".into(), "10".into(), "2".into(), String::new())
        );
        assert_eq!(version_parts("1.0.0-rc.1+b5").3, "rc.1");
    }

    #[cfg(unix)]
    #[test]
    fn direct_proxy_env_fail_closed_edge_cases() {
        let tmp = tempfile::tempdir().unwrap();
        let non_elf = tmp.path().join("not-elf");
        std::fs::write(&non_elf, b"#!/bin/sh\necho hi\n").unwrap();
        assert_eq!(probe_elf_rustup_toolchain_source(&non_elf), None);

        // Relative CARGO_HOME, high recursion count, and empty toolchain name fail closed.
        let fake_id = NativeBinaryIdentity {
            canonical_path: non_elf.to_string_lossy().into_owned(),
            stat: crate::pytest::stat_fingerprint(&non_elf).unwrap(),
            edge_sha256: "00".repeat(32),
        };
        let rel_var = |k: &str| match k {
            "CARGO_HOME" => Some("rel/cargo".to_owned()),
            "HOME" => Some("/home/u".to_owned()),
            _ => None,
        };
        assert_eq!(
            direct_proxy_env(
                &fake_id,
                "stable-x86_64-unknown-linux-gnu",
                DirectToolchainSource::Default,
                &rel_var,
                &rel_var
            ),
            None
        );
        let high_rec = |k: &str| match k {
            "HOME" => Some("/home/u".to_owned()),
            "RUST_RECURSION_COUNT" => Some("19".to_owned()),
            _ => None,
        };
        assert_eq!(
            direct_proxy_env(
                &fake_id,
                "stable-x86_64-unknown-linux-gnu",
                DirectToolchainSource::Default,
                &high_rec,
                &high_rec
            ),
            None
        );
        assert_eq!(
            direct_proxy_env(
                &fake_id,
                "",
                DirectToolchainSource::Default,
                &|k| (k == "HOME").then(|| "/home/u".to_owned()),
                &|k| (k == "HOME").then(|| "/home/u".to_owned()),
            ),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_proxy_env_matches_real_rustup_when_present() {
        let Some(cargo_id) =
            crate::pytest::resolve_native_executable(std::ffi::OsStr::new("cargo"), &None)
        else {
            return;
        };
        let stem = Path::new(&cargo_id.canonical_path)
            .file_stem()
            .and_then(std::ffi::OsStr::to_str);
        if stem != Some("rustup") {
            return;
        }
        let path_env = std::env::var("PATH").ok();
        let probe_real = |cwd: &Path, extra: &[(&str, Option<&str>)]| {
            let mut cmd = Command::new("cargo");
            cmd.current_dir(cwd);
            for (k, v) in extra {
                match v {
                    Some(val) => {
                        cmd.env(k, val);
                    }
                    None => {
                        cmd.env_remove(k);
                    }
                }
            }
            proxy_env(cmd, path_env.clone())
        };
        let base_real = probe_real(Path::new("/tmp"), &[]);
        let Some((_, tc_name)) = base_real.iter().find(|(k, _)| k == "RUSTUP_TOOLCHAIN") else {
            return;
        };
        let Some((_, src_name)) = base_real
            .iter()
            .find(|(k, _)| k == "RUSTUP_TOOLCHAIN_SOURCE")
        else {
            return;
        };
        let source = match src_name.as_str() {
            "env" => DirectToolchainSource::Env,
            "path-override" => DirectToolchainSource::PathOverride,
            "toolchain-file" => DirectToolchainSource::ToolchainFile,
            "default" => DirectToolchainSource::Default,
            _ => return,
        };
        let env_var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let env_raw = |k: &str| std::env::var(k).ok();
        let direct = direct_proxy_env(&cargo_id, tc_name, source, &env_var, &env_raw)
            .expect("ELF rustup proxy should derive directly on Linux");
        assert_eq!(direct, base_real, "default env parity");

        // Verify RUST_RECURSION_COUNT increment + custom CARGO_HOME + RUSTUP_TOOLCHAIN env source.
        let custom_ch = "/tmp/vci-test-custom-cargo-home/";
        let real_env_case = probe_real(
            Path::new("/tmp"),
            &[
                ("RUSTUP_TOOLCHAIN", Some(tc_name.as_str())),
                ("CARGO_HOME", Some(custom_ch)),
                ("RUST_RECURSION_COUNT", Some("2")),
            ],
        );
        let var_case = |k: &str| match k {
            "RUSTUP_TOOLCHAIN" => Some(tc_name.clone()),
            "CARGO_HOME" => Some(custom_ch.to_owned()),
            "RUST_RECURSION_COUNT" => Some("2".to_owned()),
            other => std::env::var(other).ok().filter(|v| !v.is_empty()),
        };
        let raw_case = |k: &str| match k {
            "RUSTUP_TOOLCHAIN" => Some(tc_name.clone()),
            "CARGO_HOME" => Some(custom_ch.to_owned()),
            "RUST_RECURSION_COUNT" => Some("2".to_owned()),
            other => std::env::var(other).ok(),
        };
        let direct_case = direct_proxy_env(
            &cargo_id,
            tc_name,
            DirectToolchainSource::Env,
            &var_case,
            &raw_case,
        )
        .unwrap();
        assert_eq!(direct_case, real_env_case, "env + recursion count parity");
    }

    #[test]
    fn swar_find_byte_and_contains_bytes_cover_all_alignments() {
        for offset in 0..24usize {
            let mut buf = vec![b'x'; 48];
            let needle = b"RUSTUP_TOOLCHAIN_SOURCE";
            buf[offset..offset + needle.len()].copy_from_slice(needle);
            assert!(contains_bytes(&buf, needle), "offset={offset}");
            assert_eq!(find_byte(&buf, b'R'), Some(offset), "offset={offset}");
            assert!(!contains_bytes(&buf, b"RUSTUP_TOOLCHAIN_SOURCX"));
        }
        assert!(contains_bytes(b"", b""));
        assert!(!contains_bytes(b"short", b"longer_needle"));
        assert_eq!(find_byte(b"0123456", b'6'), Some(6));
        assert_eq!(find_byte(b"0123456", b'7'), None);
    }

    #[cfg(unix)]
    #[test]
    fn cargo_exe_uses_cargo_bin_cache_and_tracks_path_and_symlink_changes() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let sysroot = root.join("sysroot");
        std::fs::create_dir_all(sysroot.join("bin")).unwrap();
        let sysroot_cargo = sysroot.join("bin/cargo");
        std::fs::write(&sysroot_cargo, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&sysroot_cargo, std::fs::Permissions::from_mode(0o755)).unwrap();

        let dir1 = root.join("bin1");
        let dir2 = root.join("bin2");
        std::fs::create_dir_all(&dir1).unwrap();
        std::fs::create_dir_all(&dir2).unwrap();

        let rustup_bin = root.join("rustup");
        std::fs::write(&rustup_bin, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&rustup_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let standalone_cargo = dir2.join("cargo");
        std::fs::write(&standalone_cargo, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&standalone_cargo, std::fs::Permissions::from_mode(0o755))
            .unwrap();

        // 1. Standalone cargo on PATH -> rustup=false.
        let p2 = dir2.to_string();
        let (shown, is_rustup) = cargo_exe(&OsString::from("cargo"), &sysroot, &|k| {
            (k == "PATH").then(|| p2.clone())
        });
        assert!(!is_rustup);
        assert_eq!(shown, standalone_cargo.as_str());

        // 2. Switching PATH to rustup proxy symlink -> rustup=true and sysroot/bin/cargo.
        let proxy_cargo = dir1.join("cargo");
        std::os::unix::fs::symlink(&rustup_bin, &proxy_cargo).unwrap();
        let p12 = format!("{dir1}:{dir2}");
        let (shown_proxy, is_rustup_proxy) = cargo_exe(&OsString::from("cargo"), &sysroot, &|k| {
            (k == "PATH").then(|| p12.clone())
        });
        assert!(is_rustup_proxy);
        assert_eq!(shown_proxy, sysroot_cargo.as_str());
    }

    #[test]
    fn available_parallelism_memo_matches_std_and_honors_jobs_override() {
        let expected = std::thread::available_parallelism().map_or(1, |n| n.get());
        assert_eq!(cached_available_parallelism(), expected);
        assert_eq!(cached_available_parallelism(), expected);
        assert!(cached_available_parallelism() >= 1);

        // Concurrent threads observe identical memoized parallelism.
        let handles: Vec<_> = (0..8)
            .map(|_| std::thread::spawn(cached_available_parallelism))
            .collect();
        for h in handles {
            assert_eq!(h.join().unwrap(), expected);
        }

        // Fallback helper honors positive affinity fast-path and falls back cleanly on None/0.
        assert_eq!(resolve_available_parallelism(Some(6), || 2), 6);
        assert_eq!(resolve_available_parallelism(Some(0), || 3), 3);
        assert_eq!(resolve_available_parallelism(None, || 5), 5);
        assert_eq!(resolve_available_parallelism(None, || 0), 1);

        // Dynamic VCI_CARGO_JOBS override parsing still takes precedence over memoized fallback.
        assert_eq!(pool_size_from_override(Some("4")), 4);
        assert_eq!(pool_size_from_override(Some(" 12 ")), 12);
        assert_eq!(pool_size_from_override(Some("0")), expected);
        assert_eq!(pool_size_from_override(Some("not-a-number")), expected);
        assert_eq!(pool_size_from_override(None), expected);
    }
}
