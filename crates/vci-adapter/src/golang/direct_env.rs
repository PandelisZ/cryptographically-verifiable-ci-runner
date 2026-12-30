//! Fail-closed pure-Rust resolver for `go env -json <GO_ENV_VARS>`.
//!
//! Resolves the `go` binary on `$PATH` (or `$VCI_GO`), verifies its native
//! executable header matches the host architecture, locates `<goroot>` via
//! `<goroot>/bin/go`, and reads `<goroot>/VERSION`,
//! `<goroot>/src/internal/buildcfg/zbootstrap.go`,
//! `<goroot>/src/cmd/go/internal/cfg/zdefaultcc.go`, and `<goroot>/go.env`.
//!
//! Any non-default env override, non-empty `GOENV` / user `go/env` file,
//! `go.work` file, `toolchain` directive or newer `go` version in `go.mod`,
//! symlinked `go.mod` / `VERSION`, non-standard `zbootstrap.go` / `zdefaultcc.go`
//! / `go.env`, or unsupported platform bails out cleanly so the caller falls
//! back to live `go env -json`.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use camino::{Utf8Path, Utf8PathBuf};
use sha2::{Digest as _, Sha256};

use crate::ChildEnv;
#[cfg(not(target_os = "linux"))]
use crate::cache_util::stat_fingerprint_from_meta;
use crate::cache_util::{FxHashSet, StatFingerprint};

use super::scan_cache::{
    AncestorCheckOutcome, DirectEnvStamps, ZDefaultCcStamp,
    capture_ancestor_dir_stamps_without_go_work, capture_path_dir_raw_stamp, now_unix_timespec,
    stat_is_stable_for_cache,
};
use super::wave::{
    CachedGoToolchainBundle, CachedZDefaultCcRaw, GoToolchainWaveKey, GoWaveLstat, WaveUserGoEnv,
    probe_go_toolchain_bundle_shared, probe_user_go_env_shared, register_wave_gomodcache,
    register_wave_goroot, wave_lstat_shared,
};
use super::{GO_ENV_VARS, golist, lex_gomod_line, user_go_env_path};

#[derive(Debug, Clone)]
pub(crate) struct DirectGoEnv {
    pub vars: BTreeMap<String, String>,
    pub goroot: String,
    pub goroot_go_env_sha256: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ZBootstrap {
    pub version: Option<String>,
    pub default_goos: Option<String>,
    pub default_goarch: Option<String>,
    pub default_goexperiment: Option<String>,
    pub default_gofips140: Option<String>,
    pub default_cgo_enabled: Option<String>,
    pub default_goamd64: Option<String>,
    pub default_goarm64: Option<String>,
    pub default_go386: Option<String>,
    pub default_goriscv64: Option<String>,
}

fn host_go_os() -> Option<&'static str> {
    match std::env::consts::OS {
        "linux" => Some("linux"),
        "macos" => Some("darwin"),
        "freebsd" => Some("freebsd"),
        "openbsd" => Some("openbsd"),
        "netbsd" => Some("netbsd"),
        _ => None,
    }
}

fn host_go_arch() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some("amd64"),
        "aarch64" => Some("arm64"),
        "x86" => Some("386"),
        "riscv64" => Some("riscv64"),
        _ => None,
    }
}

fn is_shim_component(c: &str) -> bool {
    matches!(
        c,
        "shims"
            | ".asdf"
            | "asdf"
            | ".mise"
            | "mise"
            | "rtx"
            | ".goenv"
            | "goenv"
            | "anyenv"
            | "rbenv"
            | "pyenv"
            | "nodenv"
    )
}

fn looks_like_go_shim(path: &Path) -> bool {
    path.components()
        .filter_map(|c| c.as_os_str().to_str())
        .any(is_shim_component)
}

#[cfg(not(target_os = "linux"))]
fn is_executable_regular_file(path: &Path) -> bool {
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
        false
    }
}

/// Probe a missed `$PATH` directory via the wave-coalesced `lstat` cache.
/// Returns `(raw_dir_stamp, is_missing)` and skips the syscall entirely when
/// `GoDirFdScope` stat elision is active (non-caching recheck runs).
fn probe_path_dir_raw_stamp_and_missing(dir: &Path) -> (Option<StatFingerprint>, bool) {
    if super::dirfd_scope::stat_elided() {
        return (None, false);
    }
    match wave_lstat_shared(dir) {
        GoWaveLstat::Dir(fp) => (Some(fp), false),
        GoWaveLstat::NotFound => (None, true),
        GoWaveLstat::RegularFile { .. } | GoWaveLstat::Symlink | GoWaveLstat::Other => {
            (None, false)
        }
    }
}

#[cfg(not(target_os = "linux"))]
type ResolvedExecNonLinux = (
    PathBuf,
    Vec<(String, Option<StatFingerprint>)>,
    FxHashSet<String>,
);

#[cfg(not(target_os = "linux"))]
fn resolve_executable_in_path_with_raw_stamps(
    program: &OsStr,
    path_env: Option<&OsStr>,
) -> Result<ResolvedExecNonLinux, &'static str> {
    let p = Path::new(program);
    let ps = program.to_string_lossy();
    if ps.contains('/') || ps.contains('\\') {
        if !p.is_absolute() {
            return Err("relative go binary path");
        }
        if !is_executable_regular_file(p) {
            return Err("go binary not executable");
        }
        return Ok((p.to_path_buf(), Vec::new(), FxHashSet::default()));
    }
    let path_env = path_env.ok_or("PATH unset")?;
    if path_env.is_empty() {
        return Err("PATH empty");
    }
    let mut earlier_dirs = Vec::new();
    let mut seen_dirs = FxHashSet::default();
    let mut missing_dirs = FxHashSet::default();
    for dir in std::env::split_paths(path_env) {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            return Err("empty or relative PATH entry");
        }
        let dir_str = dir.to_str().ok_or("non-utf8 PATH entry")?.to_owned();
        if !seen_dirs.insert(dir_str.clone()) {
            continue;
        }
        let cand = dir.join(p);
        if is_executable_regular_file(&cand) {
            return Ok((cand, earlier_dirs, missing_dirs));
        }
        let (raw_stamp, is_missing) = probe_path_dir_raw_stamp_and_missing(&dir);
        if is_missing {
            missing_dirs.insert(dir_str.clone());
        }
        earlier_dirs.push((dir_str, raw_stamp));
    }
    Err("go binary not found on PATH")
}

type CcPathSearch = (
    Option<(String, StatFingerprint)>,
    Vec<(String, Option<StatFingerprint>)>,
);

fn find_cc_on_path_with_raw_stamps(
    cc: &str,
    path_env: Option<&OsStr>,
    prior_path_dirs: &[(String, Option<StatFingerprint>)],
    known_missing_dirs: &FxHashSet<String>,
) -> Result<CcPathSearch, &'static str> {
    let Some(path_env) = path_env else {
        return Ok((None, Vec::new()));
    };
    if path_env.is_empty() {
        return Ok((None, Vec::new()));
    }
    let stat_elided = super::dirfd_scope::stat_elided();
    let mut checked_dirs = Vec::new();
    let mut seen_dirs = FxHashSet::default();
    for dir in std::env::split_paths(path_env) {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            return Err("empty or relative PATH entry");
        }
        let dir_str = dir.to_str().ok_or("non-utf8 PATH entry")?.to_owned();
        if !seen_dirs.insert(dir_str.clone()) {
            continue;
        }
        if known_missing_dirs.contains(&dir_str) {
            checked_dirs.push((dir_str, None));
            continue;
        }
        let cand = dir.join(cc);
        #[cfg(target_os = "linux")]
        let found_fp = match super::wave::get_lstat_if_cached(&cand) {
            Some(GoWaveLstat::RegularFile { fp, exec }) => exec.then_some(fp),
            Some(GoWaveLstat::NotFound | GoWaveLstat::Dir(_) | GoWaveLstat::Other) => None,
            Some(GoWaveLstat::Symlink) | None => crate::cache_util::stat_fingerprint(&cand)
                .filter(|fp| (fp.mode & libc::S_IFMT) == libc::S_IFREG && (fp.mode & 0o111) != 0),
        };
        #[cfg(not(target_os = "linux"))]
        let found_fp = match wave_lstat_shared(&cand) {
            GoWaveLstat::RegularFile { fp, exec } if exec => Some(fp),
            GoWaveLstat::Symlink => std::fs::metadata(&cand)
                .ok()
                .filter(|meta| {
                    meta.is_file() && {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt as _;
                            meta.permissions().mode() & 0o111 != 0
                        }
                        #[cfg(not(unix))]
                        {
                            false
                        }
                    }
                })
                .map(|meta| stat_fingerprint_from_meta(&meta)),
            _ => None,
        };
        if let Some(fp) = found_fp {
            let cand_str = cand.to_str().ok_or("non-utf8 CC path")?.to_owned();
            return Ok((Some((cand_str, fp)), checked_dirs));
        }
        let raw_stamp = if stat_elided {
            None
        } else if let Some((_, fp)) = prior_path_dirs.iter().find(|(d, _)| d == &dir_str) {
            fp.clone()
        } else {
            capture_path_dir_raw_stamp(&dir)
        };
        checked_dirs.push((dir_str, raw_stamp));
    }
    Ok((None, checked_dirs))
}

/// Verify that `hdr` is a native executable header matching `(host_goos, host_goarch)`.
/// Rejects shell scripts, fat/universal binaries, and cross-arch (e.g. Rosetta) binaries.
fn verify_native_go_binary_header(
    hdr: &[u8; 20],
    host_goos: &str,
    host_goarch: &str,
) -> Result<(), &'static str> {
    if host_goos == "darwin" {
        let magic = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        if magic != 0xFEED_FACF {
            return Err("go binary is not 64-bit LE Mach-O");
        }
        let cputype = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let expected = match host_goarch {
            "amd64" => 0x0100_0007u32,
            "arm64" => 0x0100_000Cu32,
            _ => return Err("unsupported darwin arch"),
        };
        if cputype != expected {
            return Err("go Mach-O cputype mismatch");
        }
        return Ok(());
    }

    // ELF (Linux / FreeBSD / OpenBSD / NetBSD)
    if &hdr[0..4] != b"\x7fELF" {
        return Err("go binary is not ELF");
    }
    let expected_class = match host_goarch {
        "386" => 1u8,
        "amd64" | "arm64" | "riscv64" => 2u8,
        _ => return Err("unsupported ELF arch"),
    };
    if hdr[4] != expected_class || hdr[5] != 1 {
        return Err("go ELF class/endianness mismatch");
    }
    let e_machine = u16::from_le_bytes([hdr[18], hdr[19]]);
    let expected_machine = match host_goarch {
        "amd64" => 0x003Eu16,
        "arm64" => 0x00B7u16,
        "386" => 0x0003u16,
        "riscv64" => 0x00F3u16,
        _ => return Err("unsupported ELF machine"),
    };
    if e_machine != expected_machine {
        return Err("go ELF e_machine mismatch");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn verify_native_go_binary_arch(
    bin: &Path,
    host_goos: &str,
    host_goarch: &str,
) -> Result<(), &'static str> {
    let mut f = std::fs::File::open(bin).map_err(|_| "cannot open go binary")?;
    let mut hdr = [0u8; 20];
    f.read_exact(&mut hdr)
        .map_err(|_| "go binary shorter than header")?;
    verify_native_go_binary_header(&hdr, host_goos, host_goarch)
}

#[cfg(target_os = "linux")]
fn try_open_exec_file_linux(
    path: &Path,
) -> Option<(std::fs::File, std::os::fd::RawFd, StatFingerprint)> {
    use std::os::fd::FromRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;

    if matches!(
        super::wave::get_lstat_if_cached(path),
        Some(super::wave::GoWaveLstat::NotFound)
    ) || ((!super::wave::go_wave_recheck_active()
        || crate::cache_util::recheck_plan_wave_active())
        && crate::cache_util::lookup_plan_snapshot_follow_absent(path))
    {
        return None;
    }

    let fd = super::with_stack_cstr(path.as_os_str().as_bytes(), |c_path| {
        // SAFETY: `c_path` is NUL-terminated; symlinks are intentionally followed
        // to match `$PATH` execution semantics, and `/proc/self/fd` recovers the
        // canonical target without walking parent components.
        unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        }
    })?;
    if fd < 0 {
        if matches!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOENT | libc::ENOTDIR)
        ) {
            crate::cache_util::record_plan_snapshot_follow_enoent(path);
        }
        return None;
    }
    // SAFETY: `fd` is a freshly opened owned descriptor; `File` closes on drop.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let stat = if let Some(super::wave::GoWaveLstat::RegularFile { fp, exec: true }) =
        super::wave::get_lstat_if_cached(path)
    {
        fp
    } else {
        let st = super::fstat_fd_linux(fd)?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || (st.st_mode & 0o111) == 0 {
            return None;
        }
        let fp = super::stat_fingerprint_from_libc_stat(&st);
        super::wave::record_lstat_if_active(
            path,
            &super::wave::GoWaveLstat::RegularFile {
                fp: fp.clone(),
                exec: true,
            },
        );
        fp
    };
    Some((file, fd, stat))
}

#[cfg(target_os = "linux")]
type ResolvedGoBin = (
    PathBuf,
    PathBuf,
    StatFingerprint,
    Vec<(String, Option<StatFingerprint>)>,
    FxHashSet<String>,
);

#[cfg(target_os = "linux")]
fn resolve_and_verify_go_binary_linux(
    program: &OsStr,
    path_env: Option<&OsStr>,
    host_goos: &str,
    host_goarch: &str,
) -> Result<ResolvedGoBin, &'static str> {
    let p = Path::new(program);
    let ps = program.to_string_lossy();
    let mut earlier_dirs = Vec::new();
    let mut missing_dirs = FxHashSet::default();
    let (resolved_bin, mut file, fd, canon_stat) = if ps.contains('/') || ps.contains('\\') {
        if !p.is_absolute() {
            return Err("relative go binary path");
        }
        let (file, fd, stat) = try_open_exec_file_linux(p).ok_or("go binary not executable")?;
        (p.to_path_buf(), file, fd, stat)
    } else {
        let path_env = path_env.ok_or("PATH unset")?;
        if path_env.is_empty() {
            return Err("PATH empty");
        }
        let mut seen_dirs = FxHashSet::default();
        let mut found = None;
        for dir in std::env::split_paths(path_env) {
            if dir.as_os_str().is_empty() || !dir.is_absolute() {
                return Err("empty or relative PATH entry");
            }
            let dir_str = dir.to_str().ok_or("non-utf8 PATH entry")?.to_owned();
            if !seen_dirs.insert(dir_str.clone()) {
                continue;
            }
            if !super::wave::go_wave_recheck_active()
                && matches!(
                    super::wave::get_lstat_if_cached(&dir),
                    Some(super::wave::GoWaveLstat::NotFound)
                )
            {
                missing_dirs.insert(dir_str.clone());
                earlier_dirs.push((dir_str, None));
                continue;
            }
            let cand = dir.join(p);
            if let Some((file, fd, stat)) = try_open_exec_file_linux(&cand) {
                found = Some((cand, file, fd, stat));
                break;
            }
            let (raw_stamp, is_missing) = probe_path_dir_raw_stamp_and_missing(&dir);
            if is_missing {
                missing_dirs.insert(dir_str.clone());
            }
            earlier_dirs.push((dir_str, raw_stamp));
        }
        found.ok_or("go binary not found on PATH")?
    };

    if looks_like_go_shim(&resolved_bin) {
        return Err("go binary looks like a shim");
    }
    let canon_bin = match super::readlink_proc_fd_linux(fd) {
        Some(canon) => canon,
        None => crate::cache_util::canonicalize_path_cached(&resolved_bin)
            .map_err(|_| "canonicalize go failed")?,
    };
    if looks_like_go_shim(&canon_bin) {
        return Err("canonical go binary looks like a shim");
    }
    crate::cache_util::seed_active_canon_from_fd(&resolved_bin, &canon_bin, &canon_stat);
    super::wave::record_lstat_if_active(
        &canon_bin,
        &super::wave::GoWaveLstat::RegularFile {
            fp: canon_stat.clone(),
            exec: true,
        },
    );
    let mut hdr = [0u8; 20];
    file.read_exact(&mut hdr)
        .map_err(|_| "go binary shorter than header")?;
    verify_native_go_binary_header(&hdr, host_goos, host_goarch)?;
    Ok((
        resolved_bin,
        canon_bin,
        canon_stat,
        earlier_dirs,
        missing_dirs,
    ))
}

fn read_regular_non_symlink_with_stat(
    path: &Path,
) -> Result<(StatFingerprint, Vec<u8>), &'static str> {
    super::wave::probe_shared_readonly_file_with_stat(path).map_err(|e| match e {
        super::RegularReadErr::NotFound => "stat failed",
        super::RegularReadErr::NotRegular => "not a regular non-symlink file",
        super::RegularReadErr::Io => "read failed",
    })
}

fn parse_go_const_rhs(rhs: &str) -> Result<String, &'static str> {
    let rhs = rhs.trim();
    if let Some(inner) = rhs.strip_prefix('`').and_then(|s| s.strip_suffix('`')) {
        if inner.contains('`') {
            return Err("invalid raw string in zbootstrap.go");
        }
        return Ok(inner.to_owned());
    }
    if let Some(inner) = rhs.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        if inner.contains(['"', '\\']) {
            return Err("escaped string in zbootstrap.go");
        }
        return Ok(inner.to_owned());
    }
    Ok(rhs.to_owned())
}

pub(crate) fn parse_zbootstrap_go(text: &str) -> Result<ZBootstrap, &'static str> {
    let mut out = ZBootstrap::default();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        let Some(rest) = line.strip_prefix("const ") else {
            continue;
        };
        let Some((name, rhs)) = rest.split_once('=') else {
            continue;
        };
        let name = name.trim();
        let val = parse_go_const_rhs(rhs)?;
        match name {
            "version" => out.version = Some(val),
            "defaultGOOS" => out.default_goos = Some(val),
            "defaultGOARCH" => out.default_goarch = Some(val),
            "defaultGOEXPERIMENT" | "DefaultGOEXPERIMENT" => out.default_goexperiment = Some(val),
            "DefaultGOFIPS140" | "defaultGOFIPS140" => out.default_gofips140 = Some(val),
            "DefaultCGO_ENABLED" | "defaultCGO_ENABLED" => out.default_cgo_enabled = Some(val),
            "DefaultGOAMD64" | "defaultGOAMD64" => out.default_goamd64 = Some(val),
            "DefaultGOARM64" | "defaultGOARM64" => out.default_goarm64 = Some(val),
            "DefaultGO386" | "defaultGO386" => out.default_go386 = Some(val),
            "DefaultGORISCV64" | "defaultGORISCV64" => out.default_goriscv64 = Some(val),
            _ => {}
        }
    }
    Ok(out)
}

/// Strictly parse `<goroot>/src/cmd/go/internal/cfg/zdefaultcc.go` to confirm
/// no per-target `CC` override was compiled in and derive the default `CC`.
pub(crate) fn parse_zdefaultcc_default_cc(
    text: &str,
    goos: &str,
) -> Result<&'static str, &'static str> {
    let sig = "func DefaultCC(goos, goarch string) string {";
    let start = text.find(sig).ok_or("zdefaultcc missing DefaultCC")?;
    let body_start = start + sig.len();
    let tail = &text[body_start..];
    let body_end = tail
        .find("\n}")
        .ok_or("zdefaultcc unterminated DefaultCC")?;
    let body = &tail[..body_end];

    let target_switch = "switch goos+`/`+goarch {";
    let ts_pos = body
        .find(target_switch)
        .ok_or("zdefaultcc unexpected target switch")?;
    let after_ts = &body[ts_pos + target_switch.len()..];
    let ts_close = after_ts
        .find('}')
        .ok_or("zdefaultcc unclosed target switch")?;
    if !after_ts[..ts_close].trim().is_empty() {
        return Err("zdefaultcc has per-target CC override");
    }

    let rest = &after_ts[ts_close + 1..];
    let has_std_clang = rest.contains("case \"darwin\", \"ios\", \"freebsd\", \"openbsd\":")
        && rest.contains("return \"clang\"");
    let has_std_gcc = rest.contains("return \"gcc\"");
    if !has_std_clang || !has_std_gcc {
        return Err("zdefaultcc non-standard DefaultCC body");
    }
    // Reject any unexpected extra `case ` branches inside DefaultCC.
    if rest.matches("case ").count() != 1 {
        return Err("zdefaultcc unexpected case count");
    }
    match goos {
        "darwin" | "ios" | "freebsd" | "openbsd" => Ok("clang"),
        "linux" | "netbsd" => Ok("gcc"),
        _ => Err("zdefaultcc unsupported goos"),
    }
}

/// Validate `<goroot>/go.env` contains no settings that alter `GO_ENV_VARS` or
/// force a toolchain switch.
pub(crate) fn validate_goroot_go_env(
    bytes: &[u8],
    gotoolchain_env_set: bool,
) -> Result<(), &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "non-utf8 GOROOT/go.env")?;
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        let Some(eq) = line.find('=') else {
            continue;
        };
        let first = line.as_bytes()[0];
        if !first.is_ascii_uppercase() {
            continue;
        }
        let key = &line[..eq];
        let val = &line[eq + 1..];
        if key == "GOTOOLCHAIN" {
            if !gotoolchain_env_set && !matches!(val, "" | "auto" | "local") {
                return Err("GOROOT/go.env sets non-default GOTOOLCHAIN");
            }
            continue;
        }
        if matches!(
            key,
            "GOPROXY"
                | "GOSUMDB"
                | "GONOPROXY"
                | "GONOSUMDB"
                | "GOPRIVATE"
                | "GOINSECURE"
                | "GOVCS"
                | "GOAUTH"
                | "GOTELEMETRY"
                | "GOTELEMETRYDIR"
        ) {
            continue;
        }
        return Err("GOROOT/go.env overrides env var");
    }
    Ok(())
}

/// Validate `go.mod` for direct `go env` probing: requires at least one clean
/// `module` directive, no `toolchain` directive, and any `go` directive <=
/// `local_ver` so `GOTOOLCHAIN=auto` will not switch toolchains.
pub(crate) fn check_gomod_for_direct_env(
    content: &str,
    local_ver: (u32, u32, Option<u32>),
) -> Result<(), &'static str> {
    if content.as_bytes().contains(&0) || content.starts_with('\u{FEFF}') {
        return Err("go.mod binary or BOM");
    }
    let mut has_module = false;
    let mut has_go = false;
    let mut in_block = false;
    for line in content.lines() {
        let tokens = lex_gomod_line(line).map_err(|_| "go.mod lex error")?;
        if tokens.is_empty() {
            continue;
        }
        if in_block {
            if tokens.first().map(String::as_str) == Some(")")
                || tokens.last().map(String::as_str) == Some(")")
            {
                in_block = false;
            }
            continue;
        }
        match tokens[0].as_str() {
            "module" => {
                if tokens.len() != 2 || has_module {
                    return Err("go.mod invalid module directive");
                }
                has_module = true;
            }
            "toolchain" => return Err("go.mod has toolchain directive"),
            "go" => {
                if tokens.len() != 2 || has_go {
                    return Err("go.mod invalid go directive");
                }
                let ver =
                    golist::parse_go_version(&tokens[1]).ok_or("go.mod non-trivial go version")?;
                if ver > local_ver {
                    return Err("go.mod requires newer go toolchain");
                }
                has_go = true;
            }
            _ => {
                if tokens.last().map(String::as_str) == Some("(") {
                    in_block = true;
                }
            }
        }
    }
    if in_block {
        return Err("go.mod unclosed block");
    }
    if !has_module {
        return Err("go.mod missing module directive");
    }
    Ok(())
}

/// Clean an absolute Unix path without `.` or `..` components, matching Go's
/// `filepath.Clean` on simple paths; rejects relative paths, `.`/`..`, or
/// non-UTF-8 inputs fail-closed.
fn clean_simple_abs_unix_path(raw: &OsStr) -> Result<String, &'static str> {
    let s = raw.to_str().ok_or("non-utf8 path")?;
    if !s.starts_with('/') {
        return Err("path is not absolute");
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err("path contains dot segment");
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

fn join_clean_unix_path(base: &str, suffix: &str) -> String {
    if base == "/" {
        format!("/{suffix}")
    } else {
        format!("{base}/{suffix}")
    }
}

#[cfg(not(target_os = "linux"))]
fn is_goroot_dir(path: &Path) -> bool {
    std::fs::metadata(path.join("pkg").join("tool")).is_ok_and(|m| m.is_dir())
}

pub(crate) struct ScannedEnv {
    pub path: Option<OsString>,
    pub home: Option<OsString>,
    pub gopath: Option<OsString>,
    pub gomodcache: Option<OsString>,
    pub cgo_enabled_override: Option<&'static str>,
    pub goenv_off: bool,
    pub gotoolchain_set: bool,
}

pub(crate) fn scan_env_for_direct_probe(env: &ChildEnv) -> Result<ScannedEnv, &'static str> {
    let mut out = ScannedEnv {
        path: None,
        home: None,
        gopath: None,
        gomodcache: None,
        cgo_enabled_override: None,
        goenv_off: false,
        gotoolchain_set: false,
    };

    let mut visit = |k: &OsStr, v: &OsStr| -> Result<(), &'static str> {
        let Some(ks) = k.to_str() else {
            return Ok(());
        };
        if v.is_empty() {
            return Ok(());
        }
        if ks == "CGO_ENABLED" {
            if v == OsStr::new("0") {
                out.cgo_enabled_override = Some("0");
                return Ok(());
            }
            if v == OsStr::new("1") {
                out.cgo_enabled_override = Some("1");
                return Ok(());
            }
            return Err("non-binary CGO_ENABLED");
        }
        if ks.starts_with("CGO_") {
            return Err("CGO_* env var set");
        }
        match ks {
            "GOOS"
            | "GOARCH"
            | "GOROOT"
            | "GOWORK"
            | "GOFLAGS"
            | "GOEXPERIMENT"
            | "GOFIPS140"
            | "GODEBUG"
            | "GOAMD64"
            | "GOARM64"
            | "GOARM"
            | "GO386"
            | "GOPPC64"
            | "GORISCV64"
            | "GOMIPS"
            | "GOMIPS64"
            | "GOWASM"
            | "CC"
            | "CXX"
            | "GOPRIVATE"
            | "GOTOOLCHAIN_INTERNAL_SWITCH_VERSION"
            | "GOTOOLCHAIN_INTERNAL_SWITCH_COUNT"
            | "TESTGO_GOHOSTOS"
            | "TESTGO_GOHOSTARCH" => return Err("override env var set"),
            "GO111MODULE" => {
                if v != OsStr::new("on") {
                    return Err("non-default GO111MODULE");
                }
            }
            "GOTOOLCHAIN" => {
                if v == OsStr::new("auto") || v == OsStr::new("local") {
                    out.gotoolchain_set = true;
                } else {
                    return Err("non-auto/local GOTOOLCHAIN");
                }
            }
            "GOENV" => {
                if v == OsStr::new("off") {
                    out.goenv_off = true;
                } else {
                    return Err("explicit GOENV set");
                }
            }
            "XDG_CONFIG_HOME" => {
                if !Path::new(v).is_absolute() {
                    return Err("relative XDG_CONFIG_HOME");
                }
            }
            "PATH" => out.path = Some(v.to_os_string()),
            "HOME" => out.home = Some(v.to_os_string()),
            "GOPATH" => out.gopath = Some(v.to_os_string()),
            "GOMODCACHE" => out.gomodcache = Some(v.to_os_string()),
            _ => {}
        }
        Ok(())
    };

    match env {
        Some(vars) => {
            for (k, v) in vars {
                visit(k, v)?;
            }
        }
        None => {
            for (k, v) in std::env::vars_os() {
                visit(&k, &v)?;
            }
        }
    }
    Ok(out)
}

/// Fail-closed pure-Rust `go env -json <GO_ENV_VARS>` resolver.
#[cfg(test)]
pub(crate) fn try_direct_go_env(
    go_bin: &OsStr,
    project_dir: &Utf8Path,
    project_dir_is_canonical: bool,
    env: &ChildEnv,
    preloaded_go_mod: Option<&[u8]>,
    prechecked_ancestor_go_work: Option<bool>,
) -> Result<DirectGoEnv, &'static str> {
    let preloaded = match preloaded_go_mod {
        Some(bytes) => match GoWaveLstat::probe_live(project_dir.join("go.mod").as_std_path()) {
            GoWaveLstat::RegularFile { fp, .. } => Some((fp, bytes)),
            GoWaveLstat::NotFound => return Err("stat failed"),
            _ => return Err("not a regular non-symlink file"),
        },
        None => None,
    };
    try_direct_go_env_with_stamps(
        go_bin,
        project_dir,
        project_dir_is_canonical,
        env,
        preloaded,
        prechecked_ancestor_go_work,
        None,
    )
    .map(|(direct, _)| direct)
}

fn stabilize_path_dir_stamps(
    raw: &[(String, Option<StatFingerprint>)],
    now: Option<(i64, u32)>,
) -> Vec<(String, Option<StatFingerprint>)> {
    raw.iter()
        .map(|(dir, fp)| {
            let stable = fp
                .as_ref()
                .filter(|f| now.is_some_and(|n| stat_is_stable_for_cache(f, n)))
                .cloned();
            (dir.clone(), stable)
        })
        .collect()
}

fn resolve_go_toolchain_bundle_live(
    key: &GoToolchainWaveKey,
) -> Result<CachedGoToolchainBundle, &'static str> {
    let go_bin = key.go_bin.as_os_str();
    let path_env = key.path_env.as_deref();
    let host_goos = key.host_goos;
    let host_goarch = key.host_goarch;

    // Resolve <go_bin> -> canonical <goroot>/bin/go and verify native arch.
    #[cfg(target_os = "linux")]
    let (resolved_bin, canon_bin, canon_bin_stat, earlier_path_dirs_raw, missing_path_dirs) =
        resolve_and_verify_go_binary_linux(go_bin, path_env, host_goos, host_goarch)?;
    #[cfg(not(target_os = "linux"))]
    let (resolved_bin, canon_bin, canon_bin_stat, earlier_path_dirs_raw, missing_path_dirs) = {
        let (resolved_bin, earlier_path_dirs_raw, missing_path_dirs) =
            resolve_executable_in_path_with_raw_stamps(go_bin, path_env)?;
        if looks_like_go_shim(&resolved_bin) {
            return Err("go binary looks like a shim");
        }
        let canon_bin = crate::cache_util::canonicalize_path_cached(&resolved_bin)
            .map_err(|_| "canonicalize go failed")?;
        if looks_like_go_shim(&canon_bin) {
            return Err("canonical go binary looks like a shim");
        }
        let canon_meta =
            std::fs::symlink_metadata(&canon_bin).map_err(|_| "stat canonical go binary failed")?;
        if canon_meta.file_type().is_symlink() || !canon_meta.is_file() {
            return Err("canonical go binary not regular file");
        }
        (
            resolved_bin,
            canon_bin,
            stat_fingerprint_from_meta(&canon_meta),
            earlier_path_dirs_raw,
            missing_path_dirs,
        )
    };
    if canon_bin.file_name() != Some(OsStr::new("go")) {
        return Err("canonical go binary is not named go");
    }
    let bin_dir = canon_bin.parent().ok_or("go binary missing parent")?;
    if bin_dir.file_name() != Some(OsStr::new("bin")) {
        return Err("go binary not inside bin/");
    }
    let goroot_std = bin_dir.parent().ok_or("go bin/ missing goroot parent")?;
    let goroot_utf8 =
        Utf8PathBuf::from_path_buf(goroot_std.to_path_buf()).map_err(|_| "non-utf8 GOROOT")?;
    if !goroot_utf8.is_absolute() {
        return Err("relative GOROOT");
    }
    super::wave::register_wave_goroot_all_active(goroot_std);

    // On non-Linux (e.g. macOS), os.Executable() does not resolve symlinks before
    // cmd/go's findGOROOT checks `../..`. Bail out if the unresolved path also
    // looks like a differently-spelled GOROOT.
    #[cfg(not(target_os = "linux"))]
    if resolved_bin != canon_bin
        && let Some(raw_root) = resolved_bin.parent().and_then(Path::parent)
        && raw_root != goroot_std
        && is_goroot_dir(raw_root)
    {
        return Err("non-canonical GOROOT symlink on non-Linux");
    }

    // Guard against /usr/local/go being a symlink to goroot (cmd/go prefers
    // runtime.GOROOT() spelling when isSameDir holds).
    if goroot_utf8.as_str() != "/usr/local/go"
        && matches!(
            wave_lstat_shared(Path::new("/usr/local/go")),
            GoWaveLstat::Symlink
        )
        && crate::cache_util::canonicalize_path_cached(Path::new("/usr/local/go"))
            .ok()
            .as_deref()
            == Some(goroot_std)
    {
        return Err("/usr/local/go symlink aliases GOROOT");
    }

    #[cfg(not(target_os = "linux"))]
    verify_native_go_binary_arch(&canon_bin, host_goos, host_goarch)?;

    let tool_dir = goroot_std
        .join("pkg")
        .join("tool")
        .join(format!("{host_goos}_{host_goarch}"));
    let tool_dir_stat = match wave_lstat_shared(&tool_dir) {
        GoWaveLstat::Dir(fp) => fp,
        GoWaveLstat::Symlink => {
            #[cfg(target_os = "linux")]
            {
                let fp = crate::cache_util::stat_fingerprint(&tool_dir)
                    .ok_or("missing GOROOT/pkg/tool/<os>_<arch>")?;
                if (fp.mode & libc::S_IFMT) != libc::S_IFDIR {
                    return Err("missing GOROOT/pkg/tool/<os>_<arch>");
                }
                fp
            }
            #[cfg(not(target_os = "linux"))]
            {
                let tool_meta = std::fs::metadata(&tool_dir)
                    .map_err(|_| "missing GOROOT/pkg/tool/<os>_<arch>")?;
                if !tool_meta.is_dir() {
                    return Err("missing GOROOT/pkg/tool/<os>_<arch>");
                }
                stat_fingerprint_from_meta(&tool_meta)
            }
        }
        _ => return Err("missing GOROOT/pkg/tool/<os>_<arch>"),
    };

    // Read <goroot>/VERSION and verify strictly against zbootstrap.go.
    let (version_stat, version_bytes) =
        read_regular_non_symlink_with_stat(&goroot_std.join("VERSION"))?;
    let version_text = std::str::from_utf8(&version_bytes).map_err(|_| "non-utf8 VERSION")?;
    let goversion = version_text
        .lines()
        .next()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
        .ok_or("empty VERSION")?
        .to_owned();
    let local_ver =
        golist::parse_runner_go_version(&goversion).ok_or("non-trivial GOVERSION in VERSION")?;

    // Read and cross-check <goroot>/src/internal/buildcfg/zbootstrap.go.
    let (zbootstrap_stat, zb_bytes) = read_regular_non_symlink_with_stat(
        &goroot_std
            .join("src")
            .join("internal")
            .join("buildcfg")
            .join("zbootstrap.go"),
    )?;
    let zb_text = std::str::from_utf8(&zb_bytes).map_err(|_| "non-utf8 zbootstrap.go")?;
    let zb = parse_zbootstrap_go(zb_text)?;

    if zb.version.as_deref() != Some(goversion.as_str()) {
        return Err("zbootstrap.go version mismatch with VERSION");
    }
    if zb.default_goos.as_deref() != Some("runtime.GOOS")
        || zb.default_goarch.as_deref() != Some("runtime.GOARCH")
    {
        return Err("zbootstrap.go non-default GOOS/GOARCH");
    }
    if zb.default_goexperiment.as_deref() != Some("") {
        return Err("zbootstrap.go non-empty defaultGOEXPERIMENT");
    }

    let gofips140 = match zb.default_gofips140 {
        Some(v) => v,
        None if local_ver < (1, 24, None) => String::new(),
        None => return Err("zbootstrap.go missing DefaultGOFIPS140 on Go >= 1.24"),
    };

    let arch_val = match host_goarch {
        "amd64" => zb
            .default_goamd64
            .ok_or("zbootstrap.go missing DefaultGOAMD64")?,
        "386" => zb
            .default_go386
            .ok_or("zbootstrap.go missing DefaultGO386")?,
        "arm64" => match zb.default_goarm64 {
            Some(v) => v,
            None if local_ver < (1, 23, None) => String::new(),
            None => return Err("zbootstrap.go missing DefaultGOARM64 on Go >= 1.23"),
        },
        "riscv64" => match zb.default_goriscv64 {
            Some(v) => v,
            None if local_ver < (1, 23, None) => String::new(),
            None => return Err("zbootstrap.go missing DefaultGORISCV64 on Go >= 1.23"),
        },
        _ => return Err("unsupported host_goarch"),
    };

    // Read & validate <goroot>/go.env (and keep its SHA-256 for GoRootCheck).
    let go_env_path = goroot_std.join("go.env");
    let (go_env_stat, goroot_go_env_sha256) =
        match super::wave::probe_shared_readonly_file_with_stat(&go_env_path) {
            Err(super::RegularReadErr::NotFound) => (None, None),
            Ok((st, bytes)) => {
                validate_goroot_go_env(&bytes, key.gotoolchain_set)?;
                (Some(st), Some(hex::encode(Sha256::digest(&bytes))))
            }
            Err(_) => return Err("GOROOT/go.env is irregular or symlink"),
        };

    // Derive default CGO_ENABLED when not overridden in env.
    let mut zdefaultcc_raw: Option<CachedZDefaultCcRaw> = None;
    let cgo_enabled_default = if key.cgo_override_is_some {
        None
    } else {
        let val = match zb.default_cgo_enabled.as_deref() {
            Some("1") => "1",
            Some("0") => "0",
            None | Some("") => {
                let (zcc_stat, zcc_bytes) = read_regular_non_symlink_with_stat(
                    &goroot_std.join("src/cmd/go/internal/cfg/zdefaultcc.go"),
                )?;
                let zcc_text =
                    std::str::from_utf8(&zcc_bytes).map_err(|_| "non-utf8 zdefaultcc.go")?;
                let cc = parse_zdefaultcc_default_cc(zcc_text, host_goos)?;
                let (found_cc, checked_path_dirs_raw) = find_cc_on_path_with_raw_stamps(
                    cc,
                    path_env,
                    &earlier_path_dirs_raw,
                    &missing_path_dirs,
                )?;
                let has_cc = found_cc.is_some();
                zdefaultcc_raw = Some(CachedZDefaultCcRaw {
                    zdefaultcc_stat: zcc_stat,
                    cc_name: cc.to_owned(),
                    found_cc,
                    checked_path_dirs_raw,
                });
                if has_cc { "1" } else { "0" }
            }
            Some(_) => return Err("zbootstrap.go unexpected DefaultCGO_ENABLED"),
        };
        Some(val)
    };

    Ok(CachedGoToolchainBundle {
        resolved_bin,
        canon_bin,
        canon_bin_stat,
        earlier_path_dirs_raw,
        goroot_utf8,
        tool_dir_stat,
        version_stat,
        goversion,
        local_ver,
        zbootstrap_stat,
        gofips140,
        arch_val,
        go_env_stat,
        goroot_go_env_sha256,
        cgo_enabled_default,
        zdefaultcc_raw,
    })
}

/// Fail-closed pure-Rust `go env -json <GO_ENV_VARS>` resolver that also
/// captures `DirectEnvStamps` from the already-opened fds/metadata so warm
/// runs can validate purely by `statx`/`lstat` with zero ELF or GOROOT reads.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn try_direct_go_env_with_stamps(
    go_bin: &OsStr,
    project_dir: &Utf8Path,
    project_dir_is_canonical: bool,
    env: &ChildEnv,
    preloaded_go_mod: Option<(StatFingerprint, &[u8])>,
    prechecked_ancestor_go_work: Option<bool>,
    root_dir_stat: Option<StatFingerprint>,
) -> Result<(DirectGoEnv, DirectEnvStamps), &'static str> {
    try_direct_go_env_with_stamps_and_ancestors(
        go_bin,
        project_dir,
        project_dir_is_canonical,
        env,
        preloaded_go_mod,
        prechecked_ancestor_go_work,
        root_dir_stat,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn try_direct_go_env_with_stamps_and_ancestors(
    go_bin: &OsStr,
    project_dir: &Utf8Path,
    project_dir_is_canonical: bool,
    env: &ChildEnv,
    preloaded_go_mod: Option<(StatFingerprint, &[u8])>,
    prechecked_ancestor_go_work: Option<bool>,
    root_dir_stat: Option<StatFingerprint>,
    prechecked_ancestor_dirs: Option<Vec<(String, Option<StatFingerprint>)>>,
) -> Result<(DirectGoEnv, DirectEnvStamps), &'static str> {
    if !cfg!(unix) {
        return Err("non-unix host");
    }
    let host_goos = host_go_os().ok_or("unsupported host OS")?;
    let host_goarch = host_go_arch().ok_or("unsupported host ARCH")?;

    if !project_dir.is_absolute() || !project_dir_is_canonical {
        return Err("non-canonical project_dir");
    }

    let scanned = scan_env_for_direct_probe(env)?;
    let now = now_unix_timespec();

    // Check default user go/env file unless GOENV=off (wave-coalesced).
    let user_go_env_stamp = if !scanned.goenv_off {
        let goenv_path = user_go_env_path(env).ok_or("cannot resolve default user go/env")?;
        let goenv_str = goenv_path
            .to_str()
            .ok_or("non-utf8 user go/env path")?
            .to_owned();
        match probe_user_go_env_shared(&goenv_path) {
            WaveUserGoEnv::Absent => Some((goenv_str, None)),
            WaveUserGoEnv::EmptyRegular(fp) => Some((goenv_str, Some(fp))),
            WaveUserGoEnv::Invalid => {
                return Err("default user go/env exists and is non-empty or irregular");
            }
        }
    } else {
        None
    };

    // Single-pass ancestor dir stamp capture + `go.work` ENOENT check
    // (reuses pre-captured stamps from GoAdapter when available, and coalesces
    // strict ancestors across sibling Go projects in the active wave).
    let ancestor_dirs = if let Some(dirs) = prechecked_ancestor_dirs {
        dirs
    } else {
        match prechecked_ancestor_go_work {
            Some(true) => return Err("ancestor go.work present"),
            root_hint => match capture_ancestor_dir_stamps_without_go_work(
                project_dir,
                root_dir_stat,
                root_hint,
                now,
            ) {
                AncestorCheckOutcome::Clean(dirs) => dirs,
                AncestorCheckOutcome::GoWorkPresent => return Err("ancestor go.work present"),
                AncestorCheckOutcome::InvalidAncestor => {
                    return Err("non-regular ancestor directory");
                }
            },
        }
    };

    // Read go.mod (regular non-symlink file in project_dir).
    let gomod_path = project_dir.join("go.mod");
    let owned_gomod;
    let (go_mod_stat, gomod_bytes) = match preloaded_go_mod {
        Some((st, b)) => (st, b),
        None => {
            let (st, bytes) = read_regular_non_symlink_with_stat(gomod_path.as_std_path())?;
            owned_gomod = bytes;
            (st, owned_gomod.as_slice())
        }
    };
    let gomod_text = std::str::from_utf8(gomod_bytes).map_err(|_| "non-utf8 go.mod")?;

    // Resolve Go binary + GOROOT metadata bundle (wave-coalesced across sibling
    // Go projects; bypassed under VCI_PLAN_RECHECK=1 / VCI_GO_PROBE_CACHE=0).
    let tc_key = GoToolchainWaveKey {
        go_bin: go_bin.to_os_string(),
        path_env: scanned.path.clone(),
        gotoolchain_set: scanned.gotoolchain_set,
        cgo_override_is_some: scanned.cgo_enabled_override.is_some(),
        host_goos,
        host_goarch,
    };
    let bundle = probe_go_toolchain_bundle_shared(tc_key.clone(), || {
        resolve_go_toolchain_bundle_live(&tc_key)
    })?;
    register_wave_goroot(project_dir, bundle.goroot_utf8.as_std_path());

    check_gomod_for_direct_env(gomod_text, bundle.local_ver)?;

    let earlier_path_dirs = stabilize_path_dir_stamps(&bundle.earlier_path_dirs_raw, now);
    let cgo_enabled = match scanned.cgo_enabled_override {
        Some(explicit) => explicit,
        None => bundle
            .cgo_enabled_default
            .ok_or("missing default CGO_ENABLED")?,
    };
    let zdefaultcc_stamp = bundle.zdefaultcc_raw.as_ref().map(|z| ZDefaultCcStamp {
        zdefaultcc_stat: z.zdefaultcc_stat.clone(),
        cc_name: z.cc_name.clone(),
        found_cc: z.found_cc.clone(),
        checked_path_dirs: stabilize_path_dir_stamps(&z.checked_path_dirs_raw, now),
    });

    // Derive GOMODCACHE.
    let gomodcache = if let Some(gmc) = scanned.gomodcache {
        let s = gmc.to_str().ok_or("non-utf8 GOMODCACHE")?;
        if !s.starts_with('/') {
            return Err("relative GOMODCACHE");
        }
        s.to_owned()
    } else if let Some(gp) = scanned.gopath {
        let s = gp.to_str().ok_or("non-utf8 GOPATH")?;
        if s.contains(':') {
            return Err("multi-entry GOPATH");
        }
        let clean = clean_simple_abs_unix_path(&gp)?;
        join_clean_unix_path(&clean, "pkg/mod")
    } else {
        let home = scanned.home.as_deref().ok_or("HOME unset")?;
        let clean_home = clean_simple_abs_unix_path(home)?;
        let def_gopath = join_clean_unix_path(&clean_home, "go");
        if def_gopath == bundle.goroot_utf8.as_str() {
            return Err("default GOPATH equals GOROOT");
        }
        join_clean_unix_path(&def_gopath, "pkg/mod")
    };
    register_wave_gomodcache(project_dir, Path::new(&gomodcache));

    let resolved_bin_str = bundle
        .resolved_bin
        .to_str()
        .ok_or("non-utf8 resolved go binary")?
        .to_owned();
    let canon_bin_str = bundle
        .canon_bin
        .to_str()
        .ok_or("non-utf8 canonical go binary")?
        .to_owned();
    let goroot = bundle.goroot_utf8.into_string();
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    for &k in GO_ENV_VARS {
        vars.insert(k.to_owned(), String::new());
    }
    vars.insert("GOVERSION".into(), bundle.goversion);
    vars.insert("GOOS".into(), host_goos.to_owned());
    vars.insert("GOARCH".into(), host_goarch.to_owned());
    vars.insert("GOHOSTOS".into(), host_goos.to_owned());
    vars.insert("GOHOSTARCH".into(), host_goarch.to_owned());
    vars.insert("GOROOT".into(), goroot.clone());
    vars.insert("GOMOD".into(), gomod_path.into_string());
    vars.insert("GOMODCACHE".into(), gomodcache);
    vars.insert("CGO_ENABLED".into(), cgo_enabled.to_owned());
    vars.insert("GOFIPS140".into(), bundle.gofips140);
    if let Some(arch_key) = super::arch_level_var(host_goarch) {
        vars.insert(arch_key.to_owned(), bundle.arch_val);
    }

    let stamps = DirectEnvStamps {
        resolved_bin: resolved_bin_str,
        canon_bin: canon_bin_str,
        canon_bin_stat: bundle.canon_bin_stat,
        earlier_path_dirs,
        user_go_env: user_go_env_stamp,
        tool_dir_stat: bundle.tool_dir_stat,
        version_stat: bundle.version_stat,
        zbootstrap_stat: bundle.zbootstrap_stat,
        go_env_stat: bundle.go_env_stat,
        zdefaultcc: zdefaultcc_stamp,
        ancestor_dirs,
        go_mod_stat,
    };

    Ok((
        DirectGoEnv {
            vars,
            goroot,
            goroot_go_env_sha256: bundle.goroot_go_env_sha256,
        },
        stamps,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_zbootstrap_across_go_versions() {
        let go122 = r#"// Code generated by go tool dist; DO NOT EDIT.
package buildcfg
import "runtime"
const defaultGO386 = `softfloat`
const defaultGOAMD64 = `v1`
const defaultGOARM = `7`
const defaultGOEXPERIMENT = ``
const version = `go1.22.2`
const defaultGOOS = runtime.GOOS
const defaultGOARCH = runtime.GOARCH
"#;
        let z22 = parse_zbootstrap_go(go122).unwrap();
        assert_eq!(z22.version.as_deref(), Some("go1.22.2"));
        assert_eq!(z22.default_goamd64.as_deref(), Some("v1"));
        assert_eq!(z22.default_go386.as_deref(), Some("softfloat"));
        assert_eq!(z22.default_gofips140, None);
        assert_eq!(z22.default_cgo_enabled, None);

        let go126 = r#"// Code generated by go tool dist; DO NOT EDIT.
package buildcfg
import "runtime"
const DefaultGO386 = `sse2`
const DefaultGOAMD64 = `v1`
const DefaultGOARM64 = `v8.0`
const DefaultGORISCV64 = `rva20u64`
const defaultGOEXPERIMENT = ``
const version = `go1.26.11`
const defaultGOOS = runtime.GOOS
const defaultGOARCH = runtime.GOARCH
const DefaultGOFIPS140 = `off`
const DefaultCGO_ENABLED = ""
"#;
        let z26 = parse_zbootstrap_go(go126).unwrap();
        assert_eq!(z26.version.as_deref(), Some("go1.26.11"));
        assert_eq!(z26.default_goamd64.as_deref(), Some("v1"));
        assert_eq!(z26.default_goarm64.as_deref(), Some("v8.0"));
        assert_eq!(z26.default_gofips140.as_deref(), Some("off"));
        assert_eq!(z26.default_cgo_enabled.as_deref(), Some(""));
    }

    #[test]
    fn parses_zdefaultcc_and_rejects_custom_overrides() {
        let std_zcc = r#"// Code generated by go tool dist; DO NOT EDIT.
package cfg
const DefaultPkgConfig = `pkg-config`
func DefaultCC(goos, goarch string) string {
	switch goos+`/`+goarch {
	}
	switch goos {
	case "darwin", "ios", "freebsd", "openbsd":
		return "clang"
	}
	return "gcc"
}
"#;
        assert_eq!(
            parse_zdefaultcc_default_cc(std_zcc, "linux").unwrap(),
            "gcc"
        );
        assert_eq!(
            parse_zdefaultcc_default_cc(std_zcc, "darwin").unwrap(),
            "clang"
        );

        let custom_zcc = std_zcc.replace(
            "switch goos+`/`+goarch {\n\t}",
            "switch goos+`/`+goarch {\n\tcase \"linux/amd64\":\n\t\treturn \"musl-gcc\"\n\t}",
        );
        assert!(parse_zdefaultcc_default_cc(&custom_zcc, "linux").is_err());
    }

    #[test]
    fn validates_goroot_go_env_fail_closed() {
        let std_env = b"# comment\nGOPROXY=https://proxy.golang.org,direct\nGOSUMDB=sum.golang.org\nGOTOOLCHAIN=auto\n";
        assert!(validate_goroot_go_env(std_env, false).is_ok());

        assert!(validate_goroot_go_env(b"GOTOOLCHAIN=go1.26.0\n", false).is_err());
        assert!(validate_goroot_go_env(b"GOTOOLCHAIN=go1.26.0\n", true).is_ok());
        assert!(validate_goroot_go_env(b"CGO_ENABLED=0\n", false).is_err());
        assert!(validate_goroot_go_env(b"GOFLAGS=-mod=readonly\n", false).is_err());
        assert!(validate_goroot_go_env(b"GOFIPS140=v1.0.0\n", false).is_err());
    }

    #[test]
    fn checks_gomod_versions_and_toolchain_directives() {
        let v26 = (1, 26, Some(11));
        assert!(check_gomod_for_direct_env("module example.com/a\ngo 1.25.0\n", v26).is_ok());
        assert!(check_gomod_for_direct_env("module example.com/a\ngo 1.26.11\n", v26).is_ok());
        assert!(check_gomod_for_direct_env("module example.com/a\n", v26).is_ok());
        assert!(
            check_gomod_for_direct_env("module example.com/a\ngo 1.25.0\nreplace x => ./x\n", v26)
                .is_ok()
        );
        // Newer go version -> bail out (GOTOOLCHAIN=auto would switch).
        assert!(check_gomod_for_direct_env("module example.com/a\ngo 1.27.0\n", v26).is_err());
        assert!(
            check_gomod_for_direct_env("module example.com/a\ngo 1.25.0\n", (1, 22, Some(2)))
                .is_err()
        );
        // toolchain directive -> bail out.
        assert!(
            check_gomod_for_direct_env(
                "module example.com/a\ngo 1.25.0\ntoolchain go1.25.5\n",
                v26
            )
            .is_err()
        );
        // Missing module directive -> bail out.
        assert!(check_gomod_for_direct_env("go 1.25.0\n", v26).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn path_probe_deduplicates_entries_folds_missing_dirs_and_honors_stat_elision() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let missing_dir = root.join("does-not-exist");
        let empty_dir = root.join("empty-bin");
        let real_cc_dir = root.join("real-cc-bin");
        let sym_cc_dir = root.join("sym-cc-bin");
        let go_dir = root.join("goroot/bin");
        std::fs::create_dir_all(&empty_dir).unwrap();
        std::fs::create_dir_all(&real_cc_dir).unwrap();
        std::fs::create_dir_all(&go_dir).unwrap();
        symlink(&real_cc_dir, &sym_cc_dir).unwrap();

        // Write a minimal 20-byte native Linux ELF header matching host arch.
        let host_goarch = host_go_arch().unwrap();
        let e_machine: u16 = match host_goarch {
            "amd64" => 62,
            "386" => 3,
            "arm64" => 183,
            "riscv64" => 243,
            other => panic!("unexpected host_goarch {other}"),
        };
        let mut elf = [0u8; 20];
        elf[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        elf[4] = if host_goarch == "386" { 1 } else { 2 };
        elf[5] = 1;
        elf[18..20].copy_from_slice(&e_machine.to_le_bytes());
        let go_bin = go_dir.join("go");
        std::fs::write(&go_bin, elf).unwrap();
        std::fs::set_permissions(&go_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let cc_bin = real_cc_dir.join("gcc");
        std::fs::write(&cc_bin, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&cc_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Duplicate `empty_dir` + missing dir + symlinked cc dir + go dir.
        let path_env = std::env::join_paths([
            missing_dir.as_path(),
            empty_dir.as_path(),
            empty_dir.as_path(),
            sym_cc_dir.as_path(),
            go_dir.as_path(),
        ])
        .unwrap();

        let (resolved, canon, _stat, earlier, missing) = resolve_and_verify_go_binary_linux(
            OsStr::new("go"),
            Some(&path_env),
            "linux",
            host_goarch,
        )
        .unwrap();
        assert_eq!(resolved, go_bin);
        assert_eq!(canon, go_bin);
        // Deduplicated: `empty_dir` appears once, not twice.
        let earlier_names: Vec<&str> = earlier.iter().map(|(d, _)| d.as_str()).collect();
        assert_eq!(
            earlier_names,
            vec![
                missing_dir.to_str().unwrap(),
                empty_dir.to_str().unwrap(),
                sym_cc_dir.to_str().unwrap(),
            ]
        );
        // `missing_dir` is recorded as missing (None stamp); `empty_dir` has Some(stamp);
        // `sym_cc_dir` is a symlink (None stamp) and MUST NOT be classified as missing.
        assert!(missing.contains(missing_dir.to_str().unwrap()));
        assert!(!missing.contains(empty_dir.to_str().unwrap()));
        assert!(!missing.contains(sym_cc_dir.to_str().unwrap()));
        assert!(earlier[0].1.is_none());
        assert!(earlier[1].1.is_some());
        assert!(earlier[2].1.is_none());

        // `find_cc_on_path_with_raw_stamps` folds `missing_dir`, deduplicates
        // `empty_dir`, reuses `empty_dir`'s stamp, and resolves `gcc` via `sym_cc_dir`.
        let (found_cc, checked) =
            find_cc_on_path_with_raw_stamps("gcc", Some(&path_env), &earlier, &missing).unwrap();
        assert_eq!(
            found_cc.as_ref().map(|(p, _)| p.as_str()),
            Some(sym_cc_dir.join("gcc").to_str().unwrap())
        );
        assert_eq!(checked.len(), 2);
        assert_eq!(checked[0].0, missing_dir.to_str().unwrap());
        assert!(checked[0].1.is_none());
        assert_eq!(checked[1].0, empty_dir.to_str().unwrap());
        assert_eq!(checked[1].1, earlier[1].1);

        // Under stat elision, earlier/checked PATH dir stamps are all `None`
        // while `go` and `gcc` resolution still succeeds identically.
        {
            let _elide = crate::golang::dirfd_scope::GoDirFdScope::enter_stat_elided();
            let (res_elided, _, _, earlier_elided, missing_elided) =
                resolve_and_verify_go_binary_linux(
                    OsStr::new("go"),
                    Some(&path_env),
                    "linux",
                    host_goarch,
                )
                .unwrap();
            assert_eq!(res_elided, go_bin);
            assert!(missing_elided.is_empty());
            assert!(earlier_elided.iter().all(|(_, fp)| fp.is_none()));

            let (found_elided, checked_elided) = find_cc_on_path_with_raw_stamps(
                "gcc",
                Some(&path_env),
                &earlier_elided,
                &missing_elided,
            )
            .unwrap();
            assert_eq!(
                found_elided.as_ref().map(|(p, _)| p.as_str()),
                Some(sym_cc_dir.join("gcc").to_str().unwrap())
            );
            assert!(checked_elided.iter().all(|(_, fp)| fp.is_none()));
        }

        // Relative PATH entry before target still fails closed.
        let bad_path = OsString::from(format!(
            "{}:relative/bin:{}",
            empty_dir.display(),
            go_dir.display()
        ));
        assert_eq!(
            resolve_and_verify_go_binary_linux(
                OsStr::new("go"),
                Some(&bad_path),
                "linux",
                host_goarch
            )
            .unwrap_err(),
            "empty or relative PATH entry"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn try_open_exec_file_linux_forwards_cached_non_symlink_pre_stat_and_handles_symlinks() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let _lock = crate::golang::wave::lock_wave_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let bin = root.join("go");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sym_bin = root.join("go-link");
        symlink(&bin, &sym_bin).unwrap();

        let real_fp =
            crate::golang::stat_fingerprint_from_meta(&std::fs::symlink_metadata(&bin).unwrap());
        let env = ChildEnv::default();

        {
            let _w = crate::golang::wave::GoWaveGuard::enter(&root, bin.as_os_str(), &env);
            crate::golang::wave::record_lstat_if_active(
                bin.as_std_path(),
                &crate::golang::wave::GoWaveLstat::RegularFile {
                    fp: real_fp.clone(),
                    exec: true,
                },
            );
            // Non-symlink regular executable hits cached `pre_stat` cleanly.
            let (_, _, got_fp) = try_open_exec_file_linux(bin.as_std_path()).unwrap();
            assert_eq!(got_fp, real_fp);

            // Symlinked executable is never mis-served as a `RegularFile` lstat;
            // live `fstat(fd)` returns the target's real `StatFingerprint`.
            crate::golang::wave::record_lstat_if_active(
                sym_bin.as_std_path(),
                &crate::golang::wave::GoWaveLstat::Symlink,
            );
            let (_, _, sym_fp) = try_open_exec_file_linux(sym_bin.as_std_path()).unwrap();
            assert_eq!(sym_fp, real_fp);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn try_open_exec_file_linux_records_and_skips_snapshot_follow_enoent() {
        use std::os::unix::fs::PermissionsExt as _;

        let _snap = crate::cache_util::TestPlanSnapshotWaveGuard::enter();
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let missing = root.join("go");

        // First call observes ENOENT and records follow-absent in snapshot wave.
        assert!(try_open_exec_file_linux(missing.as_std_path()).is_none());
        assert!(crate::cache_util::lookup_plan_snapshot_follow_absent(
            missing.as_std_path()
        ));

        // Even if created mid-snapshot, snapshot short-circuits while active;
        // `recheck_bypass()` bypasses the snapshot and opens live.
        std::fs::write(&missing, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&missing, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(try_open_exec_file_linux(missing.as_std_path()).is_none());
        {
            let _bypass = crate::cache_util::CanonWaveGuard::recheck_bypass();
            assert!(try_open_exec_file_linux(missing.as_std_path()).is_some());
        }
    }
}
