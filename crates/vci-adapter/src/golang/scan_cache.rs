//! Stat-validated XDG caches for `vci-adapter::golang`:
//!
//! 1. `go-direct-plan-v1`: caches the direct no-spawn Go environment probe,
//!    direct `go.mod`/`go.sum` external module list, and pure-Rust package-scan
//!    test directories in one compact, atomically written XDG entry validated
//!    purely by `statx`/`lstat` (`StatFingerprint` + `O_NOFOLLOW`/non-symlink
//!    checks). On warm hits this eliminates every `.go`/`go.mod`/`go.sum`/`.mod`
//!    and `GOROOT` file read, every `getdents64` directory scan, every ancestor
//!    `go.work` `ENOENT` probe, and every Go toolchain ELF read (`mincore == 0`).
//!
//! 2. `go-tree-digest-v1`: stat-validated XDG cache for the fallback
//!    `go_module_tree_digest` (`go-list-v2`) and `go_deps_tree_digest`
//!    (`go-deps-v2`) walks so fallback warm paths also avoid re-reading every
//!    file in the module tree.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::cache_util::{
    StatFingerprint, env_var_pub, probe_cache_disabled, read_checked_cache,
    stat_fingerprint_from_meta, write_checked_cache,
};
use crate::{ChildEnv, InstalledExternals, ToolVersions};

use super::direct_env::ScannedEnv;
use super::{GO_PROBE_CACHE_ENV, GoEnv};

pub(crate) const GO_DIRECT_PLAN_CACHE_BUCKET: &str = "go-direct-plan-v1";
pub(crate) const GO_TREE_DIGEST_CACHE_BUCKET: &str = "go-tree-digest-v1";

const DIRECT_PLAN_CACHE_SCHEMA: u32 = 1;
const TREE_DIGEST_CACHE_SCHEMA: u32 = 1;
const PLAN_RECHECK_ENV: &str = "VCI_PLAN_RECHECK";

/// Minimum nanosecond age required before trusting a sub-second filesystem
/// timestamp (`mtime` / `ctime`) for stat-validated caching. Matches the
/// racy-timestamp guard in `cargo/workspace.rs` and `rails.rs`.
const RACY_FINE_NS: i128 = 20_000_000;
/// Minimum whole-second age required when a filesystem stores coarse timestamps
/// (`nsec == 0`).
const RACY_COARSE_SECS: i64 = 2;

/// Returns `true` when `VCI_PLAN_RECHECK` is set to any non-empty value other
/// than `"0"` in either `env` or the parent process environment.
pub(crate) fn plan_recheck_enabled(env: &ChildEnv) -> bool {
    let check = |v: &OsStr| !v.is_empty() && v != OsStr::new("0");
    if env_var_pub(env, PLAN_RECHECK_ENV).is_some_and(|v| check(v.as_os_str())) {
        return true;
    }
    std::env::var_os(PLAN_RECHECK_ENV).is_some_and(|v| check(&v))
}

pub(crate) fn caches_disabled(env: &ChildEnv) -> bool {
    probe_cache_disabled(env, GO_PROBE_CACHE_ENV) || plan_recheck_enabled(env)
}

pub(crate) fn now_unix_timespec() -> Option<(i64, u32)> {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    let secs = i64::try_from(dur.as_secs()).ok()?;
    Some((secs, dur.subsec_nanos()))
}

fn timestamp_is_stable(sec: i64, nsec: u32, now: (i64, u32)) -> bool {
    let now_ns = i128::from(now.0) * 1_000_000_000 + i128::from(now.1);
    let ts_ns = i128::from(sec) * 1_000_000_000 + i128::from(nsec);
    if ts_ns > now_ns {
        return false;
    }
    if nsec == 0 {
        now.0.saturating_sub(sec) >= RACY_COARSE_SECS
    } else {
        now_ns.saturating_sub(ts_ns) >= RACY_FINE_NS
    }
}

/// Reject future or too-fresh (`< 20 ms` fine / `< 2 s` coarse) stat stamps to
/// eliminate same-tick filesystem write races.
pub(crate) fn stat_is_stable_for_cache(fp: &StatFingerprint, now: (i64, u32)) -> bool {
    timestamp_is_stable(fp.mtime_sec, fp.mtime_nsec, now)
        && timestamp_is_stable(fp.ctime_sec, fp.ctime_nsec, now)
}

/// Validate a clean forward-slash relative path inside `project_dir` (no `..`,
/// `.`, leading `/`, `\`, empty segments, or NUL bytes).
pub(crate) fn is_clean_cache_rel_path(rel: &str) -> bool {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel.contains('\\')
        || rel.contains('\0')
    {
        return false;
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

/// Fast primary XDG cache directory (`$XDG_CACHE_HOME/vci/<bucket>` or
/// `$HOME/.cache/vci/<bucket>`) that avoids `find_git_repo` syscalls on warm
/// cache hits. Rejects paths inside `project_dir` or `raw_project_dir`.
pub(crate) fn fast_xdg_cache_dir(
    env: &ChildEnv,
    bucket: &str,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
) -> Option<Utf8PathBuf> {
    let base: PathBuf = if let Some(xdg) = env_var_pub(env, "XDG_CACHE_HOME") {
        let p = PathBuf::from(xdg);
        if !p.is_absolute() {
            return None;
        }
        p
    } else if cfg!(windows) {
        let p = PathBuf::from(env_var_pub(env, "LOCALAPPDATA")?);
        if !p.is_absolute() {
            return None;
        }
        p
    } else {
        let home = PathBuf::from(env_var_pub(env, "HOME")?);
        if !home.is_absolute() {
            return None;
        }
        home.join(".cache")
    };
    let dir = Utf8PathBuf::from_path_buf(base.join("vci").join(bucket)).ok()?;
    let std_dir = dir.as_std_path();
    if std_dir.starts_with(project_dir.as_std_path())
        || std_dir.starts_with(raw_project_dir.as_std_path())
    {
        return None;
    }
    Some(dir)
}

/// Compact positional serialization of [`StatFingerprint`] as an 8-element JSON
/// array `[dev, ino, size, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec, mode]`
/// (zero field names, zero escaped quotes inside `CacheEnvelope.payload`),
/// cutting cache file size and `serde_json` parse CPU by ~3×.
mod compact_stat {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::cache_util::StatFingerprint;

    type Tuple = (u64, u64, u64, i64, u32, i64, u32, u32);

    pub(super) fn to_tuple(fp: &StatFingerprint) -> Tuple {
        (
            fp.dev,
            fp.ino,
            fp.size,
            fp.mtime_sec,
            fp.mtime_nsec,
            fp.ctime_sec,
            fp.ctime_nsec,
            fp.mode,
        )
    }

    pub(super) fn from_tuple(t: Tuple) -> StatFingerprint {
        StatFingerprint {
            dev: t.0,
            ino: t.1,
            size: t.2,
            mtime_sec: t.3,
            mtime_nsec: t.4,
            ctime_sec: t.5,
            ctime_nsec: t.6,
            mode: t.7,
        }
    }

    pub(super) fn serialize<S: Serializer>(fp: &StatFingerprint, s: S) -> Result<S::Ok, S::Error> {
        to_tuple(fp).serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<StatFingerprint, D::Error> {
        Ok(from_tuple(Tuple::deserialize(d)?))
    }

    pub(super) mod opt {
        use super::*;

        pub(crate) fn serialize<S: Serializer>(
            v: &Option<StatFingerprint>,
            s: S,
        ) -> Result<S::Ok, S::Error> {
            v.as_ref().map(to_tuple).serialize(s)
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<StatFingerprint>, D::Error> {
            Ok(Option::<Tuple>::deserialize(d)?.map(from_tuple))
        }
    }

    pub(super) mod pair_vec {
        use super::*;

        pub(crate) fn serialize<S: Serializer>(
            v: &[(String, StatFingerprint)],
            s: S,
        ) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeSeq as _;
            let mut seq = s.serialize_seq(Some(v.len()))?;
            for (k, fp) in v {
                seq.serialize_element(&(k.as_str(), to_tuple(fp)))?;
            }
            seq.end()
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Vec<(String, StatFingerprint)>, D::Error> {
            let raw = Vec::<(String, Tuple)>::deserialize(d)?;
            Ok(raw.into_iter().map(|(k, t)| (k, from_tuple(t))).collect())
        }
    }

    pub(super) mod opt_pair_vec {
        use super::*;

        pub(crate) fn serialize<S: Serializer>(
            v: &[(String, Option<StatFingerprint>)],
            s: S,
        ) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeSeq as _;
            let mut seq = s.serialize_seq(Some(v.len()))?;
            for (k, fp) in v {
                seq.serialize_element(&(k.as_str(), fp.as_ref().map(to_tuple)))?;
            }
            seq.end()
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Vec<(String, Option<StatFingerprint>)>, D::Error> {
            let raw = Vec::<(String, Option<Tuple>)>::deserialize(d)?;
            Ok(raw
                .into_iter()
                .map(|(k, t)| (k, t.map(from_tuple)))
                .collect())
        }
    }

    pub(super) mod opt_pair {
        use super::*;

        pub(crate) fn serialize<S: Serializer>(
            v: &Option<(String, StatFingerprint)>,
            s: S,
        ) -> Result<S::Ok, S::Error> {
            v.as_ref()
                .map(|(k, fp)| (k.as_str(), to_tuple(fp)))
                .serialize(s)
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<(String, StatFingerprint)>, D::Error> {
            Ok(Option::<(String, Tuple)>::deserialize(d)?.map(|(k, t)| (k, from_tuple(t))))
        }
    }

    pub(super) mod opt_nested_pair {
        use super::*;

        pub(crate) fn serialize<S: Serializer>(
            v: &Option<(String, Option<StatFingerprint>)>,
            s: S,
        ) -> Result<S::Ok, S::Error> {
            v.as_ref()
                .map(|(k, fp)| (k.as_str(), fp.as_ref().map(to_tuple)))
                .serialize(s)
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<(String, Option<StatFingerprint>)>, D::Error> {
            Ok(Option::<(String, Option<Tuple>)>::deserialize(d)?
                .map(|(k, t)| (k, t.map(from_tuple))))
        }
    }
}

/// Stamp for `<goroot>/src/cmd/go/internal/cfg/zdefaultcc.go` and the `CC`
/// executable lookup on `$PATH` (only populated when `zbootstrap.go` leaves
/// `DefaultCGO_ENABLED` empty and `CGO_ENABLED` is not overridden).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ZDefaultCcStamp {
    #[serde(with = "compact_stat")]
    pub zdefaultcc_stat: StatFingerprint,
    pub cc_name: String,
    #[serde(with = "compact_stat::opt_pair")]
    pub found_cc: Option<(String, StatFingerprint)>,
    #[serde(with = "compact_stat::opt_pair_vec")]
    pub checked_path_dirs: Vec<(String, Option<StatFingerprint>)>,
}

/// Stat stamps captured during a live `direct_env::try_direct_go_env_with_stamps`
/// call so subsequent warm runs validate without opening or reading any Go ELF
/// binary or `GOROOT` file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct DirectEnvStamps {
    pub resolved_bin: String,
    pub canon_bin: String,
    #[serde(with = "compact_stat")]
    pub canon_bin_stat: StatFingerprint,
    /// `PATH` entries scanned before the winning `go` binary directory.
    /// `Some(fp)` when the dir's stat was stable at capture time; `None` forces
    /// a direct `symlink_metadata(dir/go) == ENOENT` check.
    #[serde(with = "compact_stat::opt_pair_vec")]
    pub earlier_path_dirs: Vec<(String, Option<StatFingerprint>)>,
    /// Default user `go/env` path (when `GOENV != off`) and its stat if it
    /// existed as an empty regular non-symlink file (`None` means `ENOENT`).
    #[serde(with = "compact_stat::opt_nested_pair")]
    pub user_go_env: Option<(String, Option<StatFingerprint>)>,
    #[serde(with = "compact_stat")]
    pub tool_dir_stat: StatFingerprint,
    #[serde(with = "compact_stat")]
    pub version_stat: StatFingerprint,
    #[serde(with = "compact_stat")]
    pub zbootstrap_stat: StatFingerprint,
    /// `Some(fp)` when `<goroot>/go.env` existed; `None` when `ENOENT`.
    #[serde(with = "compact_stat::opt")]
    pub go_env_stat: Option<StatFingerprint>,
    pub zdefaultcc: Option<ZDefaultCcStamp>,
    /// `project_dir` (index 0) followed by every strict ancestor directory up
    /// to `/`, proving no `go.work` exists along the ancestor chain.
    /// `Some(fp)` skips the `go.work` `ENOENT` probe when the directory stat is
    /// unchanged and stable; otherwise falls back to checking `anc/go.work`.
    #[serde(with = "compact_stat::opt_pair_vec")]
    pub ancestor_dirs: Vec<(String, Option<StatFingerprint>)>,
    #[serde(with = "compact_stat")]
    pub go_mod_stat: StatFingerprint,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct DirectModDepStamp {
    pub info_path: String,
    #[serde(with = "compact_stat")]
    pub info_stat: StatFingerprint,
    pub mod_path: String,
    #[serde(with = "compact_stat")]
    pub mod_stat: StatFingerprint,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct DirectExternalsSection {
    pub modules: InstalledExternals,
    #[serde(with = "compact_stat::opt")]
    pub go_sum_stat: Option<StatFingerprint>,
    pub dep_stamps: Vec<DirectModDepStamp>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct GoPkgScanSection {
    /// Clean relative paths to `project_dir` (`""` for `project_dir` itself).
    pub test_dirs: Vec<String>,
    /// Every scanned directory (including `""` for `project_dir` and every
    /// `//go:embed` directory visited by `validate_simple_go_embeds`).
    #[serde(with = "compact_stat::pair_vec")]
    pub dir_stamps: Vec<(String, StatFingerprint)>,
    /// Every `.go` file read during the scan.
    #[serde(with = "compact_stat::pair_vec")]
    pub file_stamps: Vec<(String, StatFingerprint)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct DirectEnvSection {
    pub runner: String,
    pub go_env: Vec<String>,
    pub go_arch_level: String,
    pub go_work: String,
    pub vars: BTreeMap<String, String>,
    pub goroot: String,
    pub goroot_go_env_sha256: Option<String>,
    pub stamps: DirectEnvStamps,
}

impl DirectEnvSection {
    pub(crate) fn from_go_env(
        go: &GoEnv,
        goroot: String,
        goroot_go_env_sha256: Option<String>,
        stamps: DirectEnvStamps,
    ) -> Self {
        Self {
            runner: go.versions.runner.clone(),
            go_env: go.versions.go_env.clone(),
            go_arch_level: go.versions.go_arch_level.clone(),
            go_work: go.versions.go_work.clone(),
            vars: go.vars.clone(),
            goroot,
            goroot_go_env_sha256,
            stamps,
        }
    }

    pub(crate) fn to_go_env(&self) -> GoEnv {
        GoEnv {
            versions: ToolVersions {
                runner: self.runner.clone(),
                go_env: self.go_env.clone(),
                go_arch_level: self.go_arch_level.clone(),
                go_work: self.go_work.clone(),
                ..Default::default()
            },
            vars: self.vars.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct GoDirectPlanCacheEntry {
    pub schema: u32,
    pub project_dir: String,
    pub env_section: DirectEnvSection,
    pub externals_section: Option<DirectExternalsSection>,
    pub scan_section: Option<GoPkgScanSection>,
}

/// Result of validating a loaded `GoDirectPlanCacheEntry` against the live
/// filesystem. `env_section` is always valid when `Some` is returned;
/// `externals` and `test_dirs` are populated only if their respective sections
/// also validated cleanly.
#[derive(Debug, Clone)]
pub(crate) struct ValidatedDirectPlan {
    pub env_section: DirectEnvSection,
    pub externals: Option<DirectExternalsSection>,
    pub scan: Option<GoPkgScanSection>,
    pub test_dirs_abs: Option<Vec<Utf8PathBuf>>,
}

/// Compute the deterministic XDG cache key for `go-direct-plan-v1`.
pub(crate) fn direct_plan_cache_key(
    project_dir: &Utf8Path,
    go_bin: &OsStr,
    scanned: &ScannedEnv,
    user_go_env: Option<&Path>,
) -> String {
    let mut h = Sha256::new();
    let feed = |h: &mut Sha256, tag: &str, bytes: &[u8]| {
        h.update(tag.as_bytes());
        h.update(b"=");
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(bytes);
        h.update(b"\0");
    };
    let feed_opt_os = |h: &mut Sha256, tag: &str, val: Option<&OsStr>| match val {
        Some(v) => {
            h.update(b"1:");
            feed(h, tag, v.as_encoded_bytes());
        }
        None => {
            h.update(b"0:");
            feed(h, tag, b"");
        }
    };
    h.update(b"vci-go-direct-plan-v1\0");
    feed(&mut h, "schema", &DIRECT_PLAN_CACHE_SCHEMA.to_le_bytes());
    feed(&mut h, "os", std::env::consts::OS.as_bytes());
    feed(&mut h, "arch", std::env::consts::ARCH.as_bytes());
    feed(&mut h, "project_dir", project_dir.as_str().as_bytes());
    feed(&mut h, "go_bin", go_bin.as_encoded_bytes());
    feed_opt_os(&mut h, "PATH", scanned.path.as_deref());
    feed_opt_os(&mut h, "HOME", scanned.home.as_deref());
    feed_opt_os(&mut h, "GOPATH", scanned.gopath.as_deref());
    feed_opt_os(&mut h, "GOMODCACHE", scanned.gomodcache.as_deref());
    feed(
        &mut h,
        "cgo_override",
        scanned.cgo_enabled_override.unwrap_or("").as_bytes(),
    );
    feed(&mut h, "goenv_off", &[u8::from(scanned.goenv_off)]);
    feed(
        &mut h,
        "gotoolchain_set",
        &[u8::from(scanned.gotoolchain_set)],
    );
    feed_opt_os(&mut h, "user_go_env", user_go_env.map(Path::as_os_str));
    hex::encode(h.finalize())
}

fn verify_regular_non_symlink(path: &Path, expected: &StatFingerprint, now: (i64, u32)) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    let cur = stat_fingerprint_from_meta(&meta);
    cur == *expected && stat_is_stable_for_cache(&cur, now)
}

fn verify_dir_non_symlink(path: &Path, expected: &StatFingerprint, now: (i64, u32)) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    let cur = stat_fingerprint_from_meta(&meta);
    cur == *expected && stat_is_stable_for_cache(&cur, now)
}

fn verify_absent_non_symlink(path: &Path) -> bool {
    matches!(
        std::fs::symlink_metadata(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    )
}

fn is_exec_mode(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.is_file() && (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

/// Validate a directory where a specific entry (`child_name`) must be absent.
/// Returns `Ok(true)` if the directory itself matched its cached stable stamp
/// (so we did not need to stat `child_name`), `Ok(false)` if the directory's
/// mtime changed (or had no cached stamp) and we confirmed `child_name` is
/// absent (`ENOENT`), and `Err(())` on any symlink, missing dir, or present
/// `child_name`.
fn verify_dir_without_child(
    dir: &Path,
    expected_dir_fp: Option<&StatFingerprint>,
    child_name: &str,
    now: (i64, u32),
) -> Result<bool, ()> {
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        // Directory missing (e.g. a non-existent PATH entry): fail closed for
        // ancestors, or confirm child is absent. For safety we check child_name
        // directly only when dir itself is missing with ENOENT? No: fail closed
        // on symlink; if dir is ENOENT, child is also ENOENT.
        return Err(());
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(());
    }
    let cur = stat_fingerprint_from_meta(&meta);
    if let Some(exp) = expected_dir_fp
        && cur == *exp
        && stat_is_stable_for_cache(&cur, now)
    {
        return Ok(true);
    }
    if verify_absent_non_symlink(&dir.join(child_name)) {
        Ok(false)
    } else {
        Err(())
    }
}

/// Like [`verify_dir_without_child`], but tolerates a `PATH` directory that
/// does not exist (`ENOENT`), matching `resolve_and_verify_go_binary` semantics.
fn verify_path_dir_without_binary(
    dir: &Path,
    expected_dir_fp: Option<&StatFingerprint>,
    bin_name: &str,
    now: (i64, u32),
) -> bool {
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => expected_dir_fp.is_none(),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                // Symlinked PATH entries (e.g. /bin -> /usr/bin) are common on
                // Linux; verify the target binary directly via symlink_metadata
                // on `dir/bin_name` (fail closed if anything exists there).
                return verify_absent_non_symlink(&dir.join(bin_name));
            }
            if !meta.is_dir() {
                return false;
            }
            let cur = stat_fingerprint_from_meta(&meta);
            if let Some(exp) = expected_dir_fp
                && cur == *exp
                && stat_is_stable_for_cache(&cur, now)
            {
                return true;
            }
            verify_absent_non_symlink(&dir.join(bin_name))
        }
        Err(_) => false,
    }
}

fn verify_zdefaultcc_stamp(goroot: &Path, stamp: &ZDefaultCcStamp, now: (i64, u32)) -> bool {
    let zcc_path = goroot
        .join("src")
        .join("cmd")
        .join("go")
        .join("internal")
        .join("cfg")
        .join("zdefaultcc.go");
    if !verify_regular_non_symlink(&zcc_path, &stamp.zdefaultcc_stat, now) {
        return false;
    }
    for (dir, fp) in &stamp.checked_path_dirs {
        if !verify_path_dir_without_binary(Path::new(dir), fp.as_ref(), &stamp.cc_name, now) {
            return false;
        }
    }
    if let Some((cc_path, cc_stat)) = &stamp.found_cc {
        let Ok(meta) = std::fs::metadata(cc_path) else {
            return false;
        };
        if !is_exec_mode(&meta) {
            return false;
        }
        let cur = stat_fingerprint_from_meta(&meta);
        if cur != *cc_stat || !stat_is_stable_for_cache(&cur, now) {
            return false;
        }
    }
    true
}

/// Validate `env_section` purely with `statx`/`lstat` (zero ELF reads, zero
/// `GOROOT` file reads, zero `go.mod` reads).
/// Returns `Some(root_dir_unchanged)` on success.
fn validate_env_section(
    project_dir: &Utf8Path,
    section: &DirectEnvSection,
    go_bin_name: &str,
    now: (i64, u32),
) -> Option<bool> {
    let stamps = &section.stamps;
    let goroot = Path::new(&section.goroot);
    if !goroot.is_absolute() {
        return None;
    }

    // 1. Validate canonical Go binary (non-symlink regular executable) WITHOUT
    //    opening or reading any bytes from the ELF/Mach-O image (`mincore == 0`).
    let canon_bin = Path::new(&stamps.canon_bin);
    let canon_meta = std::fs::symlink_metadata(canon_bin).ok()?;
    if canon_meta.file_type().is_symlink() || !is_exec_mode(&canon_meta) {
        return None;
    }
    let cur_canon_fp = stat_fingerprint_from_meta(&canon_meta);
    if cur_canon_fp != stamps.canon_bin_stat || !stat_is_stable_for_cache(&cur_canon_fp, now) {
        return None;
    }
    if stamps.resolved_bin != stamps.canon_bin {
        // Symlinked `go` binary (e.g. `/usr/bin/go -> /usr/lib/go-1.22/bin/go`):
        // verify the symlink chain still resolves to the exact same inode.
        let res_meta = std::fs::metadata(&stamps.resolved_bin).ok()?;
        if !is_exec_mode(&res_meta) {
            return None;
        }
        if stat_fingerprint_from_meta(&res_meta) != stamps.canon_bin_stat {
            return None;
        }
    }

    // 2. Ensure no earlier PATH directory gained a shadowing `go` binary.
    for (dir, fp) in &stamps.earlier_path_dirs {
        if !verify_path_dir_without_binary(Path::new(dir), fp.as_ref(), go_bin_name, now) {
            return None;
        }
    }

    // 3. Validate default user go/env file (still ENOENT or empty regular file).
    if let Some((goenv_path, opt_fp)) = &stamps.user_go_env {
        let p = Path::new(goenv_path);
        match opt_fp {
            None => {
                if !verify_absent_non_symlink(p) {
                    return None;
                }
            }
            Some(fp) => {
                if fp.size != 0 || !verify_regular_non_symlink(p, fp, now) {
                    return None;
                }
            }
        }
    }

    // 4. Guard against `/usr/local/go` newly appearing as a symlink to GOROOT.
    if section.goroot != "/usr/local/go"
        && let Ok(m) = std::fs::symlink_metadata("/usr/local/go")
        && m.file_type().is_symlink()
    {
        return None;
    }

    // 5. Validate GOROOT/pkg/tool/<os>_<arch>, VERSION, zbootstrap.go, go.env,
    //    and optional zdefaultcc.go + CC on PATH.
    let host_goos = section.vars.get("GOOS")?.as_str();
    let host_goarch = section.vars.get("GOARCH")?.as_str();
    let tool_dir = goroot
        .join("pkg")
        .join("tool")
        .join(format!("{host_goos}_{host_goarch}"));
    let tool_meta = std::fs::metadata(&tool_dir).ok()?;
    if !tool_meta.is_dir() {
        return None;
    }
    let cur_tool_fp = stat_fingerprint_from_meta(&tool_meta);
    if cur_tool_fp != stamps.tool_dir_stat || !stat_is_stable_for_cache(&cur_tool_fp, now) {
        return None;
    }

    if !verify_regular_non_symlink(&goroot.join("VERSION"), &stamps.version_stat, now) {
        return None;
    }
    if !verify_regular_non_symlink(
        &goroot
            .join("src")
            .join("internal")
            .join("buildcfg")
            .join("zbootstrap.go"),
        &stamps.zbootstrap_stat,
        now,
    ) {
        return None;
    }
    let go_env_path = goroot.join("go.env");
    match &stamps.go_env_stat {
        None => {
            if !verify_absent_non_symlink(&go_env_path) {
                return None;
            }
        }
        Some(fp) => {
            if !verify_regular_non_symlink(&go_env_path, fp, now) {
                return None;
            }
        }
    }
    if let Some(zcc) = &stamps.zdefaultcc
        && !verify_zdefaultcc_stamp(goroot, zcc, now)
    {
        return None;
    }

    // 6. Validate ancestor chain (`project_dir` + every strict ancestor to `/`)
    //    has no `go.work` and no symlinked ancestor component.
    let expected_ancestors: Vec<&str> = project_dir.ancestors().map(Utf8Path::as_str).collect();
    if stamps.ancestor_dirs.len() != expected_ancestors.len() {
        return None;
    }
    let mut root_dir_unchanged = false;
    for (idx, ((anc_str, fp), expected)) in stamps
        .ancestor_dirs
        .iter()
        .zip(expected_ancestors.iter())
        .enumerate()
    {
        if anc_str != expected {
            return None;
        }
        let unchanged =
            verify_dir_without_child(Path::new(anc_str), fp.as_ref(), "go.work", now).ok()?;
        if idx == 0 {
            root_dir_unchanged = unchanged;
        }
    }

    // 7. Validate project `go.mod` non-symlink regular file stamp.
    if !verify_regular_non_symlink(
        project_dir.join("go.mod").as_std_path(),
        &stamps.go_mod_stat,
        now,
    ) {
        return None;
    }

    Some(root_dir_unchanged)
}

fn validate_externals_section(
    project_dir: &Utf8Path,
    section: &DirectExternalsSection,
    root_dir_unchanged: bool,
    now: (i64, u32),
) -> bool {
    if !root_dir_unchanged && !verify_absent_non_symlink(project_dir.join("vendor").as_std_path()) {
        return false;
    }
    match &section.go_sum_stat {
        None => {
            if !section.dep_stamps.is_empty() || !section.modules.is_empty() {
                return false;
            }
        }
        Some(fp) => {
            if !verify_regular_non_symlink(project_dir.join("go.sum").as_std_path(), fp, now) {
                return false;
            }
        }
    }
    for dep in &section.dep_stamps {
        if !verify_regular_non_symlink(Path::new(&dep.info_path), &dep.info_stat, now) {
            return false;
        }
        if !verify_regular_non_symlink(Path::new(&dep.mod_path), &dep.mod_stat, now) {
            return false;
        }
    }
    true
}

fn validate_scan_section(
    project_dir: &Utf8Path,
    section: &GoPkgScanSection,
    root_dir_unchanged: bool,
    now: (i64, u32),
) -> Option<Vec<Utf8PathBuf>> {
    // Require `""` (project_dir) to be present in `dir_stamps` so any root-dir
    // add/remove/rename invalidates the scan.
    let mut saw_root = false;
    for (rel, fp) in &section.dir_stamps {
        if rel.is_empty() {
            saw_root = true;
            if root_dir_unchanged {
                // `validate_env_section` already verified `project_dir` matched
                // its stable stamp; cross-check against `section`'s recorded
                // root stamp in case `env_section` was captured separately.
                if !stat_is_stable_for_cache(fp, now) {
                    return None;
                }
                continue;
            }
            if !verify_dir_non_symlink(project_dir.as_std_path(), fp, now) {
                return None;
            }
            continue;
        }
        if !is_clean_cache_rel_path(rel) {
            return None;
        }
        if !verify_dir_non_symlink(project_dir.join(rel).as_std_path(), fp, now) {
            return None;
        }
    }
    if !saw_root {
        return None;
    }
    for (rel, fp) in &section.file_stamps {
        if !is_clean_cache_rel_path(rel) {
            return None;
        }
        if !verify_regular_non_symlink(project_dir.join(rel).as_std_path(), fp, now) {
            return None;
        }
    }
    let mut out = Vec::with_capacity(section.test_dirs.len());
    for rel in &section.test_dirs {
        let abs = if rel.is_empty() {
            project_dir.to_owned()
        } else {
            if !is_clean_cache_rel_path(rel) {
                return None;
            }
            project_dir.join(rel)
        };
        out.push(abs);
    }
    out.sort();
    out.dedup();
    Some(out)
}

/// Validate a loaded `GoDirectPlanCacheEntry`. Returns `None` if `env_section`
/// is invalid; returns `Some` with whichever of `externals` and `scan` also
/// validated cleanly.
pub(crate) fn validate_direct_plan_entry(
    project_dir: &Utf8Path,
    go_bin: &OsStr,
    entry: GoDirectPlanCacheEntry,
) -> Option<ValidatedDirectPlan> {
    if entry.schema != DIRECT_PLAN_CACHE_SCHEMA || entry.project_dir != project_dir.as_str() {
        return None;
    }
    let now = now_unix_timespec()?;
    let go_bin_name = Path::new(go_bin)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("go");
    let root_dir_unchanged =
        validate_env_section(project_dir, &entry.env_section, go_bin_name, now)?;

    // Cross-check that `env_section.stamps.ancestor_dirs[0]` matches
    // `scan_section.dir_stamps` root stamp when reusing `root_dir_unchanged`.
    let env_root_fp = entry
        .env_section
        .stamps
        .ancestor_dirs
        .first()
        .and_then(|(_, fp)| fp.as_ref());

    let externals = entry
        .externals_section
        .filter(|ext| validate_externals_section(project_dir, ext, root_dir_unchanged, now));

    let (scan, test_dirs_abs) = match entry.scan_section {
        Some(scan) => {
            let scan_root_matches_env = root_dir_unchanged
                && scan
                    .dir_stamps
                    .iter()
                    .find(|(r, _)| r.is_empty())
                    .is_some_and(|(_, fp)| env_root_fp == Some(fp));
            match validate_scan_section(project_dir, &scan, scan_root_matches_env, now) {
                Some(dirs) => (Some(scan), Some(dirs)),
                None => (None, None),
            }
        }
        None => (None, None),
    };

    Some(ValidatedDirectPlan {
        env_section: entry.env_section,
        externals,
        scan,
        test_dirs_abs,
    })
}

/// Check that every required file/dir stamp in `env_section` is stable before
/// persisting to disk. Ancestor dirs and earlier PATH dirs may be `None` when
/// transiently racy (e.g. `/tmp` churn), which safely forces a direct ENOENT
/// check on warm read instead of blocking caching.
pub(crate) fn env_section_is_cacheable(section: &DirectEnvSection, now: (i64, u32)) -> bool {
    let s = &section.stamps;
    if !stat_is_stable_for_cache(&s.canon_bin_stat, now)
        || !stat_is_stable_for_cache(&s.tool_dir_stat, now)
        || !stat_is_stable_for_cache(&s.version_stat, now)
        || !stat_is_stable_for_cache(&s.zbootstrap_stat, now)
        || !stat_is_stable_for_cache(&s.go_mod_stat, now)
    {
        return false;
    }
    if let Some((_, Some(fp))) = &s.user_go_env
        && !stat_is_stable_for_cache(fp, now)
    {
        return false;
    }
    if let Some(fp) = &s.go_env_stat
        && !stat_is_stable_for_cache(fp, now)
    {
        return false;
    }
    if let Some(zcc) = &s.zdefaultcc {
        if !stat_is_stable_for_cache(&zcc.zdefaultcc_stat, now) {
            return false;
        }
        if let Some((_, fp)) = &zcc.found_cc
            && !stat_is_stable_for_cache(fp, now)
        {
            return false;
        }
    }
    true
}

pub(crate) fn externals_section_is_cacheable(
    section: &DirectExternalsSection,
    now: (i64, u32),
) -> bool {
    if let Some(fp) = &section.go_sum_stat
        && !stat_is_stable_for_cache(fp, now)
    {
        return false;
    }
    section.dep_stamps.iter().all(|d| {
        stat_is_stable_for_cache(&d.info_stat, now) && stat_is_stable_for_cache(&d.mod_stat, now)
    })
}

pub(crate) fn scan_section_is_cacheable(section: &GoPkgScanSection, now: (i64, u32)) -> bool {
    section
        .dir_stamps
        .iter()
        .all(|(_, fp)| stat_is_stable_for_cache(fp, now))
        && section
            .file_stamps
            .iter()
            .all(|(_, fp)| stat_is_stable_for_cache(fp, now))
}

/// Capture non-symlink ancestor directory stamps for `project_dir` and all its
/// ancestors up to `/`, downgrading any transiently racy ancestor to `None`.
pub(crate) fn capture_ancestor_dir_stamps(
    project_dir: &Utf8Path,
    root_dir_stat: Option<StatFingerprint>,
    now: Option<(i64, u32)>,
) -> Option<Vec<(String, Option<StatFingerprint>)>> {
    let mut out = Vec::new();
    for (idx, anc) in project_dir.ancestors().enumerate() {
        let fp = if idx == 0
            && let Some(ref rfp) = root_dir_stat
        {
            Some(rfp.clone())
        } else {
            let meta = std::fs::symlink_metadata(anc).ok()?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return None;
            }
            Some(stat_fingerprint_from_meta(&meta))
        };
        let stable_fp = fp.filter(|f| now.is_some_and(|n| stat_is_stable_for_cache(f, n)));
        out.push((anc.as_str().to_owned(), stable_fp));
    }
    Some(out)
}

/// Capture a non-symlink directory stamp for an earlier `PATH` entry, returning
/// `None` if the directory does not exist, is a symlink (e.g. `/bin -> /usr/bin`),
/// or has a racy timestamp.
pub(crate) fn capture_path_dir_stamp(
    dir: &Path,
    now: Option<(i64, u32)>,
) -> Option<StatFingerprint> {
    let meta = std::fs::symlink_metadata(dir).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    let fp = stat_fingerprint_from_meta(&meta);
    now.is_some_and(|n| stat_is_stable_for_cache(&fp, n))
        .then_some(fp)
}

/// Read an entry from `fast_xdg_cache_dir` when available (avoiding
/// `find_git_repo` syscalls on both warm hits and normal cold misses), falling
/// back to `fallback_dirs()` only when no external XDG/HOME cache dir is set.
pub(crate) fn read_direct_plan_cache<F>(
    env: &ChildEnv,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    key: &str,
    fallback_dirs: F,
) -> Option<GoDirectPlanCacheEntry>
where
    F: FnOnce() -> Vec<Utf8PathBuf>,
{
    if let Some(dir) = fast_xdg_cache_dir(
        env,
        GO_DIRECT_PLAN_CACHE_BUCKET,
        project_dir,
        raw_project_dir,
    ) {
        return read_checked_cache::<GoDirectPlanCacheEntry>(std::slice::from_ref(&dir), key);
    }
    let dirs = fallback_dirs();
    if dirs.is_empty() {
        return None;
    }
    read_checked_cache::<GoDirectPlanCacheEntry>(&dirs, key)
}

pub(crate) fn write_direct_plan_cache(
    dirs: &[Utf8PathBuf],
    key: &str,
    entry: &GoDirectPlanCacheEntry,
) {
    if dirs.is_empty() {
        return;
    }
    write_checked_cache(dirs, key, entry);
}

// ---------------------------------------------------------------------------
// Stat-validated tree-digest XDG cache (`go-tree-digest-v1`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum GoTreeDigestKind {
    ModuleList,
    Deps,
}

impl GoTreeDigestKind {
    fn tag(self) -> &'static str {
        match self {
            Self::ModuleList => "module-list-v2",
            Self::Deps => "deps-v2",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct GoTreeDigestCacheEntry {
    pub schema: u32,
    pub kind: GoTreeDigestKind,
    pub project_dir: String,
    pub digest: String,
    /// Every directory in the module tree (including `""` for `project_dir`,
    /// `testdata/`, and embed dirs).
    #[serde(with = "compact_stat::pair_vec")]
    pub dir_stamps: Vec<(String, StatFingerprint)>,
    /// Every hashed source/build file in the module tree.
    #[serde(with = "compact_stat::pair_vec")]
    pub file_stamps: Vec<(String, StatFingerprint)>,
}

pub(crate) fn tree_digest_cache_key(project_dir: &Utf8Path, kind: GoTreeDigestKind) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-go-tree-digest-cache-v1\0");
    h.update(TREE_DIGEST_CACHE_SCHEMA.to_le_bytes());
    h.update(kind.tag().as_bytes());
    h.update(b"\0");
    h.update((project_dir.as_str().len() as u64).to_le_bytes());
    h.update(project_dir.as_str().as_bytes());
    hex::encode(h.finalize())
}

pub(crate) fn validate_tree_digest_entry(
    project_dir: &Utf8Path,
    kind: GoTreeDigestKind,
    entry: &GoTreeDigestCacheEntry,
) -> bool {
    if entry.schema != TREE_DIGEST_CACHE_SCHEMA
        || entry.kind != kind
        || entry.project_dir != project_dir.as_str()
        || entry.digest.len() != 64
        || !entry.digest.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    let Some(now) = now_unix_timespec() else {
        return false;
    };
    let mut saw_root = false;
    for (rel, fp) in &entry.dir_stamps {
        if rel.is_empty() {
            saw_root = true;
            if !verify_dir_non_symlink(project_dir.as_std_path(), fp, now) {
                return false;
            }
            continue;
        }
        if !is_clean_cache_rel_path(rel) {
            return false;
        }
        if !verify_dir_non_symlink(project_dir.join(rel).as_std_path(), fp, now) {
            return false;
        }
    }
    if !saw_root {
        return false;
    }
    for (rel, fp) in &entry.file_stamps {
        if !is_clean_cache_rel_path(rel) {
            return false;
        }
        if !verify_regular_non_symlink(project_dir.join(rel).as_std_path(), fp, now) {
            return false;
        }
    }
    true
}

pub(crate) fn tree_digest_entry_is_cacheable(
    dir_stamps: &[(String, StatFingerprint)],
    file_stamps: &[(String, StatFingerprint)],
) -> bool {
    let Some(now) = now_unix_timespec() else {
        return false;
    };
    dir_stamps
        .iter()
        .all(|(_, fp)| stat_is_stable_for_cache(fp, now))
        && file_stamps
            .iter()
            .all(|(_, fp)| stat_is_stable_for_cache(fp, now))
}

pub(crate) fn read_tree_digest_cache<F>(
    env: &ChildEnv,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    kind: GoTreeDigestKind,
    fallback_dirs: F,
) -> Option<String>
where
    F: FnOnce() -> Vec<Utf8PathBuf>,
{
    if caches_disabled(env) {
        return None;
    }
    let key = tree_digest_cache_key(project_dir, kind);
    let entry = if let Some(dir) = fast_xdg_cache_dir(
        env,
        GO_TREE_DIGEST_CACHE_BUCKET,
        project_dir,
        raw_project_dir,
    ) {
        read_checked_cache::<GoTreeDigestCacheEntry>(std::slice::from_ref(&dir), &key)
    } else {
        let dirs = fallback_dirs();
        if dirs.is_empty() {
            None
        } else {
            read_checked_cache::<GoTreeDigestCacheEntry>(&dirs, &key)
        }
    }?;
    if !validate_tree_digest_entry(project_dir, kind, &entry) {
        return None;
    }
    Some(entry.digest)
}

pub(crate) fn write_tree_digest_cache(
    dirs: &[Utf8PathBuf],
    project_dir: &Utf8Path,
    kind: GoTreeDigestKind,
    digest: String,
    dir_stamps: Vec<(String, StatFingerprint)>,
    file_stamps: Vec<(String, StatFingerprint)>,
) {
    if dirs.is_empty() || !tree_digest_entry_is_cacheable(&dir_stamps, &file_stamps) {
        return;
    }
    let key = tree_digest_cache_key(project_dir, kind);
    let entry = GoTreeDigestCacheEntry {
        schema: TREE_DIGEST_CACHE_SCHEMA,
        kind,
        project_dir: project_dir.as_str().to_owned(),
        digest,
        dir_stamps,
        file_stamps,
    };
    write_checked_cache(dirs, &key, &entry);
}

/// Convert `abs` inside `root` into a clean forward-slash relative path (`""`
/// for `root` itself).
pub(crate) fn rel_to_root(root: &Utf8Path, abs: &Utf8Path) -> Option<String> {
    let rel = abs.strip_prefix(root).ok()?;
    let s = rel.as_str().replace('\\', "/");
    if s.is_empty() || is_clean_cache_rel_path(&s) {
        Some(s)
    } else {
        None
    }
}

/// Record a fresh `GoPkgScanSection` from `(test_dirs, dir_stamps, file_stamps)`
/// collected by `golist::scan_module_test_dirs_with_stamps`.
pub(crate) fn build_scan_section(
    root: &Utf8Path,
    test_dirs: &[Utf8PathBuf],
    dir_stamps: BTreeMap<String, StatFingerprint>,
    file_stamps: BTreeMap<String, StatFingerprint>,
) -> Option<GoPkgScanSection> {
    if !dir_stamps.contains_key("") {
        return None;
    }
    let mut rel_test_dirs = Vec::with_capacity(test_dirs.len());
    for td in test_dirs {
        rel_test_dirs.push(rel_to_root(root, td)?);
    }
    rel_test_dirs.sort();
    rel_test_dirs.dedup();
    Some(GoPkgScanSection {
        test_dirs: rel_test_dirs,
        dir_stamps: dir_stamps.into_iter().collect(),
        file_stamps: file_stamps.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use super::*;
    use crate::Adapter as _;
    use crate::golang::{GoAdapter, go_deps_tree_digest, go_module_tree_digest};

    fn wait_past_racy_window() {
        std::thread::sleep(Duration::from_millis(30));
    }

    fn utf8_dir(t: &tempfile::TempDir) -> Utf8PathBuf {
        Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap()
    }

    fn isolated_env(xdg: &Utf8Path, home: &Utf8Path, extra: &[(&str, &str)]) -> ChildEnv {
        let mut vars: Vec<(OsString, OsString)> = vec![
            ("HOME".into(), home.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
        ];
        if let Some(path) = std::env::var_os("PATH") {
            vars.push(("PATH".into(), path));
        }
        for (k, v) in extra {
            vars.push(((*k).into(), (*v).into()));
        }
        Some(vars)
    }

    fn create_sample_go_module(root: &Utf8Path) {
        std::fs::create_dir_all(root.join("a")).unwrap();
        std::fs::create_dir_all(root.join("b")).unwrap();
        std::fs::create_dir_all(root.join("c/data")).unwrap();
        std::fs::create_dir_all(root.join("internal/text")).unwrap();
        std::fs::create_dir_all(root.join("testdata")).unwrap();

        std::fs::write(
            root.join("go.mod"),
            "module example.com/testmod\n\ngo 1.22\n",
        )
        .unwrap();
        std::fs::write(
            root.join("a/a.go"),
            "package a\n\nfunc Add(x, y int) int { return x + y }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("a/a_test.go"),
            "package a\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("b/b.go"),
            "package b\n\nfunc Mul(x, y int) int { return x * y }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("b/b_test.go"),
            "package b\n\nimport \"testing\"\n\nfunc TestMul(t *testing.T) {}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("c/c.go"),
            "package c\n\nimport _ \"embed\"\n\n//go:embed data/*.txt\nvar msg string\n\nfunc Msg() string { return msg }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("c/c_test.go"),
            "package c\n\nimport \"testing\"\n\nfunc TestMsg(t *testing.T) {}\n",
        )
        .unwrap();
        std::fs::write(root.join("c/data/hello.txt"), "hello\n").unwrap();
        std::fs::write(
            root.join("internal/text/text.go"),
            "package text\n\nfunc S() string { return \"ok\" }\n",
        )
        .unwrap();
        std::fs::write(root.join("testdata/fixture.txt"), "fixture-v1\n").unwrap();
    }

    fn direct_plan_cache_file(adapter: &GoAdapter, env: &ChildEnv, xdg: &Utf8Path) -> Utf8PathBuf {
        let key = adapter.direct_plan_cache_key_for(env).unwrap();
        xdg.join("vci")
            .join(GO_DIRECT_PLAN_CACHE_BUCKET)
            .join(format!("{key}.json"))
    }

    #[test]
    fn direct_plan_cache_warm_hit_partial_hit_and_zero_spawns() {
        let tmp = tempfile::tempdir().unwrap();
        let base = utf8_dir(&tmp);
        let proj = base.join("proj");
        let xdg = base.join("xdg");
        let home = base.join("home");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        create_sample_go_module(&proj);
        wait_past_racy_window();

        let env = isolated_env(&xdg, &home, &[]);
        let a1 = GoAdapter::new(&proj);
        let cache_file = direct_plan_cache_file(&a1, &env, &xdg);
        assert!(
            !cache_file.exists(),
            "cache file must not exist before cold run"
        );

        let files1 = a1.list_test_files(&env).unwrap();
        let versions1 = a1.tool_versions_with_env(&env).unwrap();
        let ext1 = a1.installed_externals(&env).unwrap().unwrap();
        assert_eq!(
            a1.spawns.load(Ordering::SeqCst),
            0,
            "cold direct path must use 0 spawns"
        );
        assert!(
            cache_file.is_file(),
            "cold run must persist go-direct-plan-v1 cache"
        );
        assert_eq!(files1.len(), 3);

        // Fresh adapter must hit all three sections from XDG with 0 spawns and exact parity.
        let a2 = GoAdapter::new(&proj);
        let loaded = a2
            .try_load_direct_plan_cached(&env)
            .expect("warm run must hit go-direct-plan-v1");
        assert!(
            loaded.externals.is_some(),
            "warm hit must validate externals_section"
        );
        assert!(loaded.scan.is_some(), "warm hit must validate scan_section");
        assert!(loaded.test_dirs_abs.is_some());

        let files2 = a2.list_test_files(&env).unwrap();
        let versions2 = a2.tool_versions_with_env(&env).unwrap();
        let ext2 = a2.installed_externals(&env).unwrap().unwrap();
        assert_eq!(
            a2.spawns.load(Ordering::SeqCst),
            0,
            "warm hit must use 0 spawns"
        );
        assert_eq!(files1, files2);
        assert_eq!(versions1.runner, versions2.runner);
        assert_eq!(versions1.go_env, versions2.go_env);
        assert_eq!(versions1.go_arch_level, versions2.go_arch_level);
        assert_eq!(versions1.go_work, versions2.go_work);
        assert_eq!(ext1, ext2);

        // Partial hit: editing a `.go` file invalidates ONLY `scan_section`;
        // `env_section` and `externals_section` remain valid (0 ELF/GOROOT reads).
        std::fs::write(
            proj.join("a/a.go"),
            "package a\n\nfunc Add(x, y int) int { return x + y + 1 }\n",
        )
        .unwrap();
        wait_past_racy_window();

        let a3 = GoAdapter::new(&proj);
        let partial = a3
            .try_load_direct_plan_cached(&env)
            .expect("env_section must still hit on .go edit");
        assert!(
            partial.externals.is_some(),
            "externals_section must still hit on .go edit"
        );
        assert!(
            partial.scan.is_none(),
            "scan_section must invalidate on .go edit"
        );
        let files3 = a3.list_test_files(&env).unwrap();
        assert_eq!(a3.spawns.load(Ordering::SeqCst), 0);
        assert_eq!(files3, files1);

        // After partial refresh, a fresh adapter hits all 3 sections again.
        let a4 = GoAdapter::new(&proj);
        let refreshed = a4
            .try_load_direct_plan_cached(&env)
            .expect("refreshed cache must hit");
        assert!(refreshed.scan.is_some(), "refreshed scan_section must hit");
        assert!(refreshed.externals.is_some());
    }

    #[test]
    fn direct_plan_cache_invalidates_on_file_dir_embed_gomod_vendor_and_gowork_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let base = utf8_dir(&tmp);
        let parent = base.join("workspace");
        let proj = parent.join("proj");
        let xdg = base.join("xdg");
        let home = base.join("home");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        create_sample_go_module(&proj);
        wait_past_racy_window();

        let env = isolated_env(&xdg, &home, &[]);
        let prime = |p: &Utf8Path| {
            wait_past_racy_window();
            let a = GoAdapter::new(p);
            let files = a.list_test_files(&env).unwrap();
            assert_eq!(a.spawns.load(Ordering::SeqCst), 0);
            files
        };
        assert_eq!(prime(&proj).len(), 3);

        // 1. Add a new package dir with a `_test.go` file -> invalidates scan_section.
        std::fs::create_dir_all(proj.join("d")).unwrap();
        std::fs::write(
            proj.join("d/d_test.go"),
            "package d\n\nimport \"testing\"\n\nfunc TestD(t *testing.T) {}\n",
        )
        .unwrap();
        wait_past_racy_window();
        let a = GoAdapter::new(&proj);
        let p = a.try_load_direct_plan_cached(&env).expect("env still hits");
        assert!(p.scan.is_none(), "adding dir must invalidate scan_section");
        let files = a.list_test_files(&env).unwrap();
        assert_eq!(files.len(), 4);
        assert!(files.iter().any(|f| f.abs == proj.join("d")));

        // 2. Rename package dir `d` -> `e` -> invalidates scan_section.
        std::fs::rename(proj.join("d"), proj.join("e")).unwrap();
        wait_past_racy_window();
        let a = GoAdapter::new(&proj);
        assert!(
            a.try_load_direct_plan_cached(&env)
                .is_some_and(|p| p.scan.is_none()),
            "renaming dir must invalidate scan_section"
        );
        let files = a.list_test_files(&env).unwrap();
        assert_eq!(files.len(), 4);
        assert!(files.iter().any(|f| f.abs == proj.join("e")));
        assert!(!files.iter().any(|f| f.abs == proj.join("d")));

        // 3. Delete package dir `e` -> invalidates scan_section.
        std::fs::remove_dir_all(proj.join("e")).unwrap();
        wait_past_racy_window();
        let a = GoAdapter::new(&proj);
        assert!(
            a.try_load_direct_plan_cached(&env)
                .is_some_and(|p| p.scan.is_none()),
            "deleting dir must invalidate scan_section"
        );
        assert_eq!(a.list_test_files(&env).unwrap().len(), 3);

        // 4. Add/remove file in `//go:embed` dir (`c/data`) -> invalidates scan_section.
        std::fs::write(proj.join("c/data/extra.txt"), "extra\n").unwrap();
        wait_past_racy_window();
        let a = GoAdapter::new(&proj);
        assert!(
            a.try_load_direct_plan_cached(&env)
                .is_some_and(|p| p.scan.is_none()),
            "mutating embed dir must invalidate scan_section"
        );
        assert_eq!(a.list_test_files(&env).unwrap().len(), 3);

        // 5. Unrelated sibling file in strict ancestor dir (like `/tmp` churn)
        //    must STILL hit cache cleanly (negative ancestor go.work resilience).
        std::fs::write(parent.join("unrelated.txt"), "churn\n").unwrap();
        wait_past_racy_window();
        let a = GoAdapter::new(&proj);
        let hit = a
            .try_load_direct_plan_cached(&env)
            .expect("unrelated sibling churn in ancestor dir must still hit");
        assert!(hit.scan.is_some());
        assert!(hit.externals.is_some());

        // 6. Creating `go.work` in strict ancestor dir MUST invalidate `env_section`.
        std::fs::write(parent.join("go.work"), "go 1.22\n\nuse ./proj\n").unwrap();
        wait_past_racy_window();
        let a = GoAdapter::new(&proj);
        assert!(
            a.try_load_direct_plan_cached(&env).is_none(),
            "ancestor go.work creation must invalidate env_section"
        );
        std::fs::remove_file(parent.join("go.work")).unwrap();
        assert_eq!(prime(&proj).len(), 3);

        // 7. Creating `go.work` in `project_dir` itself MUST invalidate `env_section`.
        std::fs::write(proj.join("go.work"), "go 1.22\n\nuse .\n").unwrap();
        wait_past_racy_window();
        let a = GoAdapter::new(&proj);
        assert!(
            a.try_load_direct_plan_cached(&env).is_none(),
            "project_dir/go.work creation must invalidate env_section"
        );
        std::fs::remove_file(proj.join("go.work")).unwrap();
        assert_eq!(prime(&proj).len(), 3);

        // 8. Creating `vendor/` in `project_dir` MUST invalidate externals and scan.
        std::fs::create_dir_all(proj.join("vendor")).unwrap();
        wait_past_racy_window();
        let a = GoAdapter::new(&proj);
        let after_vendor = a.try_load_direct_plan_cached(&env);
        assert!(
            after_vendor.as_ref().is_none_or(|p| p.externals.is_none()),
            "vendor dir must invalidate externals_section"
        );
        assert!(
            after_vendor.as_ref().is_none_or(|p| p.scan.is_none()),
            "vendor dir must invalidate scan_section"
        );
        std::fs::remove_dir_all(proj.join("vendor")).unwrap();
        assert_eq!(prime(&proj).len(), 3);

        // 9. Editing `go.mod` MUST invalidate `env_section`.
        std::fs::write(
            proj.join("go.mod"),
            "module example.com/testmod-renamed\n\ngo 1.22\n",
        )
        .unwrap();
        wait_past_racy_window();
        let a = GoAdapter::new(&proj);
        assert!(
            a.try_load_direct_plan_cached(&env).is_none(),
            "editing go.mod must invalidate env_section"
        );
    }

    #[cfg(unix)]
    #[test]
    fn direct_plan_cache_fails_closed_on_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let base = utf8_dir(&tmp);
        let parent = base.join("ws");
        let proj = parent.join("proj");
        let outside = base.join("outside");
        let xdg = base.join("xdg");
        let home = base.join("home");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        create_sample_go_module(&proj);

        let env = isolated_env(&xdg, &home, &[]);
        let prime = || {
            wait_past_racy_window();
            let a = GoAdapter::new(&proj);
            assert_eq!(a.list_test_files(&env).unwrap().len(), 3);
            let check = GoAdapter::new(&proj);
            assert!(
                check
                    .try_load_direct_plan_cached(&env)
                    .is_some_and(|p| p.scan.is_some() && p.externals.is_some())
            );
        };
        prime();

        // 1. Replace `.go` file with a symlink -> scan_section must invalidate.
        let ext_go = outside.join("a.go");
        std::fs::write(
            &ext_go,
            "package a\n\nfunc Add(x, y int) int { return x + y }\n",
        )
        .unwrap();
        std::fs::remove_file(proj.join("a/a.go")).unwrap();
        symlink(&ext_go, proj.join("a/a.go")).unwrap();
        wait_past_racy_window();
        let a = GoAdapter::new(&proj);
        assert!(
            a.try_load_direct_plan_cached(&env)
                .is_none_or(|p| p.scan.is_none()),
            "symlinked .go file must invalidate scan_section"
        );
        std::fs::remove_file(proj.join("a/a.go")).unwrap();
        std::fs::copy(&ext_go, proj.join("a/a.go")).unwrap();
        prime();

        // 2. Replace package dir `b` with a symlink -> scan_section must invalidate.
        let ext_b = outside.join("b_real");
        std::fs::rename(proj.join("b"), &ext_b).unwrap();
        symlink(&ext_b, proj.join("b")).unwrap();
        wait_past_racy_window();
        let a = GoAdapter::new(&proj);
        assert!(
            a.try_load_direct_plan_cached(&env)
                .is_none_or(|p| p.scan.is_none()),
            "symlinked package dir must invalidate scan_section"
        );
        std::fs::remove_file(proj.join("b")).unwrap();
        std::fs::rename(&ext_b, proj.join("b")).unwrap();
        prime();

        // 3. Replace embed file `c/data/hello.txt` with a symlink -> scan_section must invalidate.
        let ext_txt = outside.join("hello.txt");
        std::fs::write(&ext_txt, "hello\n").unwrap();
        std::fs::remove_file(proj.join("c/data/hello.txt")).unwrap();
        symlink(&ext_txt, proj.join("c/data/hello.txt")).unwrap();
        wait_past_racy_window();
        let a = GoAdapter::new(&proj);
        assert!(
            a.try_load_direct_plan_cached(&env)
                .is_none_or(|p| p.scan.is_none()),
            "symlinked embed file must invalidate scan_section"
        );
        std::fs::remove_file(proj.join("c/data/hello.txt")).unwrap();
        std::fs::copy(&ext_txt, proj.join("c/data/hello.txt")).unwrap();
        prime();

        // 4. Replace `go.mod` with a symlink -> env_section must invalidate.
        let ext_mod = outside.join("go.mod");
        std::fs::copy(proj.join("go.mod"), &ext_mod).unwrap();
        std::fs::remove_file(proj.join("go.mod")).unwrap();
        symlink(&ext_mod, proj.join("go.mod")).unwrap();
        wait_past_racy_window();
        let a = GoAdapter::new(&proj);
        assert!(
            a.try_load_direct_plan_cached(&env).is_none(),
            "symlinked go.mod must invalidate env_section"
        );
        std::fs::remove_file(proj.join("go.mod")).unwrap();
        std::fs::copy(&ext_mod, proj.join("go.mod")).unwrap();
        prime();

        // 5. Symlinked ancestor `go.work` -> env_section must invalidate.
        let ext_work = outside.join("go.work");
        std::fs::write(&ext_work, "go 1.22\n\nuse ./proj\n").unwrap();
        symlink(&ext_work, parent.join("go.work")).unwrap();
        wait_past_racy_window();
        let a = GoAdapter::new(&proj);
        assert!(
            a.try_load_direct_plan_cached(&env).is_none(),
            "symlinked ancestor go.work must invalidate env_section"
        );
        std::fs::remove_file(parent.join("go.work")).unwrap();
        prime();

        // 6. Symlinked `vendor` -> externals and scan must invalidate.
        let ext_vendor = outside.join("vendor_dir");
        std::fs::create_dir_all(&ext_vendor).unwrap();
        symlink(&ext_vendor, proj.join("vendor")).unwrap();
        wait_past_racy_window();
        let a = GoAdapter::new(&proj);
        let v = a.try_load_direct_plan_cached(&env);
        assert!(v.as_ref().is_none_or(|p| p.externals.is_none()));
        assert!(v.as_ref().is_none_or(|p| p.scan.is_none()));
    }

    #[test]
    fn direct_plan_cache_respects_recheck_and_disable_flags() {
        let tmp = tempfile::tempdir().unwrap();
        let base = utf8_dir(&tmp);
        let proj = base.join("proj");
        let xdg = base.join("xdg");
        let home = base.join("home");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        create_sample_go_module(&proj);
        wait_past_racy_window();

        // With VCI_PLAN_RECHECK=1, cold run must NOT write XDG cache.
        let recheck_env = isolated_env(&xdg, &home, &[("VCI_PLAN_RECHECK", "1")]);
        let a1 = GoAdapter::new(&proj);
        assert_eq!(a1.list_test_files(&recheck_env).unwrap().len(), 3);
        let bucket_dir = xdg.join("vci").join(GO_DIRECT_PLAN_CACHE_BUCKET);
        assert!(
            !bucket_dir.exists() || std::fs::read_dir(&bucket_dir).unwrap().next().is_none(),
            "VCI_PLAN_RECHECK=1 must not write go-direct-plan-v1"
        );

        // With VCI_GO_PROBE_CACHE=0, cold run must NOT write XDG cache.
        let disabled_env = isolated_env(&xdg, &home, &[(GO_PROBE_CACHE_ENV, "0")]);
        let a2 = GoAdapter::new(&proj);
        assert_eq!(a2.list_test_files(&disabled_env).unwrap().len(), 3);
        assert!(
            !bucket_dir.exists() || std::fs::read_dir(&bucket_dir).unwrap().next().is_none(),
            "VCI_GO_PROBE_CACHE=0 must not write go-direct-plan-v1"
        );

        // Prime normal cache, then verify VCI_PLAN_RECHECK=1 and VCI_GO_PROBE_CACHE=0 bypass reads.
        let normal_env = isolated_env(&xdg, &home, &[]);
        let a3 = GoAdapter::new(&proj);
        assert_eq!(a3.list_test_files(&normal_env).unwrap().len(), 3);
        assert!(direct_plan_cache_file(&a3, &normal_env, &xdg).is_file());

        let a4 = GoAdapter::new(&proj);
        assert!(a4.try_load_direct_plan_cached(&recheck_env).is_none());
        let a5 = GoAdapter::new(&proj);
        assert!(a5.try_load_direct_plan_cached(&disabled_env).is_none());
    }

    #[test]
    fn direct_plan_cache_recovers_from_corrupted_and_tampered_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let base = utf8_dir(&tmp);
        let proj = base.join("proj");
        let xdg = base.join("xdg");
        let home = base.join("home");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        create_sample_go_module(&proj);
        wait_past_racy_window();

        let env = isolated_env(&xdg, &home, &[]);
        let a1 = GoAdapter::new(&proj);
        assert_eq!(a1.list_test_files(&env).unwrap().len(), 3);
        let cache_file = direct_plan_cache_file(&a1, &env, &xdg);
        assert!(cache_file.is_file());

        // 1. Corrupt file with truncated garbage -> miss & clean recovery overwrite.
        std::fs::write(&cache_file, b"{not valid json").unwrap();
        let a2 = GoAdapter::new(&proj);
        assert!(a2.try_load_direct_plan_cached(&env).is_none());
        assert_eq!(a2.list_test_files(&env).unwrap().len(), 3);
        let a3 = GoAdapter::new(&proj);
        assert!(
            a3.try_load_direct_plan_cached(&env)
                .is_some_and(|p| p.scan.is_some()),
            "corrupted cache must be atomically repaired"
        );

        // 2. Read valid entry and unit-test schema/project_dir/path-traversal rejection.
        let key = a3.direct_plan_cache_key_for(&env).unwrap();
        let dir = xdg.join("vci").join(GO_DIRECT_PLAN_CACHE_BUCKET);
        let valid_entry =
            read_checked_cache::<GoDirectPlanCacheEntry>(std::slice::from_ref(&dir), &key).unwrap();

        let mut bad_schema = valid_entry.clone();
        bad_schema.schema = 999;
        assert!(validate_direct_plan_entry(&proj, OsStr::new("go"), bad_schema).is_none());

        let mut bad_proj = valid_entry.clone();
        bad_proj.project_dir = "/some/other/project".into();
        assert!(validate_direct_plan_entry(&proj, OsStr::new("go"), bad_proj).is_none());

        let mut traversal = valid_entry.clone();
        if let Some(ref mut sc) = traversal.scan_section {
            sc.test_dirs.push("../escape".into());
        }
        let res = validate_direct_plan_entry(&proj, OsStr::new("go"), traversal).unwrap();
        assert!(
            res.scan.is_none(),
            "path traversal in test_dirs must reject scan_section"
        );

        let mut missing_root = valid_entry;
        if let Some(ref mut sc) = missing_root.scan_section {
            sc.dir_stamps.retain(|(r, _)| !r.is_empty());
        }
        let res = validate_direct_plan_entry(&proj, OsStr::new("go"), missing_root).unwrap();
        assert!(
            res.scan.is_none(),
            "missing root stamp must reject scan_section"
        );
    }

    #[test]
    fn racy_timestamp_guard_rejects_future_fresh_and_coarse_timestamps() {
        let now = (1_700_000_000i64, 500_000_000u32);
        let mk = |ms: i64, mn: u32, cs: i64, cn: u32| StatFingerprint {
            dev: 1,
            ino: 2,
            size: 10,
            mtime_sec: ms,
            mtime_nsec: mn,
            ctime_sec: cs,
            ctime_nsec: cn,
            mode: 0o100644,
        };
        // Stable fine timestamp (100 ms old).
        assert!(stat_is_stable_for_cache(
            &mk(now.0, 400_000_000, now.0, 400_000_000),
            now
        ));
        // Too-fresh fine timestamp (5 ms old < 20 ms).
        assert!(!stat_is_stable_for_cache(
            &mk(now.0, 495_000_000, now.0, 400_000_000),
            now
        ));
        // Future mtime rejected.
        assert!(!stat_is_stable_for_cache(
            &mk(now.0 + 1, 1, now.0, 400_000_000),
            now
        ));
        // Future ctime rejected.
        assert!(!stat_is_stable_for_cache(
            &mk(now.0, 400_000_000, now.0 + 1, 1),
            now
        ));
        // Coarse timestamp (nsec == 0): 1s old rejected, 2s old accepted.
        assert!(!stat_is_stable_for_cache(
            &mk(now.0 - 1, 0, now.0 - 2, 0),
            now
        ));
        assert!(stat_is_stable_for_cache(
            &mk(now.0 - 2, 0, now.0 - 2, 0),
            now
        ));
    }

    #[test]
    fn tree_digest_cache_hits_matches_live_and_invalidates_soundly() {
        let tmp = tempfile::tempdir().unwrap();
        let base = utf8_dir(&tmp);
        let proj = base.join("proj");
        let xdg = base.join("xdg");
        let home = base.join("home");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        create_sample_go_module(&proj);
        wait_past_racy_window();

        let env = isolated_env(&xdg, &home, &[]);
        let recheck_env = isolated_env(&xdg, &home, &[("VCI_PLAN_RECHECK", "1")]);
        let adapter = GoAdapter::new(&proj);

        for kind in [GoTreeDigestKind::ModuleList, GoTreeDigestKind::Deps] {
            let live = match kind {
                GoTreeDigestKind::ModuleList => go_module_tree_digest(&proj).unwrap(),
                GoTreeDigestKind::Deps => go_deps_tree_digest(&proj).unwrap(),
            };
            // Cold compute writes cache and matches live digest bit-for-bit.
            assert!(
                read_tree_digest_cache(&env, &proj, &proj, kind, Vec::new).is_none(),
                "cold cache must miss"
            );
            let computed = adapter.tree_digest_cached(&env, kind).unwrap();
            assert_eq!(computed, live);

            // Warm read hits XDG cache and matches live digest.
            let hit = read_tree_digest_cache(&env, &proj, &proj, kind, Vec::new)
                .expect("warm tree-digest cache must hit");
            assert_eq!(hit, live);

            // VCI_PLAN_RECHECK=1 bypasses tree-digest cache.
            assert!(read_tree_digest_cache(&recheck_env, &proj, &proj, kind, Vec::new).is_none());
        }

        // Editing a `.go` file invalidates BOTH tree-digest kinds.
        std::fs::write(
            proj.join("a/a.go"),
            "package a\n\nfunc Add(x, y int) int { return x + y + 42 }\n",
        )
        .unwrap();
        wait_past_racy_window();
        assert!(
            read_tree_digest_cache(&env, &proj, &proj, GoTreeDigestKind::ModuleList, Vec::new)
                .is_none()
        );
        assert!(
            read_tree_digest_cache(&env, &proj, &proj, GoTreeDigestKind::Deps, Vec::new).is_none()
        );
        // Re-prime both.
        let d_list = adapter
            .tree_digest_cached(&env, GoTreeDigestKind::ModuleList)
            .unwrap();
        let d_deps = adapter
            .tree_digest_cached(&env, GoTreeDigestKind::Deps)
            .unwrap();
        assert_eq!(d_list, go_module_tree_digest(&proj).unwrap());
        assert_eq!(d_deps, go_deps_tree_digest(&proj).unwrap());

        // Adding a file inside `testdata/` invalidates BOTH tree-digest kinds.
        std::fs::write(proj.join("testdata/new_fixture.txt"), "new\n").unwrap();
        wait_past_racy_window();
        assert!(
            read_tree_digest_cache(&env, &proj, &proj, GoTreeDigestKind::ModuleList, Vec::new)
                .is_none()
        );
        assert!(
            read_tree_digest_cache(&env, &proj, &proj, GoTreeDigestKind::Deps, Vec::new).is_none()
        );

        // Corrupt XDG tree-digest file recovers cleanly.
        let key = tree_digest_cache_key(&proj, GoTreeDigestKind::ModuleList);
        let cache_file = xdg
            .join("vci")
            .join(GO_TREE_DIGEST_CACHE_BUCKET)
            .join(format!("{key}.json"));
        std::fs::write(&cache_file, b"corrupt-bytes").unwrap();
        assert!(
            read_tree_digest_cache(&env, &proj, &proj, GoTreeDigestKind::ModuleList, Vec::new)
                .is_none()
        );
        let repaired = adapter
            .tree_digest_cached(&env, GoTreeDigestKind::ModuleList)
            .unwrap();
        assert_eq!(repaired, go_module_tree_digest(&proj).unwrap());
        assert_eq!(
            read_tree_digest_cache(&env, &proj, &proj, GoTreeDigestKind::ModuleList, Vec::new)
                .as_deref(),
            Some(repaired.as_str())
        );

        // Symlink inside `testdata/` fails closed (`None` from both cache & live).
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(proj.join("go.mod"), proj.join("testdata/link.txt"))
                .unwrap();
            wait_past_racy_window();
            assert!(
                read_tree_digest_cache(&env, &proj, &proj, GoTreeDigestKind::ModuleList, Vec::new)
                    .is_none()
            );
            assert!(
                adapter
                    .tree_digest_cached(&env, GoTreeDigestKind::ModuleList)
                    .is_none()
            );
        }
    }

    #[test]
    fn direct_plan_cache_concurrent_parallel_stress() {
        let tmp = tempfile::tempdir().unwrap();
        let base = utf8_dir(&tmp);
        let proj = base.join("proj");
        let xdg = base.join("xdg");
        let home = base.join("home");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        create_sample_go_module(&proj);
        wait_past_racy_window();

        let env = isolated_env(&xdg, &home, &[]);
        let expected = GoAdapter::new(&proj).list_test_files(&env).unwrap();

        std::thread::scope(|s| {
            let handles: Vec<_> = (0..16)
                .map(|_| {
                    let proj = &proj;
                    let env = &env;
                    s.spawn(move || {
                        let a = GoAdapter::new(proj);
                        let files = a.list_test_files(env).unwrap();
                        let versions = a.tool_versions_with_env(env).unwrap();
                        let exts = a.installed_externals(env).unwrap().unwrap();
                        assert_eq!(a.spawns.load(Ordering::SeqCst), 0);
                        (files, versions.runner, exts)
                    })
                })
                .collect();
            for h in handles {
                let (files, runner, exts) = h.join().unwrap();
                assert_eq!(files, expected);
                assert!(!runner.is_empty());
                assert!(exts.is_empty());
            }
        });
    }

    #[cfg(unix)]
    #[test]
    fn direct_plan_cache_go_sum_dep_and_symlinked_go_bin_invalidations() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let base = utf8_dir(&tmp);
        let proj = base.join("proj");
        let xdg = base.join("xdg");
        let home = base.join("home");
        let modcache = base.join("gomodcache");
        let bin_dir = base.join("bin");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();
        create_sample_go_module(&proj);

        // Add a local cached external dependency in `gomodcache` with a valid
        // go.sum h1 hash so `direct_externals` resolves with 0 spawns.
        let dep_dir = modcache.join("cache/download/example.com/dep/@v");
        std::fs::create_dir_all(&dep_dir).unwrap();
        let dep_mod = b"module example.com/dep\n\ngo 1.22\n";
        std::fs::write(dep_dir.join("v1.0.0.mod"), dep_mod).unwrap();
        std::fs::write(
            dep_dir.join("v1.0.0.info"),
            r#"{"Version":"v1.0.0","Time":"2026-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        let h1 = crate::golang::golist::gomod_h1_hash(dep_mod);
        std::fs::write(
            proj.join("go.mod"),
            "module example.com/testmod\n\ngo 1.22\n\nrequire example.com/dep v1.0.0\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("go.sum"),
            format!("example.com/dep v1.0.0/go.mod {h1}\n"),
        )
        .unwrap();

        // Put a symlink to the real `go` binary in `bin_dir` at the front of PATH.
        let real_go = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .map(|d| d.join("go"))
            .find(|p| p.is_file())
            .expect("go binary must be on PATH");
        let link_go = bin_dir.join("go");
        symlink(&real_go, &link_go).unwrap();
        let custom_path = format!("{}:{}", bin_dir, std::env::var("PATH").unwrap_or_default());
        wait_past_racy_window();

        let env = isolated_env(
            &xdg,
            &home,
            &[
                ("GOMODCACHE", modcache.as_str()),
                ("PATH", custom_path.as_str()),
            ],
        );

        let a1 = GoAdapter::new(&proj);
        assert_eq!(a1.list_test_files(&env).unwrap().len(), 3);
        let exts1 = a1.installed_externals(&env).unwrap().unwrap();
        assert_eq!(
            exts1.get("example.com/dep"),
            Some(&vec!["v1.0.0".to_owned()])
        );
        assert_eq!(a1.spawns.load(Ordering::SeqCst), 0);

        // Warm hit on fresh adapter validates go.sum, .info, .mod, and symlinked go bin.
        let a2 = GoAdapter::new(&proj);
        let warm = a2
            .try_load_direct_plan_cached(&env)
            .expect("warm cache with dep + symlinked go bin must hit");
        assert!(warm.externals.is_some());
        assert!(warm.scan.is_some());

        // 1. Editing `go.sum` invalidates `externals_section` while keeping `env_section` valid.
        std::fs::write(
            proj.join("go.sum"),
            format!("example.com/dep v1.0.0/go.mod {h1}\n# extra line\n"),
        )
        .unwrap();
        wait_past_racy_window();
        let a3 = GoAdapter::new(&proj);
        let after_sum = a3
            .try_load_direct_plan_cached(&env)
            .expect("env_section must still hit on go.sum edit");
        assert!(
            after_sum.externals.is_none(),
            "go.sum edit must invalidate externals_section"
        );
        // Restore go.sum and re-prime.
        std::fs::write(
            proj.join("go.sum"),
            format!("example.com/dep v1.0.0/go.mod {h1}\n"),
        )
        .unwrap();
        wait_past_racy_window();
        assert_eq!(
            GoAdapter::new(&proj).list_test_files(&env).unwrap().len(),
            3
        );

        // 2. Retargeting symlinked `go` binary to a different file invalidates `env_section`.
        let fake_go = base.join("fake_go");
        std::fs::write(&fake_go, b"#!/bin/sh\nexit 1\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&fake_go, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::remove_file(&link_go).unwrap();
        symlink(&fake_go, &link_go).unwrap();
        wait_past_racy_window();
        let a4 = GoAdapter::new(&proj);
        assert!(
            a4.try_load_direct_plan_cached(&env).is_none(),
            "retargeted symlinked go binary must invalidate env_section"
        );
    }
}
