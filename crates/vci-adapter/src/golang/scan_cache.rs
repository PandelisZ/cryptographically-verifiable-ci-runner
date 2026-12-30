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

#[cfg(not(target_os = "linux"))]
use crate::cache_util::stat_fingerprint_from_meta;
use crate::cache_util::{
    StatFingerprint, env_var_ref, probe_cache_disabled, read_checked_cache, write_checked_cache,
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
    if env.is_some() && crate::cache_util::env_var_is_on(env, PLAN_RECHECK_ENV) {
        return true;
    }
    crate::cache_util::env_var_is_on(&None, PLAN_RECHECK_ENV)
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
    let base: PathBuf = if let Some(xdg) = env_var_ref(env, "XDG_CACHE_HOME") {
        let p = Path::new(&*xdg);
        if !p.is_absolute() {
            return None;
        }
        p.to_path_buf()
    } else if cfg!(windows) {
        let v = env_var_ref(env, "LOCALAPPDATA")?;
        let p = Path::new(&*v);
        if !p.is_absolute() {
            return None;
        }
        p.to_path_buf()
    } else {
        let v = env_var_ref(env, "HOME")?;
        let home = Path::new(&*v);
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

#[cfg(test)]
fn verify_regular_non_symlink(path: &Path, expected: &StatFingerprint, now: (i64, u32)) -> bool {
    match super::wave::GoWaveLstat::probe_live(path) {
        super::wave::GoWaveLstat::RegularFile { fp, .. } => {
            fp == *expected && stat_is_stable_for_cache(&fp, now)
        }
        _ => false,
    }
}

fn verify_regular_non_symlink_rel(
    project_dir: &Utf8Path,
    rel: &str,
    expected: &StatFingerprint,
    now: (i64, u32),
) -> bool {
    let snap = super::wave::snapshot_wave_is_active();
    let probe = if snap {
        let abs = project_dir.join(rel);
        if let Some(hit) = super::wave::get_lstat_if_cached(abs.as_std_path()) {
            hit
        } else {
            let live = super::dirfd_scope::lstat_rel_from_root(rel)
                .unwrap_or_else(|| super::wave::GoWaveLstat::probe_live(abs.as_std_path()));
            super::wave::record_lstat_if_active(abs.as_std_path(), &live);
            live
        }
    } else {
        super::dirfd_scope::lstat_rel_from_root(rel).unwrap_or_else(|| {
            super::wave::GoWaveLstat::probe_live(project_dir.join(rel).as_std_path())
        })
    };
    match probe {
        super::wave::GoWaveLstat::RegularFile { fp, .. } => {
            fp == *expected && stat_is_stable_for_cache(&fp, now)
        }
        _ => false,
    }
}

#[cfg(test)]
fn verify_dir_non_symlink(path: &Path, expected: &StatFingerprint, now: (i64, u32)) -> bool {
    match super::wave::GoWaveLstat::probe_live(path) {
        super::wave::GoWaveLstat::Dir(cur) => {
            cur == *expected && stat_is_stable_for_cache(&cur, now)
        }
        _ => false,
    }
}

fn verify_dir_non_symlink_rel(
    project_dir: &Utf8Path,
    rel: &str,
    expected: &StatFingerprint,
    now: (i64, u32),
) -> bool {
    let snap = super::wave::snapshot_wave_is_active();
    let probe = if snap {
        let abs = project_dir.join(rel);
        if let Some(hit) = super::wave::get_lstat_if_cached(abs.as_std_path()) {
            hit
        } else {
            let live = super::dirfd_scope::lstat_rel_from_root(rel)
                .unwrap_or_else(|| super::wave::GoWaveLstat::probe_live(abs.as_std_path()));
            super::wave::record_lstat_if_active(abs.as_std_path(), &live);
            live
        }
    } else {
        super::dirfd_scope::lstat_rel_from_root(rel).unwrap_or_else(|| {
            super::wave::GoWaveLstat::probe_live(project_dir.join(rel).as_std_path())
        })
    };
    match probe {
        super::wave::GoWaveLstat::Dir(cur) => {
            cur == *expected && stat_is_stable_for_cache(&cur, now)
        }
        _ => false,
    }
}

fn verify_absent_non_symlink(path: &Path) -> bool {
    matches!(
        super::wave::wave_lstat_shared(path),
        super::wave::GoWaveLstat::NotFound
    )
}

fn verify_absent_non_symlink_rel(project_dir: &Utf8Path, rel: &str) -> bool {
    let snap = super::wave::snapshot_wave_is_active();
    let probe = if snap {
        let abs = project_dir.join(rel);
        if let Some(hit) = super::wave::get_lstat_if_cached(abs.as_std_path()) {
            hit
        } else {
            let live = super::dirfd_scope::lstat_rel_from_root(rel)
                .unwrap_or_else(|| super::wave::GoWaveLstat::probe_live(abs.as_std_path()));
            super::wave::record_lstat_if_active(abs.as_std_path(), &live);
            live
        }
    } else {
        super::dirfd_scope::lstat_rel_from_root(rel).unwrap_or_else(|| {
            super::wave::GoWaveLstat::probe_live(project_dir.join(rel).as_std_path())
        })
    };
    matches!(probe, super::wave::GoWaveLstat::NotFound)
}

fn verify_regular_non_symlink_shared(
    path: &Path,
    expected: &StatFingerprint,
    now: (i64, u32),
) -> bool {
    match super::wave::wave_lstat_shared(path) {
        super::wave::GoWaveLstat::RegularFile { fp, .. } => {
            fp == *expected && stat_is_stable_for_cache(&fp, now)
        }
        _ => false,
    }
}

fn stability_is_valid(stab: super::wave::WarmStampStability, now: (i64, u32)) -> bool {
    stab.max_fine
        .is_none_or(|(sec, nsec)| timestamp_is_stable(sec, nsec, now))
        && stab
            .max_coarse_sec
            .is_none_or(|sec| timestamp_is_stable(sec, 0, now))
}

fn feed_fp(h: &mut Sha256, fp: &StatFingerprint) {
    h.update(fp.dev.to_le_bytes());
    h.update(fp.ino.to_le_bytes());
    h.update(fp.size.to_le_bytes());
    h.update(fp.mtime_sec.to_le_bytes());
    h.update(fp.mtime_nsec.to_le_bytes());
    h.update(fp.ctime_sec.to_le_bytes());
    h.update(fp.ctime_nsec.to_le_bytes());
}

fn feed_opt_fp(h: &mut Sha256, fp: Option<&StatFingerprint>) {
    match fp {
        Some(f) => {
            h.update([1]);
            feed_fp(h, f);
        }
        None => h.update([0]),
    }
}

fn feed_str(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

fn shared_warm_env_key(
    section: &DirectEnvSection,
    go_bin_name: &str,
    host_goos: &str,
    host_goarch: &str,
) -> [u8; 32] {
    let stamps = &section.stamps;
    let mut h = Sha256::new();
    h.update(b"vci-go-warm-env-v1\0");
    feed_str(&mut h, &section.goroot);
    feed_str(&mut h, go_bin_name);
    feed_str(&mut h, host_goos);
    feed_str(&mut h, host_goarch);
    feed_str(&mut h, &stamps.canon_bin);
    feed_fp(&mut h, &stamps.canon_bin_stat);
    feed_str(&mut h, &stamps.resolved_bin);
    h.update((stamps.earlier_path_dirs.len() as u64).to_le_bytes());
    for (dir, fp) in &stamps.earlier_path_dirs {
        feed_str(&mut h, dir);
        feed_opt_fp(&mut h, fp.as_ref());
    }
    match &stamps.user_go_env {
        Some((p, fp)) => {
            h.update([1]);
            feed_str(&mut h, p);
            feed_opt_fp(&mut h, fp.as_ref());
        }
        None => h.update([0]),
    }
    feed_fp(&mut h, &stamps.tool_dir_stat);
    feed_fp(&mut h, &stamps.version_stat);
    feed_fp(&mut h, &stamps.zbootstrap_stat);
    feed_opt_fp(&mut h, stamps.go_env_stat.as_ref());
    match &stamps.zdefaultcc {
        Some(zcc) => {
            h.update([1]);
            feed_fp(&mut h, &zcc.zdefaultcc_stat);
            feed_str(&mut h, &zcc.cc_name);
            h.update((zcc.checked_path_dirs.len() as u64).to_le_bytes());
            for (dir, fp) in &zcc.checked_path_dirs {
                feed_str(&mut h, dir);
                feed_opt_fp(&mut h, fp.as_ref());
            }
            match &zcc.found_cc {
                Some((cc_path, cc_fp)) => {
                    h.update([1]);
                    feed_str(&mut h, cc_path);
                    feed_fp(&mut h, cc_fp);
                }
                None => h.update([0]),
            }
        }
        None => h.update([0]),
    }
    h.finalize().into()
}

fn shared_warm_ancestors_key(ancestors: &[(String, Option<StatFingerprint>)]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"vci-go-warm-anc-v1\0");
    h.update((ancestors.len() as u64).to_le_bytes());
    for (anc, fp) in ancestors {
        feed_str(&mut h, anc);
        feed_opt_fp(&mut h, fp.as_ref());
    }
    h.finalize().into()
}

fn verify_regular_non_symlink_live(
    path: &Path,
    expected: &StatFingerprint,
    stab: &mut super::wave::WarmStampStability,
) -> bool {
    let super::wave::GoWaveLstat::RegularFile { fp: cur, .. } =
        super::wave::wave_lstat_shared(path)
    else {
        return false;
    };
    if cur != *expected {
        return false;
    }
    stab.observe(&cur);
    true
}

/// Validate a directory where a specific entry (`child_name`) must be absent.
/// Returns `Ok(true)` if the directory itself matched its cached stable stamp
/// (so we did not need to stat `child_name`), `Ok(false)` if the directory's
/// mtime changed (or had no cached stamp) and we confirmed `child_name` is
/// absent (`ENOENT`), and `Err(())` on any symlink, missing dir, or present
/// `child_name`.
fn verify_dir_without_child_live(
    dir: &Path,
    expected_dir_fp: Option<&StatFingerprint>,
    child_name: &str,
    now: (i64, u32),
    stab: &mut super::wave::WarmStampStability,
) -> Result<bool, ()> {
    let utf8_go_work_dir = (child_name == "go.work")
        .then(|| Utf8Path::from_path(dir))
        .flatten();
    if let Some(utf8_dir) = utf8_go_work_dir
        && let Some(cached) = super::wave::get_ancestor_if_cached(utf8_dir)
    {
        return match cached {
            super::wave::AncestorProbe::Dir {
                fp,
                has_go_work: false,
            } => {
                if let Some(exp) = expected_dir_fp
                    && fp == *exp
                    && stat_is_stable_for_cache(&fp, now)
                {
                    stab.observe(&fp);
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            super::wave::AncestorProbe::Dir {
                has_go_work: true, ..
            }
            | super::wave::AncestorProbe::Invalid => Err(()),
        };
    }

    let super::wave::GoWaveLstat::Dir(cur) = super::wave::wave_lstat_shared(dir) else {
        return Err(());
    };
    if let Some(exp) = expected_dir_fp
        && cur == *exp
        && stat_is_stable_for_cache(&cur, now)
    {
        stab.observe(&cur);
        if let Some(utf8_dir) = utf8_go_work_dir {
            super::wave::record_ancestor_dir_snapshot(utf8_dir, &cur, false);
        } else {
            super::wave::record_lstat_if_active(
                &dir.join(child_name),
                &super::wave::GoWaveLstat::NotFound,
            );
        }
        return Ok(true);
    }
    if verify_absent_non_symlink(&dir.join(child_name)) {
        if let Some(utf8_dir) = utf8_go_work_dir {
            super::wave::record_ancestor_dir_snapshot(utf8_dir, &cur, false);
        }
        Ok(false)
    } else {
        Err(())
    }
}

/// Like [`verify_dir_without_child_live`], but tolerates a `PATH` directory
/// that does not exist (`ENOENT`), matching `resolve_and_verify_go_binary`
/// semantics.
fn verify_path_dir_without_binary_live(
    dir: &Path,
    expected_dir_fp: Option<&StatFingerprint>,
    bin_name: &str,
    now: (i64, u32),
    stab: &mut super::wave::WarmStampStability,
) -> bool {
    match super::wave::wave_lstat_shared(dir) {
        super::wave::GoWaveLstat::NotFound => expected_dir_fp.is_none(),
        super::wave::GoWaveLstat::Symlink => {
            // Symlinked PATH entries (e.g. /bin -> /usr/bin) are common on
            // Linux; verify the target binary directly via symlink_metadata
            // on `dir/bin_name` (fail closed if anything exists there).
            verify_absent_non_symlink(&dir.join(bin_name))
        }
        super::wave::GoWaveLstat::Dir(cur) => {
            if let Some(exp) = expected_dir_fp
                && cur == *exp
                && stat_is_stable_for_cache(&cur, now)
            {
                stab.observe(&cur);
                super::wave::record_lstat_if_active(
                    &dir.join(bin_name),
                    &super::wave::GoWaveLstat::NotFound,
                );
                return true;
            }
            verify_absent_non_symlink(&dir.join(bin_name))
        }
        _ => false,
    }
}

fn verify_zdefaultcc_stamp_live(
    goroot: &Path,
    stamp: &ZDefaultCcStamp,
    now: (i64, u32),
    stab: &mut super::wave::WarmStampStability,
) -> bool {
    let zcc_path = goroot
        .join("src")
        .join("cmd")
        .join("go")
        .join("internal")
        .join("cfg")
        .join("zdefaultcc.go");
    if !verify_regular_non_symlink_live(&zcc_path, &stamp.zdefaultcc_stat, stab) {
        return false;
    }
    for (dir, fp) in &stamp.checked_path_dirs {
        if !verify_path_dir_without_binary_live(
            Path::new(dir),
            fp.as_ref(),
            &stamp.cc_name,
            now,
            stab,
        ) {
            return false;
        }
    }
    if let Some((cc_path, cc_stat)) = &stamp.found_cc {
        #[cfg(target_os = "linux")]
        let cur = match super::wave::get_lstat_if_cached(Path::new(cc_path)) {
            Some(super::wave::GoWaveLstat::RegularFile { fp, exec }) => {
                if !exec {
                    return false;
                }
                fp
            }
            Some(
                super::wave::GoWaveLstat::NotFound
                | super::wave::GoWaveLstat::Dir(_)
                | super::wave::GoWaveLstat::Other,
            ) => return false,
            Some(super::wave::GoWaveLstat::Symlink) | None => {
                let Some(fp) = crate::cache_util::stat_fingerprint(Path::new(cc_path)) else {
                    return false;
                };
                if (fp.mode & libc::S_IFMT) != libc::S_IFREG || (fp.mode & 0o111) == 0 {
                    return false;
                }
                fp
            }
        };
        #[cfg(not(target_os = "linux"))]
        let cur = match super::wave::wave_lstat_shared(Path::new(cc_path)) {
            super::wave::GoWaveLstat::RegularFile { fp, exec } => {
                #[cfg(unix)]
                if !exec {
                    return false;
                }
                #[cfg(not(unix))]
                let _ = exec;
                fp
            }
            super::wave::GoWaveLstat::Symlink => {
                let Ok(meta) = std::fs::metadata(cc_path) else {
                    return false;
                };
                if !meta.is_file() {
                    return false;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    if (meta.permissions().mode() & 0o111) == 0 {
                        return false;
                    }
                }
                stat_fingerprint_from_meta(&meta)
            }
            _ => return false,
        };
        if cur != *cc_stat {
            return false;
        }
        stab.observe(&cur);
    }
    true
}

fn validate_shared_toolchain_env_stamps_live(
    goroot: &Path,
    section: &DirectEnvSection,
    go_bin_name: &str,
    host_goos: &str,
    host_goarch: &str,
    now: (i64, u32),
) -> Option<super::wave::WarmStampStability> {
    let stamps = &section.stamps;
    let mut stab = super::wave::WarmStampStability::default();

    // 1. Validate canonical Go binary (non-symlink regular executable) WITHOUT
    //    opening or reading any bytes from the ELF/Mach-O image (`mincore == 0`).
    let cur_canon_fp = match super::wave::wave_lstat_shared(Path::new(&stamps.canon_bin)) {
        super::wave::GoWaveLstat::RegularFile { fp, exec } => {
            #[cfg(unix)]
            if !exec {
                return None;
            }
            #[cfg(not(unix))]
            let _ = exec;
            fp
        }
        _ => return None,
    };
    if cur_canon_fp != stamps.canon_bin_stat {
        return None;
    }
    stab.observe(&cur_canon_fp);

    if stamps.resolved_bin != stamps.canon_bin {
        // Symlinked `go` binary (e.g. `/usr/bin/go -> /usr/lib/go-1.22/bin/go`):
        // verify the symlink chain still resolves to the exact same inode.
        #[cfg(target_os = "linux")]
        {
            let res_fp = crate::cache_util::stat_fingerprint(Path::new(&stamps.resolved_bin))?;
            if (res_fp.mode & libc::S_IFMT) != libc::S_IFREG
                || (res_fp.mode & 0o111) == 0
                || res_fp != stamps.canon_bin_stat
            {
                return None;
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let res_meta = std::fs::metadata(&stamps.resolved_bin).ok()?;
            if !res_meta.is_file() {
                return None;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                if (res_meta.permissions().mode() & 0o111) == 0 {
                    return None;
                }
            }
            if stat_fingerprint_from_meta(&res_meta) != stamps.canon_bin_stat {
                return None;
            }
        }
    }

    // 2. Ensure no earlier PATH directory gained a shadowing `go` binary.
    for (dir, fp) in &stamps.earlier_path_dirs {
        if !verify_path_dir_without_binary_live(
            Path::new(dir),
            fp.as_ref(),
            go_bin_name,
            now,
            &mut stab,
        ) {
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
                if fp.size != 0 || !verify_regular_non_symlink_live(p, fp, &mut stab) {
                    return None;
                }
            }
        }
    }

    // 4. Guard against `/usr/local/go` newly appearing as a symlink to GOROOT.
    if section.goroot != "/usr/local/go"
        && matches!(
            super::wave::wave_lstat_shared(Path::new("/usr/local/go")),
            super::wave::GoWaveLstat::Symlink
        )
    {
        return None;
    }

    // 5. Validate GOROOT/pkg/tool/<os>_<arch>, VERSION, zbootstrap.go, go.env,
    //    and optional zdefaultcc.go + CC on PATH.
    let tool_dir = goroot
        .join("pkg")
        .join("tool")
        .join(format!("{host_goos}_{host_goarch}"));
    let cur_tool_fp = match super::wave::wave_lstat_shared(&tool_dir) {
        super::wave::GoWaveLstat::Dir(fp) => fp,
        super::wave::GoWaveLstat::Symlink => {
            #[cfg(target_os = "linux")]
            {
                let fp = crate::cache_util::stat_fingerprint(&tool_dir)?;
                if (fp.mode & libc::S_IFMT) != libc::S_IFDIR {
                    return None;
                }
                fp
            }
            #[cfg(not(target_os = "linux"))]
            {
                let tool_meta = std::fs::metadata(&tool_dir).ok()?;
                if !tool_meta.is_dir() {
                    return None;
                }
                stat_fingerprint_from_meta(&tool_meta)
            }
        }
        _ => return None,
    };
    if cur_tool_fp != stamps.tool_dir_stat {
        return None;
    }
    stab.observe(&cur_tool_fp);

    if !verify_regular_non_symlink_live(&goroot.join("VERSION"), &stamps.version_stat, &mut stab) {
        return None;
    }
    if !verify_regular_non_symlink_live(
        &goroot
            .join("src")
            .join("internal")
            .join("buildcfg")
            .join("zbootstrap.go"),
        &stamps.zbootstrap_stat,
        &mut stab,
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
            if !verify_regular_non_symlink_live(&go_env_path, fp, &mut stab) {
                return None;
            }
        }
    }
    if let Some(zcc) = &stamps.zdefaultcc
        && !verify_zdefaultcc_stamp_live(goroot, zcc, now, &mut stab)
    {
        return None;
    }

    Some(stab)
}

/// Validate `env_section` purely with `statx`/`lstat` (zero ELF reads, zero
/// `GOROOT` file reads, zero `go.mod` reads).
/// Returns `Some(root_dir_unchanged)` on success.
fn validate_env_section(
    project_dir: &Utf8Path,
    root_fp: &StatFingerprint,
    section: &DirectEnvSection,
    go_bin_name: &str,
    now: (i64, u32),
) -> Option<bool> {
    let stamps = &section.stamps;
    let goroot = Path::new(&section.goroot);
    if !goroot.is_absolute() {
        return None;
    }
    let host_goos = section.vars.get("GOOS")?.as_str();
    let host_goarch = section.vars.get("GOARCH")?.as_str();
    super::wave::register_wave_goroot(project_dir, goroot);

    // Steps 1–5 are project-independent; coalesce across concurrent Go projects
    // in the same wave into a single coarse singleflight (1 wakeup, zero
    // per-path futex churn).
    let env_key = shared_warm_env_key(section, go_bin_name, host_goos, host_goarch);
    let env_owner = super::wave::WarmEnvOwner {
        goroot: goroot.to_path_buf(),
        resolved_bin: PathBuf::from(&stamps.resolved_bin),
        user_go_env: stamps.user_go_env.as_ref().map(|(p, _)| PathBuf::from(p)),
        earlier_path_dirs: stamps
            .earlier_path_dirs
            .iter()
            .map(|(d, _)| PathBuf::from(d))
            .collect(),
    };
    let stab =
        super::wave::validate_shared_warm_env_stamps(project_dir, env_owner, env_key, || {
            validate_shared_toolchain_env_stamps_live(
                goroot,
                section,
                go_bin_name,
                host_goos,
                host_goarch,
                now,
            )
        })?;
    if !stability_is_valid(stab, now) {
        return None;
    }

    // 6. Validate ancestor chain (`project_dir` + every strict ancestor to `/`)
    //    has no `go.work` and no symlinked ancestor component.
    let expected_ancestors: Vec<&str> = project_dir.ancestors().map(Utf8Path::as_str).collect();
    if stamps.ancestor_dirs.len() != expected_ancestors.len() {
        return None;
    }
    for ((anc_str, _), expected) in stamps.ancestor_dirs.iter().zip(expected_ancestors.iter()) {
        if anc_str != expected {
            return None;
        }
    }
    // `project_dir` itself (`idx == 0`) is project-private; reuse `root_fp`
    // already verified by `open_and_store_root_dir` (`O_NOFOLLOW | O_DIRECTORY`)
    // instead of re-statting `project_dir`.
    let root_dir_unchanged = if let Some(exp) = stamps.ancestor_dirs[0].1.as_ref()
        && root_fp == exp
        && stat_is_stable_for_cache(root_fp, now)
    {
        true
    } else if verify_absent_non_symlink_rel(project_dir, "go.work") {
        false
    } else {
        return None;
    };
    // Strict ancestors (`idx >= 1`) are shared across sibling Go projects in
    // the same repo; coalesce as a single coarse wave batch.
    if let Some(parent_dir) = project_dir.parent()
        && stamps.ancestor_dirs.len() > 1
    {
        let strict_ancs = &stamps.ancestor_dirs[1..];
        let anc_key = shared_warm_ancestors_key(strict_ancs);
        let anc_stab = super::wave::validate_shared_warm_ancestors(parent_dir, anc_key, || {
            let mut st = super::wave::WarmStampStability::default();
            for (anc_str, fp) in strict_ancs {
                verify_dir_without_child_live(
                    Path::new(anc_str),
                    fp.as_ref(),
                    "go.work",
                    now,
                    &mut st,
                )
                .ok()?;
            }
            Some(st)
        })?;
        if !stability_is_valid(anc_stab, now) {
            return None;
        }
    }

    // 7. Validate project `go.mod` non-symlink regular file stamp.
    if !verify_regular_non_symlink_rel(project_dir, "go.mod", &stamps.go_mod_stat, now) {
        return None;
    }
    super::dirfd_scope::record_pre_stat(
        project_dir.join("go.mod").as_std_path(),
        stamps.go_mod_stat.clone(),
    );

    Some(root_dir_unchanged)
}

fn validate_externals_section(
    project_dir: &Utf8Path,
    section: &DirectExternalsSection,
    root_dir_unchanged: bool,
    now: (i64, u32),
) -> bool {
    if !root_dir_unchanged && !verify_absent_non_symlink_rel(project_dir, "vendor") {
        return false;
    }
    match &section.go_sum_stat {
        None => {
            if !section.dep_stamps.is_empty() || !section.modules.is_empty() {
                return false;
            }
        }
        Some(fp) => {
            if !verify_regular_non_symlink_rel(project_dir, "go.sum", fp, now) {
                return false;
            }
            super::dirfd_scope::record_pre_stat(
                project_dir.join("go.sum").as_std_path(),
                fp.clone(),
            );
        }
    }
    for dep in &section.dep_stamps {
        if !verify_regular_non_symlink_shared(Path::new(&dep.info_path), &dep.info_stat, now) {
            return false;
        }
        if !verify_regular_non_symlink_shared(Path::new(&dep.mod_path), &dep.mod_stat, now) {
            return false;
        }
        super::dirfd_scope::record_pre_stat(Path::new(&dep.mod_path), dep.mod_stat.clone());
    }
    true
}

fn validate_scan_section(
    project_dir: &Utf8Path,
    root_fp: &StatFingerprint,
    section: &GoPkgScanSection,
    now: (i64, u32),
) -> Option<Vec<Utf8PathBuf>> {
    let seed_verified = |verified_dirs: usize, verified_files: usize| {
        for (rel, fp) in &section.dir_stamps[..verified_dirs] {
            let p = if rel.is_empty() {
                project_dir.to_owned()
            } else {
                project_dir.join(rel)
            };
            super::dirfd_scope::record_pre_stat(p.as_std_path(), fp.clone());
        }
        for (rel, fp) in &section.file_stamps[..verified_files] {
            super::dirfd_scope::record_pre_stat(project_dir.join(rel).as_std_path(), fp.clone());
        }
    };

    // Require `""` (project_dir) to be present in `dir_stamps` so any root-dir
    // add/remove/rename invalidates the scan. Reuse `root_fp` already verified
    // by `open_and_store_root_dir` (`O_NOFOLLOW | O_DIRECTORY`).
    let mut saw_root = false;
    for (dir_idx, (rel, fp)) in section.dir_stamps.iter().enumerate() {
        if rel.is_empty() {
            saw_root = true;
            if root_fp != fp || !stat_is_stable_for_cache(fp, now) {
                seed_verified(dir_idx, 0);
                return None;
            }
            continue;
        }
        if !is_clean_cache_rel_path(rel) {
            return None;
        }
        if !verify_dir_non_symlink_rel(project_dir, rel, fp, now) {
            seed_verified(dir_idx, 0);
            return None;
        }
    }
    if !saw_root {
        return None;
    }
    for (file_idx, (rel, fp)) in section.file_stamps.iter().enumerate() {
        if !is_clean_cache_rel_path(rel) {
            return None;
        }
        if !verify_regular_non_symlink_rel(project_dir, rel, fp, now) {
            seed_verified(section.dir_stamps.len(), file_idx);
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
    let _dirfd_scope = super::dirfd_scope::GoDirFdScope::enter();
    let root_fp = super::dirfd_scope::open_and_store_root_dir(project_dir.as_std_path())?;
    let go_bin_name = Path::new(go_bin)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("go");
    let root_dir_unchanged =
        validate_env_section(project_dir, &root_fp, &entry.env_section, go_bin_name, now)?;

    if let Some(gmc) = entry.env_section.vars.get("GOMODCACHE")
        && !gmc.is_empty()
    {
        super::wave::register_wave_gomodcache(project_dir, Path::new(gmc));
    }

    let externals = entry
        .externals_section
        .filter(|ext| validate_externals_section(project_dir, ext, root_dir_unchanged, now));

    let (scan, test_dirs_abs) = match entry.scan_section {
        Some(scan) => match validate_scan_section(project_dir, &root_fp, &scan, now) {
            Some(dirs) => (Some(scan), Some(dirs)),
            None => (None, None),
        },
        None => (None, None),
    };

    if externals.is_none() || scan.is_none() {
        // Seed already-verified `go.mod` (and `go.sum` if validated) into the
        // enclosing thread-local `GoDirFdScope` so the partial-hit fallback
        // elides redundant `fstat` syscalls in `read_regular_non_symlink_at_fd_linux`.
        super::dirfd_scope::record_pre_stat(
            project_dir.join("go.mod").as_std_path(),
            entry.env_section.stamps.go_mod_stat.clone(),
        );
        if let Some(ref ext) = externals
            && let Some(ref sum_fp) = ext.go_sum_stat
        {
            super::dirfd_scope::record_pre_stat(
                project_dir.join("go.sum").as_std_path(),
                sum_fp.clone(),
            );
        }
    }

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AncestorCheckOutcome {
    Clean(Vec<(String, Option<StatFingerprint>)>),
    GoWorkPresent,
    InvalidAncestor,
}

/// Walk `project_dir` and every strict ancestor up to `/` in a single pass,
/// verifying each ancestor is a non-symlink directory, checking that no
/// ancestor contains `go.work`, and capturing stable directory stamps
/// (downgrading transiently racy ancestors to `None`).
///
/// When `root_dir_stat` is supplied alongside `root_has_go_work = Some(false)`
/// (from an already-completed `O_NOFOLLOW | O_DIRECTORY` root scan), `project_dir`
/// needs zero additional syscalls. Strict ancestors share wave-scoped
/// singleflight probes across sibling Go projects.
pub(crate) fn capture_ancestor_dir_stamps_without_go_work(
    project_dir: &Utf8Path,
    root_dir_stat: Option<StatFingerprint>,
    root_has_go_work: Option<bool>,
    now: Option<(i64, u32)>,
) -> AncestorCheckOutcome {
    if root_has_go_work == Some(true) {
        return AncestorCheckOutcome::GoWorkPresent;
    }
    let mut out = Vec::new();
    for (idx, anc) in project_dir.ancestors().enumerate() {
        let fp = if idx == 0
            && let Some(ref rfp) = root_dir_stat
            && root_has_go_work == Some(false)
        {
            rfp.clone()
        } else {
            match super::wave::probe_ancestor_dir_and_go_work_shared(anc) {
                super::wave::AncestorProbe::Dir {
                    fp,
                    has_go_work: false,
                } => fp,
                super::wave::AncestorProbe::Dir {
                    has_go_work: true, ..
                } => return AncestorCheckOutcome::GoWorkPresent,
                super::wave::AncestorProbe::Invalid => {
                    return AncestorCheckOutcome::InvalidAncestor;
                }
            }
        };
        let stable_fp = now
            .is_some_and(|n| stat_is_stable_for_cache(&fp, n))
            .then_some(fp);
        out.push((anc.as_str().to_owned(), stable_fp));
    }
    AncestorCheckOutcome::Clean(out)
}

/// Capture a raw non-symlink directory fingerprint for an earlier `PATH` entry,
/// returning `None` if the directory does not exist or is a symlink (e.g.
/// `/bin -> /usr/bin`). Callers filter by `stat_is_stable_for_cache` against
/// their own `now` timestamp.
pub(crate) fn capture_path_dir_raw_stamp(dir: &Path) -> Option<StatFingerprint> {
    match super::wave::wave_lstat_shared(dir) {
        super::wave::GoWaveLstat::Dir(fp) => Some(fp),
        _ => None,
    }
}

/// Capture a non-symlink directory stamp for an earlier `PATH` entry, returning
/// `None` if the directory does not exist, is a symlink (e.g. `/bin -> /usr/bin`),
/// or has a racy timestamp.
#[allow(dead_code)]
pub(crate) fn capture_path_dir_stamp(
    dir: &Path,
    now: Option<(i64, u32)>,
) -> Option<StatFingerprint> {
    capture_path_dir_raw_stamp(dir)
        .filter(|fp| now.is_some_and(|n| stat_is_stable_for_cache(fp, n)))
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
    let _dirfd_scope = super::dirfd_scope::GoDirFdScope::enter();
    let Some(root_fp) = super::dirfd_scope::open_and_store_root_dir(project_dir.as_std_path())
    else {
        return false;
    };
    let mut saw_root = false;
    for (rel, fp) in &entry.dir_stamps {
        if rel.is_empty() {
            saw_root = true;
            if root_fp != *fp || !stat_is_stable_for_cache(&root_fp, now) {
                return false;
            }
            continue;
        }
        if !is_clean_cache_rel_path(rel) {
            return false;
        }
        if !verify_dir_non_symlink_rel(project_dir, rel, fp, now) {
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
        if !verify_regular_non_symlink_rel(project_dir, rel, fp, now) {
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

    #[cfg(unix)]
    #[test]
    fn folded_ancestor_go_work_check_invalidates_when_go_work_appears_in_parent() {
        let tmp = tempfile::tempdir().unwrap();
        let base = utf8_dir(&tmp);
        let parent = base.join("ws");
        let proj = parent.join("sub/mod_a");
        let xdg = base.join("xdg");
        let home = base.join("home");
        for d in [&proj, &xdg, &home] {
            std::fs::create_dir_all(d).unwrap();
        }
        create_sample_go_module(&proj);
        wait_past_racy_window();

        // 1. Direct unit check of folded capture_ancestor_dir_stamps_without_go_work.
        let now = now_unix_timespec();
        let clean = capture_ancestor_dir_stamps_without_go_work(&proj, None, None, now);
        assert!(
            matches!(clean, AncestorCheckOutcome::Clean(ref dirs) if dirs.len() >= 3),
            "clean ancestor chain must return Clean(dirs), got {clean:?}"
        );

        // Prime warm go-direct-plan-v1 cache.
        let env = isolated_env(&xdg, &home, &[]);
        let a1 = GoAdapter::new(&proj);
        assert_eq!(a1.list_test_files(&env).unwrap().len(), 3);
        assert_eq!(a1.spawns.load(Ordering::SeqCst), 0);

        let a2 = GoAdapter::new(&proj);
        assert!(
            a2.try_load_direct_plan_cached(&env)
                .is_some_and(|p| p.scan.is_some()),
            "warm cache must hit before ancestor go.work appears"
        );

        // 2. Creating `go.work` in grandparent directory invalidates both folded
        //    ancestor check AND warm go-direct-plan-v1 cache.
        std::fs::write(parent.join("go.work"), "go 1.22\n\nuse ./sub/mod_a\n").unwrap();
        wait_past_racy_window();

        assert_eq!(
            capture_ancestor_dir_stamps_without_go_work(&proj, None, None, now_unix_timespec()),
            AncestorCheckOutcome::GoWorkPresent,
            "appearing ancestor go.work must return GoWorkPresent"
        );
        let a3 = GoAdapter::new(&proj);
        assert!(
            a3.try_load_direct_plan_cached(&env).is_none(),
            "appearing ancestor go.work must invalidate warm go-direct-plan-v1 cache"
        );
    }

    #[cfg(unix)]
    #[test]
    fn multi_go_wave_shares_goroot_path_and_bypasses_on_plan_recheck() {
        use std::sync::Barrier;

        let tmp = tempfile::tempdir().unwrap();
        let base = utf8_dir(&tmp);
        let xdg = base.join("xdg");
        let home = base.join("home");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        let projs: Vec<Utf8PathBuf> = (1..=3)
            .map(|i| {
                let p = base.join(format!("g{i}"));
                std::fs::create_dir_all(&p).unwrap();
                create_sample_go_module(&p);
                p
            })
            .collect();
        wait_past_racy_window();

        let env = isolated_env(&xdg, &home, &[]);
        let recheck_env = isolated_env(&xdg, &home, &[("VCI_PLAN_RECHECK", "1")]);

        // 1. Cold concurrent 3-project Go wave: all 3 succeed with 0 spawns and identical tool versions.
        let cold_start = Barrier::new(3);
        let cold_results: Vec<(usize, ToolVersions)> = std::thread::scope(|s| {
            let mut hs = Vec::new();
            for p in &projs {
                hs.push(s.spawn(|| {
                    let a = GoAdapter::new(p);
                    cold_start.wait();
                    let files = a.list_test_files(&env).unwrap();
                    let tv = a.tool_versions_with_env(&env).unwrap();
                    assert_eq!(a.spawns.load(Ordering::SeqCst), 0);
                    (files.len(), tv)
                }));
            }
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for (n, tv) in &cold_results {
            assert_eq!(*n, 3);
            assert_eq!(tv.runner, cold_results[0].1.runner);
            assert_eq!(tv.go_env, cold_results[0].1.go_env);
        }

        // 2. Warm concurrent 3-project Go wave: all 3 hit XDG cache with 0 spawns.
        let warm_start = Barrier::new(3);
        std::thread::scope(|s| {
            let mut hs = Vec::new();
            for p in &projs {
                hs.push(s.spawn(|| {
                    let a = GoAdapter::new(p);
                    warm_start.wait();
                    let files = a.list_test_files(&env).unwrap();
                    let tv = a.tool_versions_with_env(&env).unwrap();
                    assert_eq!(files.len(), 3);
                    assert_eq!(tv.runner, cold_results[0].1.runner);
                    assert_eq!(a.spawns.load(Ordering::SeqCst), 0);
                }));
            }
            for h in hs {
                h.join().unwrap();
            }
        });

        // 3. Adding a new test package under g2 is observed immediately under VCI_PLAN_RECHECK=1.
        std::fs::create_dir_all(projs[1].join("d")).unwrap();
        std::fs::write(
            projs[1].join("d/d_test.go"),
            "package d\n\nimport \"testing\"\n\nfunc TestD(t *testing.T) {}\n",
        )
        .unwrap();
        let a_recheck = GoAdapter::new(&projs[1]);
        let files_recheck = a_recheck.list_test_files(&recheck_env).unwrap();
        assert_eq!(
            files_recheck.len(),
            4,
            "VCI_PLAN_RECHECK=1 must bypass GoProbeWave and XDG cache to observe newly added package"
        );
    }

    #[cfg(unix)]
    #[test]
    fn dirfd_scope_and_wave_lstat_verify_positive_negative_symlink_and_mutation() {
        use std::os::unix::fs::symlink;

        let _wave_test_lock = super::super::wave::lock_wave_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_dir(&tmp);
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let reg = sub.join("a.go");
        std::fs::write(&reg, b"package sub\n").unwrap();
        let absent = sub.join("absent.go");
        let link = sub.join("link.go");
        symlink(reg.as_std_path(), link.as_std_path()).unwrap();

        let root_fp = super::super::stat_non_symlink_dir(root.as_std_path()).unwrap();
        let sub_fp = super::super::stat_non_symlink_dir(sub.as_std_path()).unwrap();
        let reg_fp = super::super::stat_fingerprint_no_follow(reg.as_std_path()).unwrap();
        let future_now = (
            root_fp
                .mtime_sec
                .max(sub_fp.mtime_sec)
                .max(reg_fp.mtime_sec)
                + 10,
            0u32,
        );

        let env: ChildEnv = Some(Vec::new());
        {
            let _wg =
                super::super::wave::GoWaveGuard::enter(&root, std::ffi::OsStr::new("go"), &env);
            let _scope = super::super::dirfd_scope::GoDirFdScope::enter();
            let opened_fp =
                super::super::dirfd_scope::open_and_store_root_dir(root.as_std_path()).unwrap();
            assert_eq!(opened_fp, root_fp);

            assert!(verify_dir_non_symlink(
                root.as_std_path(),
                &root_fp,
                future_now
            ));
            assert!(verify_dir_non_symlink(
                sub.as_std_path(),
                &sub_fp,
                future_now
            ));
            assert!(verify_regular_non_symlink(
                reg.as_std_path(),
                &reg_fp,
                future_now
            ));
            assert!(verify_absent_non_symlink(absent.as_std_path()));
            let mut stab = super::super::wave::WarmStampStability::default();
            assert_eq!(
                verify_dir_without_child_live(
                    sub.as_std_path(),
                    Some(&sub_fp),
                    "absent.go",
                    future_now,
                    &mut stab,
                ),
                Ok(true)
            );
            assert_eq!(
                verify_dir_without_child_live(
                    sub.as_std_path(),
                    None,
                    "absent.go",
                    future_now,
                    &mut stab,
                ),
                Ok(false)
            );

            // Symlinks must be rejected by every non-symlink verifier.
            assert!(!verify_regular_non_symlink(
                link.as_std_path(),
                &reg_fp,
                future_now
            ));
            assert!(!verify_dir_non_symlink(
                link.as_std_path(),
                &sub_fp,
                future_now
            ));
            assert!(!verify_absent_non_symlink(link.as_std_path()));
            assert_eq!(
                verify_dir_without_child_live(
                    sub.as_std_path(),
                    None,
                    "link.go",
                    future_now,
                    &mut stab,
                ),
                Err(())
            );
            assert_eq!(
                verify_dir_without_child_live(
                    sub.as_std_path(),
                    None,
                    "a.go",
                    future_now,
                    &mut stab,
                ),
                Err(())
            );
        }

        // Mutate after wave drop: new scope must observe every mutation immediately.
        std::fs::write(&reg, b"package sub\n// mutated\n").unwrap();
        std::fs::write(&absent, b"package sub\n").unwrap();
        let live_now = now_unix_timespec().unwrap();
        let mut stale_sub_fp = sub_fp.clone();
        stale_sub_fp.mtime_sec = stale_sub_fp.mtime_sec.saturating_sub(1);
        {
            let _wg =
                super::super::wave::GoWaveGuard::enter(&root, std::ffi::OsStr::new("go"), &env);
            let _scope = super::super::dirfd_scope::GoDirFdScope::enter();
            assert!(
                super::super::dirfd_scope::open_and_store_root_dir(root.as_std_path()).is_some()
            );

            assert!(!verify_regular_non_symlink(
                reg.as_std_path(),
                &reg_fp,
                future_now
            ));
            assert!(!verify_absent_non_symlink(absent.as_std_path()));
            let mut stab = super::super::wave::WarmStampStability::default();
            // Same-tick creation is caught by the racy-mtime guard (`live_now`).
            assert_eq!(
                verify_dir_without_child_live(
                    sub.as_std_path(),
                    Some(&sub_fp),
                    "absent.go",
                    live_now,
                    &mut stab,
                ),
                Err(())
            );
            // Distinct dir mtime also falls through to the live child probe.
            assert_eq!(
                verify_dir_without_child_live(
                    sub.as_std_path(),
                    Some(&stale_sub_fp),
                    "absent.go",
                    future_now,
                    &mut stab,
                ),
                Err(())
            );
        }

        // Replace project root with a symlink: open_and_store_root_dir must fail closed.
        let sym_root = root.join("sym_proj");
        symlink(sub.as_std_path(), sym_root.as_std_path()).unwrap();
        let _scope = super::super::dirfd_scope::GoDirFdScope::enter();
        assert!(
            super::super::dirfd_scope::open_and_store_root_dir(sym_root.as_std_path()).is_none()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rel_dirfd_validators_invalidate_on_go_gomod_gosum_and_gowork_mutations() {
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_dir(&tmp);
        let pkg = root.join("pkg");
        std::fs::create_dir_all(&pkg).unwrap();
        let go_mod = root.join("go.mod");
        let go_sum = root.join("go.sum");
        let go_file = pkg.join("a.go");
        std::fs::write(&go_mod, b"module example.com/reltest\n\ngo 1.25.0\n").unwrap();
        std::fs::write(&go_sum, b"example.com/dep v1.0.0 h1:abc=\n").unwrap();
        std::fs::write(&go_file, b"package pkg\n").unwrap();

        let root_fp = super::super::stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(root.as_std_path()).unwrap(),
        );
        let pkg_fp = super::super::stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(pkg.as_std_path()).unwrap(),
        );
        let mod_fp = super::super::stat_fingerprint_no_follow(go_mod.as_std_path()).unwrap();
        let sum_fp = super::super::stat_fingerprint_no_follow(go_sum.as_std_path()).unwrap();
        let go_fp = super::super::stat_fingerprint_no_follow(go_file.as_std_path()).unwrap();

        let max_sec = [
            root_fp.mtime_sec,
            root_fp.ctime_sec,
            pkg_fp.mtime_sec,
            pkg_fp.ctime_sec,
            mod_fp.mtime_sec,
            mod_fp.ctime_sec,
            sum_fp.mtime_sec,
            sum_fp.ctime_sec,
            go_fp.mtime_sec,
            go_fp.ctime_sec,
        ]
        .into_iter()
        .max()
        .unwrap_or(0);
        let future_now = (max_sec.saturating_add(10), 0u32);

        let scan_sec = GoPkgScanSection {
            test_dirs: vec!["pkg".into()],
            dir_stamps: vec![
                (String::new(), root_fp.clone()),
                ("pkg".into(), pkg_fp.clone()),
            ],
            file_stamps: vec![("pkg/a.go".into(), go_fp.clone())],
        };
        let ext_sec = DirectExternalsSection {
            modules: BTreeMap::new(),
            go_sum_stat: Some(sum_fp.clone()),
            dep_stamps: Vec::new(),
        };

        {
            let _scope = super::super::dirfd_scope::GoDirFdScope::enter();
            assert!(
                super::super::dirfd_scope::open_and_store_root_dir(root.as_std_path()).is_some()
            );
            assert!(verify_regular_non_symlink_rel(
                &root, "go.mod", &mod_fp, future_now
            ));
            assert!(verify_absent_non_symlink_rel(&root, "go.work"));
            assert!(validate_externals_section(
                &root, &ext_sec, true, future_now
            ));
            assert_eq!(
                validate_scan_section(&root, &root_fp, &scan_sec, future_now),
                Some(vec![pkg.clone()])
            );

            // In-place `.go` edit invalidates `validate_scan_section` immediately.
            std::fs::write(&go_file, b"package pkg\n// edited in place\n").unwrap();
            assert!(validate_scan_section(&root, &root_fp, &scan_sec, future_now).is_none());

            // `go.sum` mutation invalidates `validate_externals_section` immediately
            // (both same-tick same-size edit under live `now`, and distinct-length edit).
            std::fs::write(&go_sum, b"example.com/dep v1.0.1 h1:def=\n").unwrap();
            let live_now = now_unix_timespec().unwrap();
            assert!(!validate_externals_section(&root, &ext_sec, true, live_now));
            std::fs::write(&go_sum, b"example.com/dep v1.0.1 h1:def000=\n").unwrap();
            assert!(!validate_externals_section(
                &root, &ext_sec, true, future_now
            ));

            // `go.mod` mutation invalidates `verify_regular_non_symlink_rel`.
            std::fs::write(&go_mod, b"module example.com/reltest/v2\n\ngo 1.25.0\n").unwrap();
            assert!(!verify_regular_non_symlink_rel(
                &root, "go.mod", &mod_fp, future_now
            ));

            // Creating `go.work` invalidates `verify_absent_non_symlink_rel`.
            std::fs::write(root.join("go.work"), b"go 1.25.0\n\nuse .\n").unwrap();
            assert!(!verify_absent_non_symlink_rel(&root, "go.work"));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn partial_scan_invalidation_seeds_verified_pre_stats_and_tree_digest_reuses_root_fp() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_dir(&tmp);
        let pkg = root.join("pkg");
        std::fs::create_dir_all(&pkg).unwrap();
        let file_a = pkg.join("a.go");
        let file_b = pkg.join("b.go");
        std::fs::write(&file_a, b"package pkg\nfunc A() {}\n").unwrap();
        std::fs::write(&file_b, b"package pkg\nfunc B() {}\n").unwrap();

        let root_fp = super::super::stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(root.as_std_path()).unwrap(),
        );
        let pkg_fp = super::super::stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(pkg.as_std_path()).unwrap(),
        );
        let a_fp = super::super::stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(file_a.as_std_path()).unwrap(),
        );
        let b_fp = super::super::stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(file_b.as_std_path()).unwrap(),
        );
        let max_sec = [
            root_fp.mtime_sec,
            root_fp.ctime_sec,
            pkg_fp.mtime_sec,
            pkg_fp.ctime_sec,
            a_fp.mtime_sec,
            a_fp.ctime_sec,
            b_fp.mtime_sec,
            b_fp.ctime_sec,
        ]
        .into_iter()
        .max()
        .unwrap_or(0);
        let future_now = (max_sec.saturating_add(10), 0u32);

        let scan_sec = GoPkgScanSection {
            test_dirs: vec!["pkg".into()],
            dir_stamps: vec![
                (String::new(), root_fp.clone()),
                ("pkg".into(), pkg_fp.clone()),
            ],
            file_stamps: vec![
                ("pkg/a.go".into(), a_fp.clone()),
                ("pkg/b.go".into(), b_fp.clone()),
            ],
        };

        // Edit `pkg/b.go` in-place while leaving `pkg/a.go` untouched.
        std::fs::write(&file_b, b"package pkg\nfunc B() { /* edited */ }\n").unwrap();

        {
            let _scope = super::super::dirfd_scope::GoDirFdScope::enter();
            assert!(
                super::super::dirfd_scope::open_and_store_root_dir(root.as_std_path()).is_some()
            );
            // `validate_scan_section` fails on `pkg/b.go`, seeding verified `pkg` and
            // `pkg/a.go` into `dirfd_scope` while NOT seeding mutated `pkg/b.go`.
            assert!(validate_scan_section(&root, &root_fp, &scan_sec, future_now).is_none());
            assert_eq!(
                super::super::dirfd_scope::get_pre_stat(pkg.as_std_path()),
                Some(pkg_fp.clone())
            );
            assert_eq!(
                super::super::dirfd_scope::get_pre_stat(file_a.as_std_path()),
                Some(a_fp.clone())
            );
            assert_eq!(
                super::super::dirfd_scope::get_pre_stat(file_b.as_std_path()),
                None
            );

            // Reading `pkg/a.go` via `read_regular_non_symlink_with_stat` reuses
            // the verified `pre_stat` cleanly and returns exact bytes.
            let (got_fp, got_bytes) =
                super::super::read_regular_non_symlink_with_stat(file_a.as_std_path()).unwrap();
            assert_eq!(got_fp, a_fp);
            assert_eq!(got_bytes, b"package pkg\nfunc A() {}\n");
        }

        // Verify `validate_tree_digest_entry` detects both in-place edits and symlink swaps.
        let b_fp_new = super::super::stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(file_b.as_std_path()).unwrap(),
        );
        let td_entry = GoTreeDigestCacheEntry {
            schema: TREE_DIGEST_CACHE_SCHEMA,
            kind: GoTreeDigestKind::Deps,
            project_dir: root.to_string(),
            digest: "a".repeat(64),
            dir_stamps: vec![(String::new(), root_fp), ("pkg".into(), pkg_fp)],
            file_stamps: vec![("pkg/a.go".into(), a_fp), ("pkg/b.go".into(), b_fp_new)],
        };
        // Wait past the 1s racy window via `file_b` symlink swap test: swapping `pkg/a.go`
        // to a symlink must always fail closed regardless of timestamp.
        let alt = root.join("alt.go");
        std::fs::write(&alt, b"package pkg\n").unwrap();
        std::fs::remove_file(&file_a).unwrap();
        symlink(&alt, &file_a).unwrap();
        assert!(!validate_tree_digest_entry(
            &root,
            GoTreeDigestKind::Deps,
            &td_entry
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn validate_externals_section_seeds_verified_pre_stat_on_partial_invalidation() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let mod_dir = root.join("modcache/@v");
        std::fs::create_dir_all(&mod_dir).unwrap();

        let go_sum = root.join("go.sum");
        let info_ok = mod_dir.join("v1.0.0.info");
        let mod_ok = mod_dir.join("v1.0.0.mod");
        let info_stale = mod_dir.join("v2.0.0.info");
        let mod_stale = mod_dir.join("v2.0.0.mod");

        std::fs::write(&go_sum, b"example.com/a v1.0.0/go.mod h1:abc=\n").unwrap();
        std::fs::write(&info_ok, b"{\"Version\":\"v1.0.0\"}").unwrap();
        std::fs::write(&mod_ok, b"module example.com/a\n").unwrap();
        std::fs::write(&info_stale, b"{\"Version\":\"v2.0.0\"}").unwrap();
        std::fs::write(&mod_stale, b"module example.com/b\n").unwrap();

        let fp_of = |p: &Utf8Path| {
            super::super::stat_fingerprint_from_meta(&std::fs::symlink_metadata(p).unwrap())
        };
        let go_sum_fp = fp_of(&go_sum);
        let info_ok_fp = fp_of(&info_ok);
        let mod_ok_fp = fp_of(&mod_ok);
        let info_stale_fp = fp_of(&info_stale);
        let mod_stale_fp = fp_of(&mod_stale);
        let future_now = (go_sum_fp.mtime_sec.saturating_add(10), 0);

        // Mutate `mod_stale` after recording its cached fingerprint.
        std::fs::write(&mod_stale, b"module example.com/b\n// changed\n").unwrap();

        let section = DirectExternalsSection {
            go_sum_stat: Some(go_sum_fp.clone()),
            dep_stamps: vec![
                DirectModDepStamp {
                    info_path: info_ok.to_string(),
                    info_stat: info_ok_fp,
                    mod_path: mod_ok.to_string(),
                    mod_stat: mod_ok_fp.clone(),
                },
                DirectModDepStamp {
                    info_path: info_stale.to_string(),
                    info_stat: info_stale_fp,
                    mod_path: mod_stale.to_string(),
                    mod_stat: mod_stale_fp,
                },
            ],
            modules: BTreeMap::new(),
        };

        let _scope = super::super::dirfd_scope::GoDirFdScope::enter();
        assert!(super::super::dirfd_scope::open_and_store_root_dir(root.as_std_path()).is_some());
        assert!(!validate_externals_section(
            &root, &section, true, future_now
        ));
        // Verified `go.sum` and `v1.0.0.mod` were seeded into `dirfd_scope`,
        // while stale `v2.0.0.mod` was NOT seeded.
        assert_eq!(
            super::super::dirfd_scope::get_pre_stat(go_sum.as_std_path()),
            Some(go_sum_fp)
        );
        assert_eq!(
            super::super::dirfd_scope::get_pre_stat(mod_ok.as_std_path()),
            Some(mod_ok_fp)
        );
        assert_eq!(
            super::super::dirfd_scope::get_pre_stat(mod_stale.as_std_path()),
            None
        );
    }

    #[test]
    fn multi_4go_warm_ancestor_validation_shares_go_work_absence_across_differing_racy_stamps() {
        let _lock = super::super::wave::lock_wave_test();
        let tmp = tempfile::tempdir().unwrap();
        let repo = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let demo = repo.join("demo");
        let mod_a = demo.join("go-app-1");
        let mod_b = demo.join("go-app-2");
        std::fs::create_dir_all(&mod_a).unwrap();
        std::fs::create_dir_all(&mod_b).unwrap();

        let demo_fp =
            super::super::stat_fingerprint_from_meta(&std::fs::symlink_metadata(&demo).unwrap());
        let future_now = (demo_fp.mtime_sec.saturating_add(10), 0);
        let env = ChildEnv::default();

        {
            let _w1 = super::super::wave::GoWaveGuard::enter(&mod_a, OsStr::new("go"), &env);
            let _w2 = super::super::wave::GoWaveGuard::enter(&mod_b, OsStr::new("go"), &env);

            // Sibling A validates `demo` with a stable cached stamp (`Some(demo_fp)`),
            // proving `demo/go.work` is absent and seeding `AncestorProbe` + lstat.
            let mut stab_a = super::super::wave::WarmStampStability::default();
            assert_eq!(
                verify_dir_without_child_live(
                    demo.as_std_path(),
                    Some(&demo_fp),
                    "go.work",
                    future_now,
                    &mut stab_a
                ),
                Ok(true)
            );
            assert!(matches!(
                super::super::wave::get_ancestor_if_cached(&demo),
                Some(super::super::wave::AncestorProbe::Dir {
                    has_go_work: false,
                    ..
                })
            ));
            assert_eq!(
                super::super::wave::get_lstat_if_cached(&demo.as_std_path().join("go.work")),
                Some(super::super::wave::GoWaveLstat::NotFound)
            );

            // Sibling B has `None` (transiently racy stamp at write time) and hits
            // the shared `AncestorProbe` cleanly without re-probing `demo/go.work`.
            let mut stab_b = super::super::wave::WarmStampStability::default();
            assert_eq!(
                verify_dir_without_child_live(
                    demo.as_std_path(),
                    None,
                    "go.work",
                    future_now,
                    &mut stab_b
                ),
                Ok(false)
            );
        }

        // After wave drop, an appearing `demo/go.work` MUST fail closed immediately
        // for both `Some(fp)` (via real-time racy-mtime guard / dir mtime bump)
        // and `None` callers.
        assert!(super::super::wave::get_ancestor_if_cached(&demo).is_none());
        std::fs::write(demo.join("go.work"), b"go 1.22\n").unwrap();
        let live_now = now_unix_timespec().unwrap();
        let mut stab_after = super::super::wave::WarmStampStability::default();
        assert_eq!(
            verify_dir_without_child_live(
                demo.as_std_path(),
                Some(&demo_fp),
                "go.work",
                live_now,
                &mut stab_after
            ),
            Err(())
        );
        assert_eq!(
            verify_dir_without_child_live(
                demo.as_std_path(),
                None,
                "go.work",
                live_now,
                &mut stab_after
            ),
            Err(())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn go_wave_cross_module_lstat_dedup_pre_stat_live_edit_and_appearing_go_work() {
        use crate::cache_util::stat_fingerprint_from_meta;

        let _wave_lock = super::super::wave::lock_wave_test();
        let _plan_lock = crate::cache_util::lock_plan_snapshot_test();

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::try_from(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        let workspace = root.join("ws");
        let mod_a = workspace.join("mod_a");
        let mod_b = workspace.join("mod_b");
        for m in [&mod_a, &mod_b] {
            std::fs::create_dir_all(m.join("pkg")).unwrap();
            std::fs::write(m.join("go.mod"), b"module example.com/m\n\ngo 1.26\n").unwrap();
            std::fs::write(
                m.join("pkg/a.go"),
                b"package pkg\nfunc F() int { return 1 }\n",
            )
            .unwrap();
        }

        let env: ChildEnv = Some(vec![
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("HOME".into(), root.join("home").as_str().into()),
            ("XDG_CACHE_HOME".into(), root.join("xdg").as_str().into()),
        ]);

        // 1. Sibling `GoWaveGuard` scopes share `PATH` (`Arc<OsStr>` / `Arc<[PathBuf]>`)
        //    and cross-module snapshot lstats (`vendor` ENOENT + `go.mod` regular stamp).
        {
            let _snap = crate::cache_util::TestPlanSnapshotWaveGuard::enter();
            let _ga = super::super::wave::GoWaveGuard::enter(&mod_a, OsStr::new("go"), &env);
            let _gb = super::super::wave::GoWaveGuard::enter(&mod_b, OsStr::new("go"), &env);

            let _dir_scope = super::super::dirfd_scope::GoDirFdScope::enter();
            let root_fp_a = super::super::dirfd_scope::open_and_store_root_dir(mod_a.as_std_path())
                .expect("root dir must open");

            // Seed `pkg/a.go` pre-stat and verify `read_regular_non_symlink_with_stat`
            // forwards the verified fingerprint without mismatch.
            let file_a = mod_a.join("pkg/a.go");
            let expected_a =
                stat_fingerprint_from_meta(&std::fs::symlink_metadata(&file_a).unwrap());
            super::super::dirfd_scope::record_pre_stat(file_a.as_std_path(), expected_a.clone());
            let (got_fp, got_bytes) =
                super::super::read_regular_non_symlink_with_stat(file_a.as_std_path()).unwrap();
            assert_eq!(got_fp, expected_a);
            assert!(got_bytes.starts_with(b"package pkg"));

            // Seed `go.work` absence on shared `workspace` ancestor from `mod_a`,
            // then confirm `mod_b` hits cached ancestor with zero extra probes.
            let ws_fp = stat_fingerprint_from_meta(&std::fs::symlink_metadata(&workspace).unwrap());
            let future_now = (ws_fp.mtime_sec.max(ws_fp.ctime_sec) + 10, 0);
            let mut stab = super::super::wave::WarmStampStability::default();
            assert_eq!(
                verify_dir_without_child_live(
                    workspace.as_std_path(),
                    Some(&ws_fp),
                    "go.work",
                    future_now,
                    &mut stab,
                ),
                Ok(true)
            );
            assert!(matches!(
                super::super::wave::get_ancestor_if_cached(&workspace),
                Some(super::super::wave::AncestorProbe::Dir {
                    has_go_work: false,
                    ..
                })
            ));

            // Scan section validates against live stamps.
            let dir_a_fp =
                stat_fingerprint_from_meta(&std::fs::symlink_metadata(mod_a.join("pkg")).unwrap());
            let scan_sec = GoPkgScanSection {
                dir_stamps: vec![(String::new(), root_fp_a.clone()), ("pkg".into(), dir_a_fp)],
                file_stamps: vec![("pkg/a.go".into(), expected_a.clone())],
                test_dirs: vec!["pkg".into()],
            };
            let stable_now = (
                root_fp_a
                    .mtime_sec
                    .max(expected_a.mtime_sec)
                    .max(expected_a.ctime_sec)
                    + 10,
                0,
            );
            assert!(validate_scan_section(&mod_a, &root_fp_a, &scan_sec, stable_now).is_some());
        }

        // 2. Live Go source edit in place MUST invalidate `validate_scan_section` immediately.
        let file_a = mod_a.join("pkg/a.go");
        let old_fp = stat_fingerprint_from_meta(&std::fs::symlink_metadata(&file_a).unwrap());
        let old_root_fp = stat_fingerprint_from_meta(&std::fs::symlink_metadata(&mod_a).unwrap());
        let old_pkg_fp =
            stat_fingerprint_from_meta(&std::fs::symlink_metadata(mod_a.join("pkg")).unwrap());
        std::fs::write(
            &file_a,
            b"package pkg\nfunc F() int { return 2 }\n// edited\n",
        )
        .unwrap();
        let scan_sec = GoPkgScanSection {
            dir_stamps: vec![
                (String::new(), old_root_fp.clone()),
                ("pkg".into(), old_pkg_fp),
            ],
            file_stamps: vec![("pkg/a.go".into(), old_fp)],
            test_dirs: vec!["pkg".into()],
        };
        {
            let _dir_scope = super::super::dirfd_scope::GoDirFdScope::enter();
            let cur_root_fp =
                super::super::dirfd_scope::open_and_store_root_dir(mod_a.as_std_path()).unwrap();
            let live_now = now_unix_timespec().unwrap();
            assert!(
                validate_scan_section(&mod_a, &cur_root_fp, &scan_sec, live_now).is_none(),
                "live in-place Go file edit must invalidate warm scan section"
            );
        }

        // 3. Appearing `go.work` in shared ancestor MUST invalidate immediately.
        let old_ws_fp = stat_fingerprint_from_meta(&std::fs::symlink_metadata(&workspace).unwrap());
        std::fs::write(workspace.join("go.work"), b"go 1.26\n\nuse ./mod_a\n").unwrap();
        let live_now = now_unix_timespec().unwrap();
        let mut stab_after = super::super::wave::WarmStampStability::default();
        assert_eq!(
            verify_dir_without_child_live(
                workspace.as_std_path(),
                Some(&old_ws_fp),
                "go.work",
                live_now,
                &mut stab_after,
            ),
            Err(()),
            "appearing go.work in shared ancestor must fail closed"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verify_zdefaultcc_stamp_live_follows_symlink_single_stat_and_detects_target_swap() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_dir(&tmp);
        let goroot = root.join("goroot");
        let zcc_dir = goroot.join("src/cmd/go/internal/cfg");
        let bin_dir = root.join("bin");
        std::fs::create_dir_all(&zcc_dir).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();

        let zcc_file = zcc_dir.join("zdefaultcc.go");
        std::fs::write(
            &zcc_file,
            b"package cfg\nfunc DefaultCC(string, string) string { return \"gcc\" }\n",
        )
        .unwrap();

        let gcc_13 = bin_dir.join("gcc-13");
        let gcc_14 = bin_dir.join("gcc-14");
        let gcc_link = bin_dir.join("gcc");
        std::fs::write(&gcc_13, b"#!/bin/sh\n# gcc 13\n").unwrap();
        std::fs::write(&gcc_14, b"#!/bin/sh\n# gcc 14 with longer payload\n").unwrap();
        std::fs::set_permissions(&gcc_13, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&gcc_14, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&gcc_13, &gcc_link).unwrap();

        let zcc_fp = super::super::stat_fingerprint_no_follow(zcc_file.as_std_path()).unwrap();
        let gcc_target_fp = crate::cache_util::stat_fingerprint(gcc_link.as_std_path()).unwrap();
        let stamp = ZDefaultCcStamp {
            zdefaultcc_stat: zcc_fp,
            cc_name: "gcc".into(),
            checked_path_dirs: Vec::new(),
            found_cc: Some((gcc_link.as_str().to_owned(), gcc_target_fp)),
        };
        let now = (i64::MAX / 2, 0);

        // Live symlink `gcc -> gcc-13` matches via single follow-stat.
        let mut stab = super::super::wave::WarmStampStability::default();
        assert!(verify_zdefaultcc_stamp_live(
            goroot.as_std_path(),
            &stamp,
            now,
            &mut stab,
        ));

        // Swapping `gcc -> gcc-14` must invalidate immediately fail-closed.
        std::fs::remove_file(&gcc_link).unwrap();
        symlink(&gcc_14, &gcc_link).unwrap();
        let mut stab2 = super::super::wave::WarmStampStability::default();
        assert!(!verify_zdefaultcc_stamp_live(
            goroot.as_std_path(),
            &stamp,
            now,
            &mut stab2,
        ));
    }
}
