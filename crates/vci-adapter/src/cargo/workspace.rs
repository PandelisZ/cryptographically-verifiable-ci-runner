//! Fail-closed direct `Cargo.toml` workspace/package/target discovery.
//!
//! Standard Cargo workspaces and standalone packages can be resolved directly
//! from their `Cargo.toml` manifests and package directories in ~0.15 ms with
//! zero subprocesses, eliminating `cargo metadata --no-deps` on cold `vci plan`
//! and XDG workspace-cache reads on warm runs.
//!
//! Any unsupported, ambiguous, symlinked, unstable, or malformed construct
//! returns `None`, causing [`CargoAdapter::load_workspace`] to fall back cleanly
//! to the existing XDG workspace cache + `cargo metadata --no-deps` path.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::sync::Arc;

use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

#[cfg(all(unix, test))]
use super::FAST_SMALL_FILE_READ_BUF;
#[cfg(all(target_os = "linux", test))]
use super::resolve_wave_stamp_parent_fd;
use super::{
    CARGO_DIRECT_WORKSPACE_CACHE_BUCKET, CARGO_PROBE_CACHE_ENV, CargoAdapter, Dependency, Metadata,
    Package, SharedEnvCtx, SharedToolchainDirFiles, Target, WaveChildStampKind, WaveStampLstat,
    Workspace, canonical, cargo_plan_snapshot_wave_active, cargo_recheck_plan_wave_active,
    cargo_snapshot_wave_active, cargo_wave_active, cargo_wave_disabled, cargo_wave_recheck_active,
    child_vars, config, is_clean_portable_ws_root, lookup_plan_snapshot_lstat_kind,
    lookup_wave_stamp_dir, lookup_wave_stamp_regular_file, now_unix_timespec,
    probe_enclosing_cargo_toml_absent_shared, read_checked_cargo_cache_entry_fast,
    record_wave_stamps_batch, record_wave_verified_dir_fp, register_wave_workspace_root,
    seed_wave_stamp_lstat, seed_wave_stamp_lstats_batch, stat_is_stable_for_cache,
    stat_stamp_path_shared_with, validate_child_stamp_with_parent_fp_with,
    wave_has_any_stamp_under_root, wave_has_overlapping_roots, write_checked_cache_wave_fast,
};
#[cfg(target_os = "linux")]
use super::{
    WaveParentFdCtx, fstat_fd_with_mode_or_prestat, lookup_wave_stamp_lstat,
    read_file_at_no_symlink_with_stat, resolve_wave_stamp_parent_fd_ctx,
    stat_fingerprint_from_libc_stat,
};
#[cfg(unix)]
use super::{
    read_file_at_no_symlink_with_prestat_known_regular, read_opened_regular_fd_fast,
    read_opened_regular_fd_fast_with_prestat,
};
use crate::ChildEnv;
use crate::cache_util::{StatFingerprint, probe_cache_disabled, stat_fingerprint_from_meta};
use crate::golang::normalise;
use crate::pytest::env_var_pub;

/// Opt-out environment variable: set `VCI_CARGO_DIRECT_WORKSPACE=0` to bypass
/// direct `Cargo.toml` discovery and use the XDG workspace cache / `cargo metadata`.
pub(crate) const CARGO_DIRECT_WORKSPACE_ENV: &str = "VCI_CARGO_DIRECT_WORKSPACE";

const CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

const ALLOWED_WORKSPACE_KEYS: &[&str] = &[
    "members",
    "exclude",
    "default-members",
    "resolver",
    "package",
    "dependencies",
    "lints",
    "metadata",
];

pub(crate) fn direct_workspace_disabled(env: &ChildEnv) -> bool {
    let is_zero = |v: Option<OsString>| v.as_deref() == Some(OsStr::new("0"));
    is_zero(env_var_pub(env, CARGO_DIRECT_WORKSPACE_ENV))
        || is_zero(std::env::var_os(CARGO_DIRECT_WORKSPACE_ENV))
}

/// Observed workspace-root `target` entry state used to elide redundant
/// `symlink_metadata(<root>/target)` syscalls when `RootDirScan` (`DT_DIR`/`DT_REG`)
/// or a non-racy verified `RootDirSnapshot` already proved it absent or present
/// as a non-symlink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RootTargetHint {
    Unknown,
    Absent,
    PresentNonSymlink,
}

#[cfg(target_os = "linux")]
const GETDENTS64_BUF_U64S: usize = 8192;

/// Resolve Cargo's effective `target_directory` from env and Cargo configs
/// without spawning `cargo metadata`. Returns `None` when config files are
/// unreadable, use `include` or `build.build-dir`, specify target-dir
/// templates (`{...}`), or point through a symlinked target directory.
pub(super) fn resolve_target_dir_with_exists_hint(
    project_dir: &Utf8Path,
    env: &ChildEnv,
    cfg_files: &[config::ConfigFile],
    default_target_hint: RootTargetHint,
) -> Option<(Utf8PathBuf, bool)> {
    if CargoAdapter::child_var(env, "CARGO_BUILD_BUILD_DIR").is_some() {
        return None;
    }
    for c in cfg_files {
        let Ok(t) = &c.table else {
            return None;
        };
        if t.contains_key("include") {
            return None;
        }
        if t.get("build")
            .and_then(toml::Value::as_table)
            .is_some_and(|b| b.contains_key("build-dir"))
        {
            return None;
        }
    }

    let raw = if let Some(v) = CargoAdapter::child_var(env, "CARGO_TARGET_DIR") {
        resolve_path_rel(project_dir, &v)?
    } else if let Some(v) = CargoAdapter::child_var(env, "CARGO_BUILD_TARGET_DIR") {
        resolve_path_rel(project_dir, &v)?
    } else if let Some((cfg_path, val)) = first_config_target_dir(cfg_files)? {
        let base = config_base_dir(cfg_path)?;
        resolve_path_rel(base, &val)?
    } else {
        project_dir.join("target")
    };

    if raw == project_dir.join("target") {
        match default_target_hint {
            RootTargetHint::Absent => return Some((raw, false)),
            RootTargetHint::PresentNonSymlink => return Some((raw, true)),
            RootTargetHint::Unknown => {}
        }
    }

    match super::stat_stamp_kind_shared(raw.as_std_path()) {
        super::WaveLstatKind::Symlink(_) => return None,
        super::WaveLstatKind::Dir(_) | super::WaveLstatKind::RegularFile(_) => {
            return Some((
                if raw.parent() == Some(project_dir) {
                    raw
                } else {
                    canonical(&raw)
                },
                true,
            ));
        }
        super::WaveLstatKind::NotFound => {
            return Some((
                if raw.parent() == Some(project_dir) {
                    raw
                } else {
                    canonical(&raw)
                },
                false,
            ));
        }
        super::WaveLstatKind::Other => match std::fs::symlink_metadata(raw.as_std_path()) {
            Ok(m) if m.file_type().is_symlink() => return None,
            Ok(_) if raw.parent() == Some(project_dir) => return Some((raw, true)),
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && raw.parent() == Some(project_dir) =>
            {
                return Some((raw, false));
            }
            Ok(_) => return Some((canonical(&raw), true)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Some((canonical(&raw), false));
            }
            Err(_) => {}
        },
    }
    Some((canonical(&raw), true))
}

fn first_config_target_dir(
    cfg_files: &[config::ConfigFile],
) -> Option<Option<(&Utf8Path, String)>> {
    for c in cfg_files {
        let Ok(t) = &c.table else {
            return None;
        };
        let Some(val) = t
            .get("build")
            .and_then(toml::Value::as_table)
            .and_then(|b| b.get("target-dir"))
        else {
            continue;
        };
        let s = val.as_str()?;
        if s.is_empty() || s.contains('{') || s.contains('}') {
            return None;
        }
        return Some(Some((c.path.as_path(), s.to_owned())));
    }
    Some(None)
}

fn config_base_dir(cfg_path: &Utf8Path) -> Option<&Utf8Path> {
    let parent = cfg_path.parent()?;
    if parent.file_name() == Some(".cargo") {
        parent.parent()
    } else {
        Some(parent)
    }
}

fn resolve_path_rel(base: &Utf8Path, val: &str) -> Option<Utf8PathBuf> {
    if val.is_empty() || val.contains('{') || val.contains('}') {
        return None;
    }
    let p = Utf8Path::new(val);
    let abs = if p.is_absolute() {
        p.to_owned()
    } else {
        base.join(p)
    };
    Some(normalise(&abs))
}

pub(super) fn plan_recheck_enabled(env: &ChildEnv) -> bool {
    let is_recheck =
        |v: Option<OsString>| v.is_some_and(|val| !val.is_empty() && val != OsStr::new("0"));
    is_recheck(env_var_pub(env, "VCI_PLAN_RECHECK"))
        || is_recheck(std::env::var_os("VCI_PLAN_RECHECK"))
}

const MAX_SNAPSHOT_TOOLCHAIN_BYTES: usize = 4096;
const MAX_SNAPSHOT_LOCK_BYTES: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum CachedRootDotGit {
    Absent,
    PlainDir,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum CachedRootFile {
    Absent,
    Present { stat: StatFingerprint, text: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CachedRootLock {
    stat: StatFingerprint,
    text: String,
}

/// Stat-validated snapshot of workspace-root probes that are orthogonal to
/// `DirectWorkspaceCacheEntry::stamps`. When `root_stat` still matches the
/// live non-symlink workspace root directory (non-racy), direct absent children
/// (`.cargo`, `.git`, `target`, `rust-toolchain`) cannot have appeared and
/// present regular files (`rust-toolchain.toml`, `Cargo.lock`) are re-verified
/// with a single `statx` before seeding per-adapter/wave caches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RootDirSnapshot {
    root_stat: StatFingerprint,
    dot_cargo_absent: bool,
    dot_git: Option<CachedRootDotGit>,
    target_absent: bool,
    #[serde(default)]
    target_present_non_symlink: bool,
    rust_toolchain_plain_absent: bool,
    rust_toolchain_toml: Option<CachedRootFile>,
    cargo_lock: Option<CachedRootLock>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum DirectStampKind {
    /// Non-symlink regular file whose contents affect `Workspace` (manifests).
    File(StatFingerprint),
    /// Non-symlink regular file whose existence/type affects `Workspace`.
    RegularFile,
    /// Non-symlink directory whose immediate entries were scanned.
    DirStrict(StatFingerprint),
    /// Non-symlink intermediate directory traversed on the way to a descendant.
    DirNonSymlink,
    /// Path observed absent (`ENOENT`).
    Absent,
}

#[derive(Debug, Serialize, Deserialize)]
struct DirectWorkspaceCacheEntry {
    workspace_root: String,
    is_standalone: bool,
    recorded_at_sec: i64,
    recorded_at_nsec: u32,
    meta: Metadata,
    stamps: Vec<(String, DirectStampKind)>,
    #[serde(default)]
    root_snapshot: Option<RootDirSnapshot>,
}

struct DirectStampTracker {
    root: Utf8PathBuf,
    stamps: BTreeMap<String, DirectStampKind>,
    cacheable: bool,
    recorded_at: Option<(i64, u32)>,
    #[cfg(target_os = "linux")]
    extra_wave_lstats: Vec<(std::path::PathBuf, WaveStampLstat)>,
}

impl DirectStampTracker {
    #[cfg(test)]
    fn new(root: &Utf8Path) -> Self {
        Self {
            root: root.to_owned(),
            stamps: BTreeMap::new(),
            cacheable: true,
            recorded_at: None,
            #[cfg(target_os = "linux")]
            extra_wave_lstats: Vec::new(),
        }
    }

    fn new_with_recorded_at(root: &Utf8Path, recorded_at: Option<(i64, u32)>) -> Self {
        Self {
            root: root.to_owned(),
            stamps: BTreeMap::new(),
            cacheable: recorded_at.is_some(),
            recorded_at,
            #[cfg(target_os = "linux")]
            extra_wave_lstats: Vec::new(),
        }
    }

    #[cfg(target_os = "linux")]
    fn push_extra_wave_lstat(&mut self, path: std::path::PathBuf, lstat: WaveStampLstat) {
        self.extra_wave_lstats.push((path, lstat));
    }

    fn is_cacheable(&self) -> bool {
        self.cacheable
    }

    fn disable_cache(&mut self) {
        self.cacheable = false;
    }

    fn rel_key(&self, path: &Utf8Path) -> Option<String> {
        let rel = path.strip_prefix(&self.root).ok()?;
        let s = rel.as_str();
        if s.is_empty() {
            return Some(String::new());
        }
        if !is_clean_cache_rel_path(s) {
            return None;
        }
        Some(s.to_owned())
    }

    fn record(&mut self, path: &Utf8Path, kind: DirectStampKind) {
        if !self.cacheable {
            return;
        }
        if let Some(rec) = self.recorded_at
            && matches!(
                &kind,
                DirectStampKind::File(st) | DirectStampKind::DirStrict(st)
                    if !stat_is_stable_for_cache(st, rec)
            )
        {
            self.cacheable = false;
            return;
        }
        let Some(rel) = self.rel_key(path) else {
            self.cacheable = false;
            return;
        };
        match self.stamps.get_mut(&rel) {
            None => {
                self.stamps.insert(rel, kind);
            }
            Some(existing) => match (existing, kind) {
                (DirectStampKind::File(a), DirectStampKind::File(b)) => {
                    if *a != b {
                        self.cacheable = false;
                    }
                }
                (e @ DirectStampKind::RegularFile, DirectStampKind::File(b)) => {
                    *e = DirectStampKind::File(b);
                }
                (DirectStampKind::File(_), DirectStampKind::RegularFile)
                | (DirectStampKind::RegularFile, DirectStampKind::RegularFile)
                | (DirectStampKind::DirNonSymlink, DirectStampKind::DirNonSymlink)
                | (DirectStampKind::Absent, DirectStampKind::Absent) => {}
                (DirectStampKind::DirStrict(a), DirectStampKind::DirStrict(b)) => {
                    if *a != b {
                        self.cacheable = false;
                    }
                }
                (e @ DirectStampKind::DirNonSymlink, DirectStampKind::DirStrict(b)) => {
                    *e = DirectStampKind::DirStrict(b);
                }
                (DirectStampKind::DirStrict(_), DirectStampKind::DirNonSymlink) => {}
                _ => {
                    self.cacheable = false;
                }
            },
        }
    }

    fn record_file(&mut self, path: &Utf8Path, fp: StatFingerprint) {
        self.record(path, DirectStampKind::File(fp));
    }

    fn record_regular_file(&mut self, path: &Utf8Path) {
        self.record(path, DirectStampKind::RegularFile);
    }

    fn record_dir_strict(&mut self, path: &Utf8Path, fp: StatFingerprint) {
        self.record(path, DirectStampKind::DirStrict(fp));
    }

    fn record_dir_non_symlink(&mut self, path: &Utf8Path) {
        self.record(path, DirectStampKind::DirNonSymlink);
    }

    fn record_absent(&mut self, path: &Utf8Path) {
        self.record(path, DirectStampKind::Absent);
    }

    fn finalize(self, recorded_at: (i64, u32)) -> Option<Vec<(String, DirectStampKind)>> {
        if !self.cacheable || self.stamps.is_empty() {
            return None;
        }
        let strict_dirs: BTreeSet<&str> = self
            .stamps
            .iter()
            .filter_map(|(k, v)| matches!(v, DirectStampKind::DirStrict(_)).then_some(k.as_str()))
            .collect();
        let absent_paths: BTreeSet<&str> = self
            .stamps
            .iter()
            .filter_map(|(k, v)| matches!(v, DirectStampKind::Absent).then_some(k.as_str()))
            .collect();
        let mut out = Vec::with_capacity(self.stamps.len());
        for (rel, kind) in &self.stamps {
            if !rel.is_empty()
                && matches!(
                    kind,
                    DirectStampKind::RegularFile
                        | DirectStampKind::DirNonSymlink
                        | DirectStampKind::Absent
                )
            {
                let parent = match rel.rsplit_once('/') {
                    Some((p, _)) => p,
                    None => "",
                };
                if strict_dirs.contains(parent) {
                    continue;
                }
                // An Absent descendant of an already-Absent ancestor cannot appear
                // without first creating that ancestor (which is either kept in
                // `out` or folded into its own `DirStrict` parent).
                if matches!(kind, DirectStampKind::Absent) {
                    let mut anc = parent;
                    let mut folded_by_absent_ancestor = false;
                    while !anc.is_empty() {
                        if absent_paths.contains(anc) {
                            folded_by_absent_ancestor = true;
                            break;
                        }
                        anc = match anc.rsplit_once('/') {
                            Some((p, _)) => p,
                            None => "",
                        };
                    }
                    if folded_by_absent_ancestor {
                        continue;
                    }
                }
            }
            match kind {
                DirectStampKind::File(st) | DirectStampKind::DirStrict(st)
                    if !stat_is_stable_for_cache(st, recorded_at) =>
                {
                    return None;
                }
                _ => {}
            }
            out.push((rel.clone(), kind.clone()));
        }
        (!out.is_empty()).then_some(out)
    }
}

/// Fast single-read checked-cache reader for `DirectWorkspaceCacheEntry`.
/// Avoids `std::fs::read`'s `fstat` and trailing `read() -> 0` EOF syscalls
/// when the entry fits in 32 KiB while preserving exact envelope version and
/// SHA-256 verification.
fn read_checked_direct_workspace_entry(
    dir: &Utf8Path,
    key: &str,
) -> Option<DirectWorkspaceCacheEntry> {
    read_checked_cargo_cache_entry_fast(dir, key)
}

#[cfg(test)]
fn validate_and_seed_root_snapshot(
    root: &Utf8Path,
    snap: &RootDirSnapshot,
    recorded_at: (i64, u32),
    now: (i64, u32),
    adapter: &CargoAdapter,
    ctx: &SharedEnvCtx,
) -> Option<StatFingerprint> {
    let mut pending_lstats = Vec::new();
    let mut pending_verified_dirs = Vec::new();
    #[cfg(target_os = "linux")]
    let parent_fd_ctx = resolve_wave_stamp_parent_fd_ctx(root.as_std_path());
    let fp = validate_and_seed_root_snapshot_inner(
        root,
        snap,
        recorded_at,
        now,
        adapter,
        ctx,
        #[cfg(target_os = "linux")]
        parent_fd_ctx.as_ref(),
        Some((&mut pending_lstats, &mut pending_verified_dirs)),
    )?;
    if !pending_lstats.is_empty() || !pending_verified_dirs.is_empty() {
        record_wave_stamps_batch(&pending_lstats, &pending_verified_dirs);
    }
    Some(fp)
}

type PendingWaveBatchMut<'a> = (
    &'a mut Vec<(std::path::PathBuf, WaveStampLstat)>,
    &'a mut Vec<(std::path::PathBuf, StatFingerprint)>,
);

#[allow(clippy::too_many_arguments)]
fn validate_and_seed_root_snapshot_inner(
    root: &Utf8Path,
    snap: &RootDirSnapshot,
    recorded_at: (i64, u32),
    now: (i64, u32),
    adapter: &CargoAdapter,
    ctx: &SharedEnvCtx,
    #[cfg(target_os = "linux")] pre_resolved_parent_fd: Option<&WaveParentFdCtx>,
    mut deferred_batch: Option<PendingWaveBatchMut<'_>>,
) -> Option<StatFingerprint> {
    if !stat_is_stable_for_cache(&snap.root_stat, recorded_at) {
        return None;
    }
    register_wave_workspace_root(&adapter.project_dir, root);
    let recheck = cargo_wave_recheck_active();
    let use_shared = !recheck && cargo_wave_active();
    let root_std = root.as_std_path();
    let batch_disjoint = deferred_batch.is_some()
        && use_shared
        && !wave_has_overlapping_roots()
        && !wave_has_any_stamp_under_root(root_std);
    #[cfg(target_os = "linux")]
    let owned_parent_fd_ctx: Option<WaveParentFdCtx> =
        if !recheck && use_shared && pre_resolved_parent_fd.is_none() {
            resolve_wave_stamp_parent_fd_ctx(root_std)
        } else {
            None
        };
    #[cfg(target_os = "linux")]
    let parent_fd_ctx: Option<&WaveParentFdCtx> = if !recheck && use_shared {
        pre_resolved_parent_fd.or(owned_parent_fd_ctx.as_ref())
    } else {
        None
    };

    let probe_live_rel = |rel: &str, p: &Path| -> WaveStampLstat {
        #[cfg(target_os = "linux")]
        if let Some(pctx) = parent_fd_ctx {
            return pctx.probe_rel(rel);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = rel;
        WaveStampLstat::probe_live(p)
    };

    let plan_snapshot_active = !recheck && cargo_plan_snapshot_wave_active();
    let probe_path = |rel: &str, p: &Path| -> WaveStampLstat {
        if batch_disjoint {
            if plan_snapshot_active && let Some(snap) = lookup_plan_snapshot_lstat_kind(p) {
                return snap.to_stamp_lstat();
            }
            return probe_live_rel(rel, p);
        }
        if use_shared {
            stat_stamp_path_shared_with(p, |_| probe_live_rel(rel, p))
        } else {
            WaveStampLstat::probe_live(p)
        }
    };

    let cur_root_lstat = probe_path("", root_std);
    let WaveStampLstat::Dir(cur_root) = cur_root_lstat else {
        return None;
    };
    if cur_root != snap.root_stat || !stat_is_stable_for_cache(&cur_root, now) {
        // When the workspace root directory mtime drifted (e.g. `vci run`
        // created `target/`), directory-membership assertions (`dot_cargo`,
        // `dot_git`, `target`, `DirStrict("")`) must not be trusted, but
        // individual non-racy files (`rust-toolchain.toml` paired with absent
        // `rust-toolchain`, and `Cargo.lock`) can still be soundly validated by
        // their own `StatFingerprint` via `newfstatat`, avoiding full
        // `openat + fstat + pread64 + close` fallbacks on every warm plan.
        let mut path_buf = root_std.to_path_buf();
        if snap.rust_toolchain_plain_absent
            && !ctx.root_toolchain_is_loaded()
            && let Some(CachedRootFile::Present { stat, text }) = &snap.rust_toolchain_toml
            && stat_is_stable_for_cache(stat, recorded_at)
        {
            path_buf.push("rust-toolchain");
            let plain_lstat = probe_path("rust-toolchain", &path_buf);
            if batch_disjoint && let Some((ref mut lstats, _)) = deferred_batch {
                lstats.push((path_buf.clone(), plain_lstat.clone()));
            }
            path_buf.pop();
            if matches!(plain_lstat, WaveStampLstat::NotFound) {
                path_buf.push("rust-toolchain.toml");
                let toml_lstat = probe_path("rust-toolchain.toml", &path_buf);
                if batch_disjoint && let Some((ref mut lstats, _)) = deferred_batch {
                    lstats.push((path_buf.clone(), toml_lstat.clone()));
                }
                if let WaveStampLstat::RegularFile(cur) = toml_lstat
                    && &cur == stat
                    && stat_is_stable_for_cache(&cur, now)
                {
                    ctx.seed_root_toolchain_files(SharedToolchainDirFiles {
                        toml_bytes: Some(text.as_bytes().to_vec()),
                        toml_stat: Some(cur),
                        plain_bytes: None,
                        portable: true,
                    });
                }
                path_buf.pop();
            }
        }
        if !adapter.lock_bytes_is_loaded()
            && let Some(lock) = &snap.cargo_lock
            && stat_is_stable_for_cache(&lock.stat, recorded_at)
        {
            path_buf.push("Cargo.lock");
            let lstat = probe_path("Cargo.lock", &path_buf);
            if batch_disjoint && let Some((ref mut lstats, _)) = deferred_batch {
                lstats.push((path_buf.clone(), lstat.clone()));
            }
            if let WaveStampLstat::RegularFile(cur) = lstat
                && cur == lock.stat
                && stat_is_stable_for_cache(&cur, now)
            {
                adapter.seed_lock_bytes(lock.text.as_bytes().to_vec(), cur);
            }
            path_buf.pop();
        }
        return None;
    }
    if batch_disjoint {
        if let Some((ref mut lstats, ref mut vdirs)) = deferred_batch {
            lstats.push((
                root_std.to_path_buf(),
                WaveStampLstat::Dir(cur_root.clone()),
            ));
            vdirs.push((root_std.to_path_buf(), cur_root.clone()));
            if snap.dot_cargo_absent {
                lstats.push((root_std.join(".cargo"), WaveStampLstat::NotFound));
            }
            if matches!(snap.dot_git, Some(CachedRootDotGit::Absent)) {
                lstats.push((root_std.join(".git"), WaveStampLstat::NotFound));
            }
            if snap.target_absent {
                lstats.push((root_std.join("target"), WaveStampLstat::NotFound));
            }
            if snap.rust_toolchain_plain_absent {
                lstats.push((root_std.join("rust-toolchain"), WaveStampLstat::NotFound));
            }
        }
    } else if use_shared {
        record_wave_verified_dir_fp(root_std, &cur_root);
    }

    if snap.dot_cargo_absent {
        ctx.seed_root_dot_cargo_absent();
    }
    match snap.dot_git {
        Some(CachedRootDotGit::Absent) => ctx.seed_root_dot_git_absent(),
        Some(CachedRootDotGit::PlainDir) => ctx.seed_root_dot_git_plain_dir(),
        None => {}
    }
    if snap.target_absent {
        ctx.seed_root_target_absent();
    } else if snap.target_present_non_symlink {
        ctx.seed_root_target_present_non_symlink();
    }

    let mut path_buf = root_std.to_path_buf();

    if snap.rust_toolchain_plain_absent
        && !ctx.root_toolchain_is_loaded()
        && let Some(tc_toml) = &snap.rust_toolchain_toml
    {
        match tc_toml {
            CachedRootFile::Absent => {
                ctx.seed_root_toolchain_files(SharedToolchainDirFiles {
                    toml_bytes: None,
                    toml_stat: None,
                    plain_bytes: None,
                    portable: true,
                });
            }
            CachedRootFile::Present { stat, text } => {
                if !recheck && stat_is_stable_for_cache(stat, recorded_at) {
                    ctx.seed_root_toolchain_toml_lazy(
                        stat.clone(),
                        text.clone(),
                        recorded_at,
                        now,
                        #[cfg(target_os = "linux")]
                        parent_fd_ctx.cloned(),
                    );
                } else {
                    path_buf.push("rust-toolchain.toml");
                    if stat_is_stable_for_cache(stat, recorded_at) {
                        let lstat = probe_path("rust-toolchain.toml", &path_buf);
                        if batch_disjoint && let Some((ref mut lstats, _)) = deferred_batch {
                            lstats.push((path_buf.clone(), lstat.clone()));
                        }
                        if let WaveStampLstat::RegularFile(cur) = lstat
                            && &cur == stat
                            && stat_is_stable_for_cache(&cur, now)
                        {
                            ctx.seed_root_toolchain_files(SharedToolchainDirFiles {
                                toml_bytes: Some(text.as_bytes().to_vec()),
                                toml_stat: Some(cur),
                                plain_bytes: None,
                                portable: true,
                            });
                        }
                    }
                    path_buf.pop();
                }
            }
        }
    }

    if !adapter.lock_bytes_is_loaded()
        && let Some(lock) = &snap.cargo_lock
        && stat_is_stable_for_cache(&lock.stat, recorded_at)
    {
        path_buf.push("Cargo.lock");
        let lstat = probe_path("Cargo.lock", &path_buf);
        if batch_disjoint && let Some((ref mut lstats, _)) = deferred_batch {
            lstats.push((path_buf.clone(), lstat.clone()));
        }
        if let WaveStampLstat::RegularFile(cur) = lstat
            && cur == lock.stat
            && stat_is_stable_for_cache(&cur, now)
        {
            adapter.seed_lock_bytes(lock.text.as_bytes().to_vec(), cur);
        }
        path_buf.pop();
    }

    Some(cur_root)
}

fn build_root_snapshot(
    root: &Utf8Path,
    recorded_at: (i64, u32),
    stamps: &[(String, DirectStampKind)],
    root_dir_fp_hint: Option<&StatFingerprint>,
    adapter: &CargoAdapter,
    ctx: &SharedEnvCtx,
) -> Option<RootDirSnapshot> {
    let root_stat = stamps
        .iter()
        .find_map(|(rel, kind)| match kind {
            DirectStampKind::DirStrict(fp) if rel.is_empty() => Some(fp.clone()),
            _ => None,
        })
        .or_else(|| {
            root_dir_fp_hint
                .filter(|fp| stat_is_stable_for_cache(fp, recorded_at))
                .cloned()
        })
        .or_else(|| {
            let lmeta = std::fs::symlink_metadata(root.as_std_path()).ok()?;
            if !lmeta.file_type().is_dir() {
                return None;
            }
            let fp = stat_fingerprint_from_meta(&lmeta);
            stat_is_stable_for_cache(&fp, recorded_at).then_some(fp)
        })?;

    let dot_cargo_absent = ctx.observed_root_dot_cargo_absent();
    let dot_git = match ctx.observed_root_dot_git() {
        Some(true) => Some(CachedRootDotGit::Absent),
        Some(false) => Some(CachedRootDotGit::PlainDir),
        None => None,
    };
    let target_absent = ctx.observed_default_target_absent();
    let target_present_non_symlink = ctx.observed_default_target_present_non_symlink();

    let (rust_toolchain_plain_absent, rust_toolchain_toml) =
        match ctx.root_toolchain_files_for_snapshot() {
            Some(files) if files.portable && files.plain_bytes.is_none() => {
                let toml_entry = match (files.toml_bytes, files.toml_stat) {
                    (None, _) => Some(CachedRootFile::Absent),
                    (Some(bytes), Some(stat))
                        if bytes.len() <= MAX_SNAPSHOT_TOOLCHAIN_BYTES
                            && stat_is_stable_for_cache(&stat, recorded_at) =>
                    {
                        std::str::from_utf8(&bytes)
                            .ok()
                            .map(|text| CachedRootFile::Present {
                                stat,
                                text: text.to_owned(),
                            })
                    }
                    _ => None,
                };
                (true, toml_entry)
            }
            _ => (false, None),
        };

    let cargo_lock = match adapter.lock_bytes_with_stat() {
        Ok((bytes, Some(stat)))
            if bytes.len() <= MAX_SNAPSHOT_LOCK_BYTES
                && stat_is_stable_for_cache(&stat, recorded_at) =>
        {
            std::str::from_utf8(&bytes).ok().map(|text| CachedRootLock {
                stat,
                text: text.to_owned(),
            })
        }
        _ => None,
    };

    Some(RootDirSnapshot {
        root_stat,
        dot_cargo_absent,
        dot_git,
        target_absent,
        target_present_non_symlink,
        rust_toolchain_plain_absent,
        rust_toolchain_toml,
        cargo_lock,
    })
}

fn is_clean_cache_rel_path(rel: &str) -> bool {
    if rel.is_empty() {
        return true;
    }
    if rel.starts_with('/') || rel.ends_with('/') || rel.contains('\\') {
        return false;
    }
    rel.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn direct_workspace_cache_key(root: &Utf8Path) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-cargo-direct-workspace-v1\0");
    h.update(root.as_str().as_bytes());
    hex::encode(h.finalize())
}

type PendingWaveBatch = (
    Vec<(std::path::PathBuf, WaveStampLstat)>,
    Vec<(std::path::PathBuf, StatFingerprint)>,
);

#[cfg(test)]
fn validate_direct_workspace_cache_entry(
    root: &Utf8Path,
    entry: &DirectWorkspaceCacheEntry,
    now: (i64, u32),
    verified_root_stat: Option<&StatFingerprint>,
) -> bool {
    validate_direct_workspace_cache_entry_with_pending(
        root,
        entry,
        now,
        verified_root_stat,
        #[cfg(target_os = "linux")]
        None,
        None,
    )
}

fn validate_direct_workspace_cache_entry_with_pending(
    root: &Utf8Path,
    entry: &DirectWorkspaceCacheEntry,
    now: (i64, u32),
    verified_root_stat: Option<&StatFingerprint>,
    #[cfg(target_os = "linux")] pre_resolved_parent_fd: Option<WaveParentFdCtx>,
    pending_root_batch: Option<PendingWaveBatch>,
) -> bool {
    if entry.workspace_root != root.as_str() || entry.stamps.is_empty() {
        return false;
    }
    let recorded_at = (entry.recorded_at_sec, entry.recorded_at_nsec);
    if entry.is_standalone
        && let Some(parent) = root.parent()
    {
        for anc in parent.ancestors() {
            if !probe_enclosing_cargo_toml_absent_shared(anc) {
                return false;
            }
        }
    }
    let recheck = cargo_wave_recheck_active();
    let use_shared = !recheck && cargo_wave_active();
    let root_std = root.as_std_path();
    // When all active wave scopes have disjoint workspace roots and no
    // descendant stamps under `root_std` are cached yet, probe directly via the
    // wave-shared parent `dir_fd` (`newfstatat`) with zero per-entry lock or
    // singleflight contention, then commit all verified stamps in one batched
    // write lock at the end.
    let batch_disjoint =
        use_shared && !wave_has_overlapping_roots() && !wave_has_any_stamp_under_root(root_std);
    #[cfg(target_os = "linux")]
    let parent_fd_ctx: Option<WaveParentFdCtx> = if !recheck && use_shared {
        pre_resolved_parent_fd.or_else(|| resolve_wave_stamp_parent_fd_ctx(root_std))
    } else {
        None
    };
    let (mut batch_lstats, mut batch_verified_dirs) = if batch_disjoint {
        match pending_root_batch {
            Some((mut l, mut v)) => {
                l.reserve(entry.stamps.len());
                v.reserve(entry.stamps.len());
                (l, v)
            }
            None => (
                Vec::with_capacity(entry.stamps.len()),
                Vec::with_capacity(entry.stamps.len()),
            ),
        }
    } else {
        if let Some((l, v)) = pending_root_batch
            && use_shared
            && (!l.is_empty() || !v.is_empty())
        {
            record_wave_stamps_batch(&l, &v);
        }
        (Vec::new(), Vec::new())
    };

    #[cfg(unix)]
    let mut path_bytes: Vec<u8> = {
        use std::os::unix::ffi::OsStrExt as _;
        let raw = root_std.as_os_str().as_bytes();
        let mut buf = Vec::with_capacity(raw.len() + 64);
        buf.extend_from_slice(raw);
        if !buf.ends_with(b"/") {
            buf.push(b'/');
        }
        buf
    };
    #[cfg(unix)]
    let root_prefix_len = path_bytes.len();
    #[cfg(not(unix))]
    let mut path_buf = root_std.to_path_buf();

    let mut verified_strict_dirs: BTreeSet<&str> = BTreeSet::new();
    let mut verified_absent_rels: BTreeSet<&str> = BTreeSet::new();
    if !recheck && verified_root_stat.is_some() && !entry.stamps.iter().any(|(r, _)| r.is_empty()) {
        verified_strict_dirs.insert("");
    }
    let expected_strict_dirs: BTreeMap<&str, &StatFingerprint> = if !recheck && use_shared {
        entry
            .stamps
            .iter()
            .filter_map(|(rel, kind)| match kind {
                DirectStampKind::DirStrict(fp) if stat_is_stable_for_cache(fp, recorded_at) => {
                    Some((rel.as_str(), fp))
                }
                _ => None,
            })
            .collect()
    } else {
        BTreeMap::new()
    };

    let probe_with_parent = |rel: &str, p: &Path| -> WaveStampLstat {
        #[cfg(target_os = "linux")]
        if let Some(ref pctx) = parent_fd_ctx {
            return pctx.probe_rel(rel);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = rel;
        WaveStampLstat::probe_live(p)
    };

    macro_rules! rel_to_path {
        ($rel:expr) => {{
            #[cfg(unix)]
            let p: &Path = if $rel.is_empty() {
                root_std
            } else {
                use std::os::unix::ffi::OsStrExt as _;
                path_bytes.truncate(root_prefix_len);
                path_bytes.extend_from_slice($rel.as_bytes());
                Path::new(OsStr::from_bytes(&path_bytes))
            };
            #[cfg(not(unix))]
            let p: &Path = if $rel.is_empty() {
                root_std
            } else {
                path_buf.clear();
                path_buf.push(root_std);
                path_buf.push($rel);
                path_buf.as_path()
            };
            p
        }};
    }

    let plan_snapshot_active = !recheck && cargo_plan_snapshot_wave_active();
    let probe_batch = |rel: &str, p: &Path| -> WaveStampLstat {
        if plan_snapshot_active && let Some(snap) = lookup_plan_snapshot_lstat_kind(p) {
            return snap.to_stamp_lstat();
        }
        probe_with_parent(rel, p)
    };

    if !recheck {
        // Phase 1: verify all `DirStrict` parent directories (workspace root,
        // member directories, `src`, `tests`, `examples`, `benches`) before
        // validating child stamps so direct absent/non-symlink/regular child
        // stamps under any unchanged, non-racy member directory fold with zero
        // extra `newfstatat` syscalls regardless of stamp ordering.
        for (rel, kind) in &entry.stamps {
            let DirectStampKind::DirStrict(expected) = kind else {
                continue;
            };
            if !is_clean_cache_rel_path(rel) {
                return false;
            }
            if !stat_is_stable_for_cache(expected, recorded_at) {
                return false;
            }
            if rel.is_empty()
                && let Some(cur_root) = verified_root_stat
            {
                if cur_root != expected || !stat_is_stable_for_cache(cur_root, now) {
                    return false;
                }
                verified_strict_dirs.insert("");
                if batch_disjoint {
                    if !batch_verified_dirs.iter().any(|(d, _)| d == root_std) {
                        batch_verified_dirs.push((root_std.to_path_buf(), cur_root.clone()));
                    }
                } else if use_shared {
                    record_wave_verified_dir_fp(root_std, cur_root);
                }
                continue;
            }
            let p = rel_to_path!(rel);
            let lstat = if batch_disjoint {
                let v = probe_batch(rel, p);
                batch_lstats.push((p.to_path_buf(), v.clone()));
                v
            } else if use_shared {
                stat_stamp_path_shared_with(p, |_| probe_with_parent(rel, p))
            } else {
                WaveStampLstat::probe_live(p)
            };
            let WaveStampLstat::Dir(cur) = lstat else {
                return false;
            };
            if &cur != expected || !stat_is_stable_for_cache(&cur, now) {
                return false;
            }
            verified_strict_dirs.insert(rel.as_str());
            if batch_disjoint {
                batch_verified_dirs.push((p.to_path_buf(), cur));
            } else if use_shared {
                record_wave_verified_dir_fp(p, &cur);
            }
        }
    }

    // Phase 2 (or single full pass under `VCI_PLAN_RECHECK=1`): validate every
    // remaining stamp. Mutable `File(expected)` stamps (e.g. `Cargo.toml`) are
    // NEVER folded because file edits do not alter the parent directory mtime.
    for (rel, kind) in &entry.stamps {
        if !recheck && matches!(kind, DirectStampKind::DirStrict(_)) {
            continue;
        }
        if !is_clean_cache_rel_path(rel) {
            return false;
        }
        if rel.is_empty()
            && let Some(cur_root) = verified_root_stat
        {
            match kind {
                DirectStampKind::DirStrict(expected) => {
                    if cur_root != expected
                        || !stat_is_stable_for_cache(expected, recorded_at)
                        || !stat_is_stable_for_cache(cur_root, now)
                    {
                        return false;
                    }
                    continue;
                }
                DirectStampKind::DirNonSymlink => continue,
                _ => return false,
            }
        }
        if !recheck
            && !rel.is_empty()
            && matches!(
                kind,
                DirectStampKind::RegularFile
                    | DirectStampKind::DirNonSymlink
                    | DirectStampKind::Absent
            )
        {
            let parent_rel = rel.rsplit_once('/').map_or("", |(p, _)| p);
            if verified_strict_dirs.contains(parent_rel) {
                if matches!(kind, DirectStampKind::Absent) {
                    verified_absent_rels.insert(rel.as_str());
                }
                continue;
            }
            if matches!(kind, DirectStampKind::Absent) {
                let mut anc = parent_rel;
                let mut folded_by_absent = false;
                while !anc.is_empty() {
                    if verified_absent_rels.contains(anc) {
                        folded_by_absent = true;
                        break;
                    }
                    anc = anc.rsplit_once('/').map_or("", |(p, _)| p);
                }
                if folded_by_absent {
                    verified_absent_rels.insert(rel.as_str());
                    continue;
                }
            }
        }
        let p = rel_to_path!(rel);
        match kind {
            DirectStampKind::File(expected) => {
                if !stat_is_stable_for_cache(expected, recorded_at) {
                    return false;
                }
                let lstat = if batch_disjoint {
                    let v = probe_batch(rel, p);
                    batch_lstats.push((p.to_path_buf(), v.clone()));
                    v
                } else if use_shared {
                    stat_stamp_path_shared_with(p, |_| probe_with_parent(rel, p))
                } else {
                    WaveStampLstat::probe_live(p)
                };
                let WaveStampLstat::RegularFile(cur) = lstat else {
                    return false;
                };
                if &cur != expected || !stat_is_stable_for_cache(&cur, now) {
                    return false;
                }
            }
            DirectStampKind::RegularFile => {
                if batch_disjoint {
                    let v = probe_batch(rel, p);
                    let ok = matches!(v, WaveStampLstat::RegularFile(_));
                    batch_lstats.push((p.to_path_buf(), v));
                    if !ok {
                        return false;
                    }
                } else {
                    let expected_parent = if !recheck && use_shared && !rel.is_empty() {
                        let parent_rel = rel.rsplit_once('/').map_or("", |(par, _)| par);
                        expected_strict_dirs
                            .get(parent_rel)
                            .and_then(|fp| p.parent().map(|par_path| (par_path, *fp)))
                    } else {
                        None
                    };
                    if !validate_child_stamp_with_parent_fp_with(
                        p,
                        WaveChildStampKind::RegularFile,
                        expected_parent,
                        use_shared,
                        |_| probe_with_parent(rel, p),
                    ) {
                        return false;
                    }
                }
            }
            DirectStampKind::DirStrict(expected) => {
                // Only reached under `recheck == true` (`VCI_PLAN_RECHECK=1`).
                if !stat_is_stable_for_cache(expected, recorded_at) {
                    return false;
                }
                let lstat = WaveStampLstat::probe_live(p);
                let WaveStampLstat::Dir(cur) = lstat else {
                    return false;
                };
                if &cur != expected || !stat_is_stable_for_cache(&cur, now) {
                    return false;
                }
            }
            DirectStampKind::DirNonSymlink => {
                if batch_disjoint {
                    let v = probe_batch(rel, p);
                    let ok = matches!(v, WaveStampLstat::Dir(_));
                    batch_lstats.push((p.to_path_buf(), v));
                    if !ok {
                        return false;
                    }
                } else {
                    let expected_parent = if !recheck && use_shared && !rel.is_empty() {
                        let parent_rel = rel.rsplit_once('/').map_or("", |(par, _)| par);
                        expected_strict_dirs
                            .get(parent_rel)
                            .and_then(|fp| p.parent().map(|par_path| (par_path, *fp)))
                    } else {
                        None
                    };
                    if !validate_child_stamp_with_parent_fp_with(
                        p,
                        WaveChildStampKind::DirNonSymlink,
                        expected_parent,
                        use_shared,
                        |_| probe_with_parent(rel, p),
                    ) {
                        return false;
                    }
                }
            }
            DirectStampKind::Absent => {
                if batch_disjoint {
                    let v = probe_batch(rel, p);
                    let ok = matches!(v, WaveStampLstat::NotFound);
                    batch_lstats.push((p.to_path_buf(), v));
                    if !ok {
                        return false;
                    }
                } else {
                    let expected_parent = if !recheck && use_shared && !rel.is_empty() {
                        let parent_rel = rel.rsplit_once('/').map_or("", |(par, _)| par);
                        expected_strict_dirs
                            .get(parent_rel)
                            .and_then(|fp| p.parent().map(|par_path| (par_path, *fp)))
                    } else {
                        None
                    };
                    if !validate_child_stamp_with_parent_fp_with(
                        p,
                        WaveChildStampKind::Absent,
                        expected_parent,
                        use_shared,
                        |_| probe_with_parent(rel, p),
                    ) {
                        return false;
                    }
                }
                if !recheck {
                    verified_absent_rels.insert(rel.as_str());
                }
            }
        }
    }
    if batch_disjoint {
        record_wave_stamps_batch(&batch_lstats, &batch_verified_dirs);
    }
    true
}

#[derive(Debug)]
pub(super) struct PreloadedDirectWorkspaceCache {
    entry: DirectWorkspaceCacheEntry,
    now: (i64, u32),
    verified_root: Option<StatFingerprint>,
    #[cfg(target_os = "linux")]
    parent_fd_ctx: Option<WaveParentFdCtx>,
    pending_root_batch: Option<PendingWaveBatch>,
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(super) struct RootDirScan {
    dir_file: std::fs::File,
    dir_fp: Option<StatFingerprint>,
    pkg_entries: PkgDirEntries,
    cargo_lock: Option<EntryKind>,
    dot_cargo: Option<EntryKind>,
    dot_git: Option<EntryKind>,
    target: Option<EntryKind>,
    rust_toolchain_toml: Option<EntryKind>,
    rust_toolchain_plain: Option<EntryKind>,
    child_entries: Vec<(String, EntryKind)>,
}

#[cfg(target_os = "linux")]
impl RootDirScan {
    fn child_entry_kind(&self, name: &str) -> Option<EntryKind> {
        self.child_entries
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, k)| *k)
    }
}

#[cfg(target_os = "linux")]
fn scan_ws_root_dir_no_symlink(root: &Path, need_dir_fp: bool) -> Option<RootDirScan> {
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::os::unix::io::AsRawFd as _;

    let dir_file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root)
        .ok()?;
    let fd = dir_file.as_raw_fd();
    let dir_fp = if need_dir_fp {
        let pre = lookup_wave_stamp_dir(root);
        let had_pre = pre.is_some();
        let fp = fstat_fd_with_mode_or_prestat(fd, pre, libc::S_IFDIR)?;
        if !had_pre {
            seed_wave_stamp_lstat(root, WaveStampLstat::Dir(fp.clone()));
        }
        Some(fp)
    } else {
        None
    };

    let mut pkg_entries = PkgDirEntries::default();
    let mut all_names_utf8 = true;
    let mut cargo_lock = None;
    let mut dot_cargo = None;
    let mut dot_git = None;
    let mut target = None;
    let mut rust_toolchain_toml = None;
    let mut rust_toolchain_plain = None;
    let mut child_entries: Vec<(String, EntryKind)> = Vec::new();

    let mut aligned_buf = std::mem::MaybeUninit::<[u64; GETDENTS64_BUF_U64S]>::uninit();
    let buf_ptr = aligned_buf.as_mut_ptr().cast::<u8>();
    let buf_len = std::mem::size_of::<[u64; GETDENTS64_BUF_U64S]>();
    loop {
        // SAFETY: `fd` is a valid open directory fd owned by `dir_file` and
        // `[buf_ptr, buf_ptr + buf_len)` is a writable 64 KiB buffer.
        let n = unsafe { libc::syscall(libc::SYS_getdents64, fd, buf_ptr, buf_len) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if n == 0 {
            break;
        }
        let nread = usize::try_from(n).ok()?;
        if nread > buf_len {
            return None;
        }
        // SAFETY: kernel initialized `nread` bytes in `aligned_buf`.
        let buf = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), nread) };
        let mut pos = 0usize;
        while pos + 19 <= nread {
            let reclen = usize::from(u16::from_ne_bytes([buf[pos + 16], buf[pos + 17]]));
            if reclen < 19 || pos + reclen > nread {
                return None;
            }
            let d_type = buf[pos + 18];
            let raw_name = &buf[pos + 19..pos + reclen];
            let nul = raw_name.iter().position(|&b| b == 0)?;
            let name = &raw_name[..nul];
            pos += reclen;
            if name == b"." || name == b".." {
                continue;
            }
            let kind = match d_type {
                libc::DT_REG => EntryKind::Regular,
                libc::DT_DIR => EntryKind::Dir,
                libc::DT_UNKNOWN => EntryKind::Unknown,
                _ => EntryKind::OtherOrSymlink,
            };
            match name {
                b"Cargo.toml" => pkg_entries.cargo_toml = Some(kind),
                b"Cargo.lock" => {
                    cargo_lock = Some(kind);
                    pkg_entries
                        .other_entries
                        .push(("Cargo.lock".to_owned(), kind));
                }
                b".cargo" => {
                    dot_cargo = Some(kind);
                    pkg_entries.other_entries.push((".cargo".to_owned(), kind));
                }
                b".git" => {
                    dot_git = Some(kind);
                    pkg_entries.other_entries.push((".git".to_owned(), kind));
                }
                b"target" => {
                    target = Some(kind);
                    pkg_entries.other_entries.push(("target".to_owned(), kind));
                }
                b"rust-toolchain.toml" => {
                    rust_toolchain_toml = Some(kind);
                    pkg_entries
                        .other_entries
                        .push(("rust-toolchain.toml".to_owned(), kind));
                }
                b"rust-toolchain" => {
                    rust_toolchain_plain = Some(kind);
                    pkg_entries
                        .other_entries
                        .push(("rust-toolchain".to_owned(), kind));
                }
                b"README.md" => pkg_entries.readme_md = Some(kind),
                b"README.txt" => pkg_entries.readme_txt = Some(kind),
                b"README" => pkg_entries.readme = Some(kind),
                b"src" => pkg_entries.src = Some(kind),
                b"examples" => pkg_entries.examples = Some(kind),
                b"tests" => pkg_entries.tests = Some(kind),
                b"benches" => pkg_entries.benches = Some(kind),
                b"build.rs" => pkg_entries.build_rs = Some(kind),
                _ => match std::str::from_utf8(name) {
                    Ok(s) => pkg_entries.other_entries.push((s.to_owned(), kind)),
                    Err(_) => all_names_utf8 = false,
                },
            }
            if matches!(
                kind,
                EntryKind::Dir | EntryKind::Unknown | EntryKind::OtherOrSymlink
            ) && let Ok(s) = std::str::from_utf8(name)
            {
                child_entries.push((s.to_owned(), kind));
            }
        }
    }
    pkg_entries.complete = all_names_utf8;

    Some(RootDirScan {
        dir_file,
        dir_fp,
        pkg_entries,
        cargo_lock,
        dot_cargo,
        dot_git,
        target,
        rust_toolchain_toml,
        rust_toolchain_plain,
        child_entries,
    })
}

#[cfg(target_os = "linux")]
fn seed_ctx_from_cold_root_scan(
    scan: &RootDirScan,
    need_stat: bool,
    publish_to_wave: bool,
    ctx: &SharedEnvCtx,
) {
    use std::os::unix::io::AsRawFd as _;

    if scan.dot_cargo.is_none() {
        ctx.seed_root_dot_cargo_absent_with_wave(publish_to_wave);
    }
    match scan.dot_git {
        None => ctx.seed_root_dot_git_absent_with_wave(publish_to_wave),
        Some(EntryKind::Dir) => ctx.seed_root_dot_git_plain_dir_with_wave(publish_to_wave),
        _ => {}
    }
    match scan.target {
        None => ctx.seed_root_target_absent(),
        Some(EntryKind::Dir | EntryKind::Regular) => ctx.seed_root_target_present_non_symlink(),
        Some(EntryKind::OtherOrSymlink | EntryKind::Unknown) => {}
    }
    if !ctx.root_toolchain_is_loaded() {
        match (scan.rust_toolchain_toml, scan.rust_toolchain_plain) {
            (None, None) => {
                ctx.seed_root_toolchain_files_with_wave(
                    SharedToolchainDirFiles {
                        toml_bytes: None,
                        toml_stat: None,
                        plain_bytes: None,
                        portable: true,
                    },
                    publish_to_wave,
                );
            }
            (Some(EntryKind::Regular), None) => {
                let tc_toml_path = ctx.project_dir.join("rust-toolchain.toml");
                let pre_stat = lookup_wave_stamp_regular_file(tc_toml_path.as_std_path());
                let had_pre_stat = pre_stat.is_some();
                let res = if had_pre_stat {
                    read_file_at_no_symlink_with_prestat_known_regular(
                        scan.dir_file.as_raw_fd(),
                        c"rust-toolchain.toml",
                        need_stat,
                        pre_stat,
                        true,
                    )
                } else {
                    read_file_at_no_symlink_with_stat(
                        scan.dir_file.as_raw_fd(),
                        c"rust-toolchain.toml",
                        need_stat,
                        true,
                    )
                };
                if let Ok((bytes, stat)) = res {
                    if !had_pre_stat && let Some(ref st) = stat {
                        seed_wave_stamp_lstat(
                            tc_toml_path.as_std_path(),
                            WaveStampLstat::RegularFile(st.clone()),
                        );
                    }
                    ctx.seed_root_toolchain_files_with_wave(
                        SharedToolchainDirFiles {
                            toml_bytes: Some(bytes),
                            toml_stat: stat,
                            plain_bytes: None,
                            portable: true,
                        },
                        publish_to_wave,
                    );
                }
            }
            (None, Some(EntryKind::Regular)) => {
                let tc_plain_path = ctx.project_dir.join("rust-toolchain");
                let pre_stat = lookup_wave_stamp_regular_file(tc_plain_path.as_std_path());
                let res = if pre_stat.is_some() {
                    read_file_at_no_symlink_with_prestat_known_regular(
                        scan.dir_file.as_raw_fd(),
                        c"rust-toolchain",
                        false,
                        pre_stat,
                        true,
                    )
                } else {
                    read_file_at_no_symlink_with_stat(
                        scan.dir_file.as_raw_fd(),
                        c"rust-toolchain",
                        false,
                        true,
                    )
                };
                if let Ok((bytes, _)) = res {
                    ctx.seed_root_toolchain_files_with_wave(
                        SharedToolchainDirFiles {
                            toml_bytes: None,
                            toml_stat: None,
                            plain_bytes: Some(bytes),
                            portable: true,
                        },
                        publish_to_wave,
                    );
                }
            }
            _ => {}
        }
    }
}

/// Load the primary XDG `cargo-direct-workspace-v1` entry at most once per
/// [`SharedEnvCtx`] and immediately validate + seed its [`RootDirSnapshot`].
/// Called from both `run_probe` and `load_workspace` so concurrent threads
/// share a single cache read and deterministically seed `rust-toolchain{.toml}`,
/// `Cargo.lock`, `.cargo`, `.git`, and `target` before `run_probe` starts
/// probing the workspace root.
pub(super) fn preload_direct_workspace_cache_primary_only(
    adapter: &CargoAdapter,
    env: &ChildEnv,
    ctx: &SharedEnvCtx,
) {
    let _ = ctx.direct_ws_cache_preload.get_or_init(|| {
        #[cfg(not(unix))]
        {
            let _ = (adapter, env);
            return std::sync::Mutex::new(None);
        }
        #[cfg(unix)]
        {
            let root = &adapter.project_dir;
            let direct_ok = !direct_workspace_disabled(env)
                && adapter.cargo == "cargo"
                && is_clean_portable_ws_root(root);
            let cache_allowed =
                !probe_cache_disabled(env, CARGO_PROBE_CACHE_ENV) && !plan_recheck_enabled(env);
            let preloaded = if direct_ok && cache_allowed {
                (|| {
                    let now = now_unix_timespec()?;
                    let primary = ctx.primary_xdg_cache_root(env)?;
                    let dir = ctx.cache_dir_existing_for_root(
                        primary,
                        CARGO_DIRECT_WORKSPACE_CACHE_BUCKET,
                    )?;
                    let key = direct_workspace_cache_key(root);
                    let entry = read_checked_direct_workspace_entry(&dir, &key)?;
                    let recorded_at = (entry.recorded_at_sec, entry.recorded_at_nsec);
                    register_wave_workspace_root(&adapter.project_dir, root);
                    #[cfg(target_os = "linux")]
                    let parent_fd_ctx = resolve_wave_stamp_parent_fd_ctx(root.as_std_path());
                    let mut pending_lstats = Vec::new();
                    let mut pending_vdirs = Vec::new();
                    let verified_root = entry.root_snapshot.as_ref().and_then(|snap| {
                        validate_and_seed_root_snapshot_inner(
                            root,
                            snap,
                            recorded_at,
                            now,
                            adapter,
                            ctx,
                            #[cfg(target_os = "linux")]
                            parent_fd_ctx.as_ref(),
                            Some((&mut pending_lstats, &mut pending_vdirs)),
                        )
                    });
                    let pending_root_batch = (!pending_lstats.is_empty()
                        || !pending_vdirs.is_empty())
                    .then_some((pending_lstats, pending_vdirs));
                    Some(PreloadedDirectWorkspaceCache {
                        entry,
                        now,
                        verified_root,
                        #[cfg(target_os = "linux")]
                        parent_fd_ctx,
                        pending_root_batch,
                    })
                })()
            } else {
                None
            };
            #[cfg(target_os = "linux")]
            if preloaded.is_none()
                && cache_allowed
                && direct_ok
                && !plan_recheck_enabled(env)
                && let Some(scan) = scan_ws_root_dir_no_symlink(root.as_std_path(), true)
            {
                let root_stable = now_unix_timespec().is_some_and(|rec| {
                    scan.dir_fp
                        .as_ref()
                        .is_none_or(|fp| stat_is_stable_for_cache(fp, rec))
                });
                seed_ctx_from_cold_root_scan(&scan, root_stable, true, ctx);
                ctx.store_cold_root_scan(scan);
            }
            std::sync::Mutex::new(preloaded)
        }
    });
}

fn read_direct_workspace_cache(
    root: &Utf8Path,
    env: &ChildEnv,
    adapter: &CargoAdapter,
    ctx: &SharedEnvCtx,
) -> Option<Metadata> {
    if probe_cache_disabled(env, CARGO_PROBE_CACHE_ENV) || plan_recheck_enabled(env) {
        return None;
    }
    register_wave_workspace_root(&adapter.project_dir, root);
    preload_direct_workspace_cache_primary_only(adapter, env, ctx);
    if let Some(cell) = ctx.direct_ws_cache_preload.get()
        && let Some(preloaded) = cell.lock().unwrap_or_else(|e| e.into_inner()).take()
        && validate_direct_workspace_cache_entry_with_pending(
            root,
            &preloaded.entry,
            preloaded.now,
            preloaded.verified_root.as_ref(),
            #[cfg(target_os = "linux")]
            preloaded.parent_fd_ctx,
            preloaded.pending_root_batch,
        )
    {
        return Some(preloaded.entry.meta);
    }

    let now = now_unix_timespec()?;
    let key = direct_workspace_cache_key(root);
    let primary = ctx.primary_xdg_cache_root(env);
    if let Some(git_root) = ctx.git_common_cache_root()
        && primary != Some(git_root)
        && let Some(dir) =
            ctx.cache_dir_existing_for_root(git_root, CARGO_DIRECT_WORKSPACE_CACHE_BUCKET)
        && let Some(entry) = read_checked_direct_workspace_entry(&dir, &key)
    {
        let recorded_at = (entry.recorded_at_sec, entry.recorded_at_nsec);
        #[cfg(target_os = "linux")]
        let parent_fd_ctx = resolve_wave_stamp_parent_fd_ctx(root.as_std_path());
        let mut pending_lstats = Vec::new();
        let mut pending_vdirs = Vec::new();
        let verified_root = entry.root_snapshot.as_ref().and_then(|snap| {
            validate_and_seed_root_snapshot_inner(
                root,
                snap,
                recorded_at,
                now,
                adapter,
                ctx,
                #[cfg(target_os = "linux")]
                parent_fd_ctx.as_ref(),
                Some((&mut pending_lstats, &mut pending_vdirs)),
            )
        });
        let pending_root_batch = (!pending_lstats.is_empty() || !pending_vdirs.is_empty())
            .then_some((pending_lstats, pending_vdirs));
        if validate_direct_workspace_cache_entry_with_pending(
            root,
            &entry,
            now,
            verified_root.as_ref(),
            #[cfg(target_os = "linux")]
            parent_fd_ctx,
            pending_root_batch,
        ) {
            return Some(entry.meta);
        }
    }
    None
}

/// Attempt to discover `Workspace` directly from `Cargo.toml` manifests.
/// Returns `None` on any unsupported, ambiguous, or complex feature so the
/// caller falls back cleanly to `cargo metadata --no-deps`.
pub(crate) fn try_load_direct_workspace(
    adapter: &CargoAdapter,
    env: &ChildEnv,
    ctx: &Arc<SharedEnvCtx>,
) -> Option<Workspace> {
    try_load_direct_workspace_with_source(adapter, env, ctx).map(|(ws, _)| ws)
}

fn try_load_direct_workspace_with_source(
    adapter: &CargoAdapter,
    env: &ChildEnv,
    ctx: &Arc<SharedEnvCtx>,
) -> Option<(Workspace, bool)> {
    #[cfg(not(unix))]
    {
        let _ = (adapter, env, ctx);
        None
    }
    #[cfg(unix)]
    {
        let _s = vci_core::span!(info, "vci.cargo.direct_workspace");
        if direct_workspace_disabled(env) || adapter.cargo != "cargo" {
            return None;
        }
        let root = &adapter.project_dir;
        if !is_clean_portable_ws_root(root) {
            return None;
        }
        // Fail closed on unstable Cargo flags or cross-target overrides.
        for (k, v) in child_vars(env) {
            if v.is_empty() {
                continue;
            }
            if k.starts_with("CARGO_UNSTABLE_")
                || k == "RUSTC_BOOTSTRAP"
                || k == "CARGO_BUILD_BUILD_DIR"
                || k == "CARGO_BUILD_TARGET"
            {
                return None;
            }
        }
        let cached_meta = read_direct_workspace_cache(root, env, adapter, ctx);

        let will_cache =
            !probe_cache_disabled(env, CARGO_PROBE_CACHE_ENV) && !plan_recheck_enabled(env);
        let parse_start = will_cache.then(now_unix_timespec).flatten();

        #[cfg(target_os = "linux")]
        let cold_root_scan = if cached_meta.is_none() {
            ctx.take_cold_root_scan().or_else(|| {
                let scan = scan_ws_root_dir_no_symlink(root.as_std_path(), will_cache)?;
                let scan_stable = match (scan.dir_fp.as_ref(), parse_start) {
                    (Some(root_fp), Some(rec)) => stat_is_stable_for_cache(root_fp, rec),
                    (_, None) => false,
                    (None, Some(_)) => true,
                };
                seed_ctx_from_cold_root_scan(
                    &scan,
                    will_cache && scan_stable,
                    !plan_recheck_enabled(env),
                    ctx,
                );
                Some(scan)
            })
        } else {
            // Release any fallback cold scan fd immediately on cache hit.
            let _ = ctx.take_cold_root_scan();
            None
        };

        #[cfg(target_os = "linux")]
        let cold_root_stable =
            cold_root_scan
                .as_ref()
                .is_none_or(|scan| match (scan.dir_fp.as_ref(), parse_start) {
                    (Some(root_fp), Some(rec)) => stat_is_stable_for_cache(root_fp, rec),
                    (_, None) => false,
                    (None, Some(_)) => true,
                });

        #[cfg(target_os = "linux")]
        if let Some(ref scan) = cold_root_scan
            && scan.cargo_lock == Some(EntryKind::Regular)
        {
            use std::os::unix::io::AsRawFd as _;
            let _ = adapter.load_lock_bytes_from_root_fd(
                scan.dir_file.as_raw_fd(),
                will_cache && cold_root_stable,
                true,
            );
        }

        if !adapter.has_lock_file() {
            return None;
        }

        let target_dir = ctx.target_dir(env)?.to_owned();

        if let Some(mut meta) = cached_meta {
            meta.workspace_root = root.to_string();
            meta.target_directory = target_dir.to_string();
            return Some((
                Workspace {
                    meta,
                    root: root.to_owned(),
                    target_dir,
                    root_manifest_bytes: None,
                    member_manifest_bytes: BTreeMap::new(),
                    members_canonical: true,
                },
                true,
            ));
        }

        let mut tracker = DirectStampTracker::new_with_recorded_at(root, parse_start);
        #[cfg(target_os = "linux")]
        if !cold_root_stable {
            tracker.disable_cache();
        }

        let root_manifest_path = root.join("Cargo.toml");
        let root_pre_stat = tracker
            .is_cacheable()
            .then(|| lookup_wave_stamp_regular_file(root_manifest_path.as_std_path()))
            .flatten();
        #[cfg(target_os = "linux")]
        let (root_text, root_stat_opt) = if let Some(ref scan) = cold_root_scan {
            use std::os::unix::io::AsRawFd as _;
            let known_regular = match scan.pkg_entries.cargo_toml {
                Some(EntryKind::Regular) => true,
                Some(EntryKind::Unknown) => false,
                None | Some(EntryKind::Dir | EntryKind::OtherOrSymlink) => return None,
            };
            if let Some(pre) = root_pre_stat {
                read_regular_file_at_no_symlink_to_string_opt_stat_with_prestat(
                    scan.dir_file.as_raw_fd(),
                    c"Cargo.toml",
                    tracker.is_cacheable(),
                    Some(pre),
                    known_regular,
                )?
            } else {
                read_regular_file_at_no_symlink_to_string_opt_stat(
                    scan.dir_file.as_raw_fd(),
                    c"Cargo.toml",
                    tracker.is_cacheable(),
                    known_regular,
                )?
            }
        } else {
            read_regular_file_no_symlink_to_string_opt_stat_with_prestat(
                root_manifest_path.as_std_path(),
                tracker.is_cacheable(),
                root_pre_stat,
            )?
        };
        #[cfg(not(target_os = "linux"))]
        let (root_text, root_stat_opt) = {
            let _ = root_pre_stat;
            read_regular_file_no_symlink_to_string_opt_stat(
                root_manifest_path.as_std_path(),
                tracker.is_cacheable(),
            )?
        };
        if let Some(root_stat) = root_stat_opt {
            tracker.record_file(&root_manifest_path, root_stat);
        }
        let root_table: toml::Table = toml::from_str(&root_text).ok()?;

        if root_table.contains_key("cargo-features")
            || root_table.contains_key("patch")
            || root_table.contains_key("replace")
        {
            return None;
        }

        #[cfg(target_os = "linux")]
        let mut member_dir_fds = MemberDirFds::default();

        let (member_dirs, ws_pkg, ws_deps) = if let Some(ws_val) = root_table.get("workspace") {
            let ws_tbl = ws_val.as_table()?;
            for k in ws_tbl.keys() {
                if !ALLOWED_WORKSPACE_KEYS.contains(&k.as_str()) {
                    return None;
                }
            }
            #[cfg(target_os = "linux")]
            let dirs = resolve_workspace_members(
                root,
                &root_table,
                ws_tbl,
                cold_root_scan.as_ref(),
                &mut member_dir_fds,
                &mut tracker,
            )?;
            #[cfg(not(target_os = "linux"))]
            let dirs = resolve_workspace_members(root, &root_table, ws_tbl, &mut tracker)?;
            let ws_pkg = ws_tbl.get("package").and_then(toml::Value::as_table);
            let ws_deps = ws_tbl.get("dependencies").and_then(toml::Value::as_table);
            (dirs, ws_pkg, ws_deps)
        } else {
            if !root_table.get("package").is_some_and(toml::Value::is_table) {
                return None;
            }
            // If an enclosing directory has a `Cargo.toml`, Cargo may treat
            // `root` as a member of an outer workspace (which `load_workspace`
            // rejects with an exact diagnostic). Fall back to `cargo metadata`.
            if let Some(parent) = root.parent() {
                for anc in parent.ancestors() {
                    if !probe_enclosing_cargo_toml_absent_shared(anc) {
                        return None;
                    }
                }
            }
            (vec![root.clone()], None, None)
        };

        let member_dir_set: BTreeSet<Utf8PathBuf> = member_dirs.iter().cloned().collect();
        let is_standalone = !root_table.contains_key("workspace");

        let mut packages: Vec<Package> = Vec::with_capacity(member_dirs.len());
        let mut workspace_members: Vec<String> = Vec::with_capacity(member_dirs.len());
        let mut member_manifest_bytes: std::collections::BTreeMap<
            Utf8PathBuf,
            std::sync::Arc<Vec<u8>>,
        > = std::collections::BTreeMap::new();
        let mut seen_ids: BTreeSet<String> = BTreeSet::new();

        for dir in &member_dirs {
            if !is_clean_portable_ws_root(dir) {
                return None;
            }
            #[cfg(target_os = "linux")]
            let (pkg, raw_bytes) = parse_member_package(
                root,
                dir,
                if dir == root { Some(&root_table) } else { None },
                ws_pkg,
                ws_deps,
                &member_dir_set,
                is_standalone,
                cold_root_scan.as_ref(),
                &mut member_dir_fds,
                &mut tracker,
            )?;
            #[cfg(not(target_os = "linux"))]
            let (pkg, raw_bytes) = parse_member_package(
                root,
                dir,
                if dir == root { Some(&root_table) } else { None },
                ws_pkg,
                ws_deps,
                &member_dir_set,
                is_standalone,
                &mut tracker,
            )?;
            if !seen_ids.insert(pkg.id.clone()) {
                return None;
            }
            if let Some(bytes) = raw_bytes {
                member_manifest_bytes.insert(dir.join("Cargo.toml"), std::sync::Arc::new(bytes));
            }
            workspace_members.push(pkg.id.clone());
            packages.push(pkg);
        }

        let meta = Metadata {
            packages,
            workspace_members,
            workspace_root: root.to_string(),
            target_directory: target_dir.to_string(),
        };
        let ws = Workspace {
            meta,
            root: root.clone(),
            target_dir,
            root_manifest_bytes: Some(std::sync::Arc::new(root_text.into_bytes())),
            member_manifest_bytes,
            members_canonical: true,
        };

        #[cfg(target_os = "linux")]
        let extra_wave_lstats = std::mem::take(&mut tracker.extra_wave_lstats);

        if plan_recheck_enabled(env) && cargo_recheck_plan_wave_active() {
            #[cfg(target_os = "linux")]
            if !extra_wave_lstats.is_empty() {
                seed_wave_stamp_lstats_batch(&extra_wave_lstats);
            }
        } else if !probe_cache_disabled(env, CARGO_PROBE_CACHE_ENV)
            && !plan_recheck_enabled(env)
            && let Some(recorded_at) = parse_start
            && let Some(stamps) = tracker.finalize(recorded_at)
        {
            if cargo_wave_active() || cargo_snapshot_wave_active() {
                #[cfg(target_os = "linux")]
                let extra_cap = extra_wave_lstats.len();
                #[cfg(not(target_os = "linux"))]
                let extra_cap = 0usize;
                let mut wave_lstats: Vec<(std::path::PathBuf, WaveStampLstat)> =
                    Vec::with_capacity(stamps.len() + extra_cap);
                for (path_str, kind) in &stamps {
                    let pb = if path_str.is_empty() {
                        root.as_std_path().to_path_buf()
                    } else {
                        root.as_std_path().join(path_str)
                    };
                    match kind {
                        DirectStampKind::File(fp) => {
                            wave_lstats.push((pb, WaveStampLstat::RegularFile(fp.clone())));
                        }
                        DirectStampKind::DirStrict(fp) => {
                            wave_lstats.push((pb, WaveStampLstat::Dir(fp.clone())));
                        }
                        DirectStampKind::Absent => {
                            wave_lstats.push((pb, WaveStampLstat::NotFound));
                        }
                        DirectStampKind::DirNonSymlink | DirectStampKind::RegularFile => {}
                    }
                }
                #[cfg(target_os = "linux")]
                wave_lstats.extend(extra_wave_lstats);
                seed_wave_stamp_lstats_batch(&wave_lstats);
            }
            #[cfg(target_os = "linux")]
            let root_fp_hint = cold_root_scan.as_ref().and_then(|s| s.dir_fp.as_ref());
            #[cfg(not(target_os = "linux"))]
            let root_fp_hint: Option<&StatFingerprint> = None;
            let root_snapshot =
                build_root_snapshot(root, recorded_at, &stamps, root_fp_hint, adapter, ctx);
            let key = direct_workspace_cache_key(root);
            let entry = DirectWorkspaceCacheEntry {
                workspace_root: root.to_string(),
                is_standalone,
                recorded_at_sec: recorded_at.0,
                recorded_at_nsec: recorded_at.1,
                meta: ws.meta.clone(),
                stamps,
                root_snapshot,
            };
            // Write inline to primary XDG cache first so cold multi-workspace
            // runs neither spawn extra OS threads nor touch `.git/commondir`
            // when the primary cache write succeeds.
            let primary = ctx.primary_xdg_cache_root(env);
            let mut wrote = false;
            if let Some(cache_root) = primary
                && let Some(dir) =
                    ctx.cache_dir_for_root_write(cache_root, CARGO_DIRECT_WORKSPACE_CACHE_BUCKET)
            {
                wrote = write_checked_cache_wave_fast(&dir, &key, &entry).is_some();
            }
            if !wrote
                && let Some(git_root) = ctx.git_common_cache_root()
                && primary != Some(git_root)
                && let Some(dir) =
                    ctx.cache_dir_for_root_write(git_root, CARGO_DIRECT_WORKSPACE_CACHE_BUCKET)
            {
                let _ = write_checked_cache_wave_fast(&dir, &key, &entry);
            }
        }

        Some((ws, false))
    }
}

#[cfg(unix)]
fn read_opened_regular_file_to_string_opt_stat(
    mut file: std::fs::File,
    need_stat: bool,
    known_regular: bool,
) -> Option<(String, Option<StatFingerprint>)> {
    let (bytes, stat) = read_opened_regular_fd_fast(&mut file, need_stat, known_regular).ok()?;
    Some((String::from_utf8(bytes).ok()?, stat))
}

#[cfg(unix)]
fn read_opened_regular_file_to_string_opt_stat_with_prestat(
    mut file: std::fs::File,
    need_stat: bool,
    pre_stat: Option<StatFingerprint>,
) -> Option<(String, Option<StatFingerprint>)> {
    let had_pre = pre_stat.clone();
    let (bytes, stat) =
        read_opened_regular_fd_fast_with_prestat(&mut file, need_stat, pre_stat).ok()?;
    Some((String::from_utf8(bytes).ok()?, stat.or(had_pre)))
}

#[cfg(all(unix, test))]
fn read_regular_file_no_symlink_to_string_opt_stat(
    p: &Path,
    need_stat: bool,
) -> Option<(String, Option<StatFingerprint>)> {
    read_regular_file_no_symlink_to_string_opt_stat_with_prestat(p, need_stat, None)
}

#[cfg(unix)]
fn read_regular_file_no_symlink_to_string_opt_stat_with_prestat(
    p: &Path,
    need_stat: bool,
    pre_stat: Option<StatFingerprint>,
) -> Option<(String, Option<StatFingerprint>)> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
        .ok()?;
    if pre_stat.is_some() {
        read_opened_regular_file_to_string_opt_stat_with_prestat(file, need_stat, pre_stat)
    } else {
        read_opened_regular_file_to_string_opt_stat(file, need_stat, false)
    }
}

/// Open a direct regular non-symlink child `name` relative to an already-open
/// directory descriptor `dir_fd` using `openat(O_NOFOLLOW | O_NONBLOCK |
/// O_CLOEXEC)` and read via a single 32 KiB stack `read`, eliding `fstat` when
/// `!need_stat && known_regular`.
#[cfg(unix)]
fn read_regular_file_at_no_symlink_to_string_opt_stat(
    dir_fd: std::os::unix::io::RawFd,
    name: &std::ffi::CStr,
    need_stat: bool,
    known_regular: bool,
) -> Option<(String, Option<StatFingerprint>)> {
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
        if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return None;
    };
    // SAFETY: `fd` was just returned by `openat` and is uniquely owned here.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    read_opened_regular_file_to_string_opt_stat(file, need_stat, known_regular)
}

/// Like [`read_regular_file_at_no_symlink_to_string_opt_stat`], forwarding an
/// already-known regular-file `pre_stat` straight into
/// [`read_opened_regular_fd_fast_with_prestat`] to elide `fstat` on bounded
/// `< 32 KiB` manifests while preserving exact `O_NOFOLLOW` and `0`/`32 KiB`
/// boundary regular-file verification.
#[cfg(unix)]
fn read_regular_file_at_no_symlink_to_string_opt_stat_with_prestat(
    dir_fd: std::os::unix::io::RawFd,
    name: &std::ffi::CStr,
    need_stat: bool,
    pre_stat: Option<StatFingerprint>,
    known_regular: bool,
) -> Option<(String, Option<StatFingerprint>)> {
    let had_pre = pre_stat.clone();
    let (bytes, stat) = read_file_at_no_symlink_with_prestat_known_regular(
        dir_fd,
        name,
        need_stat,
        pre_stat,
        known_regular,
    )
    .ok()?;
    Some((
        String::from_utf8(bytes).ok()?,
        need_stat.then(|| stat.or(had_pre)).flatten(),
    ))
}

#[cfg(not(unix))]
fn read_regular_file_no_symlink_to_string_opt_stat(
    p: &Path,
    need_stat: bool,
) -> Option<(String, Option<StatFingerprint>)> {
    let meta = std::fs::symlink_metadata(p).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let fp = need_stat.then(|| stat_fingerprint_from_meta(&meta));
    Some((std::fs::read_to_string(p).ok()?, fp))
}

#[cfg(all(unix, test))]
fn read_regular_file_no_symlink_to_string_with_stat(p: &Path) -> Option<(String, StatFingerprint)> {
    let (text, fp) = read_regular_file_no_symlink_to_string_opt_stat(p, true)?;
    Some((text, fp?))
}

#[cfg(all(unix, test))]
fn read_regular_file_at_no_symlink_to_string_with_stat(
    dir_fd: std::os::unix::io::RawFd,
    name: &std::ffi::CStr,
) -> Option<(String, StatFingerprint)> {
    let (text, fp) = read_regular_file_at_no_symlink_to_string_opt_stat(dir_fd, name, true, false)?;
    Some((text, fp?))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    Regular,
    Dir,
    OtherOrSymlink,
    Unknown,
}

#[derive(Debug, Default, Clone)]
struct PkgDirEntries {
    cargo_toml: Option<EntryKind>,
    readme_md: Option<EntryKind>,
    readme_txt: Option<EntryKind>,
    readme: Option<EntryKind>,
    src: Option<EntryKind>,
    examples: Option<EntryKind>,
    tests: Option<EntryKind>,
    benches: Option<EntryKind>,
    build_rs: Option<EntryKind>,
    /// True once `getdents64` drained the directory completely with all
    /// top-level names valid UTF-8, allowing [`Self::tracked_top_entry`] to
    /// definitively filter absent custom top-level paths (`other_entries`)
    /// with zero `newfstatat` syscalls while failing closed on `DT_LNK` and
    /// live-probing `DT_UNKNOWN`.
    complete: bool,
    /// Additional UTF-8 top-level entries beyond the 9 fast-path fields
    /// above; stays empty (zero heap allocation) for standard crates.
    other_entries: Vec<(String, EntryKind)>,
}

/// Presence classification of a package-relative path derived strictly from the
/// already-drained `getdents64` [`PkgDirEntries`] mask of the member directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PkgDirRelPresence {
    /// The top-level tracked entry is definitively absent (or is a regular file
    /// when a subdirectory traversal is requested), so `fstatat` can be skipped.
    Absent,
    /// The top-level tracked entry is a symlink (`DT_LNK`) or special file, so
    /// direct discovery must fail closed immediately with zero `fstatat`.
    FailClosed,
    /// The entry may exist (present dir/file, `DT_UNKNOWN`, or an untracked
    /// top-level name) and must be probed live via `fstatat`.
    ProbeLive,
}

impl PkgDirEntries {
    fn tracked_top_entry(&self, top: &str) -> Option<Option<EntryKind>> {
        match top {
            "Cargo.toml" => Some(self.cargo_toml),
            "README.md" => Some(self.readme_md),
            "README.txt" => Some(self.readme_txt),
            "README" => Some(self.readme),
            "src" => Some(self.src),
            "examples" => Some(self.examples),
            "tests" => Some(self.tests),
            "benches" => Some(self.benches),
            "build.rs" => Some(self.build_rs),
            _ if self.complete => Some(
                self.other_entries
                    .iter()
                    .find(|(n, _)| n == top)
                    .map(|(_, k)| *k),
            ),
            _ => None,
        }
    }

    /// Classify a normalized relative path under `pkg_dir` using the drained
    /// `getdents64` entry mask:
    /// - Absent tracked top-level entry -> [`PkgDirRelPresence::Absent`]
    /// - `DT_LNK` / special top-level entry -> [`PkgDirRelPresence::FailClosed`]
    /// - `DT_UNKNOWN` or present matching kind or untracked top-level name ->
    ///   [`PkgDirRelPresence::ProbeLive`]
    fn presence_for_rel(&self, rel: &str) -> PkgDirRelPresence {
        let trimmed = rel.trim_start_matches("./");
        let (top, has_subpath) = match trimmed.split_once('/') {
            Some((t, rest)) => (t, !rest.is_empty()),
            None => (trimmed, false),
        };
        let Some(entry) = self.tracked_top_entry(top) else {
            return PkgDirRelPresence::ProbeLive;
        };
        match entry {
            None => PkgDirRelPresence::Absent,
            Some(EntryKind::OtherOrSymlink) => PkgDirRelPresence::FailClosed,
            Some(EntryKind::Unknown) => PkgDirRelPresence::ProbeLive,
            Some(EntryKind::Dir) => {
                if has_subpath {
                    PkgDirRelPresence::ProbeLive
                } else {
                    PkgDirRelPresence::Absent
                }
            }
            Some(EntryKind::Regular) => {
                if has_subpath {
                    PkgDirRelPresence::Absent
                } else {
                    PkgDirRelPresence::ProbeLive
                }
            }
        }
    }

    /// Return `true` when `rel` names a direct top-level entry already proven
    /// `DT_REG` (non-symlink regular file) by `scan_opened_pkg_dir_no_symlink`
    /// / `scan_ws_root_dir_no_symlink`, allowing callers to skip live `fstatat`.
    fn exact_top_regular(&self, rel: &str) -> bool {
        let trimmed = rel.trim_start_matches("./");
        if trimmed.is_empty()
            || trimmed == "."
            || trimmed == ".."
            || trimmed.contains('/')
            || trimmed.contains('\\')
        {
            return false;
        }
        matches!(
            self.tracked_top_entry(trimmed),
            Some(Some(EntryKind::Regular))
        )
    }

    /// Return `true` when `rel` names a direct top-level entry already proven
    /// `DT_DIR` (non-symlink directory) by `scan_opened_pkg_dir_no_symlink`
    /// / `scan_ws_root_dir_no_symlink`, allowing callers to skip live `fstatat`.
    fn exact_top_dir(&self, rel: &str) -> bool {
        let trimmed = rel.trim_start_matches("./");
        if trimmed.is_empty()
            || trimmed == "."
            || trimmed == ".."
            || trimmed.contains('/')
            || trimmed.contains('\\')
        {
            return false;
        }
        matches!(self.tracked_top_entry(trimmed), Some(Some(EntryKind::Dir)))
    }

    /// Classify a normalized relative directory path under `pkg_dir`.
    fn dir_presence_for_rel(&self, rel: &str) -> PkgDirRelPresence {
        let trimmed = rel.trim_start_matches("./");
        let top = trimmed.split('/').next().unwrap_or("");
        let Some(entry) = self.tracked_top_entry(top) else {
            return PkgDirRelPresence::ProbeLive;
        };
        match entry {
            None => PkgDirRelPresence::Absent,
            Some(EntryKind::OtherOrSymlink) => PkgDirRelPresence::FailClosed,
            Some(EntryKind::Regular) => PkgDirRelPresence::Absent,
            Some(EntryKind::Dir | EntryKind::Unknown) => PkgDirRelPresence::ProbeLive,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct SrcDirEntries {
    lib_rs: Option<EntryKind>,
    main_rs: Option<EntryKind>,
    bin: Option<EntryKind>,
}

struct SrcDirScan {
    entries: SrcDirEntries,
    #[cfg(target_os = "linux")]
    dir_file: Option<std::fs::File>,
}

#[cfg(target_os = "linux")]
enum SrcDirOpenResult {
    Present {
        entries: SrcDirEntries,
        dir_fp: Option<StatFingerprint>,
        dir_file: Option<std::fs::File>,
    },
    Absent,
    FailClosed,
}

/// Open `pkg_dir` once with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` (verifying
/// that `pkg_dir` itself is a non-symlink directory), optionally stat via
/// `libc::fstat(fd)` when caching, scan its top-level entries into a 32 KiB
/// aligned stack buffer via `SYS_getdents64`, and retain the open `File` fd so
/// `Cargo.toml` and `src/` can be opened directly via `openat(pkg_dir_fd)`.
#[cfg(target_os = "linux")]
fn scan_opened_pkg_dir_no_symlink(
    dir_file: std::fs::File,
    need_dir_fp: bool,
    pre_dir_fp: Option<StatFingerprint>,
) -> Option<(
    PkgDirEntries,
    Option<StatFingerprint>,
    Option<std::fs::File>,
)> {
    use std::os::unix::io::AsRawFd as _;

    let fd = dir_file.as_raw_fd();
    let dir_fp = if let Some(fp) = pre_dir_fp {
        if need_dir_fp {
            Some(fstat_fd_with_mode_or_prestat(fd, Some(fp), libc::S_IFDIR)?)
        } else {
            Some(fp)
        }
    } else if need_dir_fp {
        Some(fstat_fd_with_mode_or_prestat(fd, None, libc::S_IFDIR)?)
    } else {
        None
    };
    let mut entries = PkgDirEntries::default();
    let mut all_names_utf8 = true;
    let mut aligned_buf = std::mem::MaybeUninit::<[u64; GETDENTS64_BUF_U64S]>::uninit();
    let buf_ptr = aligned_buf.as_mut_ptr().cast::<u8>();
    let buf_len = std::mem::size_of::<[u64; GETDENTS64_BUF_U64S]>();
    loop {
        // SAFETY: `fd` is a valid open directory fd owned by `dir_file` and
        // `[buf_ptr, buf_ptr + buf_len)` is a valid writable 64 KiB buffer.
        let n = unsafe { libc::syscall(libc::SYS_getdents64, fd, buf_ptr, buf_len) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if n == 0 {
            break;
        }
        let nread = usize::try_from(n).ok()?;
        if nread > buf_len {
            return None;
        }
        // SAFETY: kernel initialized `nread` bytes in `aligned_buf`.
        let buf = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), nread) };
        let mut pos = 0usize;
        while pos + 19 <= nread {
            let reclen = usize::from(u16::from_ne_bytes([buf[pos + 16], buf[pos + 17]]));
            if reclen < 19 || pos + reclen > nread {
                return None;
            }
            let d_type = buf[pos + 18];
            let raw_name = &buf[pos + 19..pos + reclen];
            let nul = raw_name.iter().position(|&b| b == 0)?;
            let name = &raw_name[..nul];
            pos += reclen;
            if name == b"." || name == b".." {
                continue;
            }
            let kind = match d_type {
                libc::DT_REG => EntryKind::Regular,
                libc::DT_DIR => EntryKind::Dir,
                libc::DT_UNKNOWN => EntryKind::Unknown,
                _ => EntryKind::OtherOrSymlink,
            };
            match name {
                b"Cargo.toml" => entries.cargo_toml = Some(kind),
                b"README.md" => entries.readme_md = Some(kind),
                b"README.txt" => entries.readme_txt = Some(kind),
                b"README" => entries.readme = Some(kind),
                b"src" => entries.src = Some(kind),
                b"examples" => entries.examples = Some(kind),
                b"tests" => entries.tests = Some(kind),
                b"benches" => entries.benches = Some(kind),
                b"build.rs" => entries.build_rs = Some(kind),
                _ => match std::str::from_utf8(name) {
                    Ok(s) => entries.other_entries.push((s.to_owned(), kind)),
                    Err(_) => all_names_utf8 = false,
                },
            }
        }
    }
    entries.complete = all_names_utf8;
    Some((entries, dir_fp, Some(dir_file)))
}

#[cfg(target_os = "linux")]
fn scan_pkg_dir_no_symlink_with_options(
    pkg_dir: &Path,
    need_dir_fp: bool,
) -> Option<(
    PkgDirEntries,
    Option<StatFingerprint>,
    Option<std::fs::File>,
)> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let dir_file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(pkg_dir)
        .ok()?;
    let pre_dir_fp = lookup_wave_stamp_dir(pkg_dir);
    scan_opened_pkg_dir_no_symlink(dir_file, need_dir_fp, pre_dir_fp)
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct MemberDirFds {
    /// Already-opened non-symlink intermediate/parent directories under
    /// `ws_root` (e.g. `<ws_root>/crates`) reused across sibling nested
    /// members so `parse_member_package` opens members via relative
    /// `openat(parent_fd, child_name, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`
    /// without repeated `symlink_metadata` or full-path opens.
    parent_fds: BTreeMap<Utf8PathBuf, std::fs::File>,
    /// Cached `fstat` fingerprints for `parent_fds` so repeated glob/exclude
    /// passes over the same `base_dir` elide redundant `fstat` syscalls.
    parent_dir_fps: BTreeMap<Utf8PathBuf, StatFingerprint>,
    /// Already-opened non-symlink member directories passed directly into
    /// `scan_opened_pkg_dir_no_symlink` without reopening the member dir.
    member_fds: BTreeMap<Utf8PathBuf, std::fs::File>,
    /// Optional already-known directory fingerprints for `member_fds`.
    member_dir_fps: BTreeMap<Utf8PathBuf, StatFingerprint>,
    /// Already-verified member `Cargo.toml` regular-file fingerprints captured
    /// during glob/`exclude` member discovery, forwarded into
    /// `parse_member_package` as `pre_stat` to elide `fstat` on manifest reads.
    member_manifest_stats: BTreeMap<Utf8PathBuf, StatFingerprint>,
}

#[cfg(target_os = "linux")]
fn openat_dir_no_symlink(
    parent_fd: std::os::unix::io::RawFd,
    child_name: &str,
) -> Option<std::fs::File> {
    use std::os::unix::io::FromRawFd as _;

    let raw = child_name.as_bytes();
    if raw.is_empty() || raw.contains(&0) || raw.contains(&b'/') {
        return None;
    }
    let open_cstr = |c: &std::ffi::CStr| -> Option<std::fs::File> {
        let fd = loop {
            // SAFETY: `parent_fd` is an open directory fd and `c` is NUL-terminated.
            let r = unsafe {
                libc::openat(
                    parent_fd,
                    c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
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
    if raw.len() < 256 {
        let mut buf = std::mem::MaybeUninit::<[u8; 256]>::uninit();
        let base = buf.as_mut_ptr().cast::<u8>();
        // SAFETY: `raw.len() < 256`, `raw` contains no interior NUL, and we
        // initialize `raw.len() + 1` bytes ending in NUL.
        let c = unsafe {
            std::ptr::copy_nonoverlapping(raw.as_ptr(), base, raw.len());
            *base.add(raw.len()) = 0;
            std::ffi::CStr::from_bytes_with_nul_unchecked(std::slice::from_raw_parts(
                base,
                raw.len() + 1,
            ))
        };
        open_cstr(c)
    } else {
        let c = std::ffi::CString::new(raw).ok()?;
        open_cstr(&c)
    }
}

/// Open every directory segment along `root -> target_dir` using chained
/// `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` (reusing `root_scan`
/// and already-opened entries in `member_dir_fds.parent_fds`), atomically
/// proving zero intermediate symlinks and recording `DirNonSymlink` stamps.
#[cfg(target_os = "linux")]
fn open_dir_chain_no_symlink(
    root: &Utf8Path,
    root_scan: Option<&RootDirScan>,
    target_dir: &Utf8Path,
    member_dir_fds: &mut MemberDirFds,
    tracker: &mut DirectStampTracker,
) -> Option<std::os::unix::io::RawFd> {
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::os::unix::io::AsRawFd as _;

    if target_dir == root {
        if let Some(scan) = root_scan {
            return Some(scan.dir_file.as_raw_fd());
        }
        if let Some(f) = member_dir_fds.parent_fds.get(root) {
            return Some(f.as_raw_fd());
        }
        let dir_file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(root.as_std_path())
            .ok()?;
        let fd = dir_file.as_raw_fd();
        member_dir_fds.parent_fds.insert(root.to_owned(), dir_file);
        return Some(fd);
    }

    if let Some(f) = member_dir_fds.parent_fds.get(target_dir) {
        return Some(f.as_raw_fd());
    }

    let rel = target_dir.strip_prefix(root).ok()?;
    let mut cur_path = root.to_owned();
    let mut cur_fd = if let Some(scan) = root_scan {
        scan.dir_file.as_raw_fd()
    } else if let Some(f) = member_dir_fds.parent_fds.get(root) {
        f.as_raw_fd()
    } else {
        let dir_file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(root.as_std_path())
            .ok()?;
        let fd = dir_file.as_raw_fd();
        member_dir_fds.parent_fds.insert(root.to_owned(), dir_file);
        fd
    };

    for comp in rel.components() {
        let seg = comp.as_str();
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        cur_path.push(seg);
        if let Some(f) = member_dir_fds.parent_fds.get(&cur_path) {
            cur_fd = f.as_raw_fd();
            continue;
        }
        let next_file = openat_dir_no_symlink(cur_fd, seg)?;
        tracker.record_dir_non_symlink(&cur_path);
        cur_fd = next_file.as_raw_fd();
        member_dir_fds
            .parent_fds
            .insert(cur_path.clone(), next_file);
    }
    Some(cur_fd)
}

#[cfg(target_os = "linux")]
fn scan_pkg_dir_at_no_symlink_with_options(
    parent_fd: std::os::unix::io::RawFd,
    child_name: &str,
    need_dir_fp: bool,
    pre_dir_fp: Option<StatFingerprint>,
) -> Option<(
    PkgDirEntries,
    Option<StatFingerprint>,
    Option<std::fs::File>,
)> {
    let dir_file = openat_dir_no_symlink(parent_fd, child_name)?;
    scan_opened_pkg_dir_no_symlink(dir_file, need_dir_fp, pre_dir_fp)
}

#[cfg(all(target_os = "linux", test))]
fn scan_pkg_dir_no_symlink(
    pkg_dir: &Path,
) -> Option<(PkgDirEntries, StatFingerprint, Option<std::fs::File>)> {
    let (entries, dir_fp, file) = scan_pkg_dir_no_symlink_with_options(pkg_dir, true)?;
    Some((entries, dir_fp?, file))
}

/// Probe `src/` and only the auto-target entries needed (`src/lib.rs`,
/// `src/main.rs`, `src/bin`) directly through the already-open member
/// `pkg_dir_fd` via `fstatat(..., AT_SYMLINK_NOFOLLOW)` instead of opening
/// `src/` and draining `getdents64` + `fstat` + `close`, consulting
/// `WaveStampLstat` / `PlanSnapshotLstat` first and failing closed on `DT_LNK`.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn probe_src_dir_at_no_symlink_with_lstats(
    pkg_dir: &Utf8Path,
    pkg_dir_fd: std::os::unix::io::RawFd,
    src_hint: EntryKind,
    need_dir_fp: bool,
    pre_dir_fp: Option<StatFingerprint>,
    probe_lib: bool,
    probe_bins: bool,
    mut extra_lstats: Option<&mut Vec<(std::path::PathBuf, WaveStampLstat)>>,
) -> SrcDirOpenResult {
    if src_hint == EntryKind::OtherOrSymlink {
        return SrcDirOpenResult::FailClosed;
    }
    let dir_fp = if let Some(fp) = pre_dir_fp {
        Some(fp)
    } else if need_dir_fp {
        match fstatat_entry_kind_and_stat_no_symlink(pkg_dir_fd, c"src") {
            Some(Some((EntryKind::Dir, fp))) => Some(fp),
            Some(None) if src_hint == EntryKind::Unknown => return SrcDirOpenResult::Absent,
            _ => return SrcDirOpenResult::FailClosed,
        }
    } else {
        if src_hint == EntryKind::Unknown {
            match fstatat_entry_kind_no_symlink(pkg_dir_fd, c"src") {
                Some(Some(EntryKind::Dir)) => {}
                Some(None) => return SrcDirOpenResult::Absent,
                _ => return SrcDirOpenResult::FailClosed,
            }
        }
        None
    };

    let wave_disabled = cargo_wave_disabled();
    let plan_snapshot_active = !wave_disabled && cargo_snapshot_wave_active();
    let wave_live = !wave_disabled && (cargo_wave_active() || plan_snapshot_active);
    let use_wave_cache = wave_live && wave_has_any_stamp_under_root(pkg_dir.as_std_path());

    let mut probe_entry = |rel: &std::ffi::CStr, rel_str: &str| -> Option<Option<EntryKind>> {
        if use_wave_cache {
            let full = pkg_dir.join(rel_str);
            return probe_entry_kind_at_no_symlink_cached(pkg_dir_fd, rel, full.as_std_path());
        }
        if plan_snapshot_active {
            let full = pkg_dir.join(rel_str);
            if let Some(snap) = lookup_plan_snapshot_lstat_kind(full.as_std_path()) {
                match snap {
                    super::WaveLstatKind::RegularFile(fp) => {
                        if let Some(ref mut out) = extra_lstats {
                            out.push((full.into_std_path_buf(), WaveStampLstat::RegularFile(fp)));
                        }
                        return Some(Some(EntryKind::Regular));
                    }
                    super::WaveLstatKind::Dir(fp) => {
                        if let Some(ref mut out) = extra_lstats {
                            out.push((full.into_std_path_buf(), WaveStampLstat::Dir(fp)));
                        }
                        return Some(Some(EntryKind::Dir));
                    }
                    super::WaveLstatKind::NotFound => {
                        if let Some(ref mut out) = extra_lstats {
                            out.push((full.into_std_path_buf(), WaveStampLstat::NotFound));
                        }
                        return Some(None);
                    }
                    super::WaveLstatKind::Symlink(_) | super::WaveLstatKind::Other => {
                        // Fail-closed: symlinks / special files must never be cached; re-verify live.
                    }
                }
            }
        }
        if wave_live && let Some(ref mut out) = extra_lstats {
            let res = fstatat_entry_kind_and_stat_no_symlink(pkg_dir_fd, rel)?;
            match &res {
                Some((EntryKind::Regular, fp)) => out.push((
                    pkg_dir.join(rel_str).into_std_path_buf(),
                    WaveStampLstat::RegularFile(fp.clone()),
                )),
                Some((EntryKind::Dir, fp)) => out.push((
                    pkg_dir.join(rel_str).into_std_path_buf(),
                    WaveStampLstat::Dir(fp.clone()),
                )),
                None => out.push((
                    pkg_dir.join(rel_str).into_std_path_buf(),
                    WaveStampLstat::NotFound,
                )),
                Some((EntryKind::OtherOrSymlink | EntryKind::Unknown, _)) => {}
            }
            return Some(res.map(|(k, _)| k));
        }
        fstatat_entry_kind_no_symlink(pkg_dir_fd, rel)
    };

    let mut entries = SrcDirEntries::default();
    if probe_lib {
        match probe_entry(c"src/lib.rs", "src/lib.rs") {
            Some(kind_opt) => entries.lib_rs = kind_opt,
            None => return SrcDirOpenResult::FailClosed,
        }
    }
    if probe_bins {
        match probe_entry(c"src/main.rs", "src/main.rs") {
            Some(kind_opt) => entries.main_rs = kind_opt,
            None => return SrcDirOpenResult::FailClosed,
        }
        match probe_entry(c"src/bin", "src/bin") {
            Some(kind_opt) => entries.bin = kind_opt,
            None => return SrcDirOpenResult::FailClosed,
        }
    }

    SrcDirOpenResult::Present {
        entries,
        dir_fp,
        dir_file: None,
    }
}

#[cfg(all(target_os = "linux", test))]
fn probe_src_dir_at_no_symlink(
    pkg_dir: &Utf8Path,
    pkg_dir_fd: std::os::unix::io::RawFd,
    src_hint: EntryKind,
    need_dir_fp: bool,
    pre_dir_fp: Option<StatFingerprint>,
    probe_lib: bool,
    probe_bins: bool,
) -> SrcDirOpenResult {
    probe_src_dir_at_no_symlink_with_lstats(
        pkg_dir,
        pkg_dir_fd,
        src_hint,
        need_dir_fp,
        pre_dir_fp,
        probe_lib,
        probe_bins,
        None,
    )
}

#[cfg(all(target_os = "linux", test))]
fn scan_src_dir_at_no_symlink(
    pkg_dir_fd: std::os::unix::io::RawFd,
    src_hint: EntryKind,
    need_dir_fp: bool,
    pre_dir_fp: Option<StatFingerprint>,
) -> SrcDirOpenResult {
    use std::os::unix::io::FromRawFd as _;

    let fd = loop {
        // SAFETY: `pkg_dir_fd` is a valid open directory fd and `"src\0"` is NUL-terminated.
        let r = unsafe {
            libc::openat(
                pkg_dir_fd,
                c"src".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if r >= 0 {
            break r;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == std::io::ErrorKind::NotFound && src_hint == EntryKind::Unknown {
            return SrcDirOpenResult::Absent;
        }
        return SrcDirOpenResult::FailClosed;
    };
    // SAFETY: `fd` was just returned by `openat` and is uniquely owned here.
    let dir_file = unsafe { std::fs::File::from_raw_fd(fd) };
    let dir_fp = if let Some(fp) = pre_dir_fp {
        Some(fp)
    } else if need_dir_fp {
        let Some(fp) = fstat_fd_with_mode_or_prestat(fd, None, libc::S_IFDIR) else {
            return SrcDirOpenResult::FailClosed;
        };
        Some(fp)
    } else {
        None
    };
    let mut entries = SrcDirEntries::default();
    let mut aligned_buf = std::mem::MaybeUninit::<[u64; GETDENTS64_BUF_U64S]>::uninit();
    let buf_ptr = aligned_buf.as_mut_ptr().cast::<u8>();
    let buf_len = std::mem::size_of::<[u64; GETDENTS64_BUF_U64S]>();
    loop {
        // SAFETY: `fd` is a valid open directory fd owned by `dir_file` and
        // `[buf_ptr, buf_ptr + buf_len)` is a valid writable 64 KiB buffer.
        let n = unsafe { libc::syscall(libc::SYS_getdents64, fd, buf_ptr, buf_len) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return SrcDirOpenResult::FailClosed;
        }
        if n == 0 {
            break;
        }
        let Ok(nread) = usize::try_from(n) else {
            return SrcDirOpenResult::FailClosed;
        };
        if nread > buf_len {
            return SrcDirOpenResult::FailClosed;
        }
        // SAFETY: kernel initialized `nread` bytes in `aligned_buf`.
        let buf = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), nread) };
        let mut pos = 0usize;
        while pos + 19 <= nread {
            let reclen = usize::from(u16::from_ne_bytes([buf[pos + 16], buf[pos + 17]]));
            if reclen < 19 || pos + reclen > nread {
                return SrcDirOpenResult::FailClosed;
            }
            let d_type = buf[pos + 18];
            let raw_name = &buf[pos + 19..pos + reclen];
            let Some(nul) = raw_name.iter().position(|&b| b == 0) else {
                return SrcDirOpenResult::FailClosed;
            };
            let name = &raw_name[..nul];
            let kind = match d_type {
                libc::DT_REG => EntryKind::Regular,
                libc::DT_DIR => EntryKind::Dir,
                libc::DT_UNKNOWN => EntryKind::Unknown,
                _ => EntryKind::OtherOrSymlink,
            };
            match name {
                b"lib.rs" => entries.lib_rs = Some(kind),
                b"main.rs" => entries.main_rs = Some(kind),
                b"bin" => entries.bin = Some(kind),
                _ => {}
            }
            pos += reclen;
        }
    }
    SrcDirOpenResult::Present {
        entries,
        dir_fp,
        dir_file: Some(dir_file),
    }
}

#[cfg(target_os = "linux")]
fn fstatat_entry_kind_and_stat_no_symlink(
    dir_fd: std::os::unix::io::RawFd,
    name: &std::ffi::CStr,
) -> Option<Option<(EntryKind, StatFingerprint)>> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir_fd` is open, `name` is NUL-terminated, `st` is writable.
    if unsafe {
        libc::fstatat(
            dir_fd,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Some(None);
        }
        return None;
    }
    // SAFETY: `fstatat` succeeded so `st` is initialized.
    let st = unsafe { st.assume_init() };
    let (fp, ftype) = stat_fingerprint_from_libc_stat(&st);
    let kind = match ftype {
        libc::S_IFREG => EntryKind::Regular,
        libc::S_IFDIR => EntryKind::Dir,
        _ => EntryKind::OtherOrSymlink,
    };
    Some(Some((kind, fp)))
}

#[cfg(target_os = "linux")]
fn fstatat_entry_kind_no_symlink(
    dir_fd: std::os::unix::io::RawFd,
    name: &std::ffi::CStr,
) -> Option<Option<EntryKind>> {
    Some(fstatat_entry_kind_and_stat_no_symlink(dir_fd, name)?.map(|(kind, _)| kind))
}

/// Wave/snapshot-cached variant of [`fstatat_entry_kind_and_stat_no_symlink`]:
/// consults [`lookup_wave_stamp_lstat`] before issuing `fstatat` (always live
/// under `VCI_PLAN_RECHECK=1`) and seeds `RegularFile` / `Dir` / `NotFound`
/// results back into the active wave stamp cache while keeping symlinks /
/// special files strictly uncached and fail-closed.
#[cfg(target_os = "linux")]
fn probe_entry_kind_and_stat_at_no_symlink_cached(
    dir_fd: std::os::unix::io::RawFd,
    name: &std::ffi::CStr,
    full_path: &Path,
) -> Option<Option<(EntryKind, StatFingerprint)>> {
    if let Some(hit) = lookup_wave_stamp_lstat(full_path) {
        return match hit {
            WaveStampLstat::RegularFile(fp) => Some(Some((EntryKind::Regular, fp))),
            WaveStampLstat::Dir(fp) => Some(Some((EntryKind::Dir, fp))),
            WaveStampLstat::NotFound => Some(None),
            WaveStampLstat::Other => fstatat_entry_kind_and_stat_no_symlink(dir_fd, name),
        };
    }
    let res = fstatat_entry_kind_and_stat_no_symlink(dir_fd, name)?;
    match &res {
        Some((EntryKind::Regular, fp)) => {
            seed_wave_stamp_lstat(full_path, WaveStampLstat::RegularFile(fp.clone()));
        }
        Some((EntryKind::Dir, fp)) => {
            seed_wave_stamp_lstat(full_path, WaveStampLstat::Dir(fp.clone()));
        }
        None => {
            seed_wave_stamp_lstat(full_path, WaveStampLstat::NotFound);
        }
        Some((EntryKind::OtherOrSymlink | EntryKind::Unknown, _)) => {}
    }
    Some(res)
}

#[cfg(target_os = "linux")]
fn probe_entry_kind_at_no_symlink_cached(
    dir_fd: std::os::unix::io::RawFd,
    name: &std::ffi::CStr,
    full_path: &Path,
) -> Option<Option<EntryKind>> {
    Some(
        probe_entry_kind_and_stat_at_no_symlink_cached(dir_fd, name, full_path)?
            .map(|(kind, _)| kind),
    )
}

#[cfg(not(target_os = "linux"))]
fn scan_pkg_dir_no_symlink_with_options(
    pkg_dir: &Path,
    need_dir_fp: bool,
) -> Option<(
    PkgDirEntries,
    Option<StatFingerprint>,
    Option<std::fs::File>,
)> {
    let dir_meta = std::fs::symlink_metadata(pkg_dir).ok()?;
    if !dir_meta.file_type().is_dir() {
        return None;
    }
    let dir_fp = need_dir_fp.then(|| stat_fingerprint_from_meta(&dir_meta));
    Some((
        PkgDirEntries {
            cargo_toml: Some(EntryKind::Unknown),
            readme_md: Some(EntryKind::Unknown),
            readme_txt: Some(EntryKind::Unknown),
            readme: Some(EntryKind::Unknown),
            src: Some(EntryKind::Unknown),
            examples: Some(EntryKind::Unknown),
            tests: Some(EntryKind::Unknown),
            benches: Some(EntryKind::Unknown),
            build_rs: Some(EntryKind::Unknown),
            complete: false,
            other_entries: Vec::new(),
        },
        dir_fp,
        None,
    ))
}

#[cfg(all(not(target_os = "linux"), test))]
fn scan_pkg_dir_no_symlink(
    pkg_dir: &Path,
) -> Option<(PkgDirEntries, StatFingerprint, Option<std::fs::File>)> {
    let (entries, dir_fp, file) = scan_pkg_dir_no_symlink_with_options(pkg_dir, true)?;
    Some((entries, dir_fp?, file))
}

fn is_regular_file_no_symlink(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file())
}

fn is_dir_no_symlink(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_dir())
}

/// Verify no path component strictly between `root` and `descendant` (inclusive
/// of `descendant`) is a symlink, chaining an already-open `root_dir_file` fd
/// via relative `fstatat(dir_fd, rel, AT_SYMLINK_NOFOLLOW)` on Linux to avoid
/// full-path `symlink_metadata` lookups from `/`.
///
/// When `dir_entries` (from `scan_opened_pkg_dir_no_symlink`) is supplied and
/// `need_last_fp` is false (or `rel` has multiple components), a first component
/// already proven `DT_DIR` elides its `fstatat` while `Absent`/`FailClosed`
/// fails closed with zero syscalls. Remaining components consult and seed
/// `WaveStampLstat::Dir` outside `VCI_PLAN_RECHECK=1`.
fn no_symlinks_under_at_fd_with_entries(
    root: &Utf8Path,
    root_dir_file: Option<&std::fs::File>,
    dir_entries: Option<&PkgDirEntries>,
    descendant: &Utf8Path,
    need_last_fp: bool,
    tracker: &mut DirectStampTracker,
) -> Option<Option<StatFingerprint>> {
    let rel = descendant.strip_prefix(root).ok()?;
    let mut cur = root.to_owned();
    let mut last_fp = None;
    let use_wave_cache =
        !cargo_wave_disabled() && (cargo_wave_active() || cargo_snapshot_wave_active());
    let total_comps = rel.components().count();
    #[cfg(target_os = "linux")]
    if let Some(dir_f) = root_dir_file {
        use std::os::unix::io::AsRawFd as _;
        let dir_fd = dir_f.as_raw_fd();
        let mut rel_buf: Vec<u8> = Vec::with_capacity(rel.as_str().len() + 1);
        for (idx, comp) in rel.components().enumerate() {
            let s = comp.as_str();
            if s.as_bytes().contains(&0) {
                return None;
            }
            if !rel_buf.is_empty() {
                rel_buf.push(b'/');
            }
            rel_buf.extend_from_slice(s.as_bytes());
            cur.push(s);
            let is_last = idx + 1 == total_comps;
            if idx == 0
                && let Some(entries) = dir_entries
            {
                match entries.dir_presence_for_rel(s) {
                    PkgDirRelPresence::Absent | PkgDirRelPresence::FailClosed => return None,
                    PkgDirRelPresence::ProbeLive => {}
                }
                if (!need_last_fp || !is_last) && entries.exact_top_dir(s) {
                    tracker.record_dir_non_symlink(&cur);
                    continue;
                }
            }
            if use_wave_cache && let Some(fp) = lookup_wave_stamp_dir(cur.as_std_path()) {
                tracker.record_dir_non_symlink(&cur);
                last_fp = Some(fp);
                continue;
            }
            rel_buf.push(0);
            let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: `dir_fd` is open, `rel_buf` is NUL-terminated, `st` is writable.
            let rc = unsafe {
                libc::fstatat(
                    dir_fd,
                    rel_buf.as_ptr().cast::<libc::c_char>(),
                    st.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            rel_buf.pop();
            if rc != 0 {
                return None;
            }
            // SAFETY: `fstatat` succeeded so `st` is initialized.
            let st = unsafe { st.assume_init() };
            let (fp, ftype) = super::stat_fingerprint_from_libc_stat(&st);
            if ftype != libc::S_IFDIR {
                return None;
            }
            if use_wave_cache {
                seed_wave_stamp_lstat(cur.as_std_path(), WaveStampLstat::Dir(fp.clone()));
            }
            tracker.record_dir_non_symlink(&cur);
            last_fp = Some(fp);
        }
        return Some(last_fp);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = root_dir_file;
    for (idx, comp) in rel.components().enumerate() {
        let s = comp.as_str();
        cur.push(s);
        let is_last = idx + 1 == total_comps;
        if idx == 0
            && let Some(entries) = dir_entries
        {
            match entries.dir_presence_for_rel(s) {
                PkgDirRelPresence::Absent | PkgDirRelPresence::FailClosed => return None,
                PkgDirRelPresence::ProbeLive => {}
            }
            if (!need_last_fp || !is_last) && entries.exact_top_dir(s) {
                tracker.record_dir_non_symlink(&cur);
                continue;
            }
        }
        if use_wave_cache && let Some(fp) = lookup_wave_stamp_dir(cur.as_std_path()) {
            tracker.record_dir_non_symlink(&cur);
            last_fp = Some(fp);
            continue;
        }
        let meta = std::fs::symlink_metadata(cur.as_std_path()).ok()?;
        if !meta.file_type().is_dir() {
            return None;
        }
        let fp = stat_fingerprint_from_meta(&meta);
        if use_wave_cache {
            seed_wave_stamp_lstat(cur.as_std_path(), WaveStampLstat::Dir(fp.clone()));
        }
        tracker.record_dir_non_symlink(&cur);
        last_fp = Some(fp);
    }
    Some(last_fp)
}

#[cfg(test)]
fn no_symlinks_under_at_fd(
    root: &Utf8Path,
    root_dir_file: Option<&std::fs::File>,
    descendant: &Utf8Path,
    tracker: &mut DirectStampTracker,
) -> Option<Option<StatFingerprint>> {
    no_symlinks_under_at_fd_with_entries(root, root_dir_file, None, descendant, true, tracker)
}

/// Verify no intermediate path component strictly between `root` and
/// `descendant` (excluding `descendant` itself) is a symlink, chaining an
/// already-open `root_dir_file` fd on Linux and filtering the first component
/// against `dir_entries` when provided.
fn no_intermediate_symlinks_under_at_fd_with_entries(
    root: &Utf8Path,
    root_dir_file: Option<&std::fs::File>,
    dir_entries: Option<&PkgDirEntries>,
    descendant: &Utf8Path,
    tracker: &mut DirectStampTracker,
) -> bool {
    match descendant.parent() {
        Some(parent) if parent != root => no_symlinks_under_at_fd_with_entries(
            root,
            root_dir_file,
            dir_entries,
            parent,
            false,
            tracker,
        )
        .is_some(),
        Some(_) => true,
        None => false,
    }
}

fn no_intermediate_symlinks_under_at_fd(
    root: &Utf8Path,
    root_dir_file: Option<&std::fs::File>,
    descendant: &Utf8Path,
    tracker: &mut DirectStampTracker,
) -> bool {
    no_intermediate_symlinks_under_at_fd_with_entries(
        root,
        root_dir_file,
        None,
        descendant,
        tracker,
    )
}

fn is_safe_rel_pattern(pat: &str) -> bool {
    !pat.is_empty()
        && !pat.starts_with('/')
        && !pat.contains('\\')
        && !pat.split('/').any(|c| c == "..")
}

fn resolve_workspace_members(
    root: &Utf8Path,
    root_table: &toml::Table,
    ws_tbl: &toml::Table,
    #[cfg(target_os = "linux")] root_scan: Option<&RootDirScan>,
    #[cfg(target_os = "linux")] member_dir_fds: &mut MemberDirFds,
    tracker: &mut DirectStampTracker,
) -> Option<Vec<Utf8PathBuf>> {
    let mut members: BTreeSet<Utf8PathBuf> = BTreeSet::new();
    let has_root_pkg = root_table.get("package").is_some_and(toml::Value::is_table);
    let excludes: Vec<Utf8PathBuf> = if let Some(ex_val) = ws_tbl.get("exclude") {
        let arr = ex_val.as_array()?;
        let mut out: Vec<Utf8PathBuf> = Vec::with_capacity(arr.len());
        for item in arr {
            let pat = item.as_str()?;
            if !is_safe_rel_pattern(pat)
                || pat.contains('*')
                || pat.contains('?')
                || pat.contains('[')
            {
                return None;
            }
            let ex_dir = normalise(&root.join(pat));
            if !ex_dir.starts_with(root) {
                return None;
            }
            if has_root_pkg && ex_dir == root {
                return None;
            }
            out.push(ex_dir);
        }
        out
    } else {
        Vec::new()
    };
    let has_exclude = !excludes.is_empty();
    let is_excluded = |dir: &Utf8Path| {
        excludes
            .iter()
            .any(|ex| dir == ex.as_path() || dir.starts_with(ex))
    };
    if has_root_pkg {
        members.insert(root.to_owned());
    }

    if let Some(m_val) = ws_tbl.get("members") {
        let arr = m_val.as_array()?;
        for item in arr {
            let pat = item.as_str()?;
            if !is_safe_rel_pattern(pat) {
                return None;
            }
            if pat.contains('?') || pat.contains('[') || pat.contains("**") {
                return None;
            }
            if pat.contains('*') {
                // Support only trailing single-level `prefix/*` or `*`.
                let base_rel = if pat == "*" {
                    ""
                } else {
                    let prefix = pat.strip_suffix("/*")?;
                    if prefix.contains('*') {
                        return None;
                    }
                    prefix
                };
                let base_dir = if base_rel.is_empty() {
                    root.to_owned()
                } else {
                    normalise(&root.join(base_rel))
                };
                if !base_dir.starts_with(root) {
                    return None;
                }
                #[cfg(target_os = "linux")]
                let matched = if base_dir == root
                    && let Some(scan) = root_scan
                {
                    use std::os::unix::io::AsRawFd as _;

                    let fd = scan.dir_file.as_raw_fd();
                    if let Some(ref base_fp) = scan.dir_fp {
                        tracker.record_dir_strict(&base_dir, base_fp.clone());
                    }
                    let mut matched = 0usize;
                    let mut rel_cstr_buf: Vec<u8> = Vec::with_capacity(64);
                    for (name, kind) in &scan.child_entries {
                        let is_dir = match kind {
                            EntryKind::Dir => true,
                            EntryKind::OtherOrSymlink => return None,
                            EntryKind::Unknown => {
                                rel_cstr_buf.clear();
                                rel_cstr_buf.extend_from_slice(name.as_bytes());
                                rel_cstr_buf.push(0);
                                let c_name =
                                    std::ffi::CStr::from_bytes_with_nul(&rel_cstr_buf).ok()?;
                                let probed = if !cargo_wave_disabled()
                                    && (cargo_wave_active() || cargo_snapshot_wave_active())
                                {
                                    probe_entry_kind_at_no_symlink_cached(
                                        fd,
                                        c_name,
                                        base_dir.join(name).as_std_path(),
                                    )?
                                } else {
                                    fstatat_entry_kind_no_symlink(fd, c_name)?
                                };
                                match probed {
                                    Some(EntryKind::Dir) => true,
                                    Some(EntryKind::OtherOrSymlink) => return None,
                                    Some(EntryKind::Regular | EntryKind::Unknown) | None => false,
                                }
                            }
                            EntryKind::Regular => false,
                        };
                        if !is_dir {
                            continue;
                        }
                        let dir = base_dir.join(name);
                        let manifest = dir.join("Cargo.toml");
                        rel_cstr_buf.clear();
                        rel_cstr_buf.extend_from_slice(name.as_bytes());
                        rel_cstr_buf.extend_from_slice(b"/Cargo.toml\0");
                        let c_manifest = std::ffi::CStr::from_bytes_with_nul(&rel_cstr_buf).ok()?;
                        match probe_entry_kind_and_stat_at_no_symlink_cached(
                            fd,
                            c_manifest,
                            manifest.as_std_path(),
                        )? {
                            Some((EntryKind::Regular, fp)) => {
                                if name.starts_with('.') {
                                    return None;
                                }
                                tracker.record_regular_file(&manifest);
                                member_dir_fds.member_manifest_stats.insert(manifest, fp);
                                members.insert(dir);
                                matched += 1;
                            }
                            Some(_) => return None,
                            None => {
                                tracker.record_absent(&manifest);
                            }
                        }
                    }
                    matched
                } else {
                    // Open `base_dir` via chained `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`
                    // and retain its open fd in `member_dir_fds.parent_fds` so
                    // `parse_member_package` opens every matched member via relative `openat`.
                    let already_open = member_dir_fds.parent_fds.contains_key(&base_dir);
                    let fd = open_dir_chain_no_symlink(
                        root,
                        root_scan,
                        &base_dir,
                        member_dir_fds,
                        tracker,
                    )?;
                    if already_open {
                        // SAFETY: `fd` is an open directory fd owned by `member_dir_fds`.
                        if unsafe { libc::lseek(fd, 0, libc::SEEK_SET) } < 0 {
                            return None;
                        }
                    }
                    if tracker.is_cacheable() {
                        if let Some(base_fp) = member_dir_fds.parent_dir_fps.get(&base_dir) {
                            tracker.record_dir_strict(&base_dir, base_fp.clone());
                        } else {
                            let pre = lookup_wave_stamp_dir(base_dir.as_std_path());
                            let had_pre = pre.is_some();
                            let base_fp = fstat_fd_with_mode_or_prestat(fd, pre, libc::S_IFDIR)?;
                            if !had_pre {
                                seed_wave_stamp_lstat(
                                    base_dir.as_std_path(),
                                    WaveStampLstat::Dir(base_fp.clone()),
                                );
                            }
                            member_dir_fds
                                .parent_dir_fps
                                .insert(base_dir.clone(), base_fp.clone());
                            tracker.record_dir_strict(&base_dir, base_fp);
                        }
                    }
                    let mut matched = 0usize;
                    let mut aligned_buf =
                        std::mem::MaybeUninit::<[u64; GETDENTS64_BUF_U64S]>::uninit();
                    let buf_ptr = aligned_buf.as_mut_ptr().cast::<u8>();
                    let buf_len = std::mem::size_of::<[u64; GETDENTS64_BUF_U64S]>();
                    let mut rel_cstr_buf: Vec<u8> = Vec::with_capacity(64);
                    loop {
                        // SAFETY: `fd` is a valid open directory fd owned by `dir_file`
                        // and `[buf_ptr, buf_ptr + buf_len)` is a writable 64 KiB buffer.
                        let n =
                            unsafe { libc::syscall(libc::SYS_getdents64, fd, buf_ptr, buf_len) };
                        if n < 0 {
                            let err = std::io::Error::last_os_error();
                            if err.kind() == std::io::ErrorKind::Interrupted {
                                continue;
                            }
                            return None;
                        }
                        if n == 0 {
                            break;
                        }
                        let nread = usize::try_from(n).ok()?;
                        if nread > buf_len {
                            return None;
                        }
                        // SAFETY: kernel initialized `nread` bytes in `aligned_buf`.
                        let buf =
                            unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), nread) };
                        let mut pos = 0usize;
                        while pos + 19 <= nread {
                            let reclen =
                                usize::from(u16::from_ne_bytes([buf[pos + 16], buf[pos + 17]]));
                            if reclen < 19 || pos + reclen > nread {
                                return None;
                            }
                            let d_type = buf[pos + 18];
                            let raw_name = &buf[pos + 19..pos + reclen];
                            let nul = raw_name.iter().position(|&b| b == 0)?;
                            let name_bytes = &raw_name[..nul];
                            pos += reclen;
                            if name_bytes == b"." || name_bytes == b".." {
                                continue;
                            }
                            let is_dir = match d_type {
                                libc::DT_DIR => true,
                                libc::DT_LNK => return None,
                                libc::DT_UNKNOWN => {
                                    rel_cstr_buf.clear();
                                    rel_cstr_buf.extend_from_slice(name_bytes);
                                    rel_cstr_buf.push(0);
                                    let c_name =
                                        std::ffi::CStr::from_bytes_with_nul(&rel_cstr_buf).ok()?;
                                    let probed = if !cargo_wave_disabled()
                                        && (cargo_wave_active() || cargo_snapshot_wave_active())
                                        && let Ok(name_str) = std::str::from_utf8(name_bytes)
                                    {
                                        probe_entry_kind_at_no_symlink_cached(
                                            fd,
                                            c_name,
                                            base_dir.join(name_str).as_std_path(),
                                        )?
                                    } else {
                                        fstatat_entry_kind_no_symlink(fd, c_name)?
                                    };
                                    match probed {
                                        Some(EntryKind::Dir) => true,
                                        Some(EntryKind::OtherOrSymlink) => return None,
                                        Some(EntryKind::Regular | EntryKind::Unknown) | None => {
                                            false
                                        }
                                    }
                                }
                                _ => false,
                            };
                            if !is_dir {
                                continue;
                            }
                            let name = std::str::from_utf8(name_bytes).ok()?;
                            let dir = base_dir.join(name);
                            let manifest = dir.join("Cargo.toml");
                            rel_cstr_buf.clear();
                            rel_cstr_buf.extend_from_slice(name_bytes);
                            rel_cstr_buf.extend_from_slice(b"/Cargo.toml\0");
                            let c_manifest =
                                std::ffi::CStr::from_bytes_with_nul(&rel_cstr_buf).ok()?;
                            match probe_entry_kind_and_stat_at_no_symlink_cached(
                                fd,
                                c_manifest,
                                manifest.as_std_path(),
                            )? {
                                Some((EntryKind::Regular, fp)) => {
                                    if name.starts_with('.') {
                                        return None;
                                    }
                                    tracker.record_regular_file(&manifest);
                                    member_dir_fds.member_manifest_stats.insert(manifest, fp);
                                    members.insert(dir);
                                    matched += 1;
                                }
                                Some(_) => return None,
                                None => {
                                    tracker.record_absent(&manifest);
                                }
                            }
                        }
                    }
                    matched
                };
                #[cfg(not(target_os = "linux"))]
                let matched = {
                    let base_fp = match no_symlinks_under(root, &base_dir, tracker)? {
                        Some(fp) => fp,
                        None => {
                            let meta = std::fs::symlink_metadata(base_dir.as_std_path()).ok()?;
                            if !meta.file_type().is_dir() {
                                return None;
                            }
                            stat_fingerprint_from_meta(&meta)
                        }
                    };
                    tracker.record_dir_strict(&base_dir, base_fp);
                    let mut matched = 0usize;
                    for ent in base_dir.read_dir_utf8().ok()? {
                        let ent = ent.ok()?;
                        let ft = ent.file_type().ok()?;
                        let name = ent.file_name();
                        if ft.is_symlink() {
                            return None;
                        }
                        if !ft.is_dir() {
                            continue;
                        }
                        let dir = ent.path().to_owned();
                        let manifest = dir.join("Cargo.toml");
                        match std::fs::symlink_metadata(manifest.as_std_path()) {
                            Ok(m) => {
                                if name.starts_with('.') || !m.file_type().is_file() {
                                    return None;
                                }
                                tracker.record_regular_file(&manifest);
                                members.insert(dir);
                                matched += 1;
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                tracker.record_absent(&manifest);
                            }
                            Err(_) => return None,
                        }
                    }
                    matched
                };
                if matched == 0 {
                    return None;
                }
            } else {
                let dir = normalise(&root.join(pat));
                if !dir.starts_with(root) {
                    return None;
                }
                #[cfg(target_os = "linux")]
                if dir != root {
                    use std::os::unix::io::AsRawFd as _;

                    let parent = dir.parent()?;
                    let child_name = dir.file_name()?;
                    let parent_fd = if parent == root {
                        if let Some(scan) = root_scan {
                            scan.dir_file.as_raw_fd()
                        } else {
                            open_dir_chain_no_symlink(
                                root,
                                root_scan,
                                parent,
                                member_dir_fds,
                                tracker,
                            )?
                        }
                    } else {
                        open_dir_chain_no_symlink(root, root_scan, parent, member_dir_fds, tracker)?
                    };
                    if has_exclude {
                        if parent == root
                            && let Some(scan) = root_scan
                            && !matches!(
                                scan.child_entry_kind(child_name),
                                Some(EntryKind::Dir | EntryKind::Unknown)
                            )
                        {
                            return None;
                        }
                        let member_file = openat_dir_no_symlink(parent_fd, child_name)?;
                        tracker.record_dir_non_symlink(&dir);
                        let excluded = is_excluded(&dir);
                        if excluded || tracker.is_cacheable() {
                            let manifest = dir.join("Cargo.toml");
                            let Some(Some((EntryKind::Regular, fp))) =
                                probe_entry_kind_and_stat_at_no_symlink_cached(
                                    member_file.as_raw_fd(),
                                    c"Cargo.toml",
                                    manifest.as_std_path(),
                                )
                            else {
                                return None;
                            };
                            tracker.record_regular_file(&manifest);
                            if excluded {
                                continue;
                            }
                            member_dir_fds.member_manifest_stats.insert(manifest, fp);
                        }
                        member_dir_fds.member_fds.insert(dir.clone(), member_file);
                    }
                } else if has_exclude {
                    let manifest = dir.join("Cargo.toml");
                    if !is_regular_file_no_symlink(manifest.as_std_path()) {
                        return None;
                    }
                    tracker.record_regular_file(&manifest);
                }
                #[cfg(not(target_os = "linux"))]
                if has_exclude {
                    if dir != root && no_symlinks_under(root, &dir, tracker).is_none() {
                        return None;
                    }
                    let manifest = dir.join("Cargo.toml");
                    if !is_regular_file_no_symlink(manifest.as_std_path()) {
                        return None;
                    }
                    tracker.record_regular_file(&manifest);
                } else if dir != root && !no_intermediate_symlinks_under(root, &dir, tracker) {
                    return None;
                }
                members.insert(dir);
            }
        }
    }

    if has_exclude {
        members.retain(|m| !is_excluded(m));
        #[cfg(target_os = "linux")]
        member_dir_fds.member_fds.retain(|m, _| members.contains(m));
    }

    if members.is_empty() {
        return None;
    }
    Some(members.into_iter().collect())
}

#[allow(clippy::too_many_arguments)]
fn parse_member_package(
    ws_root: &Utf8Path,
    pkg_dir: &Utf8Path,
    parsed_root: Option<&toml::Table>,
    ws_pkg: Option<&toml::Table>,
    ws_deps: Option<&toml::Table>,
    member_dirs: &BTreeSet<Utf8PathBuf>,
    is_standalone: bool,
    #[cfg(target_os = "linux")] root_scan: Option<&RootDirScan>,
    #[cfg(target_os = "linux")] member_dir_fds: &mut MemberDirFds,
    tracker: &mut DirectStampTracker,
) -> Option<(Package, Option<Vec<u8>>)> {
    // Open `pkg_dir` once with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` (proving
    // `pkg_dir` is a non-symlink directory), stat via `fstat(fd)` only when
    // caching, scan top-level entries for `Cargo.toml`, `README*`, `src`,
    // `examples`, `tests`, `benches`, and `build.rs`, and retain `pkg_dir_file`
    // so `Cargo.toml`, `src/`, and auto-target dirs open via relative `openat`.
    // When `pkg_dir == ws_root` (standalone or root package), reuse the
    // already-scanned `RootDirScan` snapshot with zero extra syscalls.
    // When `resolve_workspace_members` already opened `pkg_dir` (e.g. under
    // `workspace.exclude`) or its parent directory (e.g. `crates/*` or nested
    // `crates/a`), reuse that open `dir_fd` directly instead of reopening by path.
    #[cfg(target_os = "linux")]
    let (dir_entries, dir_fp, owned_pkg_dir_file, borrowed_pkg_dir_file): (
        PkgDirEntries,
        Option<StatFingerprint>,
        Option<std::fs::File>,
        Option<&std::fs::File>,
    ) = if let Some(scan) = root_scan
        && pkg_dir == ws_root
    {
        (
            scan.pkg_entries.clone(),
            scan.dir_fp.clone(),
            None,
            Some(&scan.dir_file),
        )
    } else if let Some(pre_opened) = member_dir_fds.member_fds.remove(pkg_dir) {
        let pre_fp = member_dir_fds
            .member_dir_fps
            .remove(pkg_dir)
            .or_else(|| lookup_wave_stamp_dir(pkg_dir.as_std_path()));
        let (e, fp, f) = scan_opened_pkg_dir_no_symlink(pre_opened, false, pre_fp)?;
        (e, fp, f, None)
    } else if let Some(scan) = root_scan
        && pkg_dir.parent() == Some(ws_root)
        && let Some(child_name) = pkg_dir.file_name()
    {
        use std::os::unix::io::AsRawFd as _;
        match scan.child_entry_kind(child_name) {
            Some(EntryKind::Dir | EntryKind::Unknown) => {
                // Defer `fstat(pkg_dir_fd)` until after `Cargo.toml` is parsed
                // so uncacheable/racy/explicit-target packages elide it while
                // preserving `O_DIRECTORY | O_NOFOLLOW` safety.
                let pre_fp = lookup_wave_stamp_dir(pkg_dir.as_std_path());
                let (e, fp, f) = scan_pkg_dir_at_no_symlink_with_options(
                    scan.dir_file.as_raw_fd(),
                    child_name,
                    false,
                    pre_fp,
                )?;
                (e, fp, f, None)
            }
            None | Some(EntryKind::Regular | EntryKind::OtherOrSymlink) => return None,
        }
    } else if let Some(parent) = pkg_dir.parent()
        && let Some(parent_file) = member_dir_fds.parent_fds.get(parent)
        && let Some(child_name) = pkg_dir.file_name()
    {
        use std::os::unix::io::AsRawFd as _;
        let pre_fp = lookup_wave_stamp_dir(pkg_dir.as_std_path());
        let (e, fp, f) = scan_pkg_dir_at_no_symlink_with_options(
            parent_file.as_raw_fd(),
            child_name,
            false,
            pre_fp,
        )?;
        (e, fp, f, None)
    } else {
        let (e, fp, f) = scan_pkg_dir_no_symlink_with_options(pkg_dir.as_std_path(), false)?;
        (e, fp, f, None)
    };
    #[cfg(target_os = "linux")]
    let pkg_dir_file: Option<&std::fs::File> =
        owned_pkg_dir_file.as_ref().or(borrowed_pkg_dir_file);
    #[cfg(not(target_os = "linux"))]
    let (dir_entries, dir_fp, owned_pkg_dir_file) =
        scan_pkg_dir_no_symlink_with_options(pkg_dir.as_std_path(), false)?;
    #[cfg(not(target_os = "linux"))]
    let pkg_dir_file: Option<&std::fs::File> = owned_pkg_dir_file.as_ref();

    let manifest_path = pkg_dir.join("Cargo.toml");
    let owned_table: toml::Table;
    let raw_bytes: Option<Vec<u8>>;
    let tbl = match parsed_root {
        Some(t) => {
            raw_bytes = None;
            t
        }
        None => {
            let known_regular = match dir_entries.cargo_toml {
                Some(EntryKind::Regular) => true,
                Some(EntryKind::Unknown) => false,
                None | Some(EntryKind::Dir | EntryKind::OtherOrSymlink) => return None,
            };
            #[cfg(target_os = "linux")]
            let pre_from_members = member_dir_fds.member_manifest_stats.remove(&manifest_path);
            #[cfg(not(target_os = "linux"))]
            let pre_from_members: Option<StatFingerprint> = None;
            let member_pre_stat = pre_from_members.or_else(|| {
                tracker
                    .is_cacheable()
                    .then(|| lookup_wave_stamp_regular_file(manifest_path.as_std_path()))
                    .flatten()
            });
            #[cfg(unix)]
            let (text, fp_opt) = if let Some(dir_f) = pkg_dir_file {
                use std::os::unix::io::AsRawFd as _;
                if let Some(pre) = member_pre_stat {
                    read_regular_file_at_no_symlink_to_string_opt_stat_with_prestat(
                        dir_f.as_raw_fd(),
                        c"Cargo.toml",
                        tracker.is_cacheable(),
                        Some(pre),
                        known_regular,
                    )?
                } else {
                    read_regular_file_at_no_symlink_to_string_opt_stat(
                        dir_f.as_raw_fd(),
                        c"Cargo.toml",
                        tracker.is_cacheable(),
                        known_regular,
                    )?
                }
            } else {
                read_regular_file_no_symlink_to_string_opt_stat_with_prestat(
                    manifest_path.as_std_path(),
                    tracker.is_cacheable(),
                    member_pre_stat,
                )?
            };
            #[cfg(not(unix))]
            let (text, fp_opt) = {
                let _ = member_pre_stat;
                read_regular_file_no_symlink_to_string_opt_stat(
                    manifest_path.as_std_path(),
                    tracker.is_cacheable(),
                )?
            };
            if let Some(fp) = fp_opt {
                tracker.record_file(&manifest_path, fp);
            }
            owned_table = toml::from_str(&text).ok()?;
            raw_bytes = Some(text.into_bytes());
            &owned_table
        }
    };

    if (parsed_root.is_none() && tbl.contains_key("workspace"))
        || tbl.contains_key("cargo-features")
        || tbl.contains_key("patch")
        || tbl.contains_key("replace")
        || tbl.contains_key("dev_dependencies")
        || tbl.contains_key("build_dependencies")
    {
        return None;
    }

    let pkg = tbl.get("package")?.as_table()?;
    if pkg.contains_key("workspace") {
        return None;
    }
    let name = pkg.get("name")?.as_str()?.to_owned();
    if name.is_empty() {
        return None;
    }
    let version = resolve_pkg_string(pkg.get("version"), ws_pkg, "version")?;
    let edition = resolve_pkg_string(pkg.get("edition"), ws_pkg, "edition")?;
    if !matches!(edition.as_str(), "2018" | "2021" | "2024") {
        return None;
    }

    let authors = resolve_pkg_string_vec(pkg.get("authors"), ws_pkg, "authors")?;
    let description = resolve_opt_pkg_string(pkg.get("description"), ws_pkg, "description")?;
    let homepage = resolve_opt_pkg_string(pkg.get("homepage"), ws_pkg, "homepage")?;
    let repository = resolve_opt_pkg_string(pkg.get("repository"), ws_pkg, "repository")?;
    let license = resolve_opt_pkg_string(pkg.get("license"), ws_pkg, "license")?;
    let rust_version = resolve_opt_pkg_string(pkg.get("rust-version"), ws_pkg, "rust-version")?;
    let license_file = match pkg.get("license-file") {
        None => None,
        Some(toml::Value::String(s)) => Some(s.clone()),
        Some(_) => return None,
    };
    let readme = resolve_readme(pkg_dir, pkg.get("readme"), &dir_entries, pkg_dir_file)?;

    let id = package_id(pkg_dir, &name, &version)?;

    let dependencies =
        parse_all_dependencies(ws_root, pkg_dir, tbl, ws_deps, member_dirs, is_standalone)?;
    let features = parse_features(tbl, &dependencies)?;

    let autolib = opt_bool(pkg, "autolib", true)?;
    let autobins = opt_bool(pkg, "autobins", true)?;
    let autoexamples = opt_bool(pkg, "autoexamples", true)?;
    let autotests = opt_bool(pkg, "autotests", true)?;
    let autobenches = opt_bool(pkg, "autobenches", true)?;
    let src_present = matches!(dir_entries.src, Some(EntryKind::Dir));
    let pkg_dir_needs_strict = pkg.get("readme").is_none()
        || matches!(pkg.get("build"), None | Some(toml::Value::Boolean(true)))
        || (((tbl.get("lib").is_none() && autolib) || autobins) && !src_present)
        || autoexamples
        || autotests
        || autobenches;
    if tracker.is_cacheable() {
        if pkg_dir_needs_strict {
            if let Some(fp) = dir_fp.or_else(|| lookup_wave_stamp_dir(pkg_dir.as_std_path())) {
                tracker.record_dir_strict(pkg_dir, fp);
            } else {
                #[cfg(target_os = "linux")]
                {
                    use std::os::unix::io::AsRawFd as _;
                    let dir_f = pkg_dir_file?;
                    let fp = fstat_fd_with_mode_or_prestat(dir_f.as_raw_fd(), None, libc::S_IFDIR)?;
                    seed_wave_stamp_lstat(pkg_dir.as_std_path(), WaveStampLstat::Dir(fp.clone()));
                    tracker.record_dir_strict(pkg_dir, fp);
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let m = std::fs::symlink_metadata(pkg_dir.as_std_path()).ok()?;
                    if !m.file_type().is_dir() {
                        return None;
                    }
                    tracker.record_dir_strict(pkg_dir, stat_fingerprint_from_meta(&m));
                }
            }
        } else {
            tracker.record_dir_non_symlink(pkg_dir);
        }
    }

    let targets = discover_targets(
        pkg_dir,
        &name,
        pkg,
        tbl,
        &dir_entries,
        pkg_dir_file,
        tracker,
    )?;
    if targets.is_empty() {
        return None;
    }

    Some((
        Package {
            id,
            name,
            version,
            manifest_path: manifest_path.to_string(),
            targets,
            features,
            dependencies,
            authors,
            description,
            homepage,
            repository,
            license,
            license_file,
            rust_version,
            readme,
        },
        raw_bytes,
    ))
}

fn package_id(pkg_dir: &Utf8Path, name: &str, version: &str) -> Option<String> {
    let dir_name = pkg_dir.file_name()?;
    if dir_name == name {
        Some(format!("path+file://{pkg_dir}#{version}"))
    } else {
        Some(format!("path+file://{pkg_dir}#{name}@{version}"))
    }
}

fn is_workspace_inherit(v: &toml::Value) -> Option<bool> {
    let t = v.as_table()?;
    if t.len() == 1 && t.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
        Some(true)
    } else {
        None
    }
}

fn resolve_pkg_string(
    val: Option<&toml::Value>,
    ws_pkg: Option<&toml::Table>,
    field: &str,
) -> Option<String> {
    let v = val?;
    if let Some(s) = v.as_str() {
        return Some(s.to_owned());
    }
    if is_workspace_inherit(v) == Some(true) {
        return ws_pkg?.get(field)?.as_str().map(str::to_owned);
    }
    None
}

fn resolve_opt_pkg_string(
    val: Option<&toml::Value>,
    ws_pkg: Option<&toml::Table>,
    field: &str,
) -> Option<Option<String>> {
    let Some(v) = val else {
        return Some(None);
    };
    if let Some(s) = v.as_str() {
        return Some(Some(s.to_owned()));
    }
    if is_workspace_inherit(v) == Some(true) {
        return Some(Some(ws_pkg?.get(field)?.as_str()?.to_owned()));
    }
    None
}

fn resolve_pkg_string_vec(
    val: Option<&toml::Value>,
    ws_pkg: Option<&toml::Table>,
    field: &str,
) -> Option<Vec<String>> {
    let Some(v) = val else {
        return Some(Vec::new());
    };
    let arr = if let Some(a) = v.as_array() {
        a
    } else if is_workspace_inherit(v) == Some(true) {
        ws_pkg?.get(field)?.as_array()?
    } else {
        return None;
    };
    arr.iter()
        .map(|x| x.as_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()
}

fn resolve_readme(
    pkg_dir: &Utf8Path,
    val: Option<&toml::Value>,
    dir_entries: &PkgDirEntries,
    pkg_dir_file: Option<&std::fs::File>,
) -> Option<Option<String>> {
    match val {
        Some(toml::Value::Boolean(false)) => Some(None),
        Some(toml::Value::String(s)) => Some(Some(s.clone())),
        Some(_) => None,
        None => {
            for (candidate, c_name, hint) in [
                ("README.md", c"README.md", dir_entries.readme_md),
                ("README.txt", c"README.txt", dir_entries.readme_txt),
                ("README", c"README", dir_entries.readme),
            ] {
                match hint {
                    None => continue,
                    Some(EntryKind::Regular) => return Some(Some(candidate.to_owned())),
                    Some(EntryKind::Dir | EntryKind::OtherOrSymlink) => return None,
                    Some(EntryKind::Unknown) => {
                        #[cfg(target_os = "linux")]
                        if let Some(dir_f) = pkg_dir_file {
                            use std::os::unix::io::AsRawFd as _;
                            match fstatat_entry_kind_no_symlink(dir_f.as_raw_fd(), c_name)? {
                                Some(EntryKind::Regular) => {
                                    return Some(Some(candidate.to_owned()));
                                }
                                Some(_) => return None,
                                None => continue,
                            }
                        }
                        #[cfg(not(target_os = "linux"))]
                        let _ = (pkg_dir_file, c_name);
                        let p = pkg_dir.join(candidate);
                        match std::fs::symlink_metadata(p.as_std_path()) {
                            Ok(m) if m.file_type().is_file() => {
                                return Some(Some(candidate.to_owned()));
                            }
                            Ok(_) => return None,
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                            Err(_) => return None,
                        }
                    }
                }
            }
            Some(None)
        }
    }
}

fn parse_all_dependencies(
    ws_root: &Utf8Path,
    pkg_dir: &Utf8Path,
    tbl: &toml::Table,
    ws_deps: Option<&toml::Table>,
    member_dirs: &BTreeSet<Utf8PathBuf>,
    is_standalone: bool,
) -> Option<Vec<Dependency>> {
    let mut deps = Vec::new();
    for (section, kind) in [
        ("dependencies", None),
        ("dev-dependencies", Some("dev")),
        ("build-dependencies", Some("build")),
    ] {
        if let Some(sec) = tbl.get(section) {
            let sec_tbl = sec.as_table()?;
            for (k, v) in sec_tbl {
                deps.push(parse_one_dep(
                    ws_root,
                    pkg_dir,
                    k,
                    v,
                    kind,
                    None,
                    ws_deps,
                    member_dirs,
                    is_standalone,
                )?);
            }
        }
    }

    if let Some(targets_val) = tbl.get("target") {
        let targets_tbl = targets_val.as_table()?;
        for (target_spec, target_val) in targets_tbl {
            let t = target_val.as_table()?;
            if t.contains_key("dev_dependencies") || t.contains_key("build_dependencies") {
                return None;
            }
            for (section, kind) in [
                ("dependencies", None),
                ("dev-dependencies", Some("dev")),
                ("build-dependencies", Some("build")),
            ] {
                if let Some(sec) = t.get(section) {
                    let sec_tbl = sec.as_table()?;
                    for (k, v) in sec_tbl {
                        deps.push(parse_one_dep(
                            ws_root,
                            pkg_dir,
                            k,
                            v,
                            kind,
                            Some(target_spec),
                            ws_deps,
                            member_dirs,
                            is_standalone,
                        )?);
                    }
                }
            }
        }
    }

    Some(deps)
}

#[allow(clippy::too_many_arguments)]
fn parse_one_dep(
    ws_root: &Utf8Path,
    pkg_dir: &Utf8Path,
    dep_key: &str,
    val: &toml::Value,
    kind: Option<&str>,
    target: Option<&str>,
    ws_deps: Option<&toml::Table>,
    member_dirs: &BTreeSet<Utf8PathBuf>,
    is_standalone: bool,
) -> Option<Dependency> {
    if let Some(ver) = val.as_str() {
        if ver.is_empty() {
            return None;
        }
        return Some(Dependency {
            name: dep_key.to_owned(),
            kind: kind.map(str::to_owned),
            rename: None,
            optional: false,
            uses_default_features: true,
            features: Vec::new(),
            target: target.map(str::to_owned),
            path: None,
            source: Some(CRATES_IO_SOURCE.to_owned()),
        });
    }

    let t = val.as_table()?;
    if t.contains_key("git")
        || t.contains_key("branch")
        || t.contains_key("tag")
        || t.contains_key("rev")
        || t.contains_key("registry")
        || t.contains_key("registry-index")
        || t.contains_key("artifact")
        || t.contains_key("default_features")
    {
        return None;
    }

    if t.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
        if t.contains_key("package") || t.contains_key("path") || t.contains_key("version") {
            return None;
        }
        let ws_val = ws_deps?.get(dep_key)?;
        let (ws_name, ws_rename, ws_def, ws_feats, ws_path) = match ws_val {
            toml::Value::String(ver) => {
                if ver.is_empty() {
                    return None;
                }
                (dep_key.to_owned(), None, true, Vec::new(), None)
            }
            toml::Value::Table(wt) => {
                if wt.contains_key("git")
                    || wt.contains_key("branch")
                    || wt.contains_key("tag")
                    || wt.contains_key("rev")
                    || wt.contains_key("registry")
                    || wt.contains_key("registry-index")
                    || wt.contains_key("artifact")
                    || wt.contains_key("default_features")
                    || wt.contains_key("optional")
                {
                    return None;
                }
                let (name, rename) = dep_name_and_rename(dep_key, wt.get("package"))?;
                let def = match wt.get("default-features") {
                    None => true,
                    Some(v) => v.as_bool()?,
                };
                let feats = parse_string_array_opt(wt.get("features"))?;
                let path = match wt.get("path") {
                    None => None,
                    Some(pv) => Some(resolve_dep_path(
                        ws_root,
                        ws_root,
                        pv.as_str()?,
                        member_dirs,
                        is_standalone,
                    )?),
                };
                (name, rename, def, feats, path)
            }
            _ => return None,
        };

        let mem_def = match t.get("default-features") {
            None => None,
            Some(v) => Some(v.as_bool()?),
        };
        // Fail closed when member disables workspace default-features (Cargo
        // version-dependent behavior / warning).
        if ws_def && mem_def == Some(false) {
            return None;
        }
        let uses_default_features = mem_def.unwrap_or(ws_def);
        let optional = match t.get("optional") {
            None => false,
            Some(v) => v.as_bool()?,
        };
        let mut features = ws_feats;
        for f in parse_string_array_opt(t.get("features"))? {
            if !features.contains(&f) {
                features.push(f);
            }
        }
        let source = if ws_path.is_some() {
            None
        } else {
            Some(CRATES_IO_SOURCE.to_owned())
        };
        return Some(Dependency {
            name: ws_name,
            kind: kind.map(str::to_owned),
            rename: ws_rename,
            optional,
            uses_default_features,
            features,
            target: target.map(str::to_owned),
            path: ws_path,
            source,
        });
    }

    if t.contains_key("workspace") {
        return None;
    }

    let (name, rename) = dep_name_and_rename(dep_key, t.get("package"))?;
    let optional = match t.get("optional") {
        None => false,
        Some(v) => v.as_bool()?,
    };
    let uses_default_features = match t.get("default-features") {
        None => true,
        Some(v) => v.as_bool()?,
    };
    let features = parse_string_array_opt(t.get("features"))?;
    let path = match t.get("path") {
        None => None,
        Some(pv) => Some(resolve_dep_path(
            ws_root,
            pkg_dir,
            pv.as_str()?,
            member_dirs,
            is_standalone,
        )?),
    };
    if path.is_none() && !t.contains_key("version") {
        return None;
    }
    let source = if path.is_some() {
        None
    } else {
        Some(CRATES_IO_SOURCE.to_owned())
    };
    Some(Dependency {
        name,
        kind: kind.map(str::to_owned),
        rename,
        optional,
        uses_default_features,
        features,
        target: target.map(str::to_owned),
        path,
        source,
    })
}

fn dep_name_and_rename(
    dep_key: &str,
    pkg_val: Option<&toml::Value>,
) -> Option<(String, Option<String>)> {
    match pkg_val {
        None => Some((dep_key.to_owned(), None)),
        Some(v) => {
            let actual = v.as_str()?;
            if actual.is_empty() || actual == dep_key {
                return None;
            }
            Some((actual.to_owned(), Some(dep_key.to_owned())))
        }
    }
}

fn parse_string_array_opt(val: Option<&toml::Value>) -> Option<Vec<String>> {
    let Some(v) = val else {
        return Some(Vec::new());
    };
    v.as_array()?
        .iter()
        .map(|x| x.as_str().map(str::to_owned))
        .collect()
}

fn resolve_dep_path(
    ws_root: &Utf8Path,
    base_dir: &Utf8Path,
    rel: &str,
    member_dirs: &BTreeSet<Utf8PathBuf>,
    is_standalone: bool,
) -> Option<String> {
    if is_standalone || rel.is_empty() || rel.contains('\\') {
        return None;
    }
    let p = Utf8Path::new(rel);
    if p.is_absolute() {
        return None;
    }
    // Every directory from `ws_root` down to `base_dir` inclusive is already
    // verified symlink-free during `try_load_direct_workspace` +
    // `scan_pkg_dir_no_symlink`. Collapse leading `..`/`.` segments directly
    // against `base_dir` (failing closed if they escape `ws_root`) so
    // `normalise` does not re-stat `base_dir` for standard `../sibling` deps.
    let mut cur = base_dir.to_owned();
    let mut seen_normal = false;
    let mut has_bounce = false;
    for comp in p.components() {
        match comp {
            camino::Utf8Component::CurDir => {}
            camino::Utf8Component::ParentDir if !seen_normal => {
                if cur == ws_root || !cur.starts_with(ws_root) {
                    return None;
                }
                cur = cur.parent()?.to_owned();
            }
            camino::Utf8Component::ParentDir => {
                has_bounce = true;
                cur.push("..");
            }
            camino::Utf8Component::Normal(seg) => {
                seen_normal = true;
                cur.push(seg);
            }
            camino::Utf8Component::RootDir | camino::Utf8Component::Prefix(_) => return None,
        }
    }
    let abs = if has_bounce { normalise(&cur) } else { cur };
    // Fail closed if the path dep is outside the workspace or not an explicit
    // workspace member (Cargo would auto-add in-workspace path deps as implicit
    // workspace members).
    if !abs.starts_with(ws_root) || !member_dirs.contains(&abs) {
        return None;
    }
    if has_bounce && !is_dir_no_symlink(abs.as_std_path()) {
        return None;
    }
    Some(abs.to_string())
}

fn parse_features(
    tbl: &toml::Table,
    dependencies: &[Dependency],
) -> Option<BTreeMap<String, Vec<String>>> {
    let mut features: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut explicit_dep_syntax: BTreeSet<String> = BTreeSet::new();

    if let Some(f_val) = tbl.get("features") {
        let f_tbl = f_val.as_table()?;
        for (k, v) in f_tbl {
            let items = parse_string_array_opt(Some(v))?;
            for item in &items {
                if let Some(dep_name) = item.strip_prefix("dep:") {
                    explicit_dep_syntax.insert(dep_name.to_owned());
                }
            }
            features.insert(k.clone(), items);
        }
    }

    // Cargo creates an implicit feature `<dep_key> = ["dep:<dep_key>"]` for
    // every optional dependency not explicitly referenced via `dep:<dep_key>`.
    let mut opt_keys: BTreeSet<&str> = BTreeSet::new();
    for d in dependencies {
        if d.optional {
            opt_keys.insert(d.rename.as_deref().unwrap_or(d.name.as_str()));
        }
    }
    for key in opt_keys {
        if explicit_dep_syntax.contains(key) {
            continue;
        }
        if features.contains_key(key) {
            // Explicit feature colliding with optional dep name without
            // `dep:` syntax: let `cargo metadata` produce exact expansion.
            return None;
        }
        features.insert(key.to_owned(), vec![format!("dep:{key}")]);
    }

    Some(features)
}

fn opt_bool(tbl: &toml::Table, key: &str, default: bool) -> Option<bool> {
    match tbl.get(key) {
        None => Some(default),
        Some(v) => v.as_bool(),
    }
}

fn is_regular_file_at_pkg_dir_no_symlink(
    pkg_dir: &Utf8Path,
    abs_path: &Utf8Path,
    dir_entries: Option<&PkgDirEntries>,
    pkg_dir_file: Option<&std::fs::File>,
) -> bool {
    if let Some(entries) = dir_entries
        && let Ok(rel) = abs_path.strip_prefix(pkg_dir)
    {
        if entries.exact_top_regular(rel.as_str()) {
            return true;
        }
        match entries.presence_for_rel(rel.as_str()) {
            PkgDirRelPresence::Absent | PkgDirRelPresence::FailClosed => return false,
            PkgDirRelPresence::ProbeLive => {}
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(dir_f) = pkg_dir_file
        && let Ok(rel) = abs_path.strip_prefix(pkg_dir)
    {
        use std::os::unix::io::AsRawFd as _;

        let bytes = rel.as_str().as_bytes();
        if !bytes.is_empty() && !bytes.contains(&0) {
            let use_wave_cache =
                !cargo_wave_disabled() && (cargo_wave_active() || cargo_snapshot_wave_active());
            let kind = if bytes.len() < 256 {
                let mut buf = [0u8; 256];
                buf[..bytes.len()].copy_from_slice(bytes);
                buf[bytes.len()] = 0;
                // SAFETY: `buf[..=bytes.len()]` has no interior NUL and ends with NUL.
                let cs =
                    unsafe { std::ffi::CStr::from_bytes_with_nul_unchecked(&buf[..=bytes.len()]) };
                if use_wave_cache {
                    probe_entry_kind_at_no_symlink_cached(
                        dir_f.as_raw_fd(),
                        cs,
                        abs_path.as_std_path(),
                    )
                } else {
                    fstatat_entry_kind_no_symlink(dir_f.as_raw_fd(), cs)
                }
            } else if let Ok(cs) = std::ffi::CString::new(bytes) {
                if use_wave_cache {
                    probe_entry_kind_at_no_symlink_cached(
                        dir_f.as_raw_fd(),
                        &cs,
                        abs_path.as_std_path(),
                    )
                } else {
                    fstatat_entry_kind_no_symlink(dir_f.as_raw_fd(), &cs)
                }
            } else {
                return false;
            };
            return matches!(kind, Some(Some(EntryKind::Regular)));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (pkg_dir, pkg_dir_file);
    is_regular_file_no_symlink(abs_path.as_std_path())
}

#[allow(clippy::too_many_arguments)]
fn discover_targets(
    pkg_dir: &Utf8Path,
    pkg_name: &str,
    pkg: &toml::Table,
    tbl: &toml::Table,
    dir_entries: &PkgDirEntries,
    pkg_dir_file: Option<&std::fs::File>,
    tracker: &mut DirectStampTracker,
) -> Option<Vec<Target>> {
    let mut targets = Vec::new();
    let autolib = opt_bool(pkg, "autolib", true)?;
    let autobins = opt_bool(pkg, "autobins", true)?;
    let autoexamples = opt_bool(pkg, "autoexamples", true)?;
    let autotests = opt_bool(pkg, "autotests", true)?;
    let autobenches = opt_bool(pkg, "autobenches", true)?;

    let has_inferred_bin = tbl
        .get("bin")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| {
            arr.iter()
                .any(|item| item.as_table().is_some_and(|bt| !bt.contains_key("path")))
        });
    let probe_lib = (tbl.get("lib").is_none() && autolib)
        || tbl.get("lib").and_then(|v| v.as_table()).is_some_and(|lt| {
            lt.get("path")
                .and_then(|v| v.as_str())
                .is_none_or(|p| p == "src/lib.rs")
        });
    let probe_bins = autobins || has_inferred_bin;
    let need_auto_src = (tbl.get("lib").is_none() && autolib) || autobins;
    let need_src_dir_fp = tracker.is_cacheable() && autobins;
    let src_scan: Option<SrcDirScan> = if need_auto_src {
        match dir_entries.src {
            None => None,
            Some(EntryKind::Regular | EntryKind::OtherOrSymlink) => return None,
            Some(src_hint @ (EntryKind::Dir | EntryKind::Unknown)) => {
                let src_dir = pkg_dir.join("src");
                #[cfg(target_os = "linux")]
                if let Some(dir_f) = pkg_dir_file {
                    use std::os::unix::io::AsRawFd as _;
                    let pre_src_fp = need_src_dir_fp
                        .then(|| lookup_wave_stamp_dir(src_dir.as_std_path()))
                        .flatten();
                    let had_pre_src_fp = pre_src_fp.is_some();
                    match probe_src_dir_at_no_symlink_with_lstats(
                        pkg_dir,
                        dir_f.as_raw_fd(),
                        src_hint,
                        need_src_dir_fp,
                        pre_src_fp,
                        probe_lib,
                        probe_bins,
                        Some(&mut tracker.extra_wave_lstats),
                    ) {
                        SrcDirOpenResult::Present {
                            entries,
                            dir_fp,
                            dir_file,
                        } => {
                            if let Some(fp) = dir_fp {
                                if !had_pre_src_fp {
                                    tracker.push_extra_wave_lstat(
                                        src_dir.as_std_path().to_path_buf(),
                                        WaveStampLstat::Dir(fp.clone()),
                                    );
                                }
                                tracker.record_dir_strict(&src_dir, fp);
                            } else {
                                tracker.record_dir_non_symlink(&src_dir);
                            }
                            Some(SrcDirScan { entries, dir_file })
                        }
                        SrcDirOpenResult::Absent => None,
                        SrcDirOpenResult::FailClosed => return None,
                    }
                } else {
                    match std::fs::symlink_metadata(src_dir.as_std_path()) {
                        Ok(m) if m.file_type().is_dir() => {
                            if need_src_dir_fp {
                                tracker.record_dir_strict(&src_dir, stat_fingerprint_from_meta(&m));
                            } else {
                                tracker.record_dir_non_symlink(&src_dir);
                            }
                            Some(SrcDirScan {
                                entries: SrcDirEntries {
                                    lib_rs: Some(EntryKind::Unknown),
                                    main_rs: Some(EntryKind::Unknown),
                                    bin: Some(EntryKind::Unknown),
                                },
                                dir_file: None,
                            })
                        }
                        Ok(_) => return None,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                        Err(_) => return None,
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (pkg_dir_file, src_hint);
                    match std::fs::symlink_metadata(src_dir.as_std_path()) {
                        Ok(m) if m.file_type().is_dir() => {
                            if need_src_dir_fp {
                                tracker.record_dir_strict(&src_dir, stat_fingerprint_from_meta(&m));
                            } else {
                                tracker.record_dir_non_symlink(&src_dir);
                            }
                            Some(SrcDirScan {
                                entries: SrcDirEntries {
                                    lib_rs: Some(EntryKind::Unknown),
                                    main_rs: Some(EntryKind::Unknown),
                                    bin: Some(EntryKind::Unknown),
                                },
                            })
                        }
                        Ok(_) => return None,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                        Err(_) => return None,
                    }
                }
            }
        }
    } else {
        None
    };

    // 1) Library target.
    if let Some(lib_val) = tbl.get("lib") {
        let lt = lib_val.as_table()?;
        if lt.contains_key("crate_type") || lt.contains_key("proc_macro") {
            return None;
        }
        let rel_path = match lt.get("path") {
            Some(v) => v.as_str()?,
            None => "src/lib.rs",
        };
        if rel_path == "src/lib.rs"
            && let Some(ref scan) = src_scan
        {
            let default_lib = pkg_dir.join("src/lib.rs");
            match scan.entries.lib_rs {
                Some(EntryKind::Regular) => {
                    tracker.record_regular_file(&default_lib);
                }
                None | Some(EntryKind::Dir | EntryKind::OtherOrSymlink) => return None,
                Some(EntryKind::Unknown) => {
                    let s = resolve_target_src_with_entries(
                        pkg_dir,
                        rel_path,
                        Some(dir_entries),
                        pkg_dir_file,
                        tracker,
                    )?;
                    if !is_regular_file_at_pkg_dir_no_symlink(
                        pkg_dir,
                        &s,
                        Some(dir_entries),
                        pkg_dir_file,
                    ) {
                        return None;
                    }
                    tracker.record_regular_file(&s);
                }
            }
        } else {
            let s = resolve_target_src_with_entries(
                pkg_dir,
                rel_path,
                Some(dir_entries),
                pkg_dir_file,
                tracker,
            )?;
            if !is_regular_file_at_pkg_dir_no_symlink(pkg_dir, &s, Some(dir_entries), pkg_dir_file)
            {
                return None;
            }
            tracker.record_regular_file(&s);
        }
        let name = match lt.get("name") {
            Some(v) => v.as_str()?.to_owned(),
            None => pkg_name.replace('-', "_"),
        };
        let proc_macro = opt_bool(lt, "proc-macro", false)?;
        let kind = if let Some(ct) = lt.get("crate-type") {
            let arr = parse_string_array_opt(Some(ct))?;
            if arr.is_empty() || proc_macro {
                return None;
            }
            arr
        } else if proc_macro {
            vec!["proc-macro".to_owned()]
        } else {
            vec!["lib".to_owned()]
        };
        let test = opt_bool(lt, "test", true)?;
        let default_doctest = kind
            .iter()
            .any(|k| matches!(k.as_str(), "lib" | "rlib" | "proc-macro"));
        let doctest = opt_bool(lt, "doctest", default_doctest)?;
        let required_features = parse_string_array_opt(lt.get("required-features"))?;
        targets.push(Target {
            name,
            kind,
            test,
            doctest,
            required_features,
        });
    } else if autolib && let Some(ref scan) = src_scan {
        let default_lib = pkg_dir.join("src/lib.rs");
        let resolved_lib = match scan.entries.lib_rs {
            None => None,
            Some(EntryKind::Regular) => Some(true),
            Some(EntryKind::Dir | EntryKind::OtherOrSymlink) => return None,
            Some(EntryKind::Unknown) => {
                #[cfg(target_os = "linux")]
                let probed = if let Some(ref sf) = scan.dir_file {
                    use std::os::unix::io::AsRawFd as _;
                    fstatat_entry_kind_no_symlink(sf.as_raw_fd(), c"lib.rs")?
                } else {
                    match std::fs::symlink_metadata(default_lib.as_std_path()) {
                        Ok(m) if m.file_type().is_file() => Some(EntryKind::Regular),
                        Ok(_) => return None,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                        Err(_) => return None,
                    }
                };
                #[cfg(not(target_os = "linux"))]
                let probed = match std::fs::symlink_metadata(default_lib.as_std_path()) {
                    Ok(m) if m.file_type().is_file() => Some(EntryKind::Regular),
                    Ok(_) => return None,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(_) => return None,
                };
                match probed {
                    None => None,
                    Some(EntryKind::Regular) => Some(true),
                    Some(_) => return None,
                }
            }
        };
        if resolved_lib == Some(true) {
            tracker.record_regular_file(&default_lib);
            targets.push(Target {
                name: pkg_name.replace('-', "_"),
                kind: vec!["lib".to_owned()],
                test: true,
                doctest: true,
                required_features: Vec::new(),
            });
        } else {
            tracker.record_absent(&default_lib);
        }
    }

    // 2) Binary targets (`[[bin]]`, `src/main.rs`, `src/bin/*`).
    discover_bin_targets(
        pkg_dir,
        pkg_name,
        tbl.get("bin"),
        autobins,
        src_scan.as_ref(),
        dir_entries,
        pkg_dir_file,
        tracker,
        &mut targets,
    )?;
    // Release the open `src/` fd before scanning `examples/`, `tests/`, `benches/`.
    drop(src_scan);

    // 3) Example targets (`[[example]]`, `examples/*`).
    discover_dir_targets(
        pkg_dir,
        tbl.get("example"),
        autoexamples,
        "examples",
        c"examples",
        "example",
        false,
        dir_entries,
        dir_entries.examples,
        pkg_dir_file,
        tracker,
        &mut targets,
    )?;

    // 4) Integration test targets (`[[test]]`, `tests/*`).
    discover_dir_targets(
        pkg_dir,
        tbl.get("test"),
        autotests,
        "tests",
        c"tests",
        "test",
        true,
        dir_entries,
        dir_entries.tests,
        pkg_dir_file,
        tracker,
        &mut targets,
    )?;

    // 5) Benchmark targets (`[[bench]]`, `benches/*`).
    discover_dir_targets(
        pkg_dir,
        tbl.get("bench"),
        autobenches,
        "benches",
        c"benches",
        "bench",
        false,
        dir_entries,
        dir_entries.benches,
        pkg_dir_file,
        tracker,
        &mut targets,
    )?;

    // 6) Build script (`custom-build`).
    match pkg.get("build") {
        Some(toml::Value::Boolean(false)) => {}
        Some(toml::Value::String(rel)) => {
            let src = resolve_target_src_with_entries(
                pkg_dir,
                rel,
                Some(dir_entries),
                pkg_dir_file,
                tracker,
            )?;
            if !is_regular_file_at_pkg_dir_no_symlink(
                pkg_dir,
                &src,
                Some(dir_entries),
                pkg_dir_file,
            ) {
                return None;
            }
            tracker.record_regular_file(&src);
            let stem = src.file_stem()?;
            targets.push(Target {
                name: format!("build-script-{stem}"),
                kind: vec!["custom-build".to_owned()],
                test: false,
                doctest: false,
                required_features: Vec::new(),
            });
        }
        None | Some(toml::Value::Boolean(true)) => match dir_entries.build_rs {
            None => {}
            Some(EntryKind::Regular) => {
                targets.push(Target {
                    name: "build-script-build".to_owned(),
                    kind: vec!["custom-build".to_owned()],
                    test: false,
                    doctest: false,
                    required_features: Vec::new(),
                });
            }
            Some(EntryKind::Dir | EntryKind::OtherOrSymlink) => return None,
            Some(EntryKind::Unknown) => {
                #[cfg(target_os = "linux")]
                let probed = if let Some(dir_f) = pkg_dir_file {
                    use std::os::unix::io::AsRawFd as _;
                    fstatat_entry_kind_no_symlink(dir_f.as_raw_fd(), c"build.rs")?
                } else {
                    let default_build = pkg_dir.join("build.rs");
                    match std::fs::symlink_metadata(default_build.as_std_path()) {
                        Ok(m) if m.file_type().is_file() => Some(EntryKind::Regular),
                        Ok(_) => return None,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                        Err(_) => return None,
                    }
                };
                #[cfg(not(target_os = "linux"))]
                let probed = {
                    let default_build = pkg_dir.join("build.rs");
                    match std::fs::symlink_metadata(default_build.as_std_path()) {
                        Ok(m) if m.file_type().is_file() => Some(EntryKind::Regular),
                        Ok(_) => return None,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                        Err(_) => return None,
                    }
                };
                match probed {
                    Some(EntryKind::Regular) => {
                        targets.push(Target {
                            name: "build-script-build".to_owned(),
                            kind: vec!["custom-build".to_owned()],
                            test: false,
                            doctest: false,
                            required_features: Vec::new(),
                        });
                    }
                    None => {}
                    Some(_) => return None,
                }
            }
        },
        Some(_) => return None,
    }

    Some(targets)
}

fn resolve_target_src_with_entries(
    pkg_dir: &Utf8Path,
    rel: &str,
    dir_entries: Option<&PkgDirEntries>,
    pkg_dir_file: Option<&std::fs::File>,
    tracker: &mut DirectStampTracker,
) -> Option<Utf8PathBuf> {
    if !is_safe_rel_pattern(rel) {
        return None;
    }
    let abs = normalise(&pkg_dir.join(rel));
    if !abs.starts_with(pkg_dir) {
        return None;
    }
    if let Some(parent) = abs.parent()
        && parent != pkg_dir
    {
        if let Some(entries) = dir_entries
            && let Ok(parent_rel) = parent.strip_prefix(pkg_dir)
        {
            match entries.dir_presence_for_rel(parent_rel.as_str()) {
                PkgDirRelPresence::Absent | PkgDirRelPresence::FailClosed => return None,
                PkgDirRelPresence::ProbeLive => {}
            }
        }
        let verified_top_dir = dir_entries.is_some_and(|e| {
            parent
                .strip_prefix(pkg_dir)
                .is_ok_and(|rel| e.exact_top_dir(rel.as_str()))
        });
        if verified_top_dir {
            tracker.record_dir_non_symlink(parent);
        } else if no_symlinks_under_at_fd_with_entries(
            pkg_dir,
            pkg_dir_file,
            dir_entries,
            parent,
            false,
            tracker,
        )
        .is_none()
        {
            return None;
        }
    }
    Some(abs)
}

#[allow(clippy::too_many_arguments)]
fn discover_bin_targets(
    pkg_dir: &Utf8Path,
    pkg_name: &str,
    explicit: Option<&toml::Value>,
    autobins: bool,
    src_scan: Option<&SrcDirScan>,
    dir_entries: &PkgDirEntries,
    pkg_dir_file: Option<&std::fs::File>,
    tracker: &mut DirectStampTracker,
    out: &mut Vec<Target>,
) -> Option<()> {
    let mut claimed_paths: BTreeSet<Utf8PathBuf> = BTreeSet::new();
    let mut claimed_names: BTreeSet<String> = BTreeSet::new();

    if let Some(val) = explicit {
        let arr = val.as_array()?;
        for item in arr {
            let t = item.as_table()?;
            let name = t.get("name")?.as_str()?.to_owned();
            if name.is_empty() {
                return None;
            }
            let src = if let Some(pv) = t.get("path") {
                let p = resolve_target_src_with_entries(
                    pkg_dir,
                    pv.as_str()?,
                    Some(dir_entries),
                    pkg_dir_file,
                    tracker,
                )?;
                if !is_regular_file_at_pkg_dir_no_symlink(
                    pkg_dir,
                    &p,
                    Some(dir_entries),
                    pkg_dir_file,
                ) {
                    return None;
                }
                tracker.record_regular_file(&p);
                p
            } else {
                infer_bin_path(
                    pkg_dir,
                    pkg_name,
                    &name,
                    src_scan,
                    Some(dir_entries),
                    pkg_dir_file,
                    tracker,
                )?
            };
            let test = opt_bool(t, "test", true)?;
            let doctest = opt_bool(t, "doctest", false)?;
            let required_features = parse_string_array_opt(t.get("required-features"))?;
            claimed_paths.insert(src);
            claimed_names.insert(name.clone());
            out.push(Target {
                name,
                kind: vec!["bin".to_owned()],
                test,
                doctest,
                required_features,
            });
        }
    }

    if !autobins {
        return Some(());
    }
    let Some(scan) = src_scan else {
        return Some(());
    };

    let main_rs = pkg_dir.join("src/main.rs");
    let resolved_main = match scan.entries.main_rs {
        None => None,
        Some(EntryKind::Regular) => Some(true),
        Some(EntryKind::Dir | EntryKind::OtherOrSymlink) => return None,
        Some(EntryKind::Unknown) => {
            #[cfg(target_os = "linux")]
            let probed = if let Some(ref sf) = scan.dir_file {
                use std::os::unix::io::AsRawFd as _;
                fstatat_entry_kind_no_symlink(sf.as_raw_fd(), c"main.rs")?
            } else {
                match std::fs::symlink_metadata(main_rs.as_std_path()) {
                    Ok(m) if m.file_type().is_file() => Some(EntryKind::Regular),
                    Ok(_) => return None,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(_) => return None,
                }
            };
            #[cfg(not(target_os = "linux"))]
            let probed = match std::fs::symlink_metadata(main_rs.as_std_path()) {
                Ok(m) if m.file_type().is_file() => Some(EntryKind::Regular),
                Ok(_) => return None,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => return None,
            };
            match probed {
                None => None,
                Some(EntryKind::Regular) => Some(true),
                Some(_) => return None,
            }
        }
    };
    if resolved_main == Some(true) {
        tracker.record_regular_file(&main_rs);
        if !claimed_paths.contains(&main_rs) && !claimed_names.contains(pkg_name) {
            claimed_paths.insert(main_rs);
            claimed_names.insert(pkg_name.to_owned());
            out.push(Target {
                name: pkg_name.to_owned(),
                kind: vec!["bin".to_owned()],
                test: true,
                doctest: false,
                required_features: Vec::new(),
            });
        }
    } else {
        tracker.record_absent(&main_rs);
    }

    match scan.entries.bin {
        None => {
            tracker.record_absent(&pkg_dir.join("src/bin"));
            Some(())
        }
        Some(EntryKind::Regular | EntryKind::OtherOrSymlink) => None,
        Some(EntryKind::Dir | EntryKind::Unknown) => {
            #[cfg(target_os = "linux")]
            let parent_fd = {
                use std::os::unix::io::AsRawFd as _;
                scan.dir_file
                    .as_ref()
                    .map(|f| (f.as_raw_fd(), c"bin"))
                    .or_else(|| pkg_dir_file.map(|f| (f.as_raw_fd(), c"src/bin")))
            };
            #[cfg(not(target_os = "linux"))]
            let parent_fd = None;
            let auto = scan_auto_target_dir(
                pkg_dir,
                "src/bin",
                parent_fd,
                pkg_dir_file,
                &claimed_paths,
                &claimed_names,
                true,
                tracker,
            )?;
            for name in auto {
                out.push(Target {
                    name,
                    kind: vec!["bin".to_owned()],
                    test: true,
                    doctest: false,
                    required_features: Vec::new(),
                });
            }
            Some(())
        }
    }
}

/// Record the shallowest absent ancestor under `pkg_dir` (exclusive) for a
/// missing auto-target candidate path, allowing `DirectStampTracker::finalize`
/// to fold it into an enclosing `DirStrict` parent whenever an intermediate
/// directory itself does not exist.
fn record_absent_target_candidate_at_fd_with_entries(
    pkg_dir: &Utf8Path,
    dir_entries: Option<&PkgDirEntries>,
    pkg_dir_file: Option<&std::fs::File>,
    candidate: &Utf8Path,
    tracker: &mut DirectStampTracker,
) {
    let mut cur = candidate;
    while let Some(parent) = cur.parent() {
        if parent == pkg_dir || !parent.starts_with(pkg_dir) {
            break;
        }
        if let Some(entries) = dir_entries
            && let Ok(rel) = parent.strip_prefix(pkg_dir)
        {
            if entries.exact_top_dir(rel.as_str()) {
                break;
            }
            match entries.dir_presence_for_rel(rel.as_str()) {
                PkgDirRelPresence::Absent => {
                    cur = parent;
                    continue;
                }
                PkgDirRelPresence::FailClosed => break,
                PkgDirRelPresence::ProbeLive => {}
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(dir_f) = pkg_dir_file
            && let Ok(rel) = parent.strip_prefix(pkg_dir)
            && !rel.as_str().is_empty()
            && !rel.as_str().as_bytes().contains(&0)
        {
            use std::os::unix::io::AsRawFd as _;
            let use_wave_cache =
                !cargo_wave_disabled() && (cargo_wave_active() || cargo_snapshot_wave_active());
            let bytes = rel.as_str().as_bytes();
            let probed = if bytes.len() < 256 {
                let mut buf = [0u8; 256];
                buf[..bytes.len()].copy_from_slice(bytes);
                buf[bytes.len()] = 0;
                // SAFETY: `buf[..=bytes.len()]` has no interior NUL and ends with NUL.
                let cs =
                    unsafe { std::ffi::CStr::from_bytes_with_nul_unchecked(&buf[..=bytes.len()]) };
                if use_wave_cache {
                    probe_entry_kind_at_no_symlink_cached(
                        dir_f.as_raw_fd(),
                        cs,
                        parent.as_std_path(),
                    )
                } else {
                    fstatat_entry_kind_no_symlink(dir_f.as_raw_fd(), cs)
                }
            } else if let Ok(cs) = std::ffi::CString::new(bytes) {
                if use_wave_cache {
                    probe_entry_kind_at_no_symlink_cached(
                        dir_f.as_raw_fd(),
                        &cs,
                        parent.as_std_path(),
                    )
                } else {
                    fstatat_entry_kind_no_symlink(dir_f.as_raw_fd(), &cs)
                }
            } else {
                None
            };
            if matches!(probed, Some(None)) {
                cur = parent;
                continue;
            }
            break;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = pkg_dir_file;
        match std::fs::symlink_metadata(parent.as_std_path()) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                cur = parent;
            }
            _ => break,
        }
    }
    tracker.record_absent(cur);
}

#[cfg(test)]
fn record_absent_target_candidate_at_fd(
    pkg_dir: &Utf8Path,
    pkg_dir_file: Option<&std::fs::File>,
    candidate: &Utf8Path,
    tracker: &mut DirectStampTracker,
) {
    record_absent_target_candidate_at_fd_with_entries(
        pkg_dir,
        None,
        pkg_dir_file,
        candidate,
        tracker,
    );
}

fn infer_bin_path(
    pkg_dir: &Utf8Path,
    pkg_name: &str,
    bin_name: &str,
    src_scan: Option<&SrcDirScan>,
    dir_entries: Option<&PkgDirEntries>,
    pkg_dir_file: Option<&std::fs::File>,
    tracker: &mut DirectStampTracker,
) -> Option<Utf8PathBuf> {
    if src_scan.is_none()
        && let Some(entries) = dir_entries
    {
        match entries.dir_presence_for_rel("src") {
            PkgDirRelPresence::Absent | PkgDirRelPresence::FailClosed => return None,
            PkgDirRelPresence::ProbeLive => {}
        }
    }
    if let Some(scan) = src_scan
        && scan.entries.bin.is_none()
    {
        tracker.record_absent(&pkg_dir.join("src/bin"));
        if bin_name != pkg_name {
            return None;
        }
        let main_rs = pkg_dir.join("src/main.rs");
        return match scan.entries.main_rs {
            Some(EntryKind::Regular) => {
                tracker.record_regular_file(&main_rs);
                Some(main_rs)
            }
            None | Some(EntryKind::Dir | EntryKind::OtherOrSymlink) => None,
            Some(EntryKind::Unknown) => {
                #[cfg(target_os = "linux")]
                let is_reg = if let Some(ref sf) = scan.dir_file {
                    use std::os::unix::io::AsRawFd as _;
                    matches!(
                        fstatat_entry_kind_no_symlink(sf.as_raw_fd(), c"main.rs")?,
                        Some(EntryKind::Regular)
                    )
                } else {
                    is_regular_file_no_symlink(main_rs.as_std_path())
                };
                #[cfg(not(target_os = "linux"))]
                let is_reg = is_regular_file_no_symlink(main_rs.as_std_path());
                if is_reg {
                    tracker.record_regular_file(&main_rs);
                    Some(main_rs)
                } else {
                    None
                }
            }
        };
    }

    let mut rel_candidates = vec![
        format!("bin/{bin_name}.rs"),
        format!("bin/{bin_name}/main.rs"),
    ];
    if bin_name == pkg_name {
        rel_candidates.push("main.rs".to_owned());
    }
    let mut found = Vec::new();
    let mut absent = Vec::new();
    #[cfg(target_os = "linux")]
    let use_wave_cache =
        !cargo_wave_disabled() && (cargo_wave_active() || cargo_snapshot_wave_active());
    for rel in &rel_candidates {
        let c = pkg_dir.join("src").join(rel);
        if rel == "main.rs"
            && let Some(scan) = src_scan
        {
            match scan.entries.main_rs {
                Some(EntryKind::Regular) => {
                    found.push(c);
                    continue;
                }
                None => {
                    absent.push(c);
                    continue;
                }
                Some(EntryKind::Dir | EntryKind::OtherOrSymlink) => return None,
                Some(EntryKind::Unknown) => {}
            }
        } else if rel.starts_with("bin/")
            && let Some(scan) = src_scan
        {
            match scan.entries.bin {
                None => {
                    absent.push(c);
                    continue;
                }
                Some(EntryKind::Regular | EntryKind::OtherOrSymlink) => return None,
                Some(EntryKind::Dir | EntryKind::Unknown) => {}
            }
        }
        #[cfg(target_os = "linux")]
        let probed = if let Some(sf) = src_scan.and_then(|s| s.dir_file.as_ref())
            && !rel.as_bytes().contains(&0)
        {
            use std::os::unix::io::AsRawFd as _;
            let bytes = rel.as_bytes();
            if bytes.len() < 256 {
                let mut buf = [0u8; 256];
                buf[..bytes.len()].copy_from_slice(bytes);
                buf[bytes.len()] = 0;
                // SAFETY: `buf[..=bytes.len()]` has no interior NUL and ends with NUL.
                let cs =
                    unsafe { std::ffi::CStr::from_bytes_with_nul_unchecked(&buf[..=bytes.len()]) };
                if use_wave_cache {
                    probe_entry_kind_at_no_symlink_cached(sf.as_raw_fd(), cs, c.as_std_path())?
                } else {
                    fstatat_entry_kind_no_symlink(sf.as_raw_fd(), cs)?
                }
            } else {
                let cs = std::ffi::CString::new(bytes).ok()?;
                if use_wave_cache {
                    probe_entry_kind_at_no_symlink_cached(sf.as_raw_fd(), &cs, c.as_std_path())?
                } else {
                    fstatat_entry_kind_no_symlink(sf.as_raw_fd(), &cs)?
                }
            }
        } else if let Some(pf) = pkg_dir_file
            && !rel.as_bytes().contains(&0)
        {
            use std::os::unix::io::AsRawFd as _;
            let bytes = rel.as_bytes();
            if bytes.len() + 4 < 256 {
                let mut buf = [0u8; 256];
                buf[..4].copy_from_slice(b"src/");
                buf[4..4 + bytes.len()].copy_from_slice(bytes);
                buf[4 + bytes.len()] = 0;
                // SAFETY: `buf[..=4 + bytes.len()]` has no interior NUL and ends with NUL.
                let cs = unsafe {
                    std::ffi::CStr::from_bytes_with_nul_unchecked(&buf[..=4 + bytes.len()])
                };
                if use_wave_cache {
                    probe_entry_kind_at_no_symlink_cached(pf.as_raw_fd(), cs, c.as_std_path())?
                } else {
                    fstatat_entry_kind_no_symlink(pf.as_raw_fd(), cs)?
                }
            } else {
                let mut full = Vec::with_capacity(4 + bytes.len());
                full.extend_from_slice(b"src/");
                full.extend_from_slice(bytes);
                let cs = std::ffi::CString::new(full).ok()?;
                if use_wave_cache {
                    probe_entry_kind_at_no_symlink_cached(pf.as_raw_fd(), &cs, c.as_std_path())?
                } else {
                    fstatat_entry_kind_no_symlink(pf.as_raw_fd(), &cs)?
                }
            }
        } else {
            match std::fs::symlink_metadata(c.as_std_path()) {
                Ok(m) if m.file_type().is_file() => Some(EntryKind::Regular),
                Ok(_) => return None,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => return None,
            }
        };
        #[cfg(not(target_os = "linux"))]
        let probed = match std::fs::symlink_metadata(c.as_std_path()) {
            Ok(m) if m.file_type().is_file() => Some(EntryKind::Regular),
            Ok(_) => return None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return None,
        };
        match probed {
            Some(EntryKind::Regular) => found.push(c),
            Some(_) => return None,
            None => absent.push(c),
        }
    }
    if found.len() == 1 {
        let hit = found.into_iter().next()?;
        if !no_intermediate_symlinks_under_at_fd_with_entries(
            pkg_dir,
            pkg_dir_file,
            dir_entries,
            &hit,
            tracker,
        ) {
            return None;
        }
        tracker.record_regular_file(&hit);
        for a in absent {
            record_absent_target_candidate_at_fd_with_entries(
                pkg_dir,
                dir_entries,
                pkg_dir_file,
                &a,
                tracker,
            );
        }
        Some(hit)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn discover_dir_targets(
    pkg_dir: &Utf8Path,
    explicit: Option<&toml::Value>,
    auto_enabled: bool,
    dir_rel: &str,
    dir_cstr: &std::ffi::CStr,
    kind_name: &str,
    default_test: bool,
    dir_entries: &PkgDirEntries,
    dir_hint: Option<EntryKind>,
    pkg_dir_file: Option<&std::fs::File>,
    tracker: &mut DirectStampTracker,
    out: &mut Vec<Target>,
) -> Option<()> {
    let mut claimed_paths: BTreeSet<Utf8PathBuf> = BTreeSet::new();
    let mut claimed_names: BTreeSet<String> = BTreeSet::new();

    if let Some(val) = explicit {
        let arr = val.as_array()?;
        for item in arr {
            let t = item.as_table()?;
            if t.contains_key("crate-type") || t.contains_key("crate_type") {
                return None;
            }
            let name = t.get("name")?.as_str()?.to_owned();
            if name.is_empty() {
                return None;
            }
            let src = if let Some(pv) = t.get("path") {
                let p = resolve_target_src_with_entries(
                    pkg_dir,
                    pv.as_str()?,
                    Some(dir_entries),
                    pkg_dir_file,
                    tracker,
                )?;
                if !is_regular_file_at_pkg_dir_no_symlink(
                    pkg_dir,
                    &p,
                    Some(dir_entries),
                    pkg_dir_file,
                ) {
                    return None;
                }
                tracker.record_regular_file(&p);
                p
            } else {
                infer_dir_target_path(
                    pkg_dir,
                    dir_rel,
                    &name,
                    Some(dir_entries),
                    dir_hint,
                    pkg_dir_file,
                    tracker,
                )?
            };
            let test = opt_bool(t, "test", default_test)?;
            let doctest = opt_bool(t, "doctest", false)?;
            let required_features = parse_string_array_opt(t.get("required-features"))?;
            claimed_paths.insert(src);
            claimed_names.insert(name.clone());
            out.push(Target {
                name,
                kind: vec![kind_name.to_owned()],
                test,
                doctest,
                required_features,
            });
        }
    }

    if !auto_enabled {
        return Some(());
    }

    let dir_verified = match dir_hint {
        None => return Some(()),
        Some(EntryKind::Dir) => true,
        Some(EntryKind::Regular | EntryKind::OtherOrSymlink) => return None,
        Some(EntryKind::Unknown) => false,
    };

    #[cfg(target_os = "linux")]
    let parent_fd = pkg_dir_file.map(|f| {
        use std::os::unix::io::AsRawFd as _;
        (f.as_raw_fd(), dir_cstr)
    });
    #[cfg(not(target_os = "linux"))]
    let parent_fd = {
        let _ = (pkg_dir_file, dir_cstr);
        None
    };

    let auto = scan_auto_target_dir(
        pkg_dir,
        dir_rel,
        parent_fd,
        pkg_dir_file,
        &claimed_paths,
        &claimed_names,
        dir_verified,
        tracker,
    )?;
    for name in auto {
        out.push(Target {
            name,
            kind: vec![kind_name.to_owned()],
            test: default_test,
            doctest: false,
            required_features: Vec::new(),
        });
    }
    Some(())
}

fn infer_dir_target_path(
    pkg_dir: &Utf8Path,
    dir_rel: &str,
    name: &str,
    dir_entries: Option<&PkgDirEntries>,
    dir_hint: Option<EntryKind>,
    pkg_dir_file: Option<&std::fs::File>,
    tracker: &mut DirectStampTracker,
) -> Option<Utf8PathBuf> {
    let dir_verified = match dir_hint {
        None | Some(EntryKind::Regular | EntryKind::OtherOrSymlink) => return None,
        Some(EntryKind::Dir) => true,
        Some(EntryKind::Unknown) => false,
    };
    let rel_candidates = [
        format!("{dir_rel}/{name}.rs"),
        format!("{dir_rel}/{name}/main.rs"),
    ];
    let mut found = Vec::new();
    let mut absent = Vec::new();
    #[cfg(target_os = "linux")]
    let use_wave_cache =
        !cargo_wave_disabled() && (cargo_wave_active() || cargo_snapshot_wave_active());
    for rel in &rel_candidates {
        let c = pkg_dir.join(rel);
        #[cfg(target_os = "linux")]
        let probed = if let Some(dir_f) = pkg_dir_file
            && !rel.as_bytes().contains(&0)
        {
            use std::os::unix::io::AsRawFd as _;
            let bytes = rel.as_bytes();
            if bytes.len() < 256 {
                let mut buf = [0u8; 256];
                buf[..bytes.len()].copy_from_slice(bytes);
                buf[bytes.len()] = 0;
                // SAFETY: `buf[..=bytes.len()]` has no interior NUL and ends with NUL.
                let cs =
                    unsafe { std::ffi::CStr::from_bytes_with_nul_unchecked(&buf[..=bytes.len()]) };
                if use_wave_cache {
                    probe_entry_kind_at_no_symlink_cached(dir_f.as_raw_fd(), cs, c.as_std_path())?
                } else {
                    fstatat_entry_kind_no_symlink(dir_f.as_raw_fd(), cs)?
                }
            } else {
                let cs = std::ffi::CString::new(bytes).ok()?;
                if use_wave_cache {
                    probe_entry_kind_at_no_symlink_cached(dir_f.as_raw_fd(), &cs, c.as_std_path())?
                } else {
                    fstatat_entry_kind_no_symlink(dir_f.as_raw_fd(), &cs)?
                }
            }
        } else {
            match std::fs::symlink_metadata(c.as_std_path()) {
                Ok(m) if m.file_type().is_file() => Some(EntryKind::Regular),
                Ok(_) => return None,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => return None,
            }
        };
        #[cfg(not(target_os = "linux"))]
        let probed = {
            let _ = pkg_dir_file;
            match std::fs::symlink_metadata(c.as_std_path()) {
                Ok(m) if m.file_type().is_file() => Some(EntryKind::Regular),
                Ok(_) => return None,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => return None,
            }
        };
        match probed {
            Some(EntryKind::Regular) => found.push(c),
            Some(_) => return None,
            None => absent.push(c),
        }
    }
    if found.len() == 1 {
        let hit = found.into_iter().next()?;
        if dir_verified && hit.parent() == Some(&pkg_dir.join(dir_rel)) {
            tracker.record_dir_non_symlink(&pkg_dir.join(dir_rel));
        } else if !no_intermediate_symlinks_under_at_fd_with_entries(
            pkg_dir,
            pkg_dir_file,
            dir_entries,
            &hit,
            tracker,
        ) {
            return None;
        }
        tracker.record_regular_file(&hit);
        for a in absent {
            record_absent_target_candidate_at_fd_with_entries(
                pkg_dir,
                dir_entries,
                pkg_dir_file,
                &a,
                tracker,
            );
        }
        Some(hit)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
type ParentDirFd<'a> = Option<(std::os::unix::io::RawFd, &'a std::ffi::CStr)>;
#[cfg(not(target_os = "linux"))]
type ParentDirFd<'a> = Option<std::marker::PhantomData<&'a ()>>;

#[allow(clippy::too_many_arguments)]
fn scan_auto_target_dir(
    pkg_dir: &Utf8Path,
    dir_rel: &str,
    parent_fd: ParentDirFd<'_>,
    pkg_dir_file: Option<&std::fs::File>,
    claimed_paths: &BTreeSet<Utf8PathBuf>,
    claimed_names: &BTreeSet<String>,
    dir_verified: bool,
    tracker: &mut DirectStampTracker,
) -> Option<Vec<String>> {
    let dir = pkg_dir.join(dir_rel);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        use std::os::unix::io::{AsRawFd as _, FromRawFd as _};

        let dir_file = if let Some((pfd, child_cstr)) = parent_fd {
            let opened = loop {
                // SAFETY: `pfd` is an open directory fd and `child_cstr` is NUL-terminated.
                let r = unsafe {
                    libc::openat(
                        pfd,
                        child_cstr.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if r >= 0 {
                    break Ok(r);
                }
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break Err(err);
            };
            match opened {
                // SAFETY: `raw` was just returned by `openat` and is uniquely owned here.
                Ok(raw) => unsafe { std::fs::File::from_raw_fd(raw) },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    tracker.record_absent(&dir);
                    return Some(Vec::new());
                }
                Err(_) => return None,
            }
        } else {
            match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(dir.as_std_path())
            {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    tracker.record_absent(&dir);
                    return Some(Vec::new());
                }
                Err(_) => return None,
            }
        };
        let fd = dir_file.as_raw_fd();
        if !dir_verified
            && dir_rel.contains('/')
            && !no_intermediate_symlinks_under_at_fd(pkg_dir, pkg_dir_file, &dir, tracker)
        {
            return None;
        }
        if tracker.is_cacheable() {
            let pre = lookup_wave_stamp_dir(dir.as_std_path());
            let had_pre = pre.is_some();
            let dir_fp = fstat_fd_with_mode_or_prestat(fd, pre, libc::S_IFDIR)?;
            if !had_pre {
                seed_wave_stamp_lstat(dir.as_std_path(), WaveStampLstat::Dir(dir_fp.clone()));
            }
            tracker.record_dir_strict(&dir, dir_fp);
        }

        let wave_disabled = cargo_wave_disabled();
        let plan_snapshot_active = !wave_disabled && cargo_snapshot_wave_active();
        let wave_live = !wave_disabled && (cargo_wave_active() || plan_snapshot_active);
        let use_wave_cache = wave_live && wave_has_any_stamp_under_root(dir.as_std_path());
        let mut names: BTreeSet<String> = BTreeSet::new();
        let mut aligned_buf = std::mem::MaybeUninit::<[u64; GETDENTS64_BUF_U64S]>::uninit();
        let buf_ptr = aligned_buf.as_mut_ptr().cast::<u8>();
        let buf_len = std::mem::size_of::<[u64; GETDENTS64_BUF_U64S]>();
        loop {
            // SAFETY: `fd` is a valid open directory fd owned by `dir_file`
            // and `[buf_ptr, buf_ptr + buf_len)` is a writable 64 KiB buffer.
            let n = unsafe { libc::syscall(libc::SYS_getdents64, fd, buf_ptr, buf_len) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return None;
            }
            if n == 0 {
                break;
            }
            let nread = usize::try_from(n).ok()?;
            if nread > buf_len {
                return None;
            }
            // SAFETY: kernel initialized `nread` bytes in `aligned_buf`.
            let buf = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), nread) };
            let mut pos = 0usize;
            while pos + 19 <= nread {
                let reclen = usize::from(u16::from_ne_bytes([buf[pos + 16], buf[pos + 17]]));
                if reclen < 19 || pos + reclen > nread {
                    return None;
                }
                let d_type = buf[pos + 18];
                let raw_name = &buf[pos + 19..pos + reclen];
                let nul = raw_name.iter().position(|&b| b == 0)?;
                let name_bytes = &raw_name[..nul];
                pos += reclen;
                if name_bytes == b"." || name_bytes == b".." {
                    continue;
                }
                let fname = std::str::from_utf8(name_bytes).ok()?;
                let kind = match d_type {
                    libc::DT_LNK => return None,
                    libc::DT_REG => EntryKind::Regular,
                    libc::DT_DIR => EntryKind::Dir,
                    libc::DT_UNKNOWN => {
                        let c_name = std::ffi::CString::new(name_bytes).ok()?;
                        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
                        // SAFETY: `fd` is open, `c_name` is NUL-terminated, `st` is writable.
                        if unsafe {
                            libc::fstatat(
                                fd,
                                c_name.as_ptr(),
                                st.as_mut_ptr(),
                                libc::AT_SYMLINK_NOFOLLOW,
                            )
                        } != 0
                        {
                            return None;
                        }
                        // SAFETY: `fstatat` succeeded so `st` is initialized.
                        let mode = unsafe { st.assume_init() }.st_mode & libc::S_IFMT;
                        match mode {
                            libc::S_IFLNK => return None,
                            libc::S_IFREG => EntryKind::Regular,
                            libc::S_IFDIR => EntryKind::Dir,
                            _ => EntryKind::OtherOrSymlink,
                        }
                    }
                    _ => EntryKind::OtherOrSymlink,
                };
                if fname.starts_with('.') {
                    continue;
                }
                match kind {
                    EntryKind::Regular => {
                        if let Some(stem) = fname.strip_suffix(".rs")
                            && !stem.is_empty()
                        {
                            let p = dir.join(fname);
                            if !claimed_paths.contains(&p)
                                && !claimed_names.contains(stem)
                                && !names.insert(stem.to_owned())
                            {
                                return None;
                            }
                        }
                    }
                    EntryKind::Dir => {
                        let main = dir.join(fname).join("main.rs");
                        let suffix = b"/main.rs";
                        let total = name_bytes.len() + suffix.len();
                        let mut probe_main = |c_rel: &std::ffi::CStr| -> Option<Option<EntryKind>> {
                            if use_wave_cache {
                                return probe_entry_kind_at_no_symlink_cached(
                                    fd,
                                    c_rel,
                                    main.as_std_path(),
                                );
                            }
                            if plan_snapshot_active
                                && let Some(snap) =
                                    lookup_plan_snapshot_lstat_kind(main.as_std_path())
                            {
                                match snap {
                                    super::WaveLstatKind::RegularFile(fp) => {
                                        tracker.push_extra_wave_lstat(
                                            main.as_std_path().to_path_buf(),
                                            WaveStampLstat::RegularFile(fp),
                                        );
                                        return Some(Some(EntryKind::Regular));
                                    }
                                    super::WaveLstatKind::Dir(fp) => {
                                        tracker.push_extra_wave_lstat(
                                            main.as_std_path().to_path_buf(),
                                            WaveStampLstat::Dir(fp),
                                        );
                                        return Some(Some(EntryKind::Dir));
                                    }
                                    super::WaveLstatKind::NotFound => {
                                        tracker.push_extra_wave_lstat(
                                            main.as_std_path().to_path_buf(),
                                            WaveStampLstat::NotFound,
                                        );
                                        return Some(None);
                                    }
                                    super::WaveLstatKind::Symlink(_)
                                    | super::WaveLstatKind::Other => {}
                                }
                            }
                            if wave_live {
                                let res = fstatat_entry_kind_and_stat_no_symlink(fd, c_rel)?;
                                match &res {
                                    Some((EntryKind::Regular, fp)) => {
                                        tracker.push_extra_wave_lstat(
                                            main.as_std_path().to_path_buf(),
                                            WaveStampLstat::RegularFile(fp.clone()),
                                        );
                                    }
                                    Some((EntryKind::Dir, fp)) => {
                                        tracker.push_extra_wave_lstat(
                                            main.as_std_path().to_path_buf(),
                                            WaveStampLstat::Dir(fp.clone()),
                                        );
                                    }
                                    None => {
                                        tracker.push_extra_wave_lstat(
                                            main.as_std_path().to_path_buf(),
                                            WaveStampLstat::NotFound,
                                        );
                                    }
                                    Some((EntryKind::OtherOrSymlink | EntryKind::Unknown, _)) => {}
                                }
                                return Some(res.map(|(k, _)| k));
                            }
                            fstatat_entry_kind_no_symlink(fd, c_rel)
                        };
                        let probed = if total < 256 && !name_bytes.contains(&0) {
                            let mut buf = std::mem::MaybeUninit::<[u8; 256]>::uninit();
                            let base = buf.as_mut_ptr().cast::<u8>();
                            // SAFETY: `total < 256`, neither slice contains NUL, and we
                            // initialize `total + 1` bytes ending in NUL.
                            let c_rel = unsafe {
                                std::ptr::copy_nonoverlapping(
                                    name_bytes.as_ptr(),
                                    base,
                                    name_bytes.len(),
                                );
                                std::ptr::copy_nonoverlapping(
                                    suffix.as_ptr(),
                                    base.add(name_bytes.len()),
                                    suffix.len(),
                                );
                                *base.add(total) = 0;
                                std::ffi::CStr::from_bytes_with_nul_unchecked(
                                    std::slice::from_raw_parts(base, total + 1),
                                )
                            };
                            probe_main(c_rel)?
                        } else {
                            let rel_main = format!("{fname}/main.rs");
                            let c_rel = std::ffi::CString::new(rel_main).ok()?;
                            probe_main(&c_rel)?
                        };
                        match probed {
                            Some(EntryKind::Regular) => {
                                tracker.record_regular_file(&main);
                                if !claimed_paths.contains(&main)
                                    && !claimed_names.contains(fname)
                                    && !names.insert(fname.to_owned())
                                {
                                    return None;
                                }
                            }
                            Some(_) => return None,
                            None => {
                                tracker.record_absent(&main);
                            }
                        }
                    }
                    EntryKind::OtherOrSymlink | EntryKind::Unknown => {}
                }
            }
        }
        Some(names.into_iter().collect())
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = parent_fd;
        let dir_meta = match std::fs::symlink_metadata(dir.as_std_path()) {
            Ok(m) if m.file_type().is_dir() => m,
            Ok(_) => return None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracker.record_absent(&dir);
                return Some(Vec::new());
            }
            Err(_) => return None,
        };
        if !dir_verified
            && dir_rel.contains('/')
            && no_symlinks_under(pkg_dir, &dir, tracker).is_none()
        {
            return None;
        }
        tracker.record_dir_strict(&dir, stat_fingerprint_from_meta(&dir_meta));

        let mut names: BTreeSet<String> = BTreeSet::new();
        for ent in dir.read_dir_utf8().ok()? {
            let ent = ent.ok()?;
            let ft = ent.file_type().ok()?;
            if ft.is_symlink() {
                return None;
            }
            let fname = ent.file_name();
            if fname.starts_with('.') {
                continue;
            }
            let p = ent.path().to_owned();
            if ft.is_file() {
                if let Some(stem) = fname.strip_suffix(".rs")
                    && !stem.is_empty()
                    && !claimed_paths.contains(&p)
                    && !claimed_names.contains(stem)
                    && !names.insert(stem.to_owned())
                {
                    // Duplicate target name (e.g. `foo.rs` and `foo/main.rs`):
                    // let Cargo report the error.
                    return None;
                }
            } else if ft.is_dir() {
                let main = p.join("main.rs");
                match std::fs::symlink_metadata(main.as_std_path()) {
                    Ok(m) if m.file_type().is_file() => {
                        tracker.record_regular_file(&main);
                        if !claimed_paths.contains(&main)
                            && !claimed_names.contains(fname)
                            && !names.insert(fname.to_owned())
                        {
                            return None;
                        }
                    }
                    Ok(_) => return None,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        tracker.record_absent(&main);
                    }
                    Err(_) => return None,
                }
            }
        }
        Some(names.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn base_test_env(extra: &[(&str, &str)]) -> ChildEnv {
        let mut vars: Vec<(OsString, OsString)> = Vec::new();
        for k in [
            "PATH",
            "HOME",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                vars.push((k.into(), v));
            }
        }
        vars.push(("CARGO_NET_OFFLINE".into(), "true".into()));
        for (k, v) in extra {
            vars.retain(|(ek, _)| ek != OsStr::new(k));
            vars.push((OsString::from(k), OsString::from(v)));
        }
        Some(vars)
    }

    fn normalize_meta(mut meta: Metadata) -> Metadata {
        meta.workspace_members.sort();
        meta.packages.sort_by(|a, b| a.id.cmp(&b.id));
        for p in &mut meta.packages {
            p.targets
                .sort_by(|a, b| (&a.kind, &a.name).cmp(&(&b.kind, &b.name)));
            p.dependencies.sort_by(|a, b| {
                (
                    &a.kind,
                    &a.target,
                    &a.name,
                    &a.rename,
                    &a.path,
                    &a.source,
                    a.optional,
                    a.uses_default_features,
                    &a.features,
                )
                    .cmp(&(
                        &b.kind,
                        &b.target,
                        &b.name,
                        &b.rename,
                        &b.path,
                        &b.source,
                        b.optional,
                        b.uses_default_features,
                        &b.features,
                    ))
            });
        }
        meta
    }

    fn assert_direct_matches_cargo_metadata(ws_dir: &Utf8Path, extra_env: &[(&str, &str)]) {
        let tmp_xdg = tempfile::tempdir().unwrap();
        let xdg_path = canonical(Utf8Path::from_path(tmp_xdg.path()).unwrap());
        let mut with_xdg = extra_env.to_vec();
        if !with_xdg.iter().any(|(k, _)| *k == "XDG_CACHE_HOME") {
            with_xdg.push(("XDG_CACHE_HOME", xdg_path.as_str()));
        }
        let env = base_test_env(&with_xdg);
        let a = CargoAdapter::new(ws_dir);
        let ctx = a.shared_ctx(&env);
        let direct_ws = try_load_direct_workspace(&a, &env, &ctx)
            .expect("expected direct workspace discovery to succeed");

        let mut fallback_extra = with_xdg;
        fallback_extra.push((CARGO_DIRECT_WORKSPACE_ENV, "0"));
        let fallback_env = base_test_env(&fallback_extra);
        let a_meta = CargoAdapter::new(ws_dir);
        let cargo_ws = a_meta
            .load_workspace(&fallback_env)
            .expect("cargo metadata failed");

        assert_eq!(direct_ws.root, cargo_ws.root);
        assert_eq!(direct_ws.target_dir, cargo_ws.target_dir);

        let d = normalize_meta(direct_ws.meta);
        let c = normalize_meta(cargo_ws.meta);
        assert_eq!(d.workspace_root, c.workspace_root);
        assert_eq!(d.target_directory, c.target_directory);
        assert_eq!(d.workspace_members, c.workspace_members);
        assert_eq!(d.packages.len(), c.packages.len());
        for (dp, cp) in d.packages.iter().zip(c.packages.iter()) {
            assert_eq!(
                serde_json::to_value(dp).unwrap(),
                serde_json::to_value(cp).unwrap(),
                "package {} diverged from cargo metadata",
                cp.name
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn direct_workspace_matches_cargo_metadata_on_demo_and_repo_root() {
        let repo_root = std::env::current_dir()
            .unwrap()
            .ancestors()
            .find(|p| p.join("demo/cargo-app/Cargo.toml").is_file())
            .expect("repo root")
            .to_path_buf();
        let demo = Utf8PathBuf::from_path_buf(repo_root.join("demo/cargo-app")).unwrap();
        assert_direct_matches_cargo_metadata(&demo, &[]);

        let root_ws = Utf8PathBuf::from_path_buf(repo_root).unwrap();
        assert_direct_matches_cargo_metadata(&root_ws, &[]);
    }

    #[cfg(unix)]
    #[test]
    fn direct_workspace_matches_cargo_metadata_on_synthetic_targets_and_inheritance() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");

        // Workspace with glob members, exclude, workspace.package, workspace.dependencies,
        // renamed deps, optional deps, explicit & auto lib/bin/test/example/bench/build.rs,
        // README.md, and tests/common/mod.rs.
        std::fs::create_dir_all(ws.join("crates/core-lib/src")).unwrap();
        std::fs::create_dir_all(ws.join("crates/app/src/bin")).unwrap();
        std::fs::create_dir_all(ws.join("crates/app/tests/common")).unwrap();
        std::fs::create_dir_all(ws.join("crates/app/tests/dir_test")).unwrap();
        std::fs::create_dir_all(ws.join("crates/app/examples")).unwrap();
        std::fs::create_dir_all(ws.join("crates/app/benches")).unwrap();
        std::fs::create_dir_all(ws.join("crates/ignored/src")).unwrap();

        std::fs::write(
            ws.join("Cargo.toml"),
            r#"[workspace]
resolver = "2"
members = ["crates/*"]
exclude = ["crates/ignored"]

[workspace.package]
version = "0.2.3"
edition = "2021"
license = "MIT"
authors = ["Alice <a@example.com>"]

[workspace.dependencies]
core-lib = { path = "crates/core-lib", version = "0.2.3" }
"#,
        )
        .unwrap();

        std::fs::write(
            ws.join("crates/core-lib/Cargo.toml"),
            r#"[package]
name = "core-lib"
version.workspace = true
edition.workspace = true
license.workspace = true
authors.workspace = true
description = "core"

[features]
extra = []
"#,
        )
        .unwrap();
        std::fs::write(
            ws.join("crates/core-lib/src/lib.rs"),
            "pub fn v() -> u32 { 1 }\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/core-lib/README.md"), "# core\n").unwrap();

        std::fs::write(
            ws.join("crates/app/Cargo.toml"),
            r#"[package]
name = "app"
version.workspace = true
edition.workspace = true

[dependencies]
core-lib = { workspace = true, optional = true, features = ["extra"] }

[target.'cfg(unix)'.dev-dependencies]
my_core = { package = "core-lib", path = "../core-lib" }

[features]
default = ["feat_a"]
feat_a = []
with_core = ["dep:core-lib"]

[[bin]]
name = "custom-bin"
path = "src/main.rs"

[[test]]
name = "gated"
path = "tests/gated.rs"
required-features = ["with_core"]
"#,
        )
        .unwrap();
        std::fs::write(ws.join("crates/app/src/lib.rs"), "#[test] fn lib_ok() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/src/bin/helper.rs"), "fn main() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/tests/common/mod.rs"), "pub fn h() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/tests/plain.rs"), "#[test] fn p() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/tests/gated.rs"), "#[test] fn g() {}\n").unwrap();
        std::fs::write(
            ws.join("crates/app/tests/dir_test/main.rs"),
            "#[test] fn d() {}\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/app/examples/ex1.rs"), "fn main() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/benches/b1.rs"), "fn main() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/build.rs"), "fn main() {}\n").unwrap();

        std::fs::write(
            ws.join("crates/ignored/Cargo.toml"),
            "[package]\nname = \"ignored\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/ignored/src/lib.rs"), "").unwrap();

        assert!(
            Command::new("cargo")
                .args(["generate-lockfile", "--offline"])
                .current_dir(&ws)
                .status()
                .unwrap()
                .success()
        );

        assert_direct_matches_cargo_metadata(&ws, &[]);

        // Custom CARGO_TARGET_DIR must also match identically.
        let custom_td = root.join("custom-target");
        assert_direct_matches_cargo_metadata(&ws, &[("CARGO_TARGET_DIR", custom_td.as_str())]);

        // Standalone single-package crate with no enclosing Cargo.toml.
        let single = root.join("single");
        std::fs::create_dir_all(single.join("src")).unwrap();
        std::fs::write(
            single.join("Cargo.toml"),
            "[package]\nname = \"single-pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(single.join("src/lib.rs"), "#[test] fn ok() {}\n").unwrap();
        assert!(
            Command::new("cargo")
                .args(["generate-lockfile", "--offline"])
                .current_dir(&single)
                .status()
                .unwrap()
                .success()
        );
        assert_direct_matches_cargo_metadata(&single, &[]);
    }

    #[cfg(unix)]
    #[test]
    fn direct_workspace_fails_closed_on_ambiguous_or_unsupported_constructs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join("a/src")).unwrap();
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
        std::fs::write(ws.join("a/src/lib.rs"), "").unwrap();
        assert!(
            Command::new("cargo")
                .args(["generate-lockfile", "--offline"])
                .current_dir(&ws)
                .status()
                .unwrap()
                .success()
        );

        let a = CargoAdapter::new(&ws);
        let env = base_test_env(&[]);
        assert!(try_load_direct_workspace(&a, &env, &a.shared_ctx(&env)).is_some());

        // 1) Opt-out env var.
        let off = base_test_env(&[(CARGO_DIRECT_WORKSPACE_ENV, "0")]);
        assert!(try_load_direct_workspace(&a, &off, &a.shared_ctx(&off)).is_none());

        // 2) Unstable flags / build-dir env vars.
        for (k, v) in [
            ("CARGO_UNSTABLE_BUILD_STD", "core"),
            ("RUSTC_BOOTSTRAP", "1"),
            ("CARGO_BUILD_BUILD_DIR", "out"),
        ] {
            let e = base_test_env(&[(k, v)]);
            assert!(
                try_load_direct_workspace(&a, &e, &a.shared_ctx(&e)).is_none(),
                "{k} should fail closed"
            );
        }

        // 3) Enclosing workspace Cargo.toml on standalone subpackage.
        let sub = CargoAdapter::new(&ws.join("a"));
        assert!(try_load_direct_workspace(&sub, &env, &sub.shared_ctx(&env)).is_none());

        // 4) Template target-dir in .cargo/config.toml.
        std::fs::create_dir_all(ws.join(".cargo")).unwrap();
        std::fs::write(
            ws.join(".cargo/config.toml"),
            "[build]\ntarget-dir = \"{workspace-root}/t\"\n",
        )
        .unwrap();
        let a_tpl = CargoAdapter::new(&ws);
        assert!(try_load_direct_workspace(&a_tpl, &env, &a_tpl.shared_ctx(&env)).is_none());
        std::fs::remove_dir_all(ws.join(".cargo")).unwrap();

        // 5) Implicit workspace member via path dep not listed in `members`.
        std::fs::create_dir_all(ws.join("implicit/src")).unwrap();
        std::fs::write(
            ws.join("implicit/Cargo.toml"),
            "[package]\nname = \"implicit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("implicit/src/lib.rs"), "").unwrap();
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nimplicit = { path = \"../implicit\" }\n",
        )
        .unwrap();
        let a_imp = CargoAdapter::new(&ws);
        assert!(try_load_direct_workspace(&a_imp, &env, &a_imp.shared_ctx(&env)).is_none());

        // 6) Edition 2015 fails closed.
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2015\"\n",
        )
        .unwrap();
        let a_15 = CargoAdapter::new(&ws);
        assert!(try_load_direct_workspace(&a_15, &env, &a_15.shared_ctx(&env)).is_none());

        // 7) `[patch]` in root Cargo.toml fails closed.
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"a\"]\n\n[patch.crates-io]\n",
        )
        .unwrap();
        let a_patch = CargoAdapter::new(&ws);
        assert!(try_load_direct_workspace(&a_patch, &env, &a_patch.shared_ctx(&env)).is_none());

        // 8) Symlinked `Cargo.toml`, `src`, or `build.rs` inside a member fails closed.
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"a\"]\n",
        )
        .unwrap();
        let ext_build = root.join("ext-build.rs");
        std::fs::write(&ext_build, "fn main() {}\n").unwrap();
        std::os::unix::fs::symlink(&ext_build, ws.join("a/build.rs")).unwrap();
        let a_sym_build = CargoAdapter::new(&ws);
        assert!(
            try_load_direct_workspace(&a_sym_build, &env, &a_sym_build.shared_ctx(&env)).is_none(),
            "symlinked build.rs must fail closed"
        );
        std::fs::remove_file(ws.join("a/build.rs")).unwrap();

        let ext_toml = root.join("ext-Cargo.toml");
        std::fs::write(
            &ext_toml,
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::remove_file(ws.join("a/Cargo.toml")).unwrap();
        std::os::unix::fs::symlink(&ext_toml, ws.join("a/Cargo.toml")).unwrap();
        let a_sym_toml = CargoAdapter::new(&ws);
        assert!(
            try_load_direct_workspace(&a_sym_toml, &env, &a_sym_toml.shared_ctx(&env)).is_none(),
            "symlinked member Cargo.toml must fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_dep_path_handles_sibling_dotdot_and_rejects_escape_or_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let ws = root.join("ws");
        let pkg_a = ws.join("a");
        let pkg_b = ws.join("b");
        let outside = root.join("outside");
        std::fs::create_dir_all(&pkg_a).unwrap();
        std::fs::create_dir_all(&pkg_b).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let members: BTreeSet<Utf8PathBuf> = [pkg_a.clone(), pkg_b.clone()].into_iter().collect();

        // Valid sibling dep via `../b` (already verified member dir)
        assert_eq!(
            resolve_dep_path(&ws, &pkg_a, "../b", &members, false),
            Some(pkg_b.to_string())
        );
        // Self dep via `.`
        assert_eq!(
            resolve_dep_path(&ws, &pkg_a, ".", &members, false),
            Some(pkg_a.to_string())
        );
        // Escaping ws_root via `../../outside` must fail closed
        assert_eq!(
            resolve_dep_path(&ws, &pkg_a, "../../outside", &members, false),
            None
        );
        // Symlinked target inside ws_root must fail closed
        let sym = ws.join("sym-b");
        std::os::unix::fs::symlink(&outside, &sym).unwrap();
        assert_eq!(
            resolve_dep_path(&ws, &pkg_a, "../sym-b", &members, false),
            None
        );
    }

    #[cfg(unix)]
    fn wait_past_racy_window() {
        std::thread::sleep(std::time::Duration::from_millis(30));
    }

    #[cfg(unix)]
    fn isolated_cache_env(xdg: &Utf8Path, home: &Utf8Path, extra: &[(&str, &str)]) -> ChildEnv {
        let mut all = vec![("XDG_CACHE_HOME", xdg.as_str()), ("HOME", home.as_str())];
        all.extend_from_slice(extra);
        base_test_env(&all)
    }

    #[cfg(unix)]
    fn make_minimal_ws(root: &Utf8Path) -> Utf8PathBuf {
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join("a/src")).unwrap();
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
        std::fs::write(ws.join("a/src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(ws.join("Cargo.lock"), "version = 4\n").unwrap();
        ws
    }

    #[cfg(unix)]
    fn load_and_flush(ws: &Utf8Path, env: &ChildEnv) -> Option<(Workspace, bool)> {
        let a = CargoAdapter::new(ws);
        let ctx = a.shared_ctx(env);
        let res = try_load_direct_workspace_with_source(&a, env, &ctx);
        a.flush_pending_cache_writes();
        res
    }

    #[cfg(unix)]
    fn target_names(ws: &Workspace, pkg_name: &str) -> BTreeSet<(Vec<String>, String)> {
        ws.meta
            .packages
            .iter()
            .find(|p| p.name == pkg_name)
            .unwrap()
            .targets
            .iter()
            .map(|t| (t.kind.clone(), t.name.clone()))
            .collect()
    }

    #[cfg(unix)]
    #[test]
    fn direct_workspace_xdg_cache_hit_and_target_dir_override() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let xdg = root.join("xdg");
        let home = root.join("home");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join("crates/core-lib/src")).unwrap();
        std::fs::create_dir_all(ws.join("crates/app/src/bin")).unwrap();
        std::fs::create_dir_all(ws.join("crates/app/tests/common")).unwrap();
        std::fs::create_dir_all(ws.join("crates/app/tests/dir_test")).unwrap();
        std::fs::create_dir_all(ws.join("crates/app/examples")).unwrap();
        std::fs::create_dir_all(ws.join("crates/app/benches")).unwrap();
        std::fs::create_dir_all(ws.join("crates/ignored/src")).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\"]\nexclude = [\"crates/ignored\"]\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("crates/core-lib/Cargo.toml"),
            "[package]\nname = \"core-lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("crates/core-lib/src/lib.rs"),
            "pub fn v() -> u32 { 1 }\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/core-lib/README.md"), "# core\n").unwrap();
        std::fs::write(
            ws.join("crates/app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore-lib = { path = \"../core-lib\" }\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/app/src/lib.rs"), "#[test] fn ok() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/src/bin/helper.rs"), "fn main() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/tests/common/mod.rs"), "").unwrap();
        std::fs::write(ws.join("crates/app/tests/plain.rs"), "#[test] fn p() {}\n").unwrap();
        std::fs::write(
            ws.join("crates/app/tests/dir_test/main.rs"),
            "#[test] fn d() {}\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/app/examples/ex1.rs"), "fn main() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/benches/b1.rs"), "fn main() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/build.rs"), "fn main() {}\n").unwrap();
        std::fs::write(
            ws.join("crates/ignored/Cargo.toml"),
            "[package]\nname = \"ignored\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/ignored/src/lib.rs"), "").unwrap();
        std::fs::write(ws.join("Cargo.lock"), "version = 4\n").unwrap();
        wait_past_racy_window();

        let env = isolated_cache_env(&xdg, &home, &[]);
        let (ws1, hit1) = load_and_flush(&ws, &env).expect("cold direct parse");
        assert!(!hit1, "cold run must parse live");

        let cache_file = xdg
            .join("vci")
            .join(CARGO_DIRECT_WORKSPACE_CACHE_BUCKET)
            .join(format!("{}.json", direct_workspace_cache_key(&ws)));
        assert!(
            cache_file.is_file(),
            "cache file must be persisted at {cache_file}"
        );

        // Warm hit on a fresh adapter spawns zero background cache writers and matches live metadata.
        let a2 = CargoAdapter::new(&ws);
        let ctx2 = a2.shared_ctx(&env);
        let (ws2, hit2) =
            try_load_direct_workspace_with_source(&a2, &env, &ctx2).expect("warm cache hit");
        assert!(hit2, "second run must hit XDG direct-workspace cache");
        assert!(
            !a2.bg_cache_writer.has_spawned_worker(),
            "warm hit must not spawn background cache writer"
        );
        assert_eq!(
            serde_json::to_value(normalize_meta(ws1.meta.clone())).unwrap(),
            serde_json::to_value(normalize_meta(ws2.meta.clone())).unwrap()
        );

        // Changing CARGO_TARGET_DIR still hits cache and applies the new target_dir.
        let custom_td = root.join("custom-target");
        let env_td = isolated_cache_env(&xdg, &home, &[("CARGO_TARGET_DIR", custom_td.as_str())]);
        let (ws3, hit3) = load_and_flush(&ws, &env_td).expect("custom target-dir hit");
        assert!(hit3, "CARGO_TARGET_DIR override must still hit cache");
        assert_eq!(ws3.target_dir, custom_td);
        assert_eq!(ws3.meta.target_directory, custom_td.as_str());

        // In-place source content edit does not alter workspace metadata and stays a cache hit.
        std::fs::write(ws.join("crates/app/src/lib.rs"), "#[test] fn ok2() {}\n").unwrap();
        let (_, hit4) = load_and_flush(&ws, &env).expect("in-place lib.rs edit hit");
        assert!(hit4, "in-place src/lib.rs edit must preserve cache hit");
    }

    #[cfg(unix)]
    #[test]
    fn direct_workspace_xdg_cache_invalidates_on_manifest_edits() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let xdg = root.join("xdg");
        let home = root.join("home");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let ws = make_minimal_ws(&root);
        wait_past_racy_window();
        let env = isolated_cache_env(&xdg, &home, &[]);

        let (ws1, hit1) = load_and_flush(&ws, &env).unwrap();
        assert!(!hit1);
        assert_eq!(ws1.meta.packages[0].version, "0.1.0");
        assert!(load_and_flush(&ws, &env).unwrap().1);

        // Member manifest edit invalidates immediately.
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.2.0\"\nedition = \"2021\"\n\n[features]\nfeat1 = []\n",
        )
        .unwrap();
        wait_past_racy_window();
        let (ws2, hit2) = load_and_flush(&ws, &env).unwrap();
        assert!(!hit2, "member Cargo.toml edit must invalidate cache");
        assert_eq!(ws2.meta.packages[0].version, "0.2.0");
        assert!(ws2.meta.packages[0].features.contains_key("feat1"));
        assert!(
            load_and_flush(&ws, &env).unwrap().1,
            "re-cached after member edit"
        );

        // Root manifest edit (adding member b) invalidates immediately.
        std::fs::create_dir_all(ws.join("b/src")).unwrap();
        std::fs::write(
            ws.join("b/Cargo.toml"),
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("b/src/lib.rs"), "").unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\"]\n",
        )
        .unwrap();
        wait_past_racy_window();
        let (ws3, hit3) = load_and_flush(&ws, &env).unwrap();
        assert!(!hit3, "root Cargo.toml edit must invalidate cache");
        assert_eq!(ws3.meta.packages.len(), 2);
        assert!(
            load_and_flush(&ws, &env).unwrap().1,
            "re-cached after root edit"
        );
    }

    #[cfg(unix)]
    #[test]
    fn direct_workspace_xdg_cache_invalidates_on_auto_target_and_glob_mutations() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let xdg = root.join("xdg");
        let home = root.join("home");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let ws = make_minimal_ws(&root);
        wait_past_racy_window();
        let env = isolated_cache_env(&xdg, &home, &[]);

        assert!(!load_and_flush(&ws, &env).unwrap().1);
        assert!(load_and_flush(&ws, &env).unwrap().1);

        // 1) Creating previously absent `tests/t1.rs` invalidates via pkg_dir stamp.
        std::fs::create_dir_all(ws.join("a/tests")).unwrap();
        std::fs::write(ws.join("a/tests/t1.rs"), "#[test] fn t1() {}\n").unwrap();
        wait_past_racy_window();
        let (ws_t1, hit) = load_and_flush(&ws, &env).unwrap();
        assert!(!hit, "creating tests/t1.rs must invalidate cache");
        assert!(target_names(&ws_t1, "a").contains(&(vec!["test".into()], "t1".into())));
        assert!(load_and_flush(&ws, &env).unwrap().1);

        // 2) Adding `tests/t2.rs` inside existing `tests/` invalidates via tests dir stamp.
        std::fs::write(ws.join("a/tests/t2.rs"), "#[test] fn t2() {}\n").unwrap();
        wait_past_racy_window();
        let (ws_t2, hit) = load_and_flush(&ws, &env).unwrap();
        assert!(!hit, "adding tests/t2.rs must invalidate cache");
        assert!(target_names(&ws_t2, "a").contains(&(vec!["test".into()], "t2".into())));
        assert!(load_and_flush(&ws, &env).unwrap().1);

        // 3) Renaming `tests/t2.rs` -> `tests/t3.rs` invalidates.
        std::fs::rename(ws.join("a/tests/t2.rs"), ws.join("a/tests/t3.rs")).unwrap();
        wait_past_racy_window();
        let (ws_t3, hit) = load_and_flush(&ws, &env).unwrap();
        assert!(!hit, "renaming tests/t2.rs must invalidate cache");
        let names = target_names(&ws_t3, "a");
        assert!(!names.contains(&(vec!["test".into()], "t2".into())));
        assert!(names.contains(&(vec!["test".into()], "t3".into())));
        assert!(load_and_flush(&ws, &env).unwrap().1);

        // 4) Adding helper subdir `tests/common/mod.rs`, then adding `tests/common/main.rs`
        //    (does NOT touch `tests/` mtime — caught by Absent stamp on `tests/common/main.rs`!).
        std::fs::create_dir_all(ws.join("a/tests/common")).unwrap();
        std::fs::write(ws.join("a/tests/common/mod.rs"), "").unwrap();
        wait_past_racy_window();
        assert!(!load_and_flush(&ws, &env).unwrap().1);
        assert!(load_and_flush(&ws, &env).unwrap().1);

        std::fs::write(ws.join("a/tests/common/main.rs"), "#[test] fn cm() {}\n").unwrap();
        wait_past_racy_window();
        let (ws_cm, hit) = load_and_flush(&ws, &env).unwrap();
        assert!(!hit, "adding tests/common/main.rs must invalidate cache");
        assert!(target_names(&ws_cm, "a").contains(&(vec!["test".into()], "common".into())));
        assert!(load_and_flush(&ws, &env).unwrap().1);

        // 5) Deleting `tests/common/main.rs` invalidates via RegularFile stamp.
        std::fs::remove_file(ws.join("a/tests/common/main.rs")).unwrap();
        wait_past_racy_window();
        let (ws_del_cm, hit) = load_and_flush(&ws, &env).unwrap();
        assert!(!hit, "deleting tests/common/main.rs must invalidate cache");
        assert!(!target_names(&ws_del_cm, "a").contains(&(vec!["test".into()], "common".into())));
        assert!(load_and_flush(&ws, &env).unwrap().1);

        // 6) Deleting `src/lib.rs` invalidates via `src/` dir stamp.
        std::fs::remove_file(ws.join("a/src/lib.rs")).unwrap();
        wait_past_racy_window();
        let (ws_no_lib, hit) = load_and_flush(&ws, &env).unwrap();
        assert!(!hit, "deleting src/lib.rs must invalidate cache");
        assert!(!target_names(&ws_no_lib, "a").contains(&(vec!["lib".into()], "a".into())));
        assert!(load_and_flush(&ws, &env).unwrap().1);

        // 7) Re-adding `src/lib.rs` invalidates and restores lib target.
        std::fs::write(ws.join("a/src/lib.rs"), "#[test] fn ok() {}\n").unwrap();
        wait_past_racy_window();
        let (ws_lib_back, hit) = load_and_flush(&ws, &env).unwrap();
        assert!(!hit, "re-adding src/lib.rs must invalidate cache");
        assert!(target_names(&ws_lib_back, "a").contains(&(vec!["lib".into()], "a".into())));

        // 8) Glob workspace (`members = ["crates/*"]`, `exclude = ["crates/ignored"]`):
        //    - adding a new member dir invalidates via glob base dir stamp,
        //    - adding Cargo.toml inside a previously non-crate dir invalidates via Absent stamp,
        //    - symlink-swapping an excluded crate's Cargo.toml invalidates and fails closed.
        let gws = root.join("gws");
        std::fs::create_dir_all(gws.join("crates/m1/src")).unwrap();
        std::fs::create_dir_all(gws.join("crates/docs")).unwrap();
        std::fs::create_dir_all(gws.join("crates/ignored/src")).unwrap();
        std::fs::write(
            gws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\"]\nexclude = [\"crates/ignored\"]\n",
        )
        .unwrap();
        std::fs::write(
            gws.join("crates/m1/Cargo.toml"),
            "[package]\nname = \"m1\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(gws.join("crates/m1/src/lib.rs"), "").unwrap();
        std::fs::write(
            gws.join("crates/ignored/Cargo.toml"),
            "[package]\nname = \"ignored\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(gws.join("crates/ignored/src/lib.rs"), "").unwrap();
        std::fs::write(gws.join("Cargo.lock"), "version = 4\n").unwrap();
        wait_past_racy_window();
        assert!(!load_and_flush(&gws, &env).unwrap().1);
        assert!(load_and_flush(&gws, &env).unwrap().1);

        // New glob member dir under `crates/` invalidates immediately.
        std::fs::create_dir_all(gws.join("crates/m2/src")).unwrap();
        std::fs::write(
            gws.join("crates/m2/Cargo.toml"),
            "[package]\nname = \"m2\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(gws.join("crates/m2/src/lib.rs"), "").unwrap();
        wait_past_racy_window();
        let (gws2, hit) = load_and_flush(&gws, &env).unwrap();
        assert!(!hit, "new glob member dir must invalidate cache");
        assert_eq!(gws2.meta.packages.len(), 2);
        assert!(load_and_flush(&gws, &env).unwrap().1);

        // Adding Cargo.toml inside pre-existing non-crate dir `crates/docs/` (does not change `crates/` mtime!).
        std::fs::create_dir_all(gws.join("crates/docs/src")).unwrap();
        std::fs::write(
            gws.join("crates/docs/Cargo.toml"),
            "[package]\nname = \"docs\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(gws.join("crates/docs/src/lib.rs"), "").unwrap();
        wait_past_racy_window();
        let (gws3, hit) = load_and_flush(&gws, &env).unwrap();
        assert!(
            !hit,
            "adding Cargo.toml to pre-existing subdir must invalidate cache"
        );
        assert_eq!(gws3.meta.packages.len(), 3);
        assert!(load_and_flush(&gws, &env).unwrap().1);

        // Symlink-swapping excluded crate's Cargo.toml invalidates and fails closed.
        let ext_ign = root.join("ext-ignored-Cargo.toml");
        std::fs::write(
            &ext_ign,
            "[package]\nname = \"ignored\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::remove_file(gws.join("crates/ignored/Cargo.toml")).unwrap();
        std::os::unix::fs::symlink(&ext_ign, gws.join("crates/ignored/Cargo.toml")).unwrap();
        assert!(
            load_and_flush(&gws, &env).is_none(),
            "symlinked excluded Cargo.toml must invalidate cache and fail closed"
        );

        // 9) Standalone crate: creating an enclosing parent Cargo.toml invalidates cache.
        let outer = root.join("outer");
        let single = outer.join("single");
        std::fs::create_dir_all(single.join("src")).unwrap();
        std::fs::write(
            single.join("Cargo.toml"),
            "[package]\nname = \"single\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(single.join("src/lib.rs"), "").unwrap();
        std::fs::write(single.join("Cargo.lock"), "version = 4\n").unwrap();
        wait_past_racy_window();
        assert!(!load_and_flush(&single, &env).unwrap().1);
        assert!(load_and_flush(&single, &env).unwrap().1);

        std::fs::write(
            outer.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"single\"]\n",
        )
        .unwrap();
        assert!(
            load_and_flush(&single, &env).is_none(),
            "enclosing ancestor Cargo.toml must invalidate standalone cache and fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn direct_workspace_xdg_cache_invalidates_on_symlink_swaps() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let xdg = root.join("xdg");
        let home = root.join("home");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let ws = make_minimal_ws(&root);
        std::fs::create_dir_all(ws.join("a/tests")).unwrap();
        std::fs::write(ws.join("a/tests/t1.rs"), "#[test] fn t1() {}\n").unwrap();
        wait_past_racy_window();
        let env = isolated_cache_env(&xdg, &home, &[]);

        assert!(!load_and_flush(&ws, &env).unwrap().1);
        assert!(load_and_flush(&ws, &env).unwrap().1);

        // 1) Symlinked Cargo.toml invalidates and fails closed.
        let ext_toml = root.join("ext-Cargo.toml");
        let orig_toml = std::fs::read_to_string(ws.join("a/Cargo.toml")).unwrap();
        std::fs::write(&ext_toml, &orig_toml).unwrap();
        std::fs::remove_file(ws.join("a/Cargo.toml")).unwrap();
        std::os::unix::fs::symlink(&ext_toml, ws.join("a/Cargo.toml")).unwrap();
        assert!(
            load_and_flush(&ws, &env).is_none(),
            "symlinked member Cargo.toml must invalidate cache and fail closed"
        );
        std::fs::remove_file(ws.join("a/Cargo.toml")).unwrap();
        std::fs::write(ws.join("a/Cargo.toml"), &orig_toml).unwrap();
        wait_past_racy_window();
        assert!(!load_and_flush(&ws, &env).unwrap().1);
        assert!(load_and_flush(&ws, &env).unwrap().1);

        // 2) Symlinked `src/lib.rs` invalidates and fails closed.
        let ext_lib = root.join("ext-lib.rs");
        std::fs::write(&ext_lib, "#[test] fn ok() {}\n").unwrap();
        std::fs::remove_file(ws.join("a/src/lib.rs")).unwrap();
        std::os::unix::fs::symlink(&ext_lib, ws.join("a/src/lib.rs")).unwrap();
        assert!(
            load_and_flush(&ws, &env).is_none(),
            "symlinked src/lib.rs must invalidate cache and fail closed"
        );
        std::fs::remove_file(ws.join("a/src/lib.rs")).unwrap();
        std::fs::write(ws.join("a/src/lib.rs"), "#[test] fn ok() {}\n").unwrap();
        wait_past_racy_window();
        assert!(!load_and_flush(&ws, &env).unwrap().1);
        assert!(load_and_flush(&ws, &env).unwrap().1);

        // 3) Symlinked `tests/t1.rs` invalidates and fails closed.
        let ext_test = root.join("ext-t1.rs");
        std::fs::write(&ext_test, "#[test] fn t1() {}\n").unwrap();
        std::fs::remove_file(ws.join("a/tests/t1.rs")).unwrap();
        std::os::unix::fs::symlink(&ext_test, ws.join("a/tests/t1.rs")).unwrap();
        assert!(
            load_and_flush(&ws, &env).is_none(),
            "symlinked tests/t1.rs must invalidate cache and fail closed"
        );
        std::fs::remove_file(ws.join("a/tests/t1.rs")).unwrap();
        std::fs::write(ws.join("a/tests/t1.rs"), "#[test] fn t1() {}\n").unwrap();
        wait_past_racy_window();
        assert!(!load_and_flush(&ws, &env).unwrap().1);
        assert!(load_and_flush(&ws, &env).unwrap().1);

        // 4) Symlinked `src` directory invalidates and fails closed.
        let ext_src = root.join("ext-src");
        std::fs::create_dir_all(&ext_src).unwrap();
        std::fs::write(ext_src.join("lib.rs"), "#[test] fn ok() {}\n").unwrap();
        std::fs::remove_dir_all(ws.join("a/src")).unwrap();
        std::os::unix::fs::symlink(&ext_src, ws.join("a/src")).unwrap();
        assert!(
            load_and_flush(&ws, &env).is_none(),
            "symlinked src/ dir must invalidate cache and fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn direct_workspace_xdg_cache_corrupt_entry_fallback_and_recovery() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let xdg = root.join("xdg");
        let home = root.join("home");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let ws = make_minimal_ws(&root);
        wait_past_racy_window();
        let env = isolated_cache_env(&xdg, &home, &[]);

        let (ws1, hit1) = load_and_flush(&ws, &env).unwrap();
        assert!(!hit1);
        assert!(load_and_flush(&ws, &env).unwrap().1);

        let cache_dir = xdg.join("vci").join(CARGO_DIRECT_WORKSPACE_CACHE_BUCKET);
        let key = direct_workspace_cache_key(&ws);
        let cache_file = cache_dir.join(format!("{key}.json"));

        // 1) Truncated / garbage bytes fall back cleanly and heal on write.
        std::fs::write(&cache_file, b"{not valid json!!!").unwrap();
        let (ws2, hit2) = load_and_flush(&ws, &env).unwrap();
        assert!(!hit2, "corrupt cache file must fall back to live parse");
        assert_eq!(ws2.meta.packages[0].id, ws1.meta.packages[0].id);
        assert!(
            load_and_flush(&ws, &env).unwrap().1,
            "cache must heal after corrupt entry"
        );

        // 2) Tampered payload failing SHA-256 envelope falls back cleanly.
        let raw = std::fs::read_to_string(&cache_file).unwrap();
        let tampered = raw.replacen("0.1.0", "9.9.9", 1);
        assert_ne!(raw, tampered);
        std::fs::write(&cache_file, tampered).unwrap();
        let (ws3, hit3) = load_and_flush(&ws, &env).unwrap();
        assert!(!hit3, "tampered envelope must fail closed");
        assert_eq!(ws3.meta.packages[0].version, "0.1.0");
        assert!(load_and_flush(&ws, &env).unwrap().1);

        // 3) Valid envelope with malicious `../escape` stamp path is rejected.
        let bad_entry = DirectWorkspaceCacheEntry {
            workspace_root: ws.to_string(),
            is_standalone: false,
            recorded_at_sec: now_unix_timespec().unwrap().0,
            recorded_at_nsec: 0,
            meta: ws1.meta.clone(),
            stamps: vec![("../escape".into(), DirectStampKind::Absent)],
            root_snapshot: None,
        };
        crate::cache_util::write_checked_cache(std::slice::from_ref(&cache_dir), &key, &bad_entry);
        let (_, hit4) = load_and_flush(&ws, &env).unwrap();
        assert!(!hit4, "non-clean stamp rel_path must be rejected");
        assert!(load_and_flush(&ws, &env).unwrap().1);

        // 4) Valid envelope with mismatched workspace_root is rejected.
        let wrong_root = DirectWorkspaceCacheEntry {
            workspace_root: "/other/workspace".into(),
            is_standalone: false,
            recorded_at_sec: now_unix_timespec().unwrap().0,
            recorded_at_nsec: 0,
            meta: ws1.meta.clone(),
            stamps: vec![("Cargo.toml".into(), DirectStampKind::RegularFile)],
            root_snapshot: None,
        };
        crate::cache_util::write_checked_cache(&[cache_dir], &key, &wrong_root);
        let (_, hit5) = load_and_flush(&ws, &env).unwrap();
        assert!(!hit5, "mismatched workspace_root must be rejected");
    }

    #[cfg(unix)]
    #[test]
    fn direct_workspace_xdg_cache_respects_plan_recheck_probe_disable_and_racy_guard() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let xdg = root.join("xdg");
        let home = root.join("home");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let ws = make_minimal_ws(&root);
        wait_past_racy_window();
        let env = isolated_cache_env(&xdg, &home, &[]);

        // Populate warm cache.
        assert!(!load_and_flush(&ws, &env).unwrap().1);
        assert!(load_and_flush(&ws, &env).unwrap().1);

        // 1) VCI_PLAN_RECHECK=1 bypasses warm cache, parses live, and spawns no cache writer.
        let recheck_env = isolated_cache_env(&xdg, &home, &[("VCI_PLAN_RECHECK", "1")]);
        let a_recheck = CargoAdapter::new(&ws);
        let ctx_recheck = a_recheck.shared_ctx(&recheck_env);
        let (ws_recheck, hit_recheck) =
            try_load_direct_workspace_with_source(&a_recheck, &recheck_env, &ctx_recheck).unwrap();
        assert!(!hit_recheck, "VCI_PLAN_RECHECK=1 must bypass XDG cache");
        assert!(
            !a_recheck.bg_cache_writer.has_spawned_worker(),
            "VCI_PLAN_RECHECK=1 must not enqueue background cache writes"
        );
        assert_eq!(ws_recheck.meta.packages[0].name, "a");

        // Warm cache remains intact for normal runs.
        assert!(load_and_flush(&ws, &env).unwrap().1);

        // 2) VCI_CARGO_PROBE_CACHE=0 bypasses read and writes nothing to fresh XDG dir.
        let xdg_off = root.join("xdg-off");
        std::fs::create_dir_all(&xdg_off).unwrap();
        let off_env = isolated_cache_env(&xdg_off, &home, &[(CARGO_PROBE_CACHE_ENV, "0")]);
        let (_, hit_off) = load_and_flush(&ws, &off_env).unwrap();
        assert!(!hit_off);
        assert!(
            !xdg_off
                .join("vci")
                .join(CARGO_DIRECT_WORKSPACE_CACHE_BUCKET)
                .exists(),
            "VCI_CARGO_PROBE_CACHE=0 must not create direct-workspace cache dir"
        );

        // 3) Racy-timestamp guard rejects an entry whose recorded_at matches file mtime.
        let lmeta = std::fs::symlink_metadata(ws.join("Cargo.toml").as_std_path()).unwrap();
        let st = stat_fingerprint_from_meta(&lmeta);
        let racy_entry = DirectWorkspaceCacheEntry {
            workspace_root: ws.to_string(),
            is_standalone: false,
            recorded_at_sec: st.mtime_sec,
            recorded_at_nsec: st.mtime_nsec,
            meta: ws_recheck.meta,
            stamps: vec![("Cargo.toml".into(), DirectStampKind::File(st))],
            root_snapshot: None,
        };
        let now = now_unix_timespec().unwrap();
        assert!(
            !validate_direct_workspace_cache_entry(&ws, &racy_entry, now, None),
            "racy recorded_at must fail closed on validation"
        );
    }

    #[cfg(unix)]
    #[test]
    fn direct_stamp_tracker_folds_dir_non_symlink_under_strict_parent_and_rejects_symlink_swap() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let xdg = root.join("xdg");
        let home = root.join("home");
        let cargo_home = root.join("cargo-home");
        let rustup_home = root.join("rustup-home");
        for d in [&xdg, &home, &cargo_home, &rustup_home] {
            std::fs::create_dir_all(d).unwrap();
        }

        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join("crates/a/src")).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/a\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("Cargo.lock"),
            "version = 3\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("crates/a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/a/src/lib.rs"), "pub fn f() -> i32 { 1 }\n").unwrap();

        wait_past_racy_window();

        // Unit-check DirectStampTracker::finalize folding of DirNonSymlink.
        let mut tracker = DirectStampTracker::new(&ws);
        let root_fp =
            stat_fingerprint_from_meta(&std::fs::symlink_metadata(ws.as_std_path()).unwrap());
        tracker.record_dir_strict(&ws, root_fp);
        tracker.record_dir_non_symlink(&ws.join("crates"));
        tracker.record_dir_non_symlink(&ws.join("crates/a"));
        tracker.record_absent(&ws.join("absent-direct"));
        tracker.record_absent(&ws.join("crates/a/absent-nested"));
        let finalized = tracker.finalize(now_unix_timespec().unwrap()).unwrap();
        assert!(
            !finalized.iter().any(|(rel, _)| rel == "crates"),
            "direct child DirNonSymlink under DirStrict parent must fold away"
        );
        assert!(
            !finalized.iter().any(|(rel, _)| rel == "absent-direct"),
            "direct child Absent under DirStrict parent must fold away"
        );
        assert!(
            finalized
                .iter()
                .any(|(rel, kind)| rel == "crates/a" && *kind == DirectStampKind::DirNonSymlink),
            "grandchild DirNonSymlink whose direct parent is not DirStrict must stay"
        );
        assert!(
            finalized
                .iter()
                .any(|(rel, kind)| rel == "crates/a/absent-nested"
                    && *kind == DirectStampKind::Absent),
            "grandchild Absent whose direct parent is not DirStrict must stay"
        );

        // End-to-end symlink swap invalidation: populate warm cache, replace
        // intermediate dir `crates` with a symlink, wait past racy window, and
        // verify direct workspace discovery fails closed.
        let env = isolated_cache_env(
            &xdg,
            &home,
            &[
                ("CARGO_HOME", cargo_home.as_str()),
                ("RUSTUP_HOME", rustup_home.as_str()),
            ],
        );
        assert!(!load_and_flush(&ws, &env).unwrap().1);
        assert!(load_and_flush(&ws, &env).unwrap().1);

        let moved = root.join("moved-crates");
        std::fs::rename(ws.join("crates"), &moved).unwrap();
        std::os::unix::fs::symlink(moved.as_std_path(), ws.join("crates").as_std_path()).unwrap();
        wait_past_racy_window();
        assert!(
            load_and_flush(&ws, &env).is_none(),
            "replacing intermediate directory with a symlink must invalidate cache and fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn direct_workspace_root_snapshot_seeds_probes_and_invalidates_on_every_mutation() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let xdg = root.join("xdg");
        let home = root.join("home");
        let cargo_home = root.join("cargo-home");
        let rustup_home = root.join("rustup-home");
        for d in [&xdg, &home, &cargo_home, &rustup_home] {
            std::fs::create_dir_all(d).unwrap();
        }

        let ws = make_minimal_ws(&root);
        let tc_toml = "[toolchain]\nchannel = \"1.95.0\"\n";
        std::fs::write(ws.join("rust-toolchain.toml"), tc_toml).unwrap();
        wait_past_racy_window();

        let env = isolated_cache_env(
            &xdg,
            &home,
            &[
                ("CARGO_HOME", cargo_home.as_str()),
                ("RUSTUP_HOME", rustup_home.as_str()),
            ],
        );

        // Cold load writes entry with complete RootDirSnapshot.
        let (_, hit_cold) = load_and_flush(&ws, &env).unwrap();
        assert!(!hit_cold);

        let key = direct_workspace_cache_key(&ws);
        let cache_dir = xdg.join("vci").join(CARGO_DIRECT_WORKSPACE_CACHE_BUCKET);
        let entry = read_checked_direct_workspace_entry(&cache_dir, &key).unwrap();
        let snap = entry
            .root_snapshot
            .as_ref()
            .expect("cold write must populate RootDirSnapshot");
        assert!(snap.dot_cargo_absent);
        assert!(snap.target_absent);
        assert!(snap.rust_toolchain_plain_absent);
        assert!(matches!(
            snap.rust_toolchain_toml,
            Some(CachedRootFile::Present { ref text, .. }) if text == tc_toml
        ));
        assert!(snap.cargo_lock.is_some());

        // Warm load hits cache and seeds lock bytes, toolchain files, and target absence.
        let a_warm = CargoAdapter::new(&ws);
        let ctx_warm = a_warm.shared_ctx(&env);
        let (_, hit_warm) =
            try_load_direct_workspace_with_source(&a_warm, &env, &ctx_warm).unwrap();
        assert!(hit_warm);
        assert!(a_warm.lock_bytes_is_loaded());
        assert!(ctx_warm.root_toolchain_is_loaded());
        assert_eq!(
            ctx_warm.target_dir_with_exists(&env),
            Some((ws.join("target").as_path(), false))
        );

        // 1) CARGO_TARGET_DIR override must NOT be masked by root_target_absent.
        let custom_target = root.join("custom-target");
        std::fs::create_dir_all(&custom_target).unwrap();
        let env_custom_target = isolated_cache_env(
            &xdg,
            &home,
            &[
                ("CARGO_HOME", cargo_home.as_str()),
                ("RUSTUP_HOME", rustup_home.as_str()),
                ("CARGO_TARGET_DIR", custom_target.as_str()),
            ],
        );
        let a_ct = CargoAdapter::new(&ws);
        let ctx_ct = a_ct.shared_ctx(&env_custom_target);
        let (ws_ct, hit_ct) =
            try_load_direct_workspace_with_source(&a_ct, &env_custom_target, &ctx_ct).unwrap();
        assert!(hit_ct);
        assert_eq!(ws_ct.target_dir, custom_target);
        assert_eq!(
            ctx_ct.target_dir_with_exists(&env_custom_target),
            Some((custom_target.as_path(), true))
        );

        // 2) In-place Cargo.lock edit (root mtime unchanged): snapshot skips
        //    stale Cargo.lock so adapter reads live bytes while workspace stamps still hit.
        let edited_lock =
            "version = 3\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n# edited\n";
        std::fs::write(ws.join("Cargo.lock"), edited_lock).unwrap();
        wait_past_racy_window();
        let a_lock = CargoAdapter::new(&ws);
        let ctx_lock = a_lock.shared_ctx(&env);
        let (_, hit_lock) =
            try_load_direct_workspace_with_source(&a_lock, &env, &ctx_lock).unwrap();
        assert!(
            hit_lock,
            "orthogonal Cargo.lock edit must not break workspace stamps"
        );
        assert_eq!(
            a_lock.lock_bytes_with_stat().unwrap().0.as_slice(),
            edited_lock.as_bytes(),
            "in-place Cargo.lock edit must be observed live"
        );

        // 3) In-place rust-toolchain.toml edit (root mtime unchanged): snapshot
        //    skips stale toolchain file so live reader returns edited bytes.
        let edited_tc = "[toolchain]\nchannel = \"1.101.0\"\n";
        std::fs::write(ws.join("rust-toolchain.toml"), edited_tc).unwrap();
        wait_past_racy_window();
        let a_tc = CargoAdapter::new(&ws);
        let ctx_tc = a_tc.shared_ctx(&env);
        let (_, hit_tc) = try_load_direct_workspace_with_source(&a_tc, &env, &ctx_tc).unwrap();
        assert!(hit_tc);
        let observed_tc = ctx_tc.root_toolchain_files_for_snapshot().unwrap();
        assert_eq!(
            observed_tc.toml_bytes.as_deref(),
            Some(edited_tc.as_bytes())
        );

        // 4) Replacing rust-toolchain.toml with a symlink: live reader marks non-portable.
        let ext_tc = root.join("ext-toolchain.toml");
        std::fs::write(&ext_tc, tc_toml).unwrap();
        std::fs::remove_file(ws.join("rust-toolchain.toml")).unwrap();
        std::os::unix::fs::symlink(
            ext_tc.as_std_path(),
            ws.join("rust-toolchain.toml").as_std_path(),
        )
        .unwrap();
        wait_past_racy_window();
        let a_sym = CargoAdapter::new(&ws);
        let ctx_sym = a_sym.shared_ctx(&env);
        let (_, hit_sym) = try_load_direct_workspace_with_source(&a_sym, &env, &ctx_sym).unwrap();
        assert!(hit_sym);
        assert!(
            !ctx_sym
                .root_toolchain_files_for_snapshot()
                .unwrap()
                .portable,
            "symlinked rust-toolchain.toml must not be served from snapshot as portable"
        );

        // 5) Creating target/, .cargo/config.toml, and plain rust-toolchain:
        //    root mtime changes -> snapshot skipped -> all live probes observe mutations,
        //    while virtual workspace stamps remain orthogonally valid!
        std::fs::create_dir_all(ws.join("target")).unwrap();
        std::fs::create_dir_all(ws.join(".cargo")).unwrap();
        std::fs::write(ws.join(".cargo/config.toml"), "[build]\njobs = 2\n").unwrap();
        std::fs::write(ws.join("rust-toolchain"), "1.95.0\n").unwrap();
        wait_past_racy_window();
        let a_mut = CargoAdapter::new(&ws);
        let ctx_mut = a_mut.shared_ctx(&env);
        let (_, hit_mut) = try_load_direct_workspace_with_source(&a_mut, &env, &ctx_mut).unwrap();
        assert!(
            hit_mut,
            "adding target/.cargo/rust-toolchain must keep virtual workspace stamps orthogonal"
        );
        assert_eq!(
            ctx_mut.target_dir_with_exists(&env),
            Some((ws.join("target").as_path(), true)),
            "newly created target/ must be observed live"
        );
        assert!(
            !ctx_mut.observed_root_dot_cargo_absent(),
            "newly created .cargo/ must be observed live"
        );
        assert!(
            ctx_mut
                .root_toolchain_files_for_snapshot()
                .unwrap()
                .plain_bytes
                .is_some(),
            "newly created plain rust-toolchain must be observed live"
        );
    }

    #[cfg(unix)]
    #[test]
    fn direct_workspace_preload_shares_single_read_and_respects_plan_recheck() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let xdg = root.join("xdg");
        let home = root.join("home");
        let cargo_home = root.join("cargo-home");
        let rustup_home = root.join("rustup-home");
        for d in [&xdg, &home, &cargo_home, &rustup_home] {
            std::fs::create_dir_all(d).unwrap();
        }

        let ws = make_minimal_ws(&root);
        std::fs::write(
            ws.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.95.0\"\n",
        )
        .unwrap();
        wait_past_racy_window();

        let env = isolated_cache_env(
            &xdg,
            &home,
            &[
                ("CARGO_HOME", cargo_home.as_str()),
                ("RUSTUP_HOME", rustup_home.as_str()),
            ],
        );
        assert!(!load_and_flush(&ws, &env).unwrap().1);

        // Preload (as run_probe does) seeds snapshot immediately and hands off
        // the parsed entry to try_load_direct_workspace_with_source.
        let adapter = CargoAdapter::new(&ws);
        let ctx = adapter.shared_ctx(&env);
        preload_direct_workspace_cache_primary_only(&adapter, &env, &ctx);
        assert!(adapter.lock_bytes_is_loaded());
        assert!(ctx.root_toolchain_is_loaded());
        let (ws_hit, hit) = try_load_direct_workspace_with_source(&adapter, &env, &ctx).unwrap();
        assert!(hit);
        assert_eq!(ws_hit.meta.packages[0].name, "a");

        // Under VCI_PLAN_RECHECK=1, preload must be a no-op and seed nothing.
        let recheck_env = isolated_cache_env(
            &xdg,
            &home,
            &[
                ("CARGO_HOME", cargo_home.as_str()),
                ("RUSTUP_HOME", rustup_home.as_str()),
                ("VCI_PLAN_RECHECK", "1"),
            ],
        );
        let adapter_r = CargoAdapter::new(&ws);
        let ctx_r = adapter_r.shared_ctx(&recheck_env);
        preload_direct_workspace_cache_primary_only(&adapter_r, &recheck_env, &ctx_r);
        assert!(!adapter_r.lock_bytes_is_loaded());
        assert!(!ctx_r.root_toolchain_is_loaded());
    }

    #[cfg(unix)]
    #[test]
    fn direct_stamp_absence_folding_elides_missing_auto_target_files_and_invalidates_on_appearance()
    {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let xdg = root.join("xdg");
        let home = root.join("home");
        let cargo_home = root.join("cargo-home");
        let rustup_home = root.join("rustup-home");
        let ws = root.join("ws");
        for d in [
            &xdg,
            &home,
            &cargo_home,
            &rustup_home,
            &ws.join("a/src"),
            &ws.join("a/tests"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"a\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("Cargo.lock"),
            "version = 3\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("a/Cargo.toml"),
            r#"[package]
name = "a"
version = "0.1.0"
edition = "2021"

[[bin]]
name = "a"

[[test]]
name = "integ"
"#,
        )
        .unwrap();
        std::fs::write(ws.join("a/src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(ws.join("a/tests/integ.rs"), "#[test] fn t() {}\n").unwrap();
        wait_past_racy_window();

        // 1. Unit-check DirectStampTracker::finalize nested-absent folding.
        let mut tracker = DirectStampTracker::new(&ws);
        let src_fp = stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(ws.join("a/src").as_std_path()).unwrap(),
        );
        tracker.record_dir_strict(&ws.join("a/src"), src_fp);
        tracker.record_absent(&ws.join("a/src/bin"));
        tracker.record_absent(&ws.join("a/src/bin/a.rs"));
        tracker.record_absent(&ws.join("a/src/bin/a/main.rs"));
        let finalized = tracker.finalize(now_unix_timespec().unwrap()).unwrap();
        assert!(
            !finalized
                .iter()
                .any(|(rel, _)| rel.starts_with("a/src/bin")),
            "absent descendants under absent a/src/bin (inside DirStrict a/src) must fold away: {finalized:?}"
        );

        // 2. End-to-end: cold load persists folded stamps (no Absent probes for
        //    a/src/bin/* or a/tests/integ/*), and warm load hits.
        let env = isolated_cache_env(
            &xdg,
            &home,
            &[
                ("CARGO_HOME", cargo_home.as_str()),
                ("RUSTUP_HOME", rustup_home.as_str()),
            ],
        );
        let (ws1, hit1) = load_and_flush(&ws, &env).unwrap();
        assert!(!hit1);
        assert!(target_names(&ws1, "a").contains(&(vec!["bin".into()], "a".into())));
        assert!(target_names(&ws1, "a").contains(&(vec!["test".into()], "integ".into())));

        let cache_dir = xdg.join("vci").join(CARGO_DIRECT_WORKSPACE_CACHE_BUCKET);
        let entry =
            read_checked_direct_workspace_entry(&cache_dir, &direct_workspace_cache_key(&ws))
                .expect("direct workspace cache entry must be written");
        assert!(
            !entry
                .stamps
                .iter()
                .any(|(_, kind)| matches!(kind, DirectStampKind::Absent)),
            "missing auto-target paths under DirStrict parents must fold away cleanly: {:?}",
            entry.stamps
        );
        assert!(load_and_flush(&ws, &env).unwrap().1, "warm run must hit");

        // 3. Appearance of `a/tests/integ/main.rs` (creating `a/tests/integ/` inside
        //    `DirStrict(a/tests)`) invalidates the warm cache fail-closed (ambiguous target).
        std::fs::create_dir_all(ws.join("a/tests/integ")).unwrap();
        std::fs::write(ws.join("a/tests/integ/main.rs"), "#[test] fn dup() {}\n").unwrap();
        wait_past_racy_window();
        assert!(
            load_and_flush(&ws, &env).is_none(),
            "appearing a/tests/integ/main.rs must invalidate warm cache and bail to cargo metadata"
        );

        // Removing the duplicate dir restores clean direct discovery + warm hit.
        std::fs::remove_dir_all(ws.join("a/tests/integ")).unwrap();
        wait_past_racy_window();
        assert!(!load_and_flush(&ws, &env).unwrap().1);
        assert!(load_and_flush(&ws, &env).unwrap().1);

        // 4. Appearance of `a/src/bin/extra/main.rs` (creating `a/src/bin/` inside
        //    `DirStrict(a/src)`) immediately invalidates and discovers the new bin target.
        std::fs::create_dir_all(ws.join("a/src/bin/extra")).unwrap();
        std::fs::write(ws.join("a/src/bin/extra/main.rs"), "fn main() {}\n").unwrap();
        wait_past_racy_window();
        let (ws2, hit2) = load_and_flush(&ws, &env).unwrap();
        assert!(
            !hit2,
            "appearing a/src/bin/extra/main.rs must invalidate warm cache"
        );
        assert!(target_names(&ws2, "a").contains(&(vec!["bin".into()], "extra".into())));
    }

    #[cfg(unix)]
    #[test]
    fn openat_fstat_member_manifest_reads_regular_and_rejects_symlinks() {
        use std::os::unix::io::AsRawFd as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let pkg_dir = root.join("pkg");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let real_manifest = root.join("real-Cargo.toml");
        let content = "[package]\nname = \"pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
        std::fs::write(&real_manifest, content).unwrap();

        // Regular Cargo.toml: openat(pkg_dir_fd) + fstat(fd) matches full-path read + stat.
        std::fs::write(pkg_dir.join("Cargo.toml"), content).unwrap();
        let (_, dir_fp, dir_file) = scan_pkg_dir_no_symlink(pkg_dir.as_std_path()).unwrap();
        let expected_dir_fp =
            stat_fingerprint_from_meta(&std::fs::symlink_metadata(pkg_dir.as_std_path()).unwrap());
        assert_eq!(dir_fp, expected_dir_fp);

        let dir_file = dir_file.expect("Linux scan_pkg_dir_no_symlink must retain pkg_dir fd");
        let (text_at, fp_at) = read_regular_file_at_no_symlink_to_string_with_stat(
            dir_file.as_raw_fd(),
            c"Cargo.toml",
        )
        .expect("regular Cargo.toml must read via openat(pkg_dir_fd)");
        let (text_path, fp_path) = read_regular_file_no_symlink_to_string_with_stat(
            pkg_dir.join("Cargo.toml").as_std_path(),
        )
        .unwrap();
        assert_eq!(text_at, content);
        assert_eq!(text_at, text_path);
        assert_eq!(fp_at, fp_path);

        // Symlinked Cargo.toml: rejected atomically by O_NOFOLLOW (ELOOP).
        std::fs::remove_file(pkg_dir.join("Cargo.toml")).unwrap();
        std::os::unix::fs::symlink(
            real_manifest.as_std_path(),
            pkg_dir.join("Cargo.toml").as_std_path(),
        )
        .unwrap();
        assert!(
            read_regular_file_at_no_symlink_to_string_with_stat(
                dir_file.as_raw_fd(),
                c"Cargo.toml"
            )
            .is_none(),
            "symlinked Cargo.toml must fail closed under openat(O_NOFOLLOW)"
        );

        // Directory named Cargo.toml: rejected by fstat S_IFREG check.
        std::fs::remove_file(pkg_dir.join("Cargo.toml")).unwrap();
        std::fs::create_dir(pkg_dir.join("Cargo.toml")).unwrap();
        assert!(
            read_regular_file_at_no_symlink_to_string_with_stat(
                dir_file.as_raw_fd(),
                c"Cargo.toml"
            )
            .is_none(),
            "directory named Cargo.toml must fail closed under fstat(fd)"
        );

        // Symlinked pkg_dir: rejected atomically by O_DIRECTORY | O_NOFOLLOW.
        let sym_pkg = root.join("sym-pkg");
        std::os::unix::fs::symlink(pkg_dir.as_std_path(), sym_pkg.as_std_path()).unwrap();
        assert!(
            scan_pkg_dir_no_symlink(sym_pkg.as_std_path()).is_none(),
            "symlinked pkg_dir must fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn single_pass_src_getdents64_target_discovery_parity_and_symlink_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let xdg = root.join("xdg");
        let home = root.join("home");
        let cargo_home = root.join("cargo-home");
        let rustup_home = root.join("rustup-home");
        for d in [&xdg, &home, &cargo_home, &rustup_home] {
            std::fs::create_dir_all(d).unwrap();
        }
        let env = isolated_cache_env(
            &xdg,
            &home,
            &[
                ("CARGO_HOME", cargo_home.as_str()),
                ("RUSTUP_HOME", rustup_home.as_str()),
            ],
        );

        // 1. Full src/ discovery parity: lib.rs + main.rs + src/bin/cli.rs + src/bin/sub/main.rs.
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join("a/src/bin/sub")).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"a\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("Cargo.lock"),
            "version = 3\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("a/src/lib.rs"), "pub fn lib() {}\n").unwrap();
        std::fs::write(ws.join("a/src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(ws.join("a/src/bin/cli.rs"), "fn main() {}\n").unwrap();
        std::fs::write(ws.join("a/src/bin/sub/main.rs"), "fn main() {}\n").unwrap();
        wait_past_racy_window();

        let (loaded, hit_cold) = load_and_flush(&ws, &env).unwrap();
        assert!(!hit_cold);
        let got = target_names(&loaded, "a");
        assert!(got.contains(&(vec!["lib".into()], "a".into())), "{got:?}");
        assert!(got.contains(&(vec!["bin".into()], "a".into())), "{got:?}");
        assert!(got.contains(&(vec!["bin".into()], "cli".into())), "{got:?}");
        assert!(got.contains(&(vec!["bin".into()], "sub".into())), "{got:?}");
        assert_eq!(got.len(), 4, "{got:?}");
        assert!(load_and_flush(&ws, &env).unwrap().1, "warm cache must hit");

        // 2. Symlinked src/lib.rs -> fail closed.
        let ext_file = root.join("ext.rs");
        std::fs::write(&ext_file, "pub fn ext() {}\n").unwrap();
        std::fs::remove_file(ws.join("a/src/lib.rs")).unwrap();
        std::os::unix::fs::symlink(
            ext_file.as_std_path(),
            ws.join("a/src/lib.rs").as_std_path(),
        )
        .unwrap();
        wait_past_racy_window();
        assert!(
            load_and_flush(&ws, &env).is_none(),
            "symlinked src/lib.rs must fail closed"
        );
        std::fs::remove_file(ws.join("a/src/lib.rs")).unwrap();
        std::fs::write(ws.join("a/src/lib.rs"), "pub fn lib() {}\n").unwrap();

        // 3. Symlinked src/main.rs -> fail closed.
        std::fs::remove_file(ws.join("a/src/main.rs")).unwrap();
        std::os::unix::fs::symlink(
            ext_file.as_std_path(),
            ws.join("a/src/main.rs").as_std_path(),
        )
        .unwrap();
        wait_past_racy_window();
        assert!(
            load_and_flush(&ws, &env).is_none(),
            "symlinked src/main.rs must fail closed"
        );
        std::fs::remove_file(ws.join("a/src/main.rs")).unwrap();

        // 4. Symlinked src/bin -> fail closed; non-dir regular file src/bin -> fail closed.
        let moved_bin = root.join("moved-bin");
        std::fs::rename(ws.join("a/src/bin"), &moved_bin).unwrap();
        std::os::unix::fs::symlink(moved_bin.as_std_path(), ws.join("a/src/bin").as_std_path())
            .unwrap();
        wait_past_racy_window();
        assert!(
            load_and_flush(&ws, &env).is_none(),
            "symlinked src/bin must fail closed"
        );
        std::fs::remove_file(ws.join("a/src/bin")).unwrap();
        std::fs::write(ws.join("a/src/bin"), "not a dir\n").unwrap();
        wait_past_racy_window();
        assert!(
            load_and_flush(&ws, &env).is_none(),
            "regular file src/bin must fail closed"
        );
        std::fs::remove_file(ws.join("a/src/bin")).unwrap();

        // 5. Symlinked src/ directory itself -> fail closed.
        let moved_src = root.join("moved-src");
        std::fs::rename(ws.join("a/src"), &moved_src).unwrap();
        std::os::unix::fs::symlink(moved_src.as_std_path(), ws.join("a/src").as_std_path())
            .unwrap();
        wait_past_racy_window();
        assert!(
            load_and_flush(&ws, &env).is_none(),
            "symlinked src/ directory must fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn validate_direct_workspace_cache_folds_child_stamps_and_bypasses_under_recheck() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join("a/src")).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"a\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("a/src/lib.rs"), "pub fn f() {}\n").unwrap();
        wait_past_racy_window();

        let src_fp = stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(ws.join("a/src").as_std_path()).unwrap(),
        );
        let root_fp =
            stat_fingerprint_from_meta(&std::fs::symlink_metadata(ws.as_std_path()).unwrap());
        let now = now_unix_timespec().unwrap();

        // Construct an entry containing explicit child stamps (`Absent`, `RegularFile`,
        // nested `Absent`) beneath `DirStrict("a/src")` to verify parent DirFingerprint
        // folding during validation and strict VCI_PLAN_RECHECK=1 bypass.
        let entry = DirectWorkspaceCacheEntry {
            workspace_root: ws.to_string(),
            is_standalone: false,
            recorded_at_sec: now.0,
            recorded_at_nsec: now.1,
            meta: Metadata {
                packages: Vec::new(),
                workspace_members: Vec::new(),
                workspace_root: ws.to_string(),
                target_directory: ws.join("target").to_string(),
            },
            stamps: vec![
                (String::new(), DirectStampKind::DirStrict(root_fp.clone())),
                ("a/src".to_owned(), DirectStampKind::DirStrict(src_fp)),
                ("a/src/bin".to_owned(), DirectStampKind::Absent),
                ("a/src/bin/tool.rs".to_owned(), DirectStampKind::Absent),
                ("a/src/lib.rs".to_owned(), DirectStampKind::RegularFile),
                ("a/src/main.rs".to_owned(), DirectStampKind::Absent),
            ],
            root_snapshot: None,
        };

        let env: ChildEnv = Some(vec![(
            "XDG_CACHE_HOME".into(),
            root.join("xdg").as_str().into(),
        )]);
        let recheck_env: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), root.join("xdg").as_str().into()),
            ("VCI_PLAN_RECHECK".into(), "1".into()),
        ]);

        // Normal wave: validates cleanly and folds child stamps under verified DirStrict.
        {
            let _g = super::super::CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &env);
            assert!(validate_direct_workspace_cache_entry(
                &ws,
                &entry,
                now,
                Some(&root_fp)
            ));
        }

        // Mutating a/src (adding main.rs) changes a/src's DirStrict mtime, so BOTH
        // normal validation and VCI_PLAN_RECHECK=1 invalidate fail-closed.
        std::fs::write(ws.join("a/src/main.rs"), "fn main() {}\n").unwrap();
        wait_past_racy_window();
        let now2 = now_unix_timespec().unwrap();
        {
            let _g = super::super::CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &env);
            assert!(!validate_direct_workspace_cache_entry(
                &ws,
                &entry,
                now2,
                Some(&root_fp)
            ));
        }
        {
            let _gr = super::super::CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &recheck_env);
            assert!(!validate_direct_workspace_cache_entry(
                &ws,
                &entry,
                now2,
                Some(&root_fp)
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn lazy_root_toolchain_snapshot_and_overlapping_parent_folding_invalidate_soundly() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::try_from(tmp.path().canonicalize().unwrap()).unwrap();
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join("a/src")).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"a\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("a/src/lib.rs"), "pub fn f() {}\n").unwrap();
        let orig_tc = "[toolchain]\nchannel = \"1.95.0\"\n";
        std::fs::write(ws.join("rust-toolchain.toml"), orig_tc).unwrap();
        wait_past_racy_window();

        let now = now_unix_timespec().unwrap();
        let root_fp =
            stat_fingerprint_from_meta(&std::fs::symlink_metadata(ws.as_std_path()).unwrap());
        let tc_fp = stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(ws.join("rust-toolchain.toml").as_std_path()).unwrap(),
        );
        let src_fp = stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(ws.join("a/src").as_std_path()).unwrap(),
        );
        let snap = RootDirSnapshot {
            root_stat: root_fp.clone(),
            dot_cargo_absent: true,
            dot_git: Some(CachedRootDotGit::Absent),
            target_absent: true,
            target_present_non_symlink: false,
            rust_toolchain_plain_absent: true,
            rust_toolchain_toml: Some(CachedRootFile::Present {
                stat: tc_fp,
                text: orig_tc.to_owned(),
            }),
            cargo_lock: None,
        };
        let env: ChildEnv = Some(vec![(
            "XDG_CACHE_HOME".into(),
            root.join("xdg").as_str().into(),
        )]);
        let recheck_env: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), root.join("xdg").as_str().into()),
            ("VCI_PLAN_RECHECK".into(), "1".into()),
        ]);

        // 1. Warm snapshot seeds rust-toolchain.toml lazily without eager statx,
        //    and returns exact bytes when toolchain_files_at(0, &ws) is queried.
        {
            let _g1 = super::super::CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &env);
            let _g2 = super::super::CargoWaveGuard::enter(&ws.join("a"), OsStr::new("cargo"), &env);
            let adapter = CargoAdapter::new(&ws);
            let ctx = adapter.shared_ctx(&env);
            let verified = validate_and_seed_root_snapshot(&ws, &snap, now, now, &adapter, &ctx);
            assert_eq!(verified.as_ref(), Some(&root_fp));
            assert!(ctx.root_toolchain_is_loaded());
            let files = ctx.root_toolchain_files_for_snapshot().unwrap();
            assert!(files.portable);
            assert_eq!(files.toml_bytes.as_deref(), Some(orig_tc.as_bytes()));

            // Pre-seeded wave DirStrict allows sibling/overlapping workspace entry
            // with child stamp listed before DirStrict to fold via verified_dir_fps.
            record_wave_verified_dir_fp(ws.join("a/src").as_std_path(), &src_fp);
            let entry = DirectWorkspaceCacheEntry {
                recorded_at_sec: now.0,
                recorded_at_nsec: now.1,
                workspace_root: ws.to_string(),
                is_standalone: true,
                meta: Metadata {
                    packages: vec![],
                    workspace_members: vec![],
                    workspace_root: ws.to_string(),
                    target_directory: ws.join("target").to_string(),
                },
                stamps: vec![
                    (String::new(), DirectStampKind::DirStrict(root_fp.clone())),
                    ("a/src/lib.rs".to_owned(), DirectStampKind::RegularFile),
                    ("a/src/main.rs".to_owned(), DirectStampKind::Absent),
                    ("a/src".to_owned(), DirectStampKind::DirStrict(src_fp)),
                ],
                root_snapshot: Some(snap.clone()),
            };
            assert!(validate_direct_workspace_cache_entry(
                &ws,
                &entry,
                now,
                Some(&root_fp)
            ));
        }

        // 2. Replacing a/src/lib.rs with a symlink invalidates cleanly (both normal & recheck).
        let ext_lib = root.join("ext-lib.rs");
        std::fs::write(&ext_lib, "pub fn ext() {}\n").unwrap();
        std::fs::remove_file(ws.join("a/src/lib.rs")).unwrap();
        std::os::unix::fs::symlink(ext_lib.as_std_path(), ws.join("a/src/lib.rs").as_std_path())
            .unwrap();
        // Also edit rust-toolchain.toml in-place.
        let edited_tc = "[toolchain]\nchannel = \"1.101.0\"\n";
        std::fs::write(ws.join("rust-toolchain.toml"), edited_tc).unwrap();
        wait_past_racy_window();
        let now2 = now_unix_timespec().unwrap();

        {
            let _g = super::super::CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &recheck_env);
            let adapter = CargoAdapter::new(&ws);
            let ctx = adapter.shared_ctx(&recheck_env);
            let _ = validate_and_seed_root_snapshot(&ws, &snap, now, now2, &adapter, &ctx);
            let files = ctx.root_toolchain_files_for_snapshot().unwrap();
            assert_eq!(
                files.toml_bytes.as_deref(),
                Some(edited_tc.as_bytes()),
                "in-place rust-toolchain.toml edit must be observed live"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn direct_workspace_wave_dedup_disjoint_siblings_invalidates_member_racy_symlink_and_recheck() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let xdg = root.join("xdg");
        let home = root.join("home");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let ws1 = make_minimal_ws(&root.join("s1"));
        let ws2 = make_minimal_ws(&root.join("s2"));
        wait_past_racy_window();

        let env = isolated_cache_env(&xdg, &home, &[]);
        let recheck_env = isolated_cache_env(&xdg, &home, &[("VCI_PLAN_RECHECK", "1")]);

        // Populate warm cache for both disjoint sibling workspaces.
        assert!(!load_and_flush(&ws1, &env).unwrap().1);
        assert!(!load_and_flush(&ws2, &env).unwrap().1);

        // Warm hit under an active non-overlapping wave populates wave-shared
        // verified dir fingerprints and stamp lstats for both disjoint roots.
        {
            let _g1 = super::super::CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &env);
            let _g2 = super::super::CargoWaveGuard::enter(&ws2, OsStr::new("cargo"), &env);
            assert!(super::super::cargo_wave_active());
            assert!(!ws1.starts_with(&ws2) && !ws2.starts_with(&ws1));

            let a1 = CargoAdapter::new(&ws1);
            let c1 = a1.shared_ctx(&env);
            let (_, hit1) = try_load_direct_workspace_with_source(&a1, &env, &c1).unwrap();
            assert!(hit1, "ws1 should hit warm direct workspace cache");
            assert!(
                super::super::cargo_probe_wave().contains_verified_dir_fp(ws1.as_std_path()),
                "disjoint wave must record verified root dir fp"
            );
            assert!(
                super::super::cargo_probe_wave()
                    .contains_verified_dir_fp(ws1.join("a").as_std_path()),
                "disjoint wave must record verified member dir fp"
            );

            // VCI_PLAN_RECHECK=1 must bypass direct workspace cache even inside an active wave.
            let _gr = super::super::CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &recheck_env);
            let a_rec = CargoAdapter::new(&ws1);
            let c_rec = a_rec.shared_ctx(&recheck_env);
            let (_, hit_rec) =
                try_load_direct_workspace_with_source(&a_rec, &recheck_env, &c_rec).unwrap();
            assert!(!hit_rec, "VCI_PLAN_RECHECK=1 must bypass warm cache");
        }

        // 1. Deterministic racy-mtime rejection: a stamp whose mtime equals `now`
        //    must fail closed even inside an active wave.
        let ws1_fp =
            stat_fingerprint_from_meta(&std::fs::symlink_metadata(ws1.as_std_path()).unwrap());
        let mem_fp = stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(ws1.join("a").as_std_path()).unwrap(),
        );
        let racy_entry = DirectWorkspaceCacheEntry {
            workspace_root: ws1.to_string(),
            is_standalone: false,
            recorded_at_sec: mem_fp.mtime_sec,
            recorded_at_nsec: mem_fp.mtime_nsec,
            meta: Metadata {
                packages: vec![],
                workspace_members: vec![],
                workspace_root: ws1.to_string(),
                target_directory: ws1.join("target").to_string(),
            },
            stamps: vec![("a".to_owned(), DirectStampKind::DirStrict(mem_fp.clone()))],
            root_snapshot: None,
        };
        {
            let _g1 = super::super::CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &env);
            assert!(
                !validate_direct_workspace_cache_entry(
                    &ws1,
                    &racy_entry,
                    (mem_fp.mtime_sec, mem_fp.mtime_nsec),
                    Some(&ws1_fp),
                ),
                "racy member dir mtime must fail closed inside an active wave"
            );
        }

        // 2. Member Cargo.toml in-place edit invalidates warm cache immediately.
        std::fs::write(
            ws1.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.2.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let (ws_edited, hit_edited) = load_and_flush(&ws1, &env).unwrap();
        assert!(!hit_edited, "member Cargo.toml edit must invalidate");
        assert_eq!(ws_edited.meta.packages[0].version, "0.2.0");

        wait_past_racy_window();
        let _ = load_and_flush(&ws1, &env).unwrap();
        assert!(load_and_flush(&ws1, &env).unwrap().1);

        // 3. Replacing member Cargo.toml with a symlink fails closed (returns None).
        let ext = root.join("ext-cargo.toml");
        std::fs::write(
            &ext,
            "[package]\nname = \"a\"\nversion = \"0.2.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::remove_file(ws1.join("a/Cargo.toml")).unwrap();
        std::os::unix::fs::symlink(ext.as_std_path(), ws1.join("a/Cargo.toml").as_std_path())
            .unwrap();
        wait_past_racy_window();
        assert!(
            load_and_flush(&ws1, &env).is_none(),
            "symlinked member Cargo.toml must fail closed"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_16kib_getdents64_scans_large_dirs_globs_symlinks_and_no_cache_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join("crates/pkg_a/src/bin")).unwrap();
        std::fs::create_dir_all(ws.join("crates/pkg_a/tests")).unwrap();
        std::fs::create_dir_all(ws.join("crates/pkg_b/src")).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\"]\n",
        )
        .unwrap();
        std::fs::write(ws.join("Cargo.lock"), "version = 3\n").unwrap();
        std::fs::write(
            ws.join("crates/pkg_a/Cargo.toml"),
            "[package]\nname = \"pkg_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/pkg_a/src/lib.rs"), "pub fn a() {}\n").unwrap();
        std::fs::write(ws.join("crates/pkg_a/src/bin/cli.rs"), "fn main() {}\n").unwrap();
        std::fs::write(
            ws.join("crates/pkg_a/tests/int_a.rs"),
            "#[test] fn t() {}\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("crates/pkg_b/Cargo.toml"),
            "[package]\nname = \"pkg_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/pkg_b/src/lib.rs"), "pub fn b() {}\n").unwrap();

        // Populate >4 KiB of directory entries in pkg_a, pkg_a/src, and crates/
        // so 16 KiB SYS_getdents64 scanning is exercised on realistic large dirs.
        for i in 0..180 {
            std::fs::write(
                ws.join(format!("crates/pkg_a/extra_file_{i:03}_padding_name.txt")),
                b"x",
            )
            .unwrap();
            std::fs::write(
                ws.join(format!("crates/pkg_a/src/mod_{i:03}_padding_name.rs")),
                b"",
            )
            .unwrap();
            std::fs::create_dir(ws.join(format!("crates/non_member_dir_{i:03}_padding"))).unwrap();
        }
        wait_past_racy_window();

        let xdg = root.join("xdg");
        let home = root.join("home");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        let env_cached = isolated_cache_env(&xdg, &home, &[]);
        let env_nocache = isolated_cache_env(&xdg, &home, &[("VCI_CARGO_PROBE_CACHE", "0")]);

        let (ws_cached, hit_cold) = load_and_flush(&ws, &env_cached).unwrap();
        assert!(!hit_cold);
        let (ws_warm, hit_warm) = load_and_flush(&ws, &env_cached).unwrap();
        assert!(hit_warm);
        let (ws_nocache, hit_nocache) = load_and_flush(&ws, &env_nocache).unwrap();
        assert!(!hit_nocache);

        assert_eq!(
            serde_json::to_value(&ws_cached.meta).unwrap(),
            serde_json::to_value(&ws_warm.meta).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&ws_cached.meta).unwrap(),
            serde_json::to_value(&ws_nocache.meta).unwrap()
        );
        assert_eq!(ws_cached.meta.packages.len(), 2);
        let a_targets = target_names(&ws_cached, "pkg_a");
        assert!(a_targets.contains(&(vec!["lib".into()], "pkg_a".into())));
        assert!(a_targets.contains(&(vec!["bin".into()], "cli".into())));
        assert!(a_targets.contains(&(vec!["test".into()], "int_a".into())));

        // Symlinked directory inside glob base must fail closed.
        let ext_dir = root.join("ext_pkg");
        std::fs::create_dir_all(&ext_dir).unwrap();
        std::os::unix::fs::symlink(
            ext_dir.as_std_path(),
            ws.join("crates/sym_pkg").as_std_path(),
        )
        .unwrap();
        assert!(
            load_and_flush(&ws, &env_nocache).is_none(),
            "glob scan must fail closed on symlinked entry"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn wave_stamp_parent_fd_probe_live_parity_symlink_hop_enoent_mutable_and_recheck() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let xdg = root.join("xdg");
        let home = root.join("home");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let ws1 = root.join("w1");
        let ws2 = root.join("w2");
        for ws in [&ws1, &ws2] {
            std::fs::create_dir_all(ws.join("a/src")).unwrap();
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
            std::fs::write(ws.join("Cargo.lock"), "version = 4\n").unwrap();
        }
        let env = isolated_cache_env(&xdg, &home, &[]);
        let recheck_env = isolated_cache_env(&xdg, &home, &[("VCI_PLAN_RECHECK", "1")]);

        // Outside any active wave, `resolve_wave_stamp_parent_fd` returns None.
        assert!(resolve_wave_stamp_parent_fd(ws1.join("Cargo.toml").as_std_path()).is_none());

        let baseline_file = WaveStampLstat::probe_live(ws1.join("Cargo.toml").as_std_path());
        let baseline_dir = WaveStampLstat::probe_live(ws1.join("a").as_std_path());
        let baseline_missing = WaveStampLstat::probe_live(ws1.join("does-not-exist").as_std_path());
        assert!(matches!(baseline_file, WaveStampLstat::RegularFile(_)));
        assert!(matches!(baseline_dir, WaveStampLstat::Dir(_)));
        assert_eq!(baseline_missing, WaveStampLstat::NotFound);

        {
            let _g1 = super::super::CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &env);
            let _g2 = super::super::CargoWaveGuard::enter(&ws2, OsStr::new("cargo"), &env);

            // Both sibling workspaces share the same wave parent dir_fd (`root`).
            let p1 = ws1.join("a/Cargo.toml");
            let p2 = ws2.join("a/Cargo.toml");
            let (fd1, rel1) = resolve_wave_stamp_parent_fd(p1.as_std_path()).unwrap();
            let (fd2, rel2) = resolve_wave_stamp_parent_fd(p2.as_std_path()).unwrap();
            assert!(Arc::ptr_eq(&fd1, &fd2), "siblings must share one parent fd");
            assert_eq!(rel1, b"w1/a/Cargo.toml");
            assert_eq!(rel2, b"w2/a/Cargo.toml");

            // Exact StatFingerprint parity with AT_FDCWD.
            assert_eq!(
                WaveStampLstat::probe_live(ws1.join("Cargo.toml").as_std_path()),
                baseline_file
            );
            assert_eq!(
                WaveStampLstat::probe_live(ws1.join("a").as_std_path()),
                baseline_dir
            );
            assert_eq!(
                WaveStampLstat::probe_live(ws1.join("does-not-exist").as_std_path()),
                WaveStampLstat::NotFound
            );

            // Mutable-file edit is observed live via `fstatat`.
            std::fs::write(
                ws1.join("Cargo.toml"),
                "[workspace]\nresolver = \"2\"\nmembers = [\"a\"]\n# mutated\n",
            )
            .unwrap();
            let edited = WaveStampLstat::probe_live(ws1.join("Cargo.toml").as_std_path());
            assert_ne!(edited, baseline_file);
            assert!(matches!(edited, WaveStampLstat::RegularFile(_)));

            // Replacing `ws2` itself with a symlink is caught by parent-fd
            // `fstatat(AT_SYMLINK_NOFOLLOW)` because the shared fd stays strictly
            // above `ws2`.
            let ws2_moved = root.join("w2_moved");
            std::fs::rename(&ws2, &ws2_moved).unwrap();
            std::os::unix::fs::symlink(ws2_moved.as_std_path(), ws2.as_std_path()).unwrap();
            assert_eq!(
                WaveStampLstat::probe_live(ws2.as_std_path()),
                WaveStampLstat::Other
            );

            // Under VCI_PLAN_RECHECK=1, parent_dir_fd must be strictly bypassed.
            let _gr = super::super::CargoWaveGuard::enter(&ws1, OsStr::new("cargo"), &recheck_env);
            assert!(resolve_wave_stamp_parent_fd(ws1.join("Cargo.toml").as_std_path()).is_none());
            assert_eq!(
                WaveStampLstat::probe_live(ws2.as_std_path()),
                WaveStampLstat::Other
            );
        }

        // After wave exit, parent_dir_fds must be evicted.
        assert!(resolve_wave_stamp_parent_fd(ws1.join("Cargo.toml").as_std_path()).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_opened_regular_file_opt_stat_32k_boundaries_and_non_regular_rejection() {
        use std::os::unix::io::AsRawFd as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());

        for (name, c_name, size) in [
            ("small.txt", c"small.txt", 128usize),
            ("exact_32k.txt", c"exact_32k.txt", FAST_SMALL_FILE_READ_BUF),
            (
                "over_32k.txt",
                c"over_32k.txt",
                FAST_SMALL_FILE_READ_BUF + 4096,
            ),
        ] {
            let content = "x".repeat(size);
            std::fs::write(root.join(name), &content).unwrap();
            let dir_f = std::fs::File::open(root.as_std_path()).unwrap();

            // `need_stat = false, known_regular = true` elides fstat on < 32 KiB
            // and still falls back cleanly at >= 32 KiB.
            let (text_no_stat, stat_none) = read_regular_file_at_no_symlink_to_string_opt_stat(
                dir_f.as_raw_fd(),
                c_name,
                false,
                true,
            )
            .unwrap();
            assert_eq!(text_no_stat, content);
            assert!(stat_none.is_none());

            // `need_stat = true` returns exact StatFingerprint.
            let (text_stat, stat_some) = read_regular_file_at_no_symlink_to_string_opt_stat(
                dir_f.as_raw_fd(),
                c_name,
                true,
                true,
            )
            .unwrap();
            assert_eq!(text_stat, content);
            let fp = stat_some.expect("need_stat=true must return StatFingerprint");
            assert_eq!(fp.size, size as u64);
        }

        // Symlink, directory, and FIFO must all fail closed even when `need_stat = false`.
        let dir_f = std::fs::File::open(root.as_std_path()).unwrap();
        std::os::unix::fs::symlink(
            root.join("small.txt").as_std_path(),
            root.join("sym.txt").as_std_path(),
        )
        .unwrap();
        assert!(
            read_regular_file_at_no_symlink_to_string_opt_stat(
                dir_f.as_raw_fd(),
                c"sym.txt",
                false,
                true
            )
            .is_none()
        );

        std::fs::create_dir(root.join("subdir")).unwrap();
        assert!(
            read_regular_file_at_no_symlink_to_string_opt_stat(
                dir_f.as_raw_fd(),
                c"subdir",
                false,
                true
            )
            .is_none()
        );

        let fifo_path = root.join("pipe.toml");
        let fifo_cstr = std::ffi::CString::new(fifo_path.as_str()).unwrap();
        // SAFETY: `fifo_cstr` is a valid NUL-terminated path string.
        assert_eq!(unsafe { libc::mkfifo(fifo_cstr.as_ptr(), 0o600) }, 0);
        assert!(
            read_regular_file_at_no_symlink_to_string_opt_stat(
                dir_f.as_raw_fd(),
                c"pipe.toml",
                false,
                false
            )
            .is_none()
        );

        // Full direct-workspace load with a FIFO member `Cargo.toml` under
        // `VCI_CARGO_PROBE_CACHE=0` must fail closed immediately without blocking.
        let ws_fifo = make_minimal_ws(&root.join("ws_fifo"));
        std::fs::remove_file(ws_fifo.join("a/Cargo.toml")).unwrap();
        let ws_fifo_cstr = std::ffi::CString::new(ws_fifo.join("a/Cargo.toml").as_str()).unwrap();
        // SAFETY: `ws_fifo_cstr` is a valid NUL-terminated path string.
        assert_eq!(unsafe { libc::mkfifo(ws_fifo_cstr.as_ptr(), 0o600) }, 0);
        let xdg = root.join("xdg_fifo");
        let home = root.join("home_fifo");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        let env_nocache = isolated_cache_env(&xdg, &home, &[("VCI_CARGO_PROBE_CACHE", "0")]);
        assert!(load_and_flush(&ws_fifo, &env_nocache).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn conditional_dir_fstat_elision_need_dir_fp_false_parity_and_explicit_package_stamps() {
        use std::os::unix::io::AsRawFd as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join("a/src")).unwrap();
        std::fs::create_dir_all(ws.join("b/src")).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\"]\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             readme = false\nbuild = false\nautolib = false\nautobins = false\n\
             autoexamples = false\nautotests = false\nautobenches = false\n\n\
             [lib]\npath = \"src/lib.rs\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("a/src/lib.rs"), "pub fn a() -> u32 { 1 }\n").unwrap();
        std::fs::write(
            ws.join("b/Cargo.toml"),
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\nautobins = false\n",
        )
        .unwrap();
        std::fs::write(ws.join("b/src/lib.rs"), "pub fn b() -> u32 { 2 }\n").unwrap();
        std::fs::write(ws.join("Cargo.lock"), "version = 4\n").unwrap();

        // 1) Direct parity between `need_dir_fp = false` and `need_dir_fp = true`
        //    on both `scan_pkg_dir_at_no_symlink_with_options` and `scan_src_dir_at_no_symlink`.
        let ws_f = std::fs::File::open(ws.as_std_path()).unwrap();
        let (pkg_e_false, pkg_fp_false, pkg_f_false) =
            scan_pkg_dir_at_no_symlink_with_options(ws_f.as_raw_fd(), "b", false, None).unwrap();
        let (pkg_e_true, pkg_fp_true, _pkg_f_true) =
            scan_pkg_dir_at_no_symlink_with_options(ws_f.as_raw_fd(), "b", true, None).unwrap();
        assert!(pkg_fp_false.is_none());
        assert!(pkg_fp_true.is_some());
        assert_eq!(pkg_e_false.cargo_toml, pkg_e_true.cargo_toml);
        assert_eq!(pkg_e_false.src, pkg_e_true.src);
        assert_eq!(pkg_e_false.build_rs, pkg_e_true.build_rs);

        let pkg_f = pkg_f_false.unwrap();
        let SrcDirOpenResult::Present {
            entries: src_e_false,
            dir_fp: src_fp_false,
            ..
        } = scan_src_dir_at_no_symlink(pkg_f.as_raw_fd(), EntryKind::Dir, false, None)
        else {
            panic!("expected Present for need_dir_fp = false");
        };
        let SrcDirOpenResult::Present {
            entries: src_e_true,
            dir_fp: src_fp_true,
            ..
        } = scan_src_dir_at_no_symlink(pkg_f.as_raw_fd(), EntryKind::Dir, true, None)
        else {
            panic!("expected Present for need_dir_fp = true");
        };
        assert!(src_fp_false.is_none());
        assert!(src_fp_true.is_some());
        assert_eq!(src_e_false.lib_rs, src_e_true.lib_rs);
        assert_eq!(src_e_false.main_rs, src_e_true.main_rs);
        assert_eq!(src_e_false.bin, src_e_true.bin);

        // Symlinked `src` fails closed even with `need_dir_fp = false`.
        let sym_pkg = root.join("sym_pkg");
        std::fs::create_dir_all(&sym_pkg).unwrap();
        std::os::unix::fs::symlink(
            ws.join("b/src").as_std_path(),
            sym_pkg.join("src").as_std_path(),
        )
        .unwrap();
        let sym_pkg_f = std::fs::File::open(sym_pkg.as_std_path()).unwrap();
        assert!(matches!(
            scan_src_dir_at_no_symlink(sym_pkg_f.as_raw_fd(), EntryKind::Unknown, false, None),
            SrcDirOpenResult::FailClosed
        ));

        // 2) Early racy-stat short-circuit in `DirectStampTracker`.
        // Pin `recorded_at` to the file's own mtime so heavy parallel CPU load
        // cannot push `now_unix_timespec()` past the file's mtime window.
        let racy_fp = stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(ws.join("Cargo.toml").as_std_path()).unwrap(),
        );
        let racy_now = (racy_fp.mtime_sec, racy_fp.mtime_nsec);
        let mut racy_tracker = DirectStampTracker::new_with_recorded_at(&ws, Some(racy_now));
        assert!(racy_tracker.is_cacheable());
        racy_tracker.record_file(&ws.join("Cargo.toml"), racy_fp);
        assert!(
            !racy_tracker.is_cacheable(),
            "racy file stamp must immediately disable cacheability so subsequent scans skip fstat"
        );

        // 3) End-to-end cached workspace stamps elide `DirStrict` for explicit
        //    package `a` and for `b/src` (`autobins = false`), while preserving
        //    sound invalidation when `b/src/lib.rs` is deleted or symlinked.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let xdg = root.join("xdg");
        let home = root.join("home");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        let env = isolated_cache_env(&xdg, &home, &[]);

        let (ws_cold, from_cache) = load_and_flush(&ws, &env).expect("cold load must succeed");
        assert!(!from_cache);
        assert_eq!(ws_cold.meta.packages.len(), 2);

        let cache_dir = xdg.join("vci").join(CARGO_DIRECT_WORKSPACE_CACHE_BUCKET);
        let key = direct_workspace_cache_key(&ws);
        let entry = read_checked_direct_workspace_entry(&cache_dir, &key)
            .expect("explicit-target workspace must cache cleanly");
        assert!(
            !entry
                .stamps
                .iter()
                .any(|(r, k)| r == "a" && matches!(k, DirectStampKind::DirStrict(_))),
            "fully explicit package `a` must not require DirStrict on pkg_dir: {:?}",
            entry.stamps
        );
        assert!(
            !entry
                .stamps
                .iter()
                .any(|(r, k)| r == "b/src" && matches!(k, DirectStampKind::DirStrict(_))),
            "autobins=false package `b` must not require DirStrict on b/src: {:?}",
            entry.stamps
        );

        // Warm hit succeeds.
        let (_, from_cache_warm) = load_and_flush(&ws, &env).expect("warm load must succeed");
        assert!(from_cache_warm);

        // Removing `b/src/lib.rs` must invalidate the warm cache soundly.
        std::fs::remove_file(ws.join("b/src/lib.rs")).unwrap();
        let now2 = now_unix_timespec().unwrap();
        assert!(
            !validate_direct_workspace_cache_entry(&ws, &entry, now2, None),
            "removing b/src/lib.rs must invalidate cached workspace even without DirStrict on b/src"
        );
    }

    #[cfg(unix)]
    #[test]
    fn stat_free_pread64_read_opened_regular_fd_fast_boundaries_and_non_regular_rejection() {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());

        for (name, len) in [
            ("empty.bin", 0usize),
            ("small.bin", 17usize),
            ("under_32k.bin", 32_767usize),
            ("exact_32k.bin", 32_768usize),
            ("over_32k.bin", 32_769usize),
            ("large_80k.bin", 80_000usize),
        ] {
            let payload: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(31) % 251) as u8).collect();
            let p = root.join(name);
            std::fs::write(&p, &payload).unwrap();

            for need_stat in [false, true] {
                for known_regular in [false, true] {
                    let mut f = std::fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                        .open(p.as_std_path())
                        .unwrap();
                    let (got, stat) =
                        read_opened_regular_fd_fast(&mut f, need_stat, known_regular).unwrap();
                    assert_eq!(got, payload, "mismatch for {name} need_stat={need_stat}");
                    assert_eq!(stat.is_some(), need_stat);
                    if let Some(st) = stat {
                        assert_eq!(st.size, len as u64);
                    }
                }
            }
        }

        // Symlink must fail with ELOOP at open (`O_NOFOLLOW`).
        let sym = root.join("sym.bin");
        std::os::unix::fs::symlink(root.join("small.bin").as_std_path(), sym.as_std_path())
            .unwrap();
        assert!(
            read_regular_file_no_symlink_to_string_opt_stat(sym.as_std_path(), false).is_none()
        );

        // Directory must fail with InvalidInput (`EISDIR` from `pread64`).
        let dir = root.join("sub");
        std::fs::create_dir(&dir).unwrap();
        let mut dir_f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir.as_std_path())
            .unwrap();
        let dir_err = read_opened_regular_fd_fast(&mut dir_f, false, false).unwrap_err();
        assert_eq!(dir_err.kind(), std::io::ErrorKind::InvalidInput);

        // FIFO with an active open writer that has written buffered bytes MUST
        // fail closed via `pread64 -> ESPIPE` without reading the pipe bytes.
        let fifo = root.join("buffered.fifo");
        let fifo_cstr = std::ffi::CString::new(fifo.as_str()).unwrap();
        // SAFETY: `fifo_cstr` is a valid NUL-terminated path string.
        assert_eq!(unsafe { libc::mkfifo(fifo_cstr.as_ptr(), 0o600) }, 0);
        let mut reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(fifo.as_std_path())
            .unwrap();
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(fifo.as_std_path())
            .unwrap();
        writer.write_all(b"[package]\nname = \"trap\"\n").unwrap();
        let fifo_err = read_opened_regular_fd_fast(&mut reader, false, false).unwrap_err();
        assert_eq!(fifo_err.kind(), std::io::ErrorKind::InvalidInput);

        // Character devices (`/dev/null` -> n == 0, `/dev/zero` -> n == 32768)
        // must hit the boundary `fstat` guard and be rejected as non-regular.
        for dev in ["/dev/null", "/dev/zero"] {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(dev)
            {
                let err = read_opened_regular_fd_fast(&mut f, false, false).unwrap_err();
                assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "dev={dev}");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn warm_member_dir_absent_child_folding_invalidation_racy_mtime_and_mutable_file_safety() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join("a/src")).unwrap();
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
        std::fs::write(ws.join("a/src/lib.rs"), "pub fn f() -> u32 { 1 }\n").unwrap();
        std::fs::write(ws.join("Cargo.lock"), "version = 4\n").unwrap();

        std::thread::sleep(std::time::Duration::from_millis(1100));

        let root_fp = stat_fingerprint_from_meta(&std::fs::symlink_metadata(&ws).unwrap());
        let root_toml_fp =
            stat_fingerprint_from_meta(&std::fs::symlink_metadata(ws.join("Cargo.toml")).unwrap());
        let member_a_fp =
            stat_fingerprint_from_meta(&std::fs::symlink_metadata(ws.join("a")).unwrap());
        let member_a_toml_fp = stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(ws.join("a/Cargo.toml")).unwrap(),
        );
        let member_src_fp =
            stat_fingerprint_from_meta(&std::fs::symlink_metadata(ws.join("a/src")).unwrap());

        let now = now_unix_timespec().unwrap();
        // Deliberately place absent child stamps BEFORE their parent `DirStrict`
        // stamps to verify two-phase warm member-dir folding regardless of order.
        let base_stamps = vec![
            (".cargo".to_owned(), DirectStampKind::Absent),
            (".cargo/config.toml".to_owned(), DirectStampKind::Absent),
            ("a/build.rs".to_owned(), DirectStampKind::Absent),
            ("a/tests".to_owned(), DirectStampKind::Absent),
            ("a/benches".to_owned(), DirectStampKind::Absent),
            ("a/examples".to_owned(), DirectStampKind::Absent),
            ("a/src/bin".to_owned(), DirectStampKind::Absent),
            ("a/src/main.rs".to_owned(), DirectStampKind::Absent),
            ("a/src/lib.rs".to_owned(), DirectStampKind::RegularFile),
            ("".to_owned(), DirectStampKind::DirStrict(root_fp.clone())),
            (
                "Cargo.toml".to_owned(),
                DirectStampKind::File(root_toml_fp.clone()),
            ),
            (
                "a".to_owned(),
                DirectStampKind::DirStrict(member_a_fp.clone()),
            ),
            (
                "a/Cargo.toml".to_owned(),
                DirectStampKind::File(member_a_toml_fp.clone()),
            ),
            (
                "a/src".to_owned(),
                DirectStampKind::DirStrict(member_src_fp.clone()),
            ),
        ];
        let make_entry =
            |rec: (i64, u32), stamps: Vec<(String, DirectStampKind)>| DirectWorkspaceCacheEntry {
                workspace_root: ws.as_str().to_owned(),
                is_standalone: false,
                recorded_at_sec: rec.0,
                recorded_at_nsec: rec.1,
                meta: Metadata {
                    packages: Vec::new(),
                    workspace_members: Vec::new(),
                    workspace_root: ws.as_str().to_owned(),
                    target_directory: ws.join("target").as_str().to_owned(),
                },
                stamps,
                root_snapshot: None,
            };
        let base_entry = make_entry(now, base_stamps.clone());

        let env = isolated_cache_env(&root.join("xdg"), &root.join("home"), &[]);
        let recheck_env = isolated_cache_env(
            &root.join("xdg"),
            &root.join("home"),
            &[("VCI_PLAN_RECHECK", "1")],
        );

        // 1) Normal warm wave: validates cleanly and folds absent children under
        //    verified non-racy `DirStrict` parents without live-probing them.
        {
            let _g = super::super::CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &env);
            assert!(validate_direct_workspace_cache_entry(
                &ws,
                &base_entry,
                now,
                Some(&root_fp),
            ));
            // Folded absent children must NOT have been individually probed into `stamp_lstats`.
            for folded in [
                ".cargo",
                ".cargo/config.toml",
                "a/build.rs",
                "a/tests",
                "a/benches",
                "a/examples",
                "a/src/bin",
                "a/src/main.rs",
            ] {
                assert!(
                    !super::super::cargo_probe_wave()
                        .contains_stamp_lstat(ws.join(folded).as_std_path()),
                    "expected `{folded}` to fold into verified parent DirStrict without live probe"
                );
            }
            // Regression check for `has_any_stamp_under_root`: `a` and `Cargo.toml`
            // are children under `ws`, so it must return `true` even if `ws` itself
            // is also present in `stamp_lstats`.
            assert!(super::super::wave_has_any_stamp_under_root(
                ws.as_std_path()
            ));
        }

        // 2) Same-second / racy mtime on member directory `a` MUST fail closed.
        {
            let racy_recorded_entry = make_entry(
                (member_a_fp.mtime_sec, member_a_fp.mtime_nsec),
                base_stamps.clone(),
            );
            let _g = super::super::CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &env);
            assert!(
                !validate_direct_workspace_cache_entry(
                    &ws,
                    &racy_recorded_entry,
                    now,
                    Some(&root_fp),
                ),
                "racy recorded_at on member dir must fail closed"
            );
            let racy_now = (member_a_fp.mtime_sec, member_a_fp.mtime_nsec);
            assert!(
                !validate_direct_workspace_cache_entry(&ws, &base_entry, racy_now, Some(&root_fp)),
                "same-second live mtime on member dir must fail closed"
            );
        }

        // 3) `VCI_PLAN_RECHECK=1` validates via live probes with zero folding.
        {
            let _gr = super::super::CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &recheck_env);
            assert!(validate_direct_workspace_cache_entry(
                &ws,
                &base_entry,
                now,
                Some(&root_fp),
            ));
        }

        // 4) Editing mutable `a/Cargo.toml` in-place (without altering `a`'s dir
        //    mtime!) MUST invalidate because `File` stamps are NEVER folded.
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n# edited\n",
        )
        .unwrap();
        let after_edit = now_unix_timespec().unwrap();
        assert_eq!(
            stat_fingerprint_from_meta(&std::fs::symlink_metadata(ws.join("a")).unwrap()),
            member_a_fp,
            "in-place Cargo.toml edit leaves parent member dir mtime unchanged"
        );
        {
            let _g = super::super::CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &env);
            assert!(
                !validate_direct_workspace_cache_entry(
                    &ws,
                    &base_entry,
                    after_edit,
                    Some(&root_fp),
                ),
                "mutable Cargo.toml edit must never be folded into parent member dir"
            );
        }
        // Restore `a/Cargo.toml` + update `entry_for_creation`'s `a/Cargo.toml` stamp for
        // absent-child creation tests below.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let restored_a_toml_fp = stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(ws.join("a/Cargo.toml")).unwrap(),
        );
        let mut creation_stamps = base_stamps;
        for (rel, kind) in &mut creation_stamps {
            if rel == "a/Cargo.toml" {
                *kind = DirectStampKind::File(restored_a_toml_fp.clone());
            }
        }
        let now_before_create = now_unix_timespec().unwrap();
        let mut entry_for_creation = make_entry(now_before_create, creation_stamps);

        // 5) Creating an absent `a/build.rs` invalidates via member dir `a`'s `DirStrict`.
        std::fs::write(ws.join("a/build.rs"), "fn main() {}\n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let now_after_build_rs = now_unix_timespec().unwrap();
        {
            let _g = super::super::CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &env);
            assert!(
                !validate_direct_workspace_cache_entry(
                    &ws,
                    &entry_for_creation,
                    now_after_build_rs,
                    Some(&root_fp),
                ),
                "creating absent a/build.rs must invalidate folded member dir"
            );
        }

        // Refresh `a`'s DirStrict after removing `a/build.rs`, then create `a/tests/`.
        std::fs::remove_file(ws.join("a/build.rs")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let refreshed_a_fp =
            stat_fingerprint_from_meta(&std::fs::symlink_metadata(ws.join("a")).unwrap());
        for (rel, kind) in &mut entry_for_creation.stamps {
            if rel == "a" {
                *kind = DirectStampKind::DirStrict(refreshed_a_fp.clone());
            }
        }
        let now_before_tests = now_unix_timespec().unwrap();
        entry_for_creation.recorded_at_sec = now_before_tests.0;
        entry_for_creation.recorded_at_nsec = now_before_tests.1;

        std::fs::create_dir(ws.join("a/tests")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let now_after_tests = now_unix_timespec().unwrap();
        {
            let _g = super::super::CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &env);
            assert!(
                !validate_direct_workspace_cache_entry(
                    &ws,
                    &entry_for_creation,
                    now_after_tests,
                    Some(&root_fp),
                ),
                "creating absent a/tests/ must invalidate folded member dir"
            );
        }

        // 6) Replacing member dir `a` with a symlink MUST fail closed.
        let real_a = root.join("real_a_outside");
        std::fs::rename(ws.join("a"), &real_a).unwrap();
        std::os::unix::fs::symlink(real_a.as_std_path(), ws.join("a").as_std_path()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let now_after_sym = now_unix_timespec().unwrap();
        {
            let _g = super::super::CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &env);
            assert!(
                !validate_direct_workspace_cache_entry(
                    &ws,
                    &entry_for_creation,
                    now_after_sym,
                    Some(&root_fp),
                ),
                "replacing member dir with a symlink must fail closed"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reused_member_dir_fd_nested_glob_exclude_and_symlink_src_rejection() {
        use std::os::unix::fs::symlink;
        use std::os::unix::io::AsRawFd as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join("crates/alpha/src")).unwrap();
        std::fs::create_dir_all(ws.join("crates/beta/src")).unwrap();
        std::fs::create_dir_all(ws.join("crates/skip_me/src")).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\", \"crates/*\", \"crates/alpha\"]\nexclude = [\"crates/skip_me\"]\n",
        )
        .unwrap();
        // `alpha` disables all package-level auto-discovery with `src/` present
        // so `pkg_dir_needs_strict` elides `fstat(alpha)` and records `DirNonSymlink`.
        std::fs::write(
            ws.join("crates/alpha/Cargo.toml"),
            "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\nedition = \"2021\"\nreadme = false\nbuild = false\nautobins = false\nautoexamples = false\nautotests = false\nautobenches = false\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/alpha/src/lib.rs"), "pub fn a() {}\n").unwrap();
        std::fs::write(
            ws.join("crates/beta/Cargo.toml"),
            "[package]\nname = \"beta\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/beta/src/lib.rs"), "pub fn b() {}\n").unwrap();
        std::fs::write(
            ws.join("crates/skip_me/Cargo.toml"),
            "[package]\nname = \"skip_me\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/skip_me/src/lib.rs"), "pub fn s() {}\n").unwrap();

        let root_scan = scan_ws_root_dir_no_symlink(ws.as_std_path(), true).unwrap();
        let root_table: toml::Table =
            toml::from_str(&std::fs::read_to_string(ws.join("Cargo.toml")).unwrap()).unwrap();
        let ws_tbl = root_table.get("workspace").unwrap().as_table().unwrap();
        let mut member_dir_fds = MemberDirFds::default();
        let mut tracker = DirectStampTracker::new(&ws);

        let members = resolve_workspace_members(
            &ws,
            &root_table,
            ws_tbl,
            Some(&root_scan),
            &mut member_dir_fds,
            &mut tracker,
        )
        .expect("duplicate glob + explicit member + exclude must resolve cleanly");
        assert_eq!(
            members,
            vec![ws.join("crates/alpha"), ws.join("crates/beta")]
        );
        assert!(
            member_dir_fds.parent_fds.contains_key(&ws.join("crates")),
            "nested parent dir_fd (`crates`) must be retained for member reuse"
        );
        assert!(
            member_dir_fds
                .member_fds
                .contains_key(&ws.join("crates/alpha")),
            "explicit member under workspace.exclude must retain its already-opened member dir_fd"
        );
        assert!(
            !member_dir_fds
                .member_fds
                .contains_key(&ws.join("crates/skip_me")),
            "excluded member dir_fd must be released"
        );

        let member_set: BTreeSet<Utf8PathBuf> = members.iter().cloned().collect();
        let (alpha_pkg, _) = parse_member_package(
            &ws,
            &ws.join("crates/alpha"),
            None,
            None,
            None,
            &member_set,
            false,
            Some(&root_scan),
            &mut member_dir_fds,
            &mut tracker,
        )
        .expect("alpha must parse via reused member_fd");
        assert_eq!(alpha_pkg.name, "alpha");
        assert!(
            matches!(
                tracker.stamps.get("crates/alpha"),
                Some(DirectStampKind::DirNonSymlink)
            ),
            "explicit-auto-disabled member with src/ present must elide DirStrict fstat"
        );

        let (beta_pkg, _) = parse_member_package(
            &ws,
            &ws.join("crates/beta"),
            None,
            None,
            None,
            &member_set,
            false,
            Some(&root_scan),
            &mut member_dir_fds,
            &mut tracker,
        )
        .expect("beta must parse via reused crates/ parent_fd");
        assert_eq!(beta_pkg.name, "beta");
        assert!(matches!(
            tracker.stamps.get("crates/beta"),
            Some(DirectStampKind::DirStrict(_))
        ));

        // Replacing `crates/beta/src` with a symlink MUST fail closed in both
        // `scan_src_dir_at_no_symlink` and `parse_member_package`.
        let ext_src = root.join("external_src");
        std::fs::create_dir_all(&ext_src).unwrap();
        std::fs::write(ext_src.join("lib.rs"), "pub fn ext() {}\n").unwrap();
        std::fs::remove_dir_all(ws.join("crates/beta/src")).unwrap();
        symlink(
            ext_src.as_std_path(),
            ws.join("crates/beta/src").as_std_path(),
        )
        .unwrap();

        let beta_fd = openat_dir_no_symlink(
            member_dir_fds
                .parent_fds
                .get(&ws.join("crates"))
                .unwrap()
                .as_raw_fd(),
            "beta",
        )
        .unwrap();
        assert!(
            matches!(
                scan_src_dir_at_no_symlink(beta_fd.as_raw_fd(), EntryKind::Unknown, false, None),
                SrcDirOpenResult::FailClosed
            ),
            "symlinked src/ must fail closed via O_NOFOLLOW"
        );
        let mut tracker_sym = DirectStampTracker::new(&ws);
        assert!(
            parse_member_package(
                &ws,
                &ws.join("crates/beta"),
                None,
                None,
                None,
                &member_set,
                false,
                Some(&root_scan),
                &mut member_dir_fds,
                &mut tracker_sym,
            )
            .is_none(),
            "parse_member_package must fail closed on symlinked src/"
        );

        // Replacing intermediate `crates` directory with a symlink MUST fail closed.
        let ext_crates = root.join("external_crates");
        std::fs::rename(ws.join("crates"), &ext_crates).unwrap();
        symlink(ext_crates.as_std_path(), ws.join("crates").as_std_path()).unwrap();
        let mut sym_fds = MemberDirFds::default();
        let mut sym_tracker = DirectStampTracker::new(&ws);
        assert!(
            resolve_workspace_members(
                &ws,
                &root_table,
                ws_tbl,
                Some(&root_scan),
                &mut sym_fds,
                &mut sym_tracker,
            )
            .is_none(),
            "symlinked intermediate `crates` directory must fail closed"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn getdents64_32k_uninit_scans_large_workspace_and_auto_target_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join("pkg/src")).unwrap();
        std::fs::create_dir_all(ws.join("pkg/tests")).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"pkg\"]\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("pkg/Cargo.toml"),
            "[package]\nname = \"pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("pkg/src/lib.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();

        // Populate >700 distractor files in workspace root (>24 KiB dirents, >16 KiB)
        // and >1300 files in `pkg/tests/` (>42 KiB dirents, spanning multiple 32 KiB
        // `getdents64` calls).
        for i in 0..720 {
            std::fs::write(ws.join(format!("ws_noise_{i:04}_padding.txt")), b"").unwrap();
        }
        for i in 0..1300 {
            std::fs::write(
                ws.join(format!("pkg/tests/not_rust_{i:04}_padding.txt")),
                b"",
            )
            .unwrap();
        }
        std::fs::write(
            ws.join("pkg/tests/z_final_it.rs"),
            "#[test] fn passes() {}\n",
        )
        .unwrap();

        let scan = scan_ws_root_dir_no_symlink(ws.as_std_path(), true).unwrap();
        assert_eq!(scan.pkg_entries.cargo_toml, Some(EntryKind::Regular));
        assert!(scan.dir_fp.is_some());
        assert!(
            scan.child_entries
                .iter()
                .any(|(n, k)| n == "pkg" && *k == EntryKind::Dir),
            "32 KiB root getdents64 must retain member dir among >700 entries"
        );

        let mut fds = MemberDirFds::default();
        let mut tracker = DirectStampTracker::new(&ws);
        let root_table: toml::Table =
            toml::from_str(&std::fs::read_to_string(ws.join("Cargo.toml")).unwrap()).unwrap();
        let ws_tbl = root_table.get("workspace").unwrap().as_table().unwrap();
        let members = resolve_workspace_members(
            &ws,
            &root_table,
            ws_tbl,
            Some(&scan),
            &mut fds,
            &mut tracker,
        )
        .unwrap();
        assert_eq!(members.len(), 1);

        let member_set: BTreeSet<Utf8PathBuf> = members.iter().cloned().collect();
        let parsed = parse_member_package(
            &ws,
            &ws.join("pkg"),
            None,
            None,
            None,
            &member_set,
            false,
            Some(&scan),
            &mut fds,
            &mut tracker,
        )
        .expect("32 KiB getdents64 multi-batch auto-target scan must succeed");
        assert!(
            parsed
                .0
                .targets
                .iter()
                .any(|t| t.name == "z_final_it" && t.kind.iter().any(|k| k == "test")),
            "multi-batch 32 KiB getdents64 must discover z_final_it among >1300 entries"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn root_target_hint_present_non_symlink_elides_stat_and_rejects_symlink() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join("target")).unwrap();

        let scan = scan_ws_root_dir_no_symlink(ws.as_std_path(), true).unwrap();
        assert_eq!(scan.target, Some(EntryKind::Dir));

        // PresentNonSymlink resolves default target without extra stat.
        assert_eq!(
            resolve_target_dir_with_exists_hint(&ws, &None, &[], RootTargetHint::PresentNonSymlink),
            Some((ws.join("target"), true))
        );
        // CARGO_TARGET_DIR override must still win over PresentNonSymlink hint.
        let custom_td = root.join("custom-target");
        let override_env: ChildEnv =
            Some(vec![("CARGO_TARGET_DIR".into(), custom_td.as_str().into())]);
        assert_eq!(
            resolve_target_dir_with_exists_hint(
                &ws,
                &override_env,
                &[],
                RootTargetHint::PresentNonSymlink
            ),
            Some((custom_td, false))
        );

        // Symlinked `target` yields `OtherOrSymlink` -> `RootTargetHint::Unknown` -> fails closed.
        let ext_target = root.join("ext-target");
        std::fs::rename(ws.join("target"), &ext_target).unwrap();
        symlink(ext_target.as_std_path(), ws.join("target").as_std_path()).unwrap();
        let sym_scan = scan_ws_root_dir_no_symlink(ws.as_std_path(), true).unwrap();
        assert_eq!(sym_scan.target, Some(EntryKind::OtherOrSymlink));
        assert_eq!(
            resolve_target_dir_with_exists_hint(&ws, &None, &[], RootTargetHint::Unknown),
            None,
            "symlinked target dir must fail closed"
        );

        // Backward-compatible deserialization when `target_present_non_symlink` is absent.
        let legacy_json = serde_json::json!({
            "root_stat": {
                "dev": 1, "ino": 2, "size": 4096,
                "mtime_sec": 100, "mtime_nsec": 0,
                "ctime_sec": 100, "ctime_nsec": 0,
                "mode": 16877
            },
            "dot_cargo_absent": true,
            "dot_git": null,
            "target_absent": false,
            "rust_toolchain_plain_absent": true,
            "rust_toolchain_toml": null,
            "cargo_lock": null
        });
        let snap: RootDirSnapshot = serde_json::from_value(legacy_json).unwrap();
        assert!(!snap.target_present_non_symlink);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn workspace_dir_fd_handoff_pre_dir_fp_and_cross_ws_wave_stamp_seeding() {
        use std::os::unix::fs::symlink;
        use std::os::unix::io::AsRawFd as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        let xdg = root.join("xdg");
        std::fs::create_dir_all(ws.join("crates/alpha/src/custom")).unwrap();
        std::fs::create_dir_all(ws.join("crates/alpha/tests/integration")).unwrap();
        std::fs::create_dir_all(ws.join("crates/beta/src")).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();

        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\", \"crates/alpha\"]\n",
        )
        .unwrap();
        std::fs::write(ws.join("Cargo.lock"), "version = 4\n").unwrap();
        std::fs::write(
            ws.join("crates/alpha/Cargo.toml"),
            r#"[package]
name = "alpha"
version = "0.1.0"
edition = "2021"

[[bin]]
name = "custom_bin"
path = "src/custom/app.rs"

[[test]]
name = "nested_it"
path = "tests/integration/run.rs"
"#,
        )
        .unwrap();
        std::fs::write(ws.join("crates/alpha/src/lib.rs"), "pub fn a() {}\n").unwrap();
        std::fs::write(ws.join("crates/alpha/src/custom/app.rs"), "fn main() {}\n").unwrap();
        std::fs::write(
            ws.join("crates/alpha/tests/integration/run.rs"),
            "#[test]\nfn ok() {}\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("crates/beta/Cargo.toml"),
            "[package]\nname = \"beta\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/beta/src/lib.rs"), "pub fn b() {}\n").unwrap();

        // 1) Verify `pre_dir_fp` forwarding on `scan_opened_pkg_dir_no_symlink` & `scan_src_dir_at_no_symlink`.
        let crates_f = std::fs::File::open(ws.join("crates").as_std_path()).unwrap();
        let expected_alpha_fp = stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(ws.join("crates/alpha").as_std_path()).unwrap(),
        );
        let (alpha_entries, alpha_fp, alpha_f) = scan_pkg_dir_at_no_symlink_with_options(
            crates_f.as_raw_fd(),
            "alpha",
            true,
            Some(expected_alpha_fp.clone()),
        )
        .unwrap();
        assert_eq!(alpha_fp, Some(expected_alpha_fp));
        assert_eq!(alpha_entries.src, Some(EntryKind::Dir));
        let alpha_f = alpha_f.unwrap();

        let expected_src_fp = stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(ws.join("crates/alpha/src").as_std_path()).unwrap(),
        );
        let SrcDirOpenResult::Present {
            entries: src_entries,
            dir_fp: src_fp,
            ..
        } = scan_src_dir_at_no_symlink(
            alpha_f.as_raw_fd(),
            EntryKind::Dir,
            true,
            Some(expected_src_fp.clone()),
        )
        else {
            panic!("expected Present");
        };
        assert_eq!(src_fp, Some(expected_src_fp));
        assert_eq!(src_entries.lib_rs, Some(EntryKind::Regular));

        // 2) Verify `no_symlinks_under_at_fd` and `record_absent_target_candidate_at_fd` chain `alpha_f`.
        let mut tracker = DirectStampTracker::new(&ws);
        assert!(
            no_symlinks_under_at_fd(
                &ws.join("crates/alpha"),
                Some(&alpha_f),
                &ws.join("crates/alpha/src/custom"),
                &mut tracker,
            )
            .is_some()
        );
        record_absent_target_candidate_at_fd(
            &ws.join("crates/alpha"),
            Some(&alpha_f),
            &ws.join("crates/alpha/missing_dir/nested/main.rs"),
            &mut tracker,
        );
        assert!(
            tracker.stamps.contains_key("crates/alpha/missing_dir"),
            "shallowest absent ancestor must be recorded via dir_fd fstatat"
        );

        // Symlinked intermediate dir must fail closed under `no_symlinks_under_at_fd`.
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        symlink(
            outside.as_std_path(),
            ws.join("crates/alpha/src/sym_sub").as_std_path(),
        )
        .unwrap();
        assert!(
            no_symlinks_under_at_fd(
                &ws.join("crates/alpha"),
                Some(&alpha_f),
                &ws.join("crates/alpha/src/sym_sub"),
                &mut tracker,
            )
            .is_none(),
            "symlinked intermediate dir must fail closed under dir_fd handoff"
        );
        std::fs::remove_file(ws.join("crates/alpha/src/sym_sub").as_std_path()).unwrap();
        // Wait past the racy-mtime/ctime second boundary so DirectStampTracker finalizes.
        std::thread::sleep(std::time::Duration::from_millis(1100));

        // 3) Full direct discovery inside an active wave seeds verified cold-scan stamps.
        let env = base_test_env(&[("XDG_CACHE_HOME", xdg.as_str())]);
        let _wave = crate::cargo::CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &env);
        let adapter = CargoAdapter::new(&ws);
        let ctx = adapter.shared_ctx(&env);
        let loaded = try_load_direct_workspace(&adapter, &env, &ctx)
            .expect("direct workspace discovery must succeed");
        assert_eq!(loaded.meta.packages.len(), 2);
        assert!(
            lookup_wave_stamp_regular_file(ws.join("Cargo.toml").as_std_path()).is_some(),
            "cold direct workspace scan must seed root Cargo.toml into WaveStampState"
        );
        assert!(
            lookup_wave_stamp_regular_file(ws.join("crates/alpha/Cargo.toml").as_std_path())
                .is_some(),
            "cold direct workspace scan must seed member Cargo.toml into WaveStampState"
        );
        assert!(
            lookup_wave_stamp_dir(ws.join("crates").as_std_path()).is_some(),
            "cold direct workspace scan must seed glob base_dir into WaveStampState"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn getdents64_64k_buffer_handles_large_dir_and_reuses_wave_root_dir_fp() {
        assert_eq!(GETDENTS64_BUF_U64S, 8192);
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("large-ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("Cargo.toml"), "[workspace]\nmembers = []\n").unwrap();
        // > 2200 entries (> 70 KiB dirents) exercises multi-batch 64 KiB `getdents64`.
        for i in 0..2200u32 {
            std::fs::write(ws.join(format!("entry_{i:04}_padding_name.txt")), b"").unwrap();
        }
        std::fs::create_dir_all(ws.join("z_last_member")).unwrap();

        let env = ChildEnv::default();
        let _wave = crate::cargo::CargoWaveGuard::enter(&ws, OsStr::new("cargo"), &env);
        let expected_fp =
            crate::cache_util::stat_fingerprint_from_meta(&std::fs::symlink_metadata(&ws).unwrap());
        crate::cargo::seed_wave_stamp_lstat(
            ws.as_std_path(),
            crate::cargo::WaveStampLstat::Dir(expected_fp.clone()),
        );
        let scan = scan_ws_root_dir_no_symlink(ws.as_std_path(), true)
            .expect("64 KiB multi-batch root scan must succeed");
        assert_eq!(scan.dir_fp, Some(expected_fp));
        assert_eq!(scan.pkg_entries.cargo_toml, Some(EntryKind::Regular));
        assert!(
            scan.child_entries
                .iter()
                .any(|(name, kind)| name == "z_last_member" && *kind == EntryKind::Dir),
            "64 KiB multi-batch getdents64 must preserve trailing member directory"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn glob_and_exclude_member_discovery_forwards_manifest_pre_stat_and_rejects_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("glob-ws");
        std::fs::create_dir_all(ws.join("crates/alpha/src")).unwrap();
        std::fs::create_dir_all(ws.join("crates/beta/src")).unwrap();
        std::fs::create_dir_all(ws.join("crates/skip/src")).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\"]\nexclude = [\"crates/skip\"]\n",
        )
        .unwrap();
        for pkg in ["alpha", "beta", "skip"] {
            std::fs::write(
                ws.join(format!("crates/{pkg}/Cargo.toml")),
                format!("[package]\nname = \"{pkg}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
            )
            .unwrap();
            std::fs::write(
                ws.join(format!("crates/{pkg}/src/lib.rs")),
                "pub fn f() {}\n",
            )
            .unwrap();
        }

        let root_scan = scan_ws_root_dir_no_symlink(ws.as_std_path(), true).unwrap();
        let ws_toml: toml::Table =
            toml::from_str(&std::fs::read_to_string(ws.join("Cargo.toml")).unwrap()).unwrap();
        let ws_tbl = ws_toml.get("workspace").unwrap().as_table().unwrap();
        let mut member_dir_fds = MemberDirFds::default();
        let mut tracker = DirectStampTracker::new(&ws);
        let members = resolve_workspace_members(
            &ws,
            &ws_toml,
            ws_tbl,
            Some(&root_scan),
            &mut member_dir_fds,
            &mut tracker,
        )
        .expect("glob + exclude workspace members must resolve");
        assert_eq!(members.len(), 2);
        assert!(members.contains(&ws.join("crates/alpha")));
        assert!(members.contains(&ws.join("crates/beta")));
        assert!(!members.contains(&ws.join("crates/skip")));

        // `resolve_workspace_members` must have captured member Cargo.toml
        // `StatFingerprint`s into `member_manifest_stats` for zero-fstat handoff.
        for pkg in ["alpha", "beta"] {
            let manifest = ws.join(format!("crates/{pkg}/Cargo.toml"));
            let expected = crate::cache_util::stat_fingerprint_from_meta(
                &std::fs::symlink_metadata(&manifest).unwrap(),
            );
            assert_eq!(
                member_dir_fds.member_manifest_stats.get(&manifest),
                Some(&expected),
                "glob member {pkg}/Cargo.toml must capture pre_stat into MemberDirFds"
            );
        }

        // Consuming `member_manifest_stats` inside `parse_member_package` succeeds
        // and produces the expected package targets.
        let member_set: BTreeSet<Utf8PathBuf> = members.iter().cloned().collect();
        let (alpha_pkg, _) = parse_member_package(
            &ws,
            &ws.join("crates/alpha"),
            None,
            None,
            None,
            &member_set,
            false,
            Some(&root_scan),
            &mut member_dir_fds,
            &mut tracker,
        )
        .expect("parse_member_package with forwarded pre_stat must succeed");
        assert_eq!(alpha_pkg.name, "alpha");
        assert!(
            !member_dir_fds
                .member_manifest_stats
                .contains_key(&ws.join("crates/alpha/Cargo.toml")),
            "parse_member_package must consume pre_stat from MemberDirFds"
        );

        // Symlinked member Cargo.toml must still fail closed.
        let real_toml = root.join("external-Cargo.toml");
        std::fs::write(
            &real_toml,
            "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::remove_file(ws.join("crates/alpha/Cargo.toml")).unwrap();
        std::os::unix::fs::symlink(&real_toml, ws.join("crates/alpha/Cargo.toml")).unwrap();
        let mut sym_fds = MemberDirFds::default();
        let mut sym_tracker = DirectStampTracker::new(&ws);
        assert!(
            resolve_workspace_members(
                &ws,
                &ws_toml,
                ws_tbl,
                Some(&root_scan),
                &mut sym_fds,
                &mut sym_tracker
            )
            .is_none(),
            "symlinked member Cargo.toml must fail closed"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn batch_disjoint_reads_plan_snapshot_lstat_and_bypasses_under_recheck() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join("a/src")).unwrap();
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
        std::fs::write(ws.join("a/src/lib.rs"), "pub fn ok() {}\n").unwrap();

        let ws_fp = crate::cache_util::stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(ws.as_std_path()).unwrap(),
        );
        let a_fp = crate::cache_util::stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(ws.join("a").as_std_path()).unwrap(),
        );
        let toml_fp = crate::cache_util::stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(ws.join("Cargo.toml").as_std_path()).unwrap(),
        );
        let future_ts = (ws_fp.mtime_sec.saturating_add(60), 0);

        let entry = DirectWorkspaceCacheEntry {
            workspace_root: ws.as_str().to_owned(),
            is_standalone: false,
            recorded_at_sec: future_ts.0,
            recorded_at_nsec: future_ts.1,
            meta: Metadata {
                packages: Vec::new(),
                workspace_members: Vec::new(),
                workspace_root: ws.to_string(),
                target_directory: ws.join("target").to_string(),
            },
            root_snapshot: None,
            stamps: vec![
                (String::new(), DirectStampKind::DirStrict(ws_fp.clone())),
                ("a".into(), DirectStampKind::DirStrict(a_fp.clone())),
                ("Cargo.toml".into(), DirectStampKind::File(toml_fp.clone())),
                ("missing.rs".into(), DirectStampKind::Absent),
            ],
        };

        let env: ChildEnv = None;
        let recheck_env: ChildEnv = Some(vec![("VCI_PLAN_RECHECK".into(), "1".into())]);

        {
            let _snap = crate::cache_util::TestPlanSnapshotWaveGuard::enter();
            let _wg = crate::cargo::CargoWaveGuard::enter(&ws, std::ffi::OsStr::new("cargo"), &env);

            // Seed PlanSnapshotLstat with `a` as a regular file (divergent from live dir)
            // to prove `batch_disjoint` consults PlanSnapshotLstat when `!recheck`.
            let mut fake_reg = a_fp.clone();
            fake_reg.mode = (fake_reg.mode & !libc::S_IFMT) | libc::S_IFREG;
            crate::cache_util::record_plan_snapshot_non_symlink_lstat(
                ws.join("a").as_std_path(),
                &fake_reg,
            );

            assert!(
                !validate_direct_workspace_cache_entry_with_pending(
                    &ws,
                    &entry,
                    future_ts,
                    Some(&ws_fp),
                    None,
                    None,
                ),
                "batch_disjoint must observe PlanSnapshotLstat during active plan snapshot wave"
            );

            // Under `VCI_PLAN_RECHECK=1`, PlanSnapshotLstat must be strictly bypassed and
            // the live directory stat must validate cleanly.
            let ok_recheck = {
                let _rg = crate::cargo::CargoWaveGuard::enter(
                    &ws,
                    std::ffi::OsStr::new("cargo"),
                    &recheck_env,
                );
                validate_direct_workspace_cache_entry_with_pending(
                    &ws,
                    &entry,
                    future_ts,
                    Some(&ws_fp),
                    None,
                    None,
                )
            };
            assert!(
                ok_recheck,
                "VCI_PLAN_RECHECK=1 must bypass PlanSnapshotLstat in batch_disjoint"
            );
            crate::cargo::evict_cargo_process_wave_lstats();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_src_dir_at_no_symlink_reuses_member_dir_fd_and_handles_targets_and_symlinks() {
        use std::os::unix::io::AsRawFd as _;

        let td = tempfile::tempdir().unwrap();
        let ws = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/a\", \"crates/b\"]\n",
        )
        .unwrap();

        // Member `a`: `lib.rs`, `src/bin/tool.rs`, and inferred `[[bin]] name = "cli"`
        // (`src/bin/cli/main.rs`) with `autobins = true`.
        let a_dir = ws.join("crates/a");
        std::fs::create_dir_all(a_dir.join("src/bin/cli")).unwrap();
        std::fs::write(
            a_dir.join("Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[[bin]]\nname = \"cli\"\n",
        )
        .unwrap();
        std::fs::write(a_dir.join("src/lib.rs"), "pub fn a() {}\n").unwrap();
        std::fs::write(a_dir.join("src/bin/tool.rs"), "fn main() {}\n").unwrap();
        std::fs::write(a_dir.join("src/bin/cli/main.rs"), "fn main() {}\n").unwrap();

        // Member `b`: `autobins = false` with only `src/lib.rs`.
        let b_dir = ws.join("crates/b");
        std::fs::create_dir_all(b_dir.join("src")).unwrap();
        std::fs::write(
            b_dir.join("Cargo.toml"),
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2024\"\nautobins = false\n",
        )
        .unwrap();
        std::fs::write(b_dir.join("src/lib.rs"), "pub fn b() {}\n").unwrap();

        // Direct unit check on `probe_src_dir_at_no_symlink` via open member dir-fd.
        let (_, _, a_fd_opt) = scan_pkg_dir_no_symlink(a_dir.as_std_path()).unwrap();
        let a_fd = a_fd_opt.unwrap();
        let expected_src_fp = stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(a_dir.join("src").as_std_path()).unwrap(),
        );
        let SrcDirOpenResult::Present {
            entries: a_entries,
            dir_fp: a_src_fp,
            dir_file: a_src_file,
        } = probe_src_dir_at_no_symlink(
            &a_dir,
            a_fd.as_raw_fd(),
            EntryKind::Dir,
            true,
            None,
            true,
            true,
        )
        else {
            panic!("expected Present for member a");
        };
        assert!(
            a_src_file.is_none(),
            "probe_src_dir_at_no_symlink must not open src/"
        );
        assert_eq!(a_src_fp, Some(expected_src_fp));
        assert_eq!(a_entries.lib_rs, Some(EntryKind::Regular));
        assert_eq!(a_entries.main_rs, None);
        assert_eq!(a_entries.bin, Some(EntryKind::Dir));

        // With `probe_bins = false` and `need_dir_fp = false`, `main_rs`/`bin` are not probed.
        let (_, _, b_fd_opt) = scan_pkg_dir_no_symlink(b_dir.as_std_path()).unwrap();
        let b_fd = b_fd_opt.unwrap();
        let SrcDirOpenResult::Present {
            entries: b_entries,
            dir_fp: b_src_fp,
            dir_file: b_src_file,
        } = probe_src_dir_at_no_symlink(
            &b_dir,
            b_fd.as_raw_fd(),
            EntryKind::Dir,
            false,
            None,
            true,
            false,
        )
        else {
            panic!("expected Present for member b");
        };
        assert!(b_src_file.is_none());
        assert!(b_src_fp.is_none());
        assert_eq!(b_entries.lib_rs, Some(EntryKind::Regular));
        assert_eq!(b_entries.main_rs, None);
        assert_eq!(b_entries.bin, None);

        // Full member parse discovers all targets through member `pkg_dir_file`
        // and preserves `DirStrict(crates/a/src)` for warm child-stamp folding.
        let mut tracker = DirectStampTracker::new(&ws);
        let mut member_dir_fds = MemberDirFds::default();
        let member_set: BTreeSet<Utf8PathBuf> =
            [a_dir.clone(), b_dir.clone()].into_iter().collect();
        let (pkg_a, _) = parse_member_package(
            &ws,
            &a_dir,
            None,
            None,
            None,
            &member_set,
            false,
            None,
            &mut member_dir_fds,
            &mut tracker,
        )
        .expect("member a parse must succeed");
        let a_bins: Vec<&str> = pkg_a
            .targets
            .iter()
            .filter(|t| t.kind.iter().any(|k| k == "bin"))
            .map(|t| t.name.as_str())
            .collect();
        assert!(
            a_bins.contains(&"cli"),
            "inferred [[bin]] cli must be discovered"
        );
        assert!(
            a_bins.contains(&"tool"),
            "auto src/bin/tool.rs must be discovered"
        );
        assert!(
            matches!(
                tracker.stamps.get("crates/a/src"),
                Some(DirectStampKind::DirStrict(_))
            ),
            "DirStrict(crates/a/src) stamp must be preserved: {:?}",
            tracker.stamps
        );
        let (pkg_b, _) = parse_member_package(
            &ws,
            &b_dir,
            None,
            None,
            None,
            &member_set,
            false,
            None,
            &mut member_dir_fds,
            &mut tracker,
        )
        .expect("member b parse must succeed");
        assert_eq!(pkg_b.targets.len(), 1);
        assert_eq!(pkg_b.targets[0].kind, vec!["lib"]);
        assert!(
            !matches!(
                tracker.stamps.get("crates/b/src"),
                Some(DirectStampKind::DirStrict(_))
            ),
            "autobins=false member b must not require DirStrict on crates/b/src"
        );

        // Symlink `src/lib.rs` fails closed.
        let real_lib = b_dir.join("real_lib.rs");
        std::fs::write(&real_lib, "pub fn sym() {}\n").unwrap();
        std::fs::remove_file(b_dir.join("src/lib.rs")).unwrap();
        std::os::unix::fs::symlink(&real_lib, b_dir.join("src/lib.rs")).unwrap();
        let mut sym_tracker = DirectStampTracker::new(&ws);
        assert!(
            parse_member_package(
                &ws,
                &b_dir,
                None,
                None,
                None,
                &member_set,
                false,
                None,
                &mut member_dir_fds,
                &mut sym_tracker,
            )
            .is_none(),
            "symlink src/lib.rs must fail closed"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pkg_dir_getdents_presence_mask_filters_absent_fails_closed_on_symlink_and_probes_unknown() {
        use std::os::unix::fs::OpenOptionsExt as _;

        let td = tempfile::tempdir().unwrap();
        let pkg_dir = Utf8PathBuf::from_path_buf(td.path().to_path_buf()).unwrap();
        std::fs::create_dir_all(pkg_dir.join("src")).unwrap();
        std::fs::write(pkg_dir.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        std::fs::create_dir_all(pkg_dir.join("tests")).unwrap();
        std::fs::write(pkg_dir.join("tests/it.rs"), "#[test] fn t() {}\n").unwrap();
        let real_benches = pkg_dir.join("real_benches");
        std::fs::create_dir_all(&real_benches).unwrap();
        std::fs::write(real_benches.join("b.rs"), "fn main() {}\n").unwrap();
        std::os::unix::fs::symlink(&real_benches, pkg_dir.join("benches")).unwrap();

        let dir_file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(pkg_dir.as_std_path())
            .unwrap();
        let (entries, _, kept_fd) =
            scan_opened_pkg_dir_no_symlink(dir_file, false, None).expect("scan must succeed");

        // 1) Present dir (`src`, `tests`) -> `ProbeLive`, absent (`examples`, `build.rs`) -> `Absent`,
        //    symlink (`benches`, `DT_LNK`) -> `FailClosed`.
        assert_eq!(
            entries.presence_for_rel("src/lib.rs"),
            PkgDirRelPresence::ProbeLive
        );
        assert_eq!(
            entries.presence_for_rel("examples/ex.rs"),
            PkgDirRelPresence::Absent
        );
        assert_eq!(
            entries.presence_for_rel("build.rs"),
            PkgDirRelPresence::Absent
        );
        assert_eq!(
            entries.presence_for_rel("benches/b.rs"),
            PkgDirRelPresence::FailClosed
        );
        assert_eq!(
            entries.dir_presence_for_rel("benches"),
            PkgDirRelPresence::FailClosed
        );
        assert_eq!(
            entries.dir_presence_for_rel("examples/sub"),
            PkgDirRelPresence::Absent
        );

        // 2) `is_regular_file_at_pkg_dir_no_symlink` short-circuits absent & symlink entries
        //    and succeeds on present non-symlink files.
        assert!(is_regular_file_at_pkg_dir_no_symlink(
            &pkg_dir,
            &pkg_dir.join("src/lib.rs"),
            Some(&entries),
            kept_fd.as_ref(),
        ));
        assert!(!is_regular_file_at_pkg_dir_no_symlink(
            &pkg_dir,
            &pkg_dir.join("examples/ex.rs"),
            Some(&entries),
            kept_fd.as_ref(),
        ));
        assert!(!is_regular_file_at_pkg_dir_no_symlink(
            &pkg_dir,
            &pkg_dir.join("benches/b.rs"),
            Some(&entries),
            kept_fd.as_ref(),
        ));

        // 3) `DT_UNKNOWN` (`EntryKind::Unknown`) falls back fail-closed to live `fstatat`:
        //    resolves real files and rejects real symlinks.
        let unknown_entries = PkgDirEntries {
            src: Some(EntryKind::Unknown),
            benches: Some(EntryKind::Unknown),
            examples: Some(EntryKind::Unknown),
            ..PkgDirEntries::default()
        };
        assert_eq!(
            unknown_entries.presence_for_rel("src/lib.rs"),
            PkgDirRelPresence::ProbeLive
        );
        assert_eq!(
            unknown_entries.presence_for_rel("benches/b.rs"),
            PkgDirRelPresence::ProbeLive
        );
        assert!(is_regular_file_at_pkg_dir_no_symlink(
            &pkg_dir,
            &pkg_dir.join("src/lib.rs"),
            Some(&unknown_entries),
            kept_fd.as_ref(),
        ));
        let mut tracker = DirectStampTracker::new(&pkg_dir);
        assert!(
            resolve_target_src_with_entries(
                &pkg_dir,
                "benches/b.rs",
                Some(&unknown_entries),
                kept_fd.as_ref(),
                &mut tracker,
            )
            .is_none(),
            "DT_UNKNOWN symlink subdir must fail closed via live fstatat"
        );
        assert!(
            resolve_target_src_with_entries(
                &pkg_dir,
                "examples/ex.rs",
                Some(&entries),
                kept_fd.as_ref(),
                &mut tracker,
            )
            .is_none(),
            "absent top-level dir must short-circuit with zero fstatat"
        );

        // 4) `record_absent_target_candidate_at_fd_with_entries` folds absent subdirs
        //    straight to `examples` using `PkgDirEntries` without probing disk.
        let mut abs_tracker = DirectStampTracker::new(&pkg_dir);
        record_absent_target_candidate_at_fd_with_entries(
            &pkg_dir,
            Some(&entries),
            kept_fd.as_ref(),
            &pkg_dir.join("examples/nested/main.rs"),
            &mut abs_tracker,
        );
        assert!(
            matches!(
                abs_tracker.stamps.get("examples"),
                Some(DirectStampKind::Absent)
            ),
            "absent examples/nested/main.rs must fold to top-level examples"
        );

        // 5) `infer_bin_path` with `src_scan == None` short-circuits when `src` is absent
        //    or symlink, and probes live when `src` is `DT_UNKNOWN`.
        let absent_src = PkgDirEntries {
            src: None,
            ..PkgDirEntries::default()
        };
        let symlink_src = PkgDirEntries {
            src: Some(EntryKind::OtherOrSymlink),
            ..PkgDirEntries::default()
        };
        std::fs::write(pkg_dir.join("src/main.rs"), "fn main() {}\n").unwrap();
        let mut bin_tracker = DirectStampTracker::new(&pkg_dir);
        assert!(
            infer_bin_path(
                &pkg_dir,
                "demo",
                "demo",
                None,
                Some(&absent_src),
                kept_fd.as_ref(),
                &mut bin_tracker,
            )
            .is_none()
        );
        assert!(
            infer_bin_path(
                &pkg_dir,
                "demo",
                "demo",
                None,
                Some(&symlink_src),
                kept_fd.as_ref(),
                &mut bin_tracker,
            )
            .is_none()
        );
        assert_eq!(
            infer_bin_path(
                &pkg_dir,
                "demo",
                "demo",
                None,
                Some(&unknown_entries),
                kept_fd.as_ref(),
                &mut bin_tracker,
            ),
            Some(pkg_dir.join("src/main.rs")),
            "DT_UNKNOWN src must live-probe and find src/main.rs"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn root_snapshot_drifted_root_stat_still_validates_lock_and_toolchain_soundly() {
        let td = tempfile::tempdir().unwrap();
        let ws = Utf8PathBuf::from_path_buf(td.path().to_path_buf()).unwrap();
        let lock_text = "# lockfile\nversion = 4\n";
        let tc_text = "[toolchain]\nchannel = \"1.95.0\"\n";
        std::fs::write(ws.join("Cargo.lock"), lock_text).unwrap();
        std::fs::write(ws.join("rust-toolchain.toml"), tc_text).unwrap();

        let root_fp = stat_fingerprint_from_meta(&std::fs::symlink_metadata(&ws).unwrap());
        let lock_fp =
            stat_fingerprint_from_meta(&std::fs::symlink_metadata(ws.join("Cargo.lock")).unwrap());
        let tc_fp = stat_fingerprint_from_meta(
            &std::fs::symlink_metadata(ws.join("rust-toolchain.toml")).unwrap(),
        );
        let recorded_at = (
            root_fp
                .mtime_sec
                .max(lock_fp.mtime_sec)
                .max(tc_fp.mtime_sec)
                .saturating_add(10),
            0,
        );
        let now = (recorded_at.0.saturating_add(10), 0);

        let mut drifted_root_fp = root_fp.clone();
        drifted_root_fp.mtime_sec = drifted_root_fp.mtime_sec.saturating_sub(5);
        let snap = RootDirSnapshot {
            root_stat: drifted_root_fp,
            dot_cargo_absent: true,
            dot_git: Some(CachedRootDotGit::Absent),
            target_absent: true,
            target_present_non_symlink: false,
            rust_toolchain_plain_absent: true,
            rust_toolchain_toml: Some(CachedRootFile::Present {
                stat: tc_fp.clone(),
                text: tc_text.to_owned(),
            }),
            cargo_lock: Some(CachedRootLock {
                stat: lock_fp.clone(),
                text: lock_text.to_owned(),
            }),
        };

        let adapter = CargoAdapter::new(&ws);
        let ctx = SharedEnvCtx::compute(&ws, &ws, &adapter.cargo, &None);
        let verified = validate_and_seed_root_snapshot_inner(
            &ws,
            &snap,
            recorded_at,
            now,
            &adapter,
            &ctx,
            None,
            None,
        );
        assert!(
            verified.is_none(),
            "drifted root_stat must not return verified_root or seed dir-membership claims"
        );
        assert!(
            !ctx.observed_root_dot_cargo_absent(),
            "dot_cargo_absent must not be seeded when root_stat drifted"
        );
        assert!(
            adapter.lock_bytes_is_loaded(),
            "unchanged non-racy Cargo.lock must still be seeded by stat fingerprint"
        );
        assert!(
            ctx.root_toolchain_is_loaded(),
            "unchanged non-racy rust-toolchain.toml with absent plain rust-toolchain must be seeded"
        );

        // Creating a plain `rust-toolchain` file must prevent seeding `rust-toolchain.toml`.
        std::fs::write(ws.join("rust-toolchain"), "1.83.0\n").unwrap();
        let adapter2 = CargoAdapter::new(&ws);
        let ctx2 = SharedEnvCtx::compute(&ws, &ws, &adapter2.cargo, &None);
        assert!(
            validate_and_seed_root_snapshot_inner(
                &ws,
                &snap,
                recorded_at,
                now,
                &adapter2,
                &ctx2,
                None,
                None,
            )
            .is_none()
        );
        assert!(
            !ctx2.root_toolchain_is_loaded(),
            "new plain rust-toolchain file must fail closed on drifted-root fallback"
        );
        assert!(
            adapter2.lock_bytes_is_loaded(),
            "unchanged Cargo.lock remains independently sound"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pkg_dir_entries_complete_mask_filters_absent_custom_fails_closed_dt_lnk_and_probes_unknown()
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let pkg = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        std::fs::write(
            pkg.join("Cargo.toml"),
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(pkg.join("custom_lib.rs"), "pub fn f() {}\n").unwrap();
        std::fs::create_dir(pkg.join("extra_dir")).unwrap();
        std::fs::write(pkg.join("extra_dir/mod.rs"), "").unwrap();
        symlink(pkg.join("extra_dir"), pkg.join("sym_dir")).unwrap();
        symlink(pkg.join("custom_lib.rs"), pkg.join("sym_file.rs")).unwrap();

        let dir_file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(pkg.as_std_path())
            .unwrap();
        let (entries, _, _) = scan_opened_pkg_dir_no_symlink(dir_file, false, None).unwrap();
        assert!(entries.complete, "getdents64 drain must mark complete=true");

        // Absent standard and custom top-level entries -> Absent (0 newfstatat).
        assert_eq!(
            entries.presence_for_rel("build.rs"),
            PkgDirRelPresence::Absent
        );
        assert_eq!(
            entries.presence_for_rel("src/lib.rs"),
            PkgDirRelPresence::Absent
        );
        assert_eq!(
            entries.presence_for_rel("src/main.rs"),
            PkgDirRelPresence::Absent
        );
        assert_eq!(
            entries.presence_for_rel("missing.rs"),
            PkgDirRelPresence::Absent
        );
        assert_eq!(
            entries.presence_for_rel("no_such/lib.rs"),
            PkgDirRelPresence::Absent
        );
        assert_eq!(
            entries.dir_presence_for_rel("no_such"),
            PkgDirRelPresence::Absent
        );

        // Present regular file vs dir custom entries -> ProbeLive for matching kind, Absent for mismatched.
        assert_eq!(
            entries.presence_for_rel("custom_lib.rs"),
            PkgDirRelPresence::ProbeLive
        );
        assert_eq!(
            entries.presence_for_rel("custom_lib.rs/sub.rs"),
            PkgDirRelPresence::Absent
        );
        assert_eq!(
            entries.dir_presence_for_rel("custom_lib.rs"),
            PkgDirRelPresence::Absent
        );
        assert_eq!(
            entries.presence_for_rel("extra_dir/mod.rs"),
            PkgDirRelPresence::ProbeLive
        );
        assert_eq!(
            entries.dir_presence_for_rel("extra_dir"),
            PkgDirRelPresence::ProbeLive
        );

        // `DT_LNK` entries -> strictly FailClosed (0 newfstatat).
        assert_eq!(
            entries.presence_for_rel("sym_dir/mod.rs"),
            PkgDirRelPresence::FailClosed
        );
        assert_eq!(
            entries.dir_presence_for_rel("sym_dir"),
            PkgDirRelPresence::FailClosed
        );
        assert_eq!(
            entries.presence_for_rel("sym_file.rs"),
            PkgDirRelPresence::FailClosed
        );

        // `DT_UNKNOWN` -> strictly ProbeLive.
        let mut unknown = PkgDirEntries {
            complete: true,
            ..PkgDirEntries::default()
        };
        unknown
            .other_entries
            .push(("opaque".to_owned(), EntryKind::Unknown));
        assert_eq!(
            unknown.presence_for_rel("opaque"),
            PkgDirRelPresence::ProbeLive
        );
        assert_eq!(
            unknown.presence_for_rel("opaque/sub.rs"),
            PkgDirRelPresence::ProbeLive
        );
        assert_eq!(
            unknown.dir_presence_for_rel("opaque"),
            PkgDirRelPresence::ProbeLive
        );

        // Incomplete mask (`complete == false`) must conservatively ProbeLive for untracked names.
        let incomplete = PkgDirEntries::default();
        assert_eq!(
            incomplete.presence_for_rel("missing.rs"),
            PkgDirRelPresence::ProbeLive
        );
        assert_eq!(
            incomplete.dir_presence_for_rel("no_such"),
            PkgDirRelPresence::ProbeLive
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolve_workspace_members_has_exclude_prefilters_and_wave_caches_manifest_probe() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let ws = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        std::fs::create_dir_all(ws.join("a/src")).unwrap();
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("a/src/lib.rs"), "pub fn a() {}\n").unwrap();
        symlink(ws.join("a"), ws.join("sym_member")).unwrap();

        let root_scan = scan_ws_root_dir_no_symlink(ws.as_std_path(), false).unwrap();
        let empty_root = toml::Table::new();

        // 1) Absent member with `exclude` fails closed via `root_scan.child_entry_kind`.
        let ws_absent: toml::Table =
            toml::from_str("members = [\"does_not_exist\"]\nexclude = [\"ignored\"]\n").unwrap();
        let mut tracker = DirectStampTracker::new(&ws);
        let mut fds = MemberDirFds::default();
        assert!(
            resolve_workspace_members(
                &ws,
                &empty_root,
                &ws_absent,
                Some(&root_scan),
                &mut fds,
                &mut tracker,
            )
            .is_none(),
            "absent member with exclude must fail closed"
        );

        // 2) `DT_LNK` symlink member with `exclude` fails closed immediately via `root_scan`.
        let ws_sym: toml::Table =
            toml::from_str("members = [\"sym_member\"]\nexclude = [\"ignored\"]\n").unwrap();
        let mut tracker2 = DirectStampTracker::new(&ws);
        let mut fds2 = MemberDirFds::default();
        assert!(
            resolve_workspace_members(
                &ws,
                &empty_root,
                &ws_sym,
                Some(&root_scan),
                &mut fds2,
                &mut tracker2,
            )
            .is_none(),
            "DT_LNK member with exclude must fail closed"
        );

        // 3) Valid member with `exclude` populates `member_manifest_stats` and seeds `WaveStampLstat`.
        let env: ChildEnv = None;
        let _guard = super::super::CargoWaveGuard::enter(&ws, std::ffi::OsStr::new("cargo"), &env);
        let ws_ok: toml::Table =
            toml::from_str("members = [\"a\"]\nexclude = [\"ignored\"]\n").unwrap();
        let mut tracker3 = DirectStampTracker::new(&ws);
        let mut fds3 = MemberDirFds::default();
        let resolved = resolve_workspace_members(
            &ws,
            &empty_root,
            &ws_ok,
            Some(&root_scan),
            &mut fds3,
            &mut tracker3,
        )
        .expect("valid member with exclude must succeed");
        assert_eq!(resolved, vec![ws.join("a")]);
        let manifest_path = ws.join("a/Cargo.toml");
        assert!(fds3.member_manifest_stats.contains_key(&manifest_path));
        assert_eq!(
            lookup_wave_stamp_regular_file(manifest_path.as_std_path()),
            fds3.member_manifest_stats.get(&manifest_path).cloned(),
            "resolved member Cargo.toml must be seeded into WaveStampLstat"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pkg_dir_exact_top_helpers_and_probe_src_lstats_batch_seeding() {
        use std::os::unix::fs::OpenOptionsExt as _;
        use std::os::unix::fs::symlink;
        use std::os::unix::io::AsRawFd as _;

        let td = tempfile::tempdir().unwrap();
        let pkg = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(pkg.join("src")).unwrap();
        std::fs::create_dir_all(pkg.join("custom_dir")).unwrap();
        std::fs::write(
            pkg.join("Cargo.toml"),
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(pkg.join("custom_lib.rs"), "pub fn f() {}\n").unwrap();
        std::fs::write(pkg.join("src/lib.rs"), "pub fn l() {}\n").unwrap();
        symlink(pkg.join("custom_lib.rs"), pkg.join("sym_lib.rs")).unwrap();
        symlink(pkg.join("custom_dir"), pkg.join("sym_dir")).unwrap();

        let dir_file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(pkg.as_std_path())
            .unwrap();
        let (entries, _fp, reopened) =
            scan_opened_pkg_dir_no_symlink(dir_file, false, None).unwrap();
        let dir_f = reopened.unwrap();

        // Top-level regular/dir helpers match exact non-symlink top-level entries only.
        assert!(entries.exact_top_regular("custom_lib.rs"));
        assert!(entries.exact_top_regular("./custom_lib.rs"));
        assert!(!entries.exact_top_regular("sym_lib.rs"));
        assert!(!entries.exact_top_regular("custom_dir"));
        assert!(!entries.exact_top_regular("src/lib.rs"));
        assert!(!entries.exact_top_regular("missing.rs"));

        assert!(entries.exact_top_dir("src"));
        assert!(entries.exact_top_dir("./custom_dir"));
        assert!(!entries.exact_top_dir("sym_dir"));
        assert!(!entries.exact_top_dir("custom_lib.rs"));
        assert!(!entries.exact_top_dir("src/bin"));

        // `is_regular_file_at_pkg_dir_no_symlink` short-circuits via `exact_top_regular` without fd.
        assert!(is_regular_file_at_pkg_dir_no_symlink(
            &pkg,
            &pkg.join("custom_lib.rs"),
            Some(&entries),
            None,
        ));
        assert!(!is_regular_file_at_pkg_dir_no_symlink(
            &pkg,
            &pkg.join("sym_lib.rs"),
            Some(&entries),
            None,
        ));

        // `probe_src_dir_at_no_symlink_with_lstats` captures RegularFile/NotFound stamps for
        // `src/lib.rs`, `src/main.rs`, and `src/bin` in one batch inside an active wave.
        let env: ChildEnv = None;
        let _guard = super::super::CargoWaveGuard::enter(&pkg, std::ffi::OsStr::new("cargo"), &env);
        let mut extra = Vec::new();
        let res = probe_src_dir_at_no_symlink_with_lstats(
            &pkg,
            dir_f.as_raw_fd(),
            EntryKind::Dir,
            false,
            None,
            true,
            true,
            Some(&mut extra),
        );
        assert!(matches!(res, SrcDirOpenResult::Present { .. }));
        assert_eq!(extra.len(), 3);
        super::super::seed_wave_stamp_lstats_batch(&extra);
        assert!(lookup_wave_stamp_regular_file(pkg.join("src/lib.rs").as_std_path()).is_some());
        assert_eq!(
            super::super::lookup_wave_stamp_lstat(pkg.join("src/main.rs").as_std_path()),
            Some(WaveStampLstat::NotFound)
        );
        assert_eq!(
            super::super::lookup_wave_stamp_lstat(pkg.join("src/bin").as_std_path()),
            Some(WaveStampLstat::NotFound)
        );

        // Under VCI_PLAN_RECHECK=1, `extra_lstats` must stay empty (strictly bypassed).
        let recheck_env: ChildEnv = Some(vec![("VCI_PLAN_RECHECK".into(), "1".into())]);
        let _rg =
            super::super::CargoWaveGuard::enter(&pkg, std::ffi::OsStr::new("cargo"), &recheck_env);
        let mut recheck_extra = Vec::new();
        let res_r = probe_src_dir_at_no_symlink_with_lstats(
            &pkg,
            dir_f.as_raw_fd(),
            EntryKind::Dir,
            false,
            None,
            true,
            true,
            Some(&mut recheck_extra),
        );
        assert!(matches!(res_r, SrcDirOpenResult::Present { .. }));
        assert!(
            recheck_extra.is_empty(),
            "VCI_PLAN_RECHECK=1 must not populate wave lstats"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn no_symlinks_under_at_fd_with_entries_filters_dir_entries_shares_wave_and_fails_closed() {
        use std::os::unix::io::AsRawFd as _;

        let td = tempfile::tempdir().unwrap();
        let pkg = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(pkg.join("src/nested/deep")).unwrap();
        std::fs::create_dir_all(pkg.join("tests/data")).unwrap();
        std::fs::write(pkg.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        std::fs::write(pkg.join("src/nested/deep/bin.rs"), "fn main() {}\n").unwrap();
        std::fs::write(pkg.join("tests/integration.rs"), "#[test] fn t() {}\n").unwrap();
        let ext = td.path().join("ext_dir");
        std::fs::create_dir_all(&ext).unwrap();
        std::os::unix::fs::symlink(&ext, pkg.join("sym_top")).unwrap();

        let dir_f = std::fs::File::open(pkg.as_std_path()).unwrap();
        let (entries, _, dir_opt) =
            scan_opened_pkg_dir_no_symlink(dir_f, false, None).expect("scan must succeed");
        let dir_f = dir_opt.unwrap();

        let env: ChildEnv = None;
        let _wg = super::super::CargoWaveGuard::enter(&pkg, std::ffi::OsStr::new("cargo"), &env);
        let mut tracker = DirectStampTracker::new(&pkg);

        // 1) Top-level `DT_DIR` (`src`) elides fstatat when `need_last_fp == false`,
        //    and deeper components seed `WaveStampLstat::Dir` for sibling reuse.
        assert!(
            no_symlinks_under_at_fd_with_entries(
                &pkg,
                Some(&dir_f),
                Some(&entries),
                &pkg.join("src/nested/deep"),
                false,
                &mut tracker,
            )
            .is_some()
        );
        assert!(lookup_wave_stamp_dir(pkg.join("src/nested").as_std_path()).is_some());
        assert!(lookup_wave_stamp_dir(pkg.join("src/nested/deep").as_std_path()).is_some());

        // 2) Absent or symlinked top-level components fail closed immediately via `dir_entries`.
        assert!(
            no_symlinks_under_at_fd_with_entries(
                &pkg,
                Some(&dir_f),
                Some(&entries),
                &pkg.join("missing/deep"),
                false,
                &mut tracker,
            )
            .is_none()
        );
        assert!(
            no_symlinks_under_at_fd_with_entries(
                &pkg,
                Some(&dir_f),
                Some(&entries),
                &pkg.join("sym_top/deep"),
                false,
                &mut tracker,
            )
            .is_none()
        );

        // 3) `scan_auto_target_dir` captures `<subdir>/main.rs` absence into `extra_wave_lstats`.
        let claimed_paths = BTreeSet::new();
        let claimed_names = BTreeSet::new();
        let discovered = scan_auto_target_dir(
            &pkg,
            "tests",
            Some((dir_f.as_raw_fd(), c"tests")),
            Some(&dir_f),
            &claimed_paths,
            &claimed_names,
            true,
            &mut tracker,
        )
        .expect("auto target scan must succeed");
        assert_eq!(discovered, vec!["integration".to_owned()]);
        assert!(
            tracker
                .extra_wave_lstats
                .iter()
                .any(|(p, v)| p == pkg.join("tests/data/main.rs").as_std_path()
                    && *v == WaveStampLstat::NotFound),
            "scan_auto_target_dir must capture nested absent main.rs for sibling wave reuse"
        );

        // 4) Under `VCI_PLAN_RECHECK=1`, wave directory cache is strictly bypassed
        //    so replacing a cached dir with a symlink fails closed immediately.
        std::fs::remove_dir_all(pkg.join("src/nested/deep")).unwrap();
        std::os::unix::fs::symlink(&ext, pkg.join("src/nested/deep")).unwrap();
        let recheck_env: ChildEnv = Some(vec![("VCI_PLAN_RECHECK".into(), "1".into())]);
        let _rg =
            super::super::CargoWaveGuard::enter(&pkg, std::ffi::OsStr::new("cargo"), &recheck_env);
        let mut recheck_tracker = DirectStampTracker::new(&pkg);
        assert!(
            no_symlinks_under_at_fd_with_entries(
                &pkg,
                Some(&dir_f),
                Some(&entries),
                &pkg.join("src/nested/deep"),
                false,
                &mut recheck_tracker,
            )
            .is_none(),
            "VCI_PLAN_RECHECK=1 must bypass cached WaveStampLstat::Dir and reject symlink"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pkg_dir_dtype_filtering_handles_dt_dir_dt_unknown_and_symlink_fail_closed() {
        use std::os::unix::fs::{OpenOptionsExt as _, symlink};
        use std::os::unix::io::AsRawFd as _;

        let td = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
        let pkg = root.join("pkg");
        std::fs::create_dir_all(pkg.join("src")).unwrap();
        std::fs::write(pkg.join("Cargo.toml"), "[package]\nname = \"p\"\n").unwrap();
        std::fs::write(pkg.join("src/lib.rs"), "pub fn f() -> u32 { 1 }\n").unwrap();

        let dir_f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(pkg.as_std_path())
            .unwrap();
        let (entries, _, dir_f) = scan_opened_pkg_dir_no_symlink(dir_f, false, None).unwrap();
        let dir_f = dir_f.unwrap();
        assert_eq!(entries.cargo_toml, Some(EntryKind::Regular));
        assert_eq!(entries.src, Some(EntryKind::Dir));

        // 1) Resolved `EntryKind::Dir` from `L2438` with `need_dir_fp == false` skips `fstatat(src)`.
        let mut lstats = Vec::new();
        let res_dir = probe_src_dir_at_no_symlink_with_lstats(
            &pkg,
            dir_f.as_raw_fd(),
            EntryKind::Dir,
            false,
            None,
            true,
            true,
            Some(&mut lstats),
        );
        match res_dir {
            SrcDirOpenResult::Present {
                entries: se,
                dir_fp,
                ..
            } => {
                assert!(dir_fp.is_none());
                assert_eq!(se.lib_rs, Some(EntryKind::Regular));
                assert_eq!(se.main_rs, None);
                assert_eq!(se.bin, None);
            }
            _ => panic!("expected Present for EntryKind::Dir"),
        }

        // 2) `DT_UNKNOWN` (`EntryKind::Unknown`) still live-probes `src` and succeeds on a real dir.
        let res_unk = probe_src_dir_at_no_symlink_with_lstats(
            &pkg,
            dir_f.as_raw_fd(),
            EntryKind::Unknown,
            false,
            None,
            true,
            false,
            None,
        );
        match res_unk {
            SrcDirOpenResult::Present { entries: se, .. } => {
                assert_eq!(se.lib_rs, Some(EntryKind::Regular));
            }
            _ => panic!("expected Present for EntryKind::Unknown on real dir"),
        }

        // 3) Symlinked `src/lib.rs` reports `OtherOrSymlink` and fails closed when checked as a regular file.
        let ext_lib = root.join("ext_lib.rs");
        std::fs::write(&ext_lib, "pub fn g() {}\n").unwrap();
        std::fs::remove_file(pkg.join("src/lib.rs")).unwrap();
        symlink(ext_lib.as_std_path(), pkg.join("src/lib.rs").as_std_path()).unwrap();
        match probe_src_dir_at_no_symlink_with_lstats(
            &pkg,
            dir_f.as_raw_fd(),
            EntryKind::Dir,
            false,
            None,
            true,
            false,
            None,
        ) {
            SrcDirOpenResult::Present { entries: se, .. } => {
                assert_eq!(se.lib_rs, Some(EntryKind::OtherOrSymlink));
            }
            _ => panic!("expected Present with OtherOrSymlink for symlinked src/lib.rs"),
        }
        assert!(!is_regular_file_at_pkg_dir_no_symlink(
            &pkg,
            &pkg.join("src/lib.rs"),
            Some(&entries),
            Some(&dir_f),
        ));

        // 4) Symlinked `src` fails closed under both `EntryKind::Unknown` (`DT_UNKNOWN`)
        //    and `EntryKind::Dir` with `need_dir_fp == true`.
        let ext_src = root.join("ext_src");
        std::fs::create_dir_all(&ext_src).unwrap();
        std::fs::write(ext_src.join("lib.rs"), "pub fn h() {}\n").unwrap();
        std::fs::remove_dir_all(pkg.join("src")).unwrap();
        symlink(ext_src.as_std_path(), pkg.join("src").as_std_path()).unwrap();
        assert!(matches!(
            probe_src_dir_at_no_symlink_with_lstats(
                &pkg,
                dir_f.as_raw_fd(),
                EntryKind::Unknown,
                false,
                None,
                true,
                false,
                None,
            ),
            SrcDirOpenResult::FailClosed
        ));
        assert!(matches!(
            probe_src_dir_at_no_symlink_with_lstats(
                &pkg,
                dir_f.as_raw_fd(),
                EntryKind::Dir,
                true,
                None,
                true,
                false,
                None,
            ),
            SrcDirOpenResult::FailClosed
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolve_workspace_members_has_exclude_uncached_elides_manifest_probe_and_fail_closes_excluded()
     {
        use std::os::unix::fs::symlink;

        let td = tempfile::tempdir().unwrap();
        let ws = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(ws.join("a/src")).unwrap();
        std::fs::create_dir_all(ws.join("ignored")).unwrap();
        std::fs::write(ws.join("a/Cargo.toml"), "[package]\nname = \"a\"\n").unwrap();
        std::fs::write(ws.join("a/src/lib.rs"), "").unwrap();
        std::fs::write(ws.join("ignored/Cargo.toml"), "[package]\nname = \"ig\"\n").unwrap();

        let root_scan = scan_ws_root_dir_no_symlink(ws.as_std_path(), false).unwrap();
        let empty_root = toml::Table::new();

        // 1) Uncached (`!tracker.is_cacheable()`): non-excluded member skips duplicate
        //    `fstatat(Cargo.toml)` and hands off `member_fds["a"]`; excluded member is validated.
        let ws_ok: toml::Table =
            toml::from_str("members = [\"a\", \"ignored\"]\nexclude = [\"ignored\"]\n").unwrap();
        let mut tracker = DirectStampTracker::new_with_recorded_at(&ws, None);
        let mut fds = MemberDirFds::default();
        let resolved = resolve_workspace_members(
            &ws,
            &empty_root,
            &ws_ok,
            Some(&root_scan),
            &mut fds,
            &mut tracker,
        )
        .expect("uncached exclude resolution must succeed");
        assert_eq!(resolved, vec![ws.join("a")]);
        assert!(
            fds.member_fds.contains_key(&ws.join("a")),
            "non-excluded member dir fd must be handed off to parse_member_package"
        );
        assert!(
            !fds.member_manifest_stats
                .contains_key(&ws.join("a/Cargo.toml")),
            "uncached non-excluded member must skip redundant fstatat(Cargo.toml)"
        );
        assert!(!fds.member_fds.contains_key(&ws.join("ignored")));

        // 2) Excluded member with symlinked `Cargo.toml` must fail closed.
        let ext_toml = ws.join("ext.toml");
        std::fs::write(&ext_toml, "[package]\nname = \"ext\"\n").unwrap();
        std::fs::remove_file(ws.join("ignored/Cargo.toml")).unwrap();
        symlink(
            ext_toml.as_std_path(),
            ws.join("ignored/Cargo.toml").as_std_path(),
        )
        .unwrap();
        let mut tracker2 = DirectStampTracker::new_with_recorded_at(&ws, None);
        let mut fds2 = MemberDirFds::default();
        assert!(
            resolve_workspace_members(
                &ws,
                &empty_root,
                &ws_ok,
                Some(&root_scan),
                &mut fds2,
                &mut tracker2,
            )
            .is_none(),
            "excluded member with symlink Cargo.toml must fail closed"
        );

        // 3) Invalid glob in `exclude` fails closed before opening any member dirs.
        let ws_glob_ex: toml::Table =
            toml::from_str("members = [\"a\"]\nexclude = [\"ignored/*\"]\n").unwrap();
        let mut tracker3 = DirectStampTracker::new_with_recorded_at(&ws, None);
        let mut fds3 = MemberDirFds::default();
        assert!(
            resolve_workspace_members(
                &ws,
                &empty_root,
                &ws_glob_ex,
                Some(&root_scan),
                &mut fds3,
                &mut tracker3,
            )
            .is_none()
        );
        assert!(fds3.member_fds.is_empty());
    }
}
