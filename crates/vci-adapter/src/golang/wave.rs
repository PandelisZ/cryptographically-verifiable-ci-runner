//! Scope-refcounted concurrent probe wave cache and singleflight coalescing for
//! Go direct-plan discovery and warm cache validation.
//!
//! All state is strictly scoped to active [`GoWaveGuard`] handles (evicted per
//! scope on drop and completely cleared when the last guard leaves) and is
//! unconditionally bypassed when `VCI_PLAN_RECHECK=1` or `VCI_GO_PROBE_CACHE=0`
//! is active on the current thread.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};

use camino::{Utf8Path, Utf8PathBuf};

use super::scan_cache;
use crate::ChildEnv;
#[cfg(not(target_os = "linux"))]
use crate::cache_util::stat_fingerprint_from_meta;
use crate::cache_util::{StatFingerprint, env_var_ref};

thread_local! {
    static GO_WAVE_RECHECK_DEPTH: Cell<usize> = const { Cell::new(0) };
    static GO_WAVE_LOCAL_DEPTH: Cell<usize> = const { Cell::new(0) };
}

pub(super) fn go_wave_recheck_active() -> bool {
    GO_WAVE_RECHECK_DEPTH.with(|c| c.get() > 0)
}

fn go_wave_local_active() -> bool {
    GO_WAVE_LOCAL_DEPTH.with(|c| c.get() > 0)
}

/// Panic-safe in-flight singleflight coalescer. Concurrent callers for the same
/// key wait on the leader's result instead of issuing duplicate filesystem I/O.
struct ValueSingleFlight<K, V> {
    slots: Mutex<BTreeMap<K, Arc<FlightSlot<V>>>>,
}

struct FlightSlotState<V> {
    value: Option<V>,
    waiters: usize,
}

struct FlightSlot<V> {
    state: Mutex<FlightSlotState<V>>,
    done: Condvar,
}

impl<K: Ord + Clone, V: Clone> ValueSingleFlight<K, V> {
    fn new() -> Self {
        Self {
            slots: Mutex::new(BTreeMap::new()),
        }
    }

    fn run_or_wait<F: FnOnce() -> V>(&self, key: K, compute: F) -> V {
        let mut map = self.slots.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(existing) = map.get(&key).cloned() {
            drop(map);
            let mut st = existing.state.lock().unwrap_or_else(|p| p.into_inner());
            loop {
                if let Some(val) = st.value.as_ref() {
                    return val.clone();
                }
                st.waiters += 1;
                st = existing.done.wait(st).unwrap_or_else(|p| p.into_inner());
                st.waiters = st.waiters.saturating_sub(1);
                if st.value.is_none() {
                    // Leader panicked before publishing; fall through to retry.
                    drop(st);
                    return self.run_or_wait(key, compute);
                }
            }
        }
        let slot = Arc::new(FlightSlot {
            state: Mutex::new(FlightSlotState {
                value: None,
                waiters: 0,
            }),
            done: Condvar::new(),
        });
        map.insert(key.clone(), Arc::clone(&slot));
        drop(map);

        struct SlotCleanup<'a, K: Ord + Clone, V: Clone> {
            sf: &'a ValueSingleFlight<K, V>,
            key: Option<K>,
            slot: Arc<FlightSlot<V>>,
            published: bool,
        }
        impl<K: Ord + Clone, V: Clone> Drop for SlotCleanup<'_, K, V> {
            fn drop(&mut self) {
                if let Some(k) = self.key.take() {
                    let mut map = self.sf.slots.lock().unwrap_or_else(|p| p.into_inner());
                    map.remove(&k);
                    drop(map);
                    if !self.published {
                        // Wake any waiters on panic so they never deadlock.
                        let st = self.slot.state.lock().unwrap_or_else(|p| p.into_inner());
                        if st.waiters > 0 {
                            self.slot.done.notify_all();
                        }
                    }
                }
            }
        }

        let mut cleanup = SlotCleanup {
            sf: self,
            key: Some(key),
            slot: Arc::clone(&slot),
            published: false,
        };
        let val = compute();
        let mut st = slot.state.lock().unwrap_or_else(|p| p.into_inner());
        st.value = Some(val.clone());
        let had_waiters = st.waiters > 0;
        drop(st);
        cleanup.published = true;
        if had_waiters {
            slot.done.notify_all();
        }
        val
    }
}

const MAX_WAVE_STAT_ENTRIES: usize = 4096;
const MAX_WAVE_ANCESTOR_ENTRIES: usize = 512;
const MAX_WAVE_TOOLCHAIN_ENTRIES: usize = 32;
const MAX_WAVE_MOD_FILE_ENTRIES: usize = 512;
const MAX_WAVE_SHARED_DIR_ENTRIES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum GoWaveLstat {
    RegularFile { fp: StatFingerprint, exec: bool },
    Dir(StatFingerprint),
    Symlink,
    NotFound,
    Other,
}

impl GoWaveLstat {
    pub(super) fn probe_live(path: &Path) -> Self {
        #[cfg(target_os = "linux")]
        {
            super::dirfd_scope::lstat_via_scope(path)
        }
        #[cfg(not(target_os = "linux"))]
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                let ft = meta.file_type();
                if ft.is_symlink() {
                    Self::Symlink
                } else if ft.is_dir() {
                    Self::Dir(stat_fingerprint_from_meta(&meta))
                } else if ft.is_file() {
                    #[cfg(unix)]
                    let exec = {
                        use std::os::unix::fs::PermissionsExt as _;
                        (meta.permissions().mode() & 0o111) != 0
                    };
                    #[cfg(not(unix))]
                    let exec = false;
                    Self::RegularFile {
                        fp: stat_fingerprint_from_meta(&meta),
                        exec,
                    }
                } else {
                    Self::Other
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::NotFound,
            Err(_) => Self::Other,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum AncestorProbe {
    Dir {
        fp: StatFingerprint,
        has_go_work: bool,
    },
    Invalid,
}

impl AncestorProbe {
    pub(super) fn probe_live(anc: &Utf8Path) -> Self {
        if !go_wave_recheck_active()
            && let Some((fp, has_go_work)) =
                super::dirfd_scope::cached_dir_go_work_snapshot(anc.as_std_path())
        {
            return Self::Dir { fp, has_go_work };
        }
        let fp = match wave_lstat_shared(anc.as_std_path()) {
            GoWaveLstat::Dir(fp) => fp,
            _ => return Self::Invalid,
        };
        let go_work = anc.as_std_path().join("go.work");
        let has_go_work = !matches!(wave_lstat_shared(&go_work), GoWaveLstat::NotFound);
        Self::Dir { fp, has_go_work }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum WaveUserGoEnv {
    Absent,
    EmptyRegular(StatFingerprint),
    Invalid,
}

impl WaveUserGoEnv {
    pub(super) fn probe_live(path: &Path) -> Self {
        match GoWaveLstat::probe_live(path) {
            GoWaveLstat::NotFound => Self::Absent,
            GoWaveLstat::RegularFile { fp, .. } if fp.size == 0 => Self::EmptyRegular(fp),
            _ => Self::Invalid,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct GoToolchainWaveKey {
    pub go_bin: OsString,
    pub path_env: Option<OsString>,
    pub gotoolchain_set: bool,
    pub cgo_override_is_some: bool,
    pub host_goos: &'static str,
    pub host_goarch: &'static str,
}

#[derive(Debug, Clone)]
pub(super) struct CachedZDefaultCcRaw {
    pub zdefaultcc_stat: StatFingerprint,
    pub cc_name: String,
    pub found_cc: Option<(String, StatFingerprint)>,
    pub checked_path_dirs_raw: Vec<(String, Option<StatFingerprint>)>,
}

/// Project-independent Go toolchain resolution bundle shared across concurrent
/// Go projects in the same wave (covers `bin/go`, `earlier_path_dirs`,
/// `/usr/local/go`, `pkg/tool/<os>_<arch>`, `VERSION`, `zbootstrap.go`,
/// `go.env`, and optional `zdefaultcc.go` + `CC` on `PATH`).
#[derive(Debug, Clone)]
pub(super) struct CachedGoToolchainBundle {
    pub resolved_bin: PathBuf,
    pub canon_bin: PathBuf,
    pub canon_bin_stat: StatFingerprint,
    pub earlier_path_dirs_raw: Vec<(String, Option<StatFingerprint>)>,
    pub goroot_utf8: Utf8PathBuf,
    pub tool_dir_stat: StatFingerprint,
    pub version_stat: StatFingerprint,
    pub goversion: String,
    pub local_ver: (u32, u32, Option<u32>),
    pub zbootstrap_stat: StatFingerprint,
    pub gofips140: String,
    pub arch_val: String,
    pub go_env_stat: Option<StatFingerprint>,
    pub goroot_go_env_sha256: Option<String>,
    pub cgo_enabled_default: Option<&'static str>,
    pub zdefaultcc_raw: Option<CachedZDefaultCcRaw>,
}

#[derive(Debug)]
struct GoWaveScope {
    id: u64,
    project_dir: Utf8PathBuf,
    go_bin: OsString,
    path_env: Option<Arc<OsStr>>,
    path_dirs: Arc<[PathBuf]>,
    user_go_env: Option<Arc<PathBuf>>,
    goroot_hints: Vec<PathBuf>,
    gomodcache_hints: Vec<PathBuf>,
}

impl GoWaveScope {
    fn owns_shared_readonly(&self, path: &Path) -> bool {
        self.goroot_hints.iter().any(|g| path.starts_with(g))
            || self.gomodcache_hints.iter().any(|g| path.starts_with(g))
    }

    fn owns_path(&self, path: &Path) -> bool {
        let pd = self.project_dir.as_std_path();
        // Ancestor directory (including project_dir itself) or `anc/go.work`.
        // Project-private descendants (`project_dir/...`) are intentionally
        // excluded so concurrent Go projects never contend on the global wave
        // mutex / singleflight table for unshared files; they use thread-local
        // `GoDirFdScope` (`newfstatat`) directly.
        if pd.starts_with(path) {
            return true;
        }
        if path.file_name().and_then(|n| n.to_str()) == Some("go.work")
            && let Some(parent) = path.parent()
            && pd.starts_with(parent)
        {
            return true;
        }
        if self.user_go_env.as_deref().map(PathBuf::as_path) == Some(path) {
            return true;
        }
        if path == Path::new("/usr/local/go") {
            return true;
        }
        if self.goroot_hints.iter().any(|g| path.starts_with(g)) {
            return true;
        }
        if self.gomodcache_hints.iter().any(|g| path.starts_with(g)) {
            return true;
        }
        if path.as_os_str() == self.go_bin.as_os_str() {
            return true;
        }
        if self
            .path_dirs
            .iter()
            .any(|d| path == d.as_path() || path.parent() == Some(d.as_path()))
        {
            return true;
        }
        false
    }

    fn owns_ancestor(&self, anc: &Utf8Path) -> bool {
        self.project_dir.starts_with(anc)
    }

    fn owns_toolchain_key(&self, key: &GoToolchainWaveKey) -> bool {
        self.go_bin == key.go_bin && self.path_env.as_deref() == key.path_env.as_deref()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct WarmStampStability {
    pub max_fine: Option<(i64, u32)>,
    pub max_coarse_sec: Option<i64>,
}

impl WarmStampStability {
    pub(super) fn observe(&mut self, fp: &StatFingerprint) {
        for (sec, nsec) in [(fp.mtime_sec, fp.mtime_nsec), (fp.ctime_sec, fp.ctime_nsec)] {
            if nsec == 0 {
                self.max_coarse_sec = Some(match self.max_coarse_sec {
                    Some(prev) => prev.max(sec),
                    None => sec,
                });
            } else {
                self.max_fine = Some(match self.max_fine {
                    Some(prev) => prev.max((sec, nsec)),
                    None => (sec, nsec),
                });
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WarmEnvOwner {
    pub goroot: PathBuf,
    pub resolved_bin: PathBuf,
    pub user_go_env: Option<PathBuf>,
    pub earlier_path_dirs: Vec<PathBuf>,
}

impl GoWaveScope {
    fn owns_warm_env(&self, owner: &WarmEnvOwner) -> bool {
        if !self.goroot_hints.iter().any(|g| g == &owner.goroot) {
            return false;
        }
        if !self.owns_path(&owner.resolved_bin) {
            return false;
        }
        if owner.user_go_env.as_deref() != self.user_go_env.as_deref().map(PathBuf::as_path) {
            return false;
        }
        owner.earlier_path_dirs.iter().all(|d| self.owns_path(d))
    }
}

type SharedDirSnapshot = (StatFingerprint, Arc<[(String, super::DirEntryKind)]>, bool);

#[derive(Debug, Default)]
struct GoProbeWaveState {
    next_id: u64,
    active_scopes: Vec<GoWaveScope>,
    /// Shared GOROOT/GOMODCACHE roots retained for the duration of a single-shot
    /// read-only `vci plan` snapshot or recheck wave (`clear_all` wipes on drop).
    snapshot_shared_roots: Vec<PathBuf>,
    /// Workspace project directories observed during the active snapshot/recheck
    /// wave; kept until `clear_all` so even after a sibling scope exits, its
    /// workspace paths are never treated as shared readonly external paths.
    snapshot_project_dirs: Vec<Utf8PathBuf>,
    lstats: BTreeMap<PathBuf, GoWaveLstat>,
    ancestors: BTreeMap<Utf8PathBuf, AncestorProbe>,
    user_go_envs: BTreeMap<PathBuf, WaveUserGoEnv>,
    toolchains: BTreeMap<GoToolchainWaveKey, CachedGoToolchainBundle>,
    cached_mod_files: BTreeMap<PathBuf, (StatFingerprint, Arc<Vec<u8>>)>,
    cached_mod_files_bytes: BTreeMap<PathBuf, Arc<Vec<u8>>>,
    cached_shared_dirs: BTreeMap<Utf8PathBuf, SharedDirSnapshot>,
    cached_shared_dirs_entries: BTreeMap<Utf8PathBuf, Arc<[(String, super::DirEntryKind)]>>,
    warm_env_stamps: BTreeMap<[u8; 32], (WarmEnvOwner, Option<WarmStampStability>)>,
    warm_ancestors: BTreeMap<[u8; 32], (Utf8PathBuf, Option<WarmStampStability>)>,
}

impl GoProbeWaveState {
    fn clear_all(&mut self) {
        self.snapshot_shared_roots.clear();
        self.snapshot_project_dirs.clear();
        self.lstats.clear();
        self.ancestors.clear();
        self.user_go_envs.clear();
        self.toolchains.clear();
        self.cached_mod_files.clear();
        self.cached_mod_files_bytes.clear();
        self.cached_shared_dirs.clear();
        self.cached_shared_dirs_entries.clear();
        self.warm_env_stamps.clear();
        self.warm_ancestors.clear();
    }

    fn path_in_any_project_dir(&self, path: &Path, snapshot_active: bool) -> bool {
        self.active_scopes
            .iter()
            .any(|s| path.starts_with(s.project_dir.as_std_path()))
            || (snapshot_active
                && self
                    .snapshot_project_dirs
                    .iter()
                    .any(|p| path.starts_with(p.as_std_path())))
    }

    fn record_snapshot_project_dir(&mut self, project_dir: &Utf8Path, snapshot_active: bool) {
        if snapshot_active
            && !self
                .snapshot_project_dirs
                .iter()
                .any(|p| p.as_path() == project_dir)
        {
            if self.snapshot_project_dirs.len() >= MAX_WAVE_TOOLCHAIN_ENTRIES {
                self.snapshot_project_dirs.clear();
            }
            self.snapshot_project_dirs.push(project_dir.to_owned());
        }
    }

    fn owns_shared_readonly_path(&self, path: &Path, snapshot_active: bool) -> bool {
        if self.path_in_any_project_dir(path, snapshot_active) {
            return false;
        }
        self.active_scopes
            .iter()
            .any(|s| s.owns_shared_readonly(path))
            || (snapshot_active
                && self
                    .snapshot_shared_roots
                    .iter()
                    .any(|r| path.starts_with(r)))
    }

    fn record_snapshot_shared_root(&mut self, root: &Path, snapshot_active: bool) {
        if snapshot_active
            && !self.path_in_any_project_dir(root, true)
            && !self
                .snapshot_shared_roots
                .iter()
                .any(|r| r.as_path() == root)
        {
            if self.snapshot_shared_roots.len() >= MAX_WAVE_TOOLCHAIN_ENTRIES {
                self.snapshot_shared_roots.clear();
            }
            self.snapshot_shared_roots.push(root.to_path_buf());
        }
    }

    fn evict_unowned(&mut self, is_recheck: bool) {
        if is_recheck {
            if crate::cache_util::recheck_plan_wave_active() {
                return;
            }
        } else {
            if snapshot_wave_active() {
                return;
            }
            #[cfg(test)]
            if crate::cache_util::any_test_plan_snapshot_wave_active() {
                return;
            }
        }
        if self.active_scopes.is_empty() {
            self.clear_all();
            return;
        }
        let scopes = &self.active_scopes;
        self.lstats
            .retain(|p, _| scopes.iter().any(|s| s.owns_path(p)));
        self.ancestors
            .retain(|anc, _| scopes.iter().any(|s| s.owns_ancestor(anc)));
        self.user_go_envs.retain(|p, _| {
            scopes
                .iter()
                .any(|s| s.user_go_env.as_deref().map(PathBuf::as_path) == Some(p.as_path()))
        });
        self.toolchains
            .retain(|k, _| scopes.iter().any(|s| s.owns_toolchain_key(k)));
        self.cached_mod_files
            .retain(|p, _| scopes.iter().any(|s| s.owns_shared_readonly(p)));
        self.cached_mod_files_bytes
            .retain(|p, _| scopes.iter().any(|s| s.owns_shared_readonly(p)));
        self.cached_shared_dirs.retain(|d, _| {
            scopes
                .iter()
                .any(|s| s.owns_shared_readonly(d.as_std_path()))
        });
        self.cached_shared_dirs_entries.retain(|d, _| {
            scopes
                .iter()
                .any(|s| s.owns_shared_readonly(d.as_std_path()))
        });
        self.warm_env_stamps
            .retain(|_, (owner, _)| scopes.iter().any(|s| s.owns_warm_env(owner)));
        self.warm_ancestors
            .retain(|_, (parent, _)| scopes.iter().any(|s| s.owns_ancestor(parent)));
    }
}

struct GoProbeWave {
    is_recheck: bool,
    active_count: AtomicUsize,
    state: RwLock<GoProbeWaveState>,
}

impl GoProbeWave {
    fn new(is_recheck: bool) -> Self {
        Self {
            is_recheck,
            active_count: AtomicUsize::new(0),
            state: RwLock::new(GoProbeWaveState::default()),
        }
    }

    fn snapshot_active(&self) -> bool {
        if self.is_recheck {
            crate::cache_util::recheck_plan_wave_active()
        } else {
            snapshot_wave_active()
        }
    }

    fn has_active_scope(&self) -> bool {
        if self.is_recheck {
            go_wave_recheck_active()
                && (self.active_count.load(Ordering::Acquire) > 0 || self.snapshot_active())
        } else {
            !go_wave_recheck_active()
                && (self.active_count.load(Ordering::Acquire) > 0 || self.snapshot_active())
        }
    }

    fn has_concurrent_peers(&self) -> bool {
        if self.is_recheck {
            false
        } else {
            !go_wave_recheck_active()
                && go_wave_local_active()
                && self.active_count.load(Ordering::Acquire) > 1
        }
    }

    fn can_share_warm_batch(&self) -> bool {
        !self.is_recheck && (self.has_concurrent_peers() || snapshot_wave_active())
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, GoProbeWaveState> {
        self.state.read().unwrap_or_else(|p| p.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, GoProbeWaveState> {
        self.state.write().unwrap_or_else(|p| p.into_inner())
    }

    fn enter(&self, project_dir: &Utf8Path, go_bin: &std::ffi::OsStr, env: &ChildEnv) -> u64 {
        let path_env_ref = env_var_ref(env, "PATH");
        let user_go_env_candidate = super::user_go_env_path(env);
        let mut st = self.write();
        let (path_env, path_dirs) = if let Some(existing) = st
            .active_scopes
            .iter()
            .find(|s| s.path_env.as_deref() == path_env_ref.as_deref())
        {
            (existing.path_env.clone(), Arc::clone(&existing.path_dirs))
        } else {
            let dirs: Arc<[PathBuf]> = path_env_ref
                .as_deref()
                .map(|p| {
                    std::env::split_paths(p)
                        .filter(|d| !d.as_os_str().is_empty() && d.is_absolute())
                        .collect::<Vec<_>>()
                        .into()
                })
                .unwrap_or_else(|| Arc::from([]));
            let owned = path_env_ref.as_deref().map(Arc::<OsStr>::from);
            (owned, dirs)
        };
        let user_go_env = match user_go_env_candidate {
            Some(p) => {
                if let Some(existing) = st.active_scopes.iter().find_map(|s| {
                    s.user_go_env
                        .as_ref()
                        .filter(|e| e.as_path() == p.as_path())
                        .cloned()
                }) {
                    Some(existing)
                } else {
                    Some(Arc::new(p))
                }
            }
            None => None,
        };
        st.next_id = st.next_id.wrapping_add(1);
        let id = st.next_id;
        st.record_snapshot_project_dir(project_dir, self.snapshot_active());
        st.active_scopes.push(GoWaveScope {
            id,
            project_dir: project_dir.to_owned(),
            go_bin: go_bin.to_os_string(),
            path_env,
            path_dirs,
            user_go_env,
            goroot_hints: Vec::new(),
            gomodcache_hints: Vec::new(),
        });
        self.active_count.fetch_add(1, Ordering::AcqRel);
        id
    }

    fn exit(&self, id: u64) {
        let mut st = self.write();
        if let Some(pos) = st.active_scopes.iter().position(|s| s.id == id) {
            st.active_scopes.swap_remove(pos);
            self.active_count.fetch_sub(1, Ordering::AcqRel);
        }
        st.evict_unowned(self.is_recheck);
    }

    fn register_goroot(&self, project_dir: &Utf8Path, goroot: &Path) {
        if !self.has_active_scope() {
            return;
        }
        let snap_active = self.snapshot_active();
        {
            let st = self.read();
            let matching_key = st
                .active_scopes
                .iter()
                .find(|s| s.project_dir == project_dir)
                .map(|s| (&s.go_bin, &s.path_env));
            let already = st
                .active_scopes
                .iter()
                .filter(|s| {
                    s.project_dir == project_dir
                        || matching_key.is_some_and(|(gb, pe)| &s.go_bin == gb && &s.path_env == pe)
                })
                .all(|s| s.goroot_hints.iter().any(|g| g.as_path() == goroot))
                && (!snap_active
                    || st
                        .snapshot_shared_roots
                        .iter()
                        .any(|r| r.as_path() == goroot));
            if already {
                return;
            }
        }
        let mut st = self.write();
        st.record_snapshot_shared_root(goroot, snap_active);
        let matching_key = st
            .active_scopes
            .iter()
            .find(|s| s.project_dir == project_dir)
            .map(|s| (s.go_bin.clone(), s.path_env.clone()));
        for scope in &mut st.active_scopes {
            let matches = scope.project_dir == project_dir
                || matching_key
                    .as_ref()
                    .is_some_and(|(gb, pe)| scope.go_bin == *gb && scope.path_env == *pe);
            if matches && !scope.goroot_hints.iter().any(|g| g.as_path() == goroot) {
                scope.goroot_hints.push(goroot.to_path_buf());
            }
        }
    }

    fn register_gomodcache(&self, project_dir: &Utf8Path, gomodcache: &Path) {
        if !self.has_active_scope() {
            return;
        }
        let snap_active = self.snapshot_active();
        {
            let st = self.read();
            let matching_key = st
                .active_scopes
                .iter()
                .find(|s| s.project_dir == project_dir)
                .map(|s| (&s.go_bin, &s.path_env));
            let already = st
                .active_scopes
                .iter()
                .filter(|s| {
                    s.project_dir == project_dir
                        || matching_key.is_some_and(|(gb, pe)| &s.go_bin == gb && &s.path_env == pe)
                })
                .all(|s| s.gomodcache_hints.iter().any(|g| g.as_path() == gomodcache))
                && (!snap_active
                    || st
                        .snapshot_shared_roots
                        .iter()
                        .any(|r| r.as_path() == gomodcache));
            if already {
                return;
            }
        }
        let mut st = self.write();
        st.record_snapshot_shared_root(gomodcache, snap_active);
        let matching_key = st
            .active_scopes
            .iter()
            .find(|s| s.project_dir == project_dir)
            .map(|s| (s.go_bin.clone(), s.path_env.clone()));
        for scope in &mut st.active_scopes {
            let matches = scope.project_dir == project_dir
                || matching_key
                    .as_ref()
                    .is_some_and(|(gb, pe)| scope.go_bin == *gb && scope.path_env == *pe);
            if matches
                && !scope
                    .gomodcache_hints
                    .iter()
                    .any(|g| g.as_path() == gomodcache)
            {
                scope.gomodcache_hints.push(gomodcache.to_path_buf());
            }
        }
    }

    fn register_goroot_all_active(&self, goroot: &Path) {
        if !self.has_active_scope() {
            return;
        }
        let snap_active = self.snapshot_active();
        {
            let st = self.read();
            if st
                .active_scopes
                .iter()
                .all(|s| s.goroot_hints.iter().any(|g| g.as_path() == goroot))
                && (!snap_active
                    || st
                        .snapshot_shared_roots
                        .iter()
                        .any(|r| r.as_path() == goroot))
            {
                return;
            }
        }
        let mut st = self.write();
        st.record_snapshot_shared_root(goroot, snap_active);
        for scope in &mut st.active_scopes {
            if !scope.goroot_hints.iter().any(|g| g.as_path() == goroot) {
                scope.goroot_hints.push(goroot.to_path_buf());
            }
        }
    }

    fn owns_path(&self, path: &Path) -> bool {
        if !self.has_active_scope() {
            return false;
        }
        if self.snapshot_active() {
            return true;
        }
        let st = self.read();
        st.active_scopes.iter().any(|s| s.owns_path(path))
    }

    fn get_lstat(&self, path: &Path) -> Option<GoWaveLstat> {
        if !self.has_active_scope() {
            return None;
        }
        let st = self.read();
        if !self.snapshot_active() && !st.active_scopes.iter().any(|s| s.owns_path(path)) {
            return None;
        }
        st.lstats.get(path).cloned()
    }

    fn insert_lstat(&self, path: &Path, val: &GoWaveLstat) {
        if !self.has_active_scope() {
            return;
        }
        let mut st = self.write();
        if !self.snapshot_active() && !st.active_scopes.iter().any(|s| s.owns_path(path)) {
            return;
        }
        if st.lstats.len() >= MAX_WAVE_STAT_ENTRIES && !st.lstats.contains_key(path) {
            st.lstats.clear();
        }
        st.lstats.insert(path.to_path_buf(), val.clone());
    }

    fn owns_cached_mod(&self, path: &Path) -> bool {
        if !self.has_active_scope() {
            return false;
        }
        if self.snapshot_active() {
            let st = self.read();
            return !st
                .active_scopes
                .iter()
                .any(|s| path.starts_with(s.project_dir.as_std_path()));
        }
        let st = self.read();
        st.active_scopes
            .iter()
            .any(|s| s.owns_shared_readonly(path))
            && !st
                .active_scopes
                .iter()
                .any(|s| path.starts_with(s.project_dir.as_std_path()))
    }

    fn owns_shared_readonly_external(&self, path: &Path) -> bool {
        if !self.has_active_scope() {
            return false;
        }
        let snap_active = self.snapshot_active();
        let st = self.read();
        st.owns_shared_readonly_path(path, snap_active)
            && !st.path_in_any_project_dir(path, snap_active)
    }

    fn get_cached_mod(&self, path: &Path) -> Option<(StatFingerprint, Arc<Vec<u8>>)> {
        if !self.has_active_scope() {
            return None;
        }
        let snap_active = self.snapshot_active();
        let st = self.read();
        if !st.owns_shared_readonly_path(path, snap_active)
            || st.path_in_any_project_dir(path, snap_active)
        {
            return None;
        }
        st.cached_mod_files.get(path).cloned()
    }

    fn get_cached_mod_bytes(&self, path: &Path) -> Option<Arc<Vec<u8>>> {
        if !self.has_active_scope() {
            return None;
        }
        let snap_active = self.snapshot_active();
        let st = self.read();
        if !st.owns_shared_readonly_path(path, snap_active)
            || st.path_in_any_project_dir(path, snap_active)
        {
            return None;
        }
        if let Some((_, bytes)) = st.cached_mod_files.get(path) {
            return Some(Arc::clone(bytes));
        }
        st.cached_mod_files_bytes.get(path).cloned()
    }

    fn get_shared_readonly_file(&self, path: &Path) -> Option<(StatFingerprint, Arc<Vec<u8>>)> {
        if !self.has_active_scope() {
            return None;
        }
        let snap_active = self.snapshot_active();
        let st = self.read();
        if !st.owns_shared_readonly_path(path, snap_active)
            || st.path_in_any_project_dir(path, snap_active)
        {
            return None;
        }
        st.cached_mod_files.get(path).cloned()
    }

    fn get_shared_readonly_file_bytes(&self, path: &Path) -> Option<Arc<Vec<u8>>> {
        if !self.has_active_scope() {
            return None;
        }
        let snap_active = self.snapshot_active();
        let st = self.read();
        if !st.owns_shared_readonly_path(path, snap_active)
            || st.path_in_any_project_dir(path, snap_active)
        {
            return None;
        }
        if let Some((_, bytes)) = st.cached_mod_files.get(path) {
            return Some(Arc::clone(bytes));
        }
        st.cached_mod_files_bytes.get(path).cloned()
    }

    fn insert_cached_mod(&self, path: &Path, val: &(StatFingerprint, Arc<Vec<u8>>)) {
        if !self.has_active_scope() {
            return;
        }
        let snap_active = self.snapshot_active();
        let mut st = self.write();
        if !st.owns_shared_readonly_path(path, snap_active)
            || st.path_in_any_project_dir(path, snap_active)
        {
            return;
        }
        if st.cached_mod_files.len() >= MAX_WAVE_MOD_FILE_ENTRIES
            && !st.cached_mod_files.contains_key(path)
        {
            st.cached_mod_files.clear();
        }
        st.cached_mod_files.insert(path.to_path_buf(), val.clone());
    }

    fn insert_cached_mod_bytes(&self, path: &Path, bytes: &Arc<Vec<u8>>) {
        if !self.has_active_scope() {
            return;
        }
        let snap_active = self.snapshot_active();
        let mut st = self.write();
        if !st.owns_shared_readonly_path(path, snap_active)
            || st.path_in_any_project_dir(path, snap_active)
        {
            return;
        }
        if st.cached_mod_files_bytes.len() >= MAX_WAVE_MOD_FILE_ENTRIES
            && !st.cached_mod_files_bytes.contains_key(path)
        {
            st.cached_mod_files_bytes.clear();
        }
        st.cached_mod_files_bytes
            .insert(path.to_path_buf(), Arc::clone(bytes));
    }

    fn get_shared_readonly_dir(&self, dir: &Utf8Path) -> Option<SharedDirSnapshot> {
        if !self.has_active_scope() {
            return None;
        }
        let snap_active = self.snapshot_active();
        let std_dir = dir.as_std_path();
        let st = self.read();
        if !st.owns_shared_readonly_path(std_dir, snap_active)
            || st.path_in_any_project_dir(std_dir, snap_active)
        {
            return None;
        }
        st.cached_shared_dirs.get(dir).cloned()
    }

    fn get_shared_readonly_dir_entries(
        &self,
        dir: &Utf8Path,
    ) -> Option<Arc<[(String, super::DirEntryKind)]>> {
        if !self.has_active_scope() {
            return None;
        }
        let snap_active = self.snapshot_active();
        let std_dir = dir.as_std_path();
        let st = self.read();
        if !st.owns_shared_readonly_path(std_dir, snap_active)
            || st.path_in_any_project_dir(std_dir, snap_active)
        {
            return None;
        }
        if let Some((_, entries, _)) = st.cached_shared_dirs.get(dir) {
            return Some(Arc::clone(entries));
        }
        st.cached_shared_dirs_entries.get(dir).cloned()
    }

    fn insert_shared_readonly_dir(&self, dir: &Utf8Path, val: &SharedDirSnapshot) {
        if !self.has_active_scope() {
            return;
        }
        let snap_active = self.snapshot_active();
        let std_dir = dir.as_std_path();
        let mut st = self.write();
        if !st.owns_shared_readonly_path(std_dir, snap_active)
            || st.path_in_any_project_dir(std_dir, snap_active)
        {
            return;
        }
        if st.cached_shared_dirs.len() >= MAX_WAVE_SHARED_DIR_ENTRIES
            && !st.cached_shared_dirs.contains_key(dir)
        {
            st.cached_shared_dirs.clear();
        }
        st.cached_shared_dirs.insert(dir.to_owned(), val.clone());
    }

    fn insert_shared_readonly_dir_entries(
        &self,
        dir: &Utf8Path,
        entries: &Arc<[(String, super::DirEntryKind)]>,
    ) {
        if !self.has_active_scope() {
            return;
        }
        let snap_active = self.snapshot_active();
        let std_dir = dir.as_std_path();
        let mut st = self.write();
        if !st.owns_shared_readonly_path(std_dir, snap_active)
            || st.path_in_any_project_dir(std_dir, snap_active)
        {
            return;
        }
        if st.cached_shared_dirs_entries.len() >= MAX_WAVE_SHARED_DIR_ENTRIES
            && !st.cached_shared_dirs_entries.contains_key(dir)
        {
            st.cached_shared_dirs_entries.clear();
        }
        st.cached_shared_dirs_entries
            .insert(dir.to_owned(), Arc::clone(entries));
    }

    fn owns_ancestor(&self, anc: &Utf8Path) -> bool {
        if !self.has_active_scope() {
            return false;
        }
        if self.snapshot_active() {
            return true;
        }
        let st = self.read();
        st.active_scopes.iter().any(|s| s.owns_ancestor(anc))
    }

    fn get_ancestor(&self, anc: &Utf8Path) -> Option<AncestorProbe> {
        if !self.has_active_scope() {
            return None;
        }
        let st = self.read();
        if !self.snapshot_active() && !st.active_scopes.iter().any(|s| s.owns_ancestor(anc)) {
            return None;
        }
        st.ancestors.get(anc).cloned()
    }

    fn insert_ancestor(&self, anc: &Utf8Path, val: &AncestorProbe) {
        if !self.has_active_scope() {
            return;
        }
        let mut st = self.write();
        if !self.snapshot_active() && !st.active_scopes.iter().any(|s| s.owns_ancestor(anc)) {
            return;
        }
        if st.ancestors.len() >= MAX_WAVE_ANCESTOR_ENTRIES && !st.ancestors.contains_key(anc) {
            st.ancestors.clear();
        }
        st.ancestors.insert(anc.to_owned(), val.clone());
    }

    fn owns_user_go_env(&self, path: &Path) -> bool {
        if !self.has_active_scope() {
            return false;
        }
        if self.snapshot_active() {
            return true;
        }
        let st = self.read();
        st.active_scopes
            .iter()
            .any(|s| s.user_go_env.as_deref().map(PathBuf::as_path) == Some(path))
    }

    fn get_user_go_env(&self, path: &Path) -> Option<WaveUserGoEnv> {
        if !self.has_active_scope() {
            return None;
        }
        let st = self.read();
        if !self.snapshot_active()
            && !st
                .active_scopes
                .iter()
                .any(|s| s.user_go_env.as_deref().map(PathBuf::as_path) == Some(path))
        {
            return None;
        }
        st.user_go_envs.get(path).cloned()
    }

    fn insert_user_go_env(&self, path: &Path, val: &WaveUserGoEnv) {
        if !self.has_active_scope() {
            return;
        }
        let mut st = self.write();
        if !self.snapshot_active()
            && !st
                .active_scopes
                .iter()
                .any(|s| s.user_go_env.as_deref().map(PathBuf::as_path) == Some(path))
        {
            return;
        }
        if st.user_go_envs.len() >= MAX_WAVE_ANCESTOR_ENTRIES && !st.user_go_envs.contains_key(path)
        {
            st.user_go_envs.clear();
        }
        st.user_go_envs.insert(path.to_path_buf(), val.clone());
    }

    fn owns_toolchain_key(&self, key: &GoToolchainWaveKey) -> bool {
        if !self.has_active_scope() {
            return false;
        }
        if self.snapshot_active() {
            return true;
        }
        let st = self.read();
        st.active_scopes.iter().any(|s| s.owns_toolchain_key(key))
    }

    fn get_toolchain(&self, key: &GoToolchainWaveKey) -> Option<CachedGoToolchainBundle> {
        if !self.has_active_scope() {
            return None;
        }
        let st = self.read();
        if !self.snapshot_active() && !st.active_scopes.iter().any(|s| s.owns_toolchain_key(key)) {
            return None;
        }
        st.toolchains.get(key).cloned()
    }

    fn insert_toolchain(&self, key: &GoToolchainWaveKey, val: &CachedGoToolchainBundle) {
        if !self.has_active_scope() {
            return;
        }
        let mut st = self.write();
        if !self.snapshot_active() && !st.active_scopes.iter().any(|s| s.owns_toolchain_key(key)) {
            return;
        }
        if st.toolchains.len() >= MAX_WAVE_TOOLCHAIN_ENTRIES && !st.toolchains.contains_key(key) {
            st.toolchains.clear();
        }
        st.toolchains.insert(key.clone(), val.clone());
    }

    fn get_warm_env_stamps(
        &self,
        key: &[u8; 32],
        owner: &WarmEnvOwner,
    ) -> Option<Option<WarmStampStability>> {
        if !self.has_active_scope() {
            return None;
        }
        let st = self.read();
        let (cached_owner, val) = st.warm_env_stamps.get(key)?;
        if cached_owner != owner {
            return None;
        }
        Some(*val)
    }

    fn insert_warm_env_stamps(
        &self,
        key: [u8; 32],
        owner: WarmEnvOwner,
        val: Option<WarmStampStability>,
    ) {
        if !self.has_active_scope() {
            return;
        }
        let mut st = self.write();
        if !snapshot_wave_active() && !st.active_scopes.iter().any(|s| s.owns_warm_env(&owner)) {
            return;
        }
        if st.warm_env_stamps.len() >= MAX_WAVE_TOOLCHAIN_ENTRIES
            && !st.warm_env_stamps.contains_key(&key)
        {
            st.warm_env_stamps.clear();
        }
        st.warm_env_stamps.insert(key, (owner, val));
    }

    fn get_warm_ancestors(
        &self,
        key: &[u8; 32],
        parent: &Utf8Path,
    ) -> Option<Option<WarmStampStability>> {
        if !self.has_active_scope() {
            return None;
        }
        let st = self.read();
        let (cached_parent, val) = st.warm_ancestors.get(key)?;
        if cached_parent.as_path() != parent {
            return None;
        }
        Some(*val)
    }

    fn insert_warm_ancestors(
        &self,
        key: [u8; 32],
        parent: &Utf8Path,
        val: Option<WarmStampStability>,
    ) {
        if !self.has_active_scope() {
            return;
        }
        let mut st = self.write();
        if !snapshot_wave_active() && !st.active_scopes.iter().any(|s| s.owns_ancestor(parent)) {
            return;
        }
        if st.warm_ancestors.len() >= MAX_WAVE_ANCESTOR_ENTRIES
            && !st.warm_ancestors.contains_key(&key)
        {
            st.warm_ancestors.clear();
        }
        st.warm_ancestors.insert(key, (parent.to_owned(), val));
    }

    #[cfg(test)]
    fn contains_lstat(&self, path: &Path) -> bool {
        self.read().lstats.contains_key(path)
    }

    #[cfg(test)]
    fn contains_toolchain(&self, key: &GoToolchainWaveKey) -> bool {
        self.read().toolchains.contains_key(key)
    }

    #[cfg(test)]
    fn contains_ancestor(&self, anc: &Utf8Path) -> bool {
        self.read().ancestors.contains_key(anc)
    }
}

fn go_probe_wave() -> &'static GoProbeWave {
    static WAVE: OnceLock<GoProbeWave> = OnceLock::new();
    WAVE.get_or_init(|| GoProbeWave::new(false))
}

/// Disjoint wave state used strictly when `VCI_PLAN_RECHECK=1` /
/// `VCI_GO_PROBE_CACHE=0` is active on the current thread. Never reads from
/// `go_probe_wave()` or on-disk caches; deduplicates identical sibling Go
/// probes inside the same recheck wave and evicts immediately when scopes exit.
fn go_recheck_wave() -> &'static GoProbeWave {
    static WAVE: OnceLock<GoProbeWave> = OnceLock::new();
    WAVE.get_or_init(|| GoProbeWave::new(true))
}

fn active_wave() -> &'static GoProbeWave {
    if go_wave_recheck_active() {
        go_recheck_wave()
    } else {
        go_probe_wave()
    }
}

fn lstat_single_flight(is_recheck: bool) -> &'static ValueSingleFlight<PathBuf, GoWaveLstat> {
    if is_recheck {
        static RECHECK_SF: OnceLock<ValueSingleFlight<PathBuf, GoWaveLstat>> = OnceLock::new();
        RECHECK_SF.get_or_init(ValueSingleFlight::new)
    } else {
        static SF: OnceLock<ValueSingleFlight<PathBuf, GoWaveLstat>> = OnceLock::new();
        SF.get_or_init(ValueSingleFlight::new)
    }
}

fn ancestor_single_flight(
    is_recheck: bool,
) -> &'static ValueSingleFlight<Utf8PathBuf, AncestorProbe> {
    if is_recheck {
        static RECHECK_SF: OnceLock<ValueSingleFlight<Utf8PathBuf, AncestorProbe>> =
            OnceLock::new();
        RECHECK_SF.get_or_init(ValueSingleFlight::new)
    } else {
        static SF: OnceLock<ValueSingleFlight<Utf8PathBuf, AncestorProbe>> = OnceLock::new();
        SF.get_or_init(ValueSingleFlight::new)
    }
}

fn user_go_env_single_flight(
    is_recheck: bool,
) -> &'static ValueSingleFlight<PathBuf, WaveUserGoEnv> {
    if is_recheck {
        static RECHECK_SF: OnceLock<ValueSingleFlight<PathBuf, WaveUserGoEnv>> = OnceLock::new();
        RECHECK_SF.get_or_init(ValueSingleFlight::new)
    } else {
        static SF: OnceLock<ValueSingleFlight<PathBuf, WaveUserGoEnv>> = OnceLock::new();
        SF.get_or_init(ValueSingleFlight::new)
    }
}

fn toolchain_single_flight(
    is_recheck: bool,
) -> &'static ValueSingleFlight<GoToolchainWaveKey, Result<CachedGoToolchainBundle, &'static str>> {
    if is_recheck {
        static RECHECK_SF: OnceLock<
            ValueSingleFlight<GoToolchainWaveKey, Result<CachedGoToolchainBundle, &'static str>>,
        > = OnceLock::new();
        RECHECK_SF.get_or_init(ValueSingleFlight::new)
    } else {
        static SF: OnceLock<
            ValueSingleFlight<GoToolchainWaveKey, Result<CachedGoToolchainBundle, &'static str>>,
        > = OnceLock::new();
        SF.get_or_init(ValueSingleFlight::new)
    }
}

type CachedModReadResult = Result<(StatFingerprint, Arc<Vec<u8>>), super::RegularReadErr>;
type CachedModBytesResult = Result<Arc<Vec<u8>>, super::RegularReadErr>;

fn cached_mod_file_single_flight(
    is_recheck: bool,
) -> &'static ValueSingleFlight<PathBuf, CachedModReadResult> {
    if is_recheck {
        static RECHECK_SF: OnceLock<ValueSingleFlight<PathBuf, CachedModReadResult>> =
            OnceLock::new();
        RECHECK_SF.get_or_init(ValueSingleFlight::new)
    } else {
        static SF: OnceLock<ValueSingleFlight<PathBuf, CachedModReadResult>> = OnceLock::new();
        SF.get_or_init(ValueSingleFlight::new)
    }
}

fn cached_mod_bytes_single_flight(
    is_recheck: bool,
) -> &'static ValueSingleFlight<PathBuf, CachedModBytesResult> {
    if is_recheck {
        static RECHECK_SF: OnceLock<ValueSingleFlight<PathBuf, CachedModBytesResult>> =
            OnceLock::new();
        RECHECK_SF.get_or_init(ValueSingleFlight::new)
    } else {
        static SF: OnceLock<ValueSingleFlight<PathBuf, CachedModBytesResult>> = OnceLock::new();
        SF.get_or_init(ValueSingleFlight::new)
    }
}

type CachedSharedDirResult = Result<SharedDirSnapshot, &'static str>;
type CachedSharedDirEntriesResult = Result<Arc<[(String, super::DirEntryKind)]>, &'static str>;

fn cached_shared_dir_single_flight(
    is_recheck: bool,
) -> &'static ValueSingleFlight<Utf8PathBuf, CachedSharedDirResult> {
    if is_recheck {
        static RECHECK_SF: OnceLock<ValueSingleFlight<Utf8PathBuf, CachedSharedDirResult>> =
            OnceLock::new();
        RECHECK_SF.get_or_init(ValueSingleFlight::new)
    } else {
        static SF: OnceLock<ValueSingleFlight<Utf8PathBuf, CachedSharedDirResult>> =
            OnceLock::new();
        SF.get_or_init(ValueSingleFlight::new)
    }
}

fn cached_shared_dir_entries_single_flight(
    is_recheck: bool,
) -> &'static ValueSingleFlight<Utf8PathBuf, CachedSharedDirEntriesResult> {
    if is_recheck {
        static RECHECK_SF: OnceLock<ValueSingleFlight<Utf8PathBuf, CachedSharedDirEntriesResult>> =
            OnceLock::new();
        RECHECK_SF.get_or_init(ValueSingleFlight::new)
    } else {
        static SF: OnceLock<ValueSingleFlight<Utf8PathBuf, CachedSharedDirEntriesResult>> =
            OnceLock::new();
        SF.get_or_init(ValueSingleFlight::new)
    }
}

fn warm_env_stamps_single_flight()
-> &'static ValueSingleFlight<[u8; 32], Option<WarmStampStability>> {
    static SF: OnceLock<ValueSingleFlight<[u8; 32], Option<WarmStampStability>>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

fn warm_ancestors_single_flight() -> &'static ValueSingleFlight<[u8; 32], Option<WarmStampStability>>
{
    static SF: OnceLock<ValueSingleFlight<[u8; 32], Option<WarmStampStability>>> = OnceLock::new();
    SF.get_or_init(ValueSingleFlight::new)
}

/// Coalesce the project-independent warm `GOROOT`/`PATH`/`CC`/`go.env` stamp
/// batch across concurrent Go projects in the same wave into a single
/// singleflight (1 wakeup instead of per-path futex churn).
///
/// Returns `Some(stability)` if every stamp matched on disk, or `None` if any
/// stamp failed; callers still verify `stability` against their own `now` for
/// racy-mtime soundness.
pub(super) fn validate_shared_warm_env_stamps<F>(
    project_dir: &Utf8Path,
    owner: WarmEnvOwner,
    key: [u8; 32],
    compute: F,
) -> Option<WarmStampStability>
where
    F: FnOnce() -> Option<WarmStampStability>,
{
    let wave = go_probe_wave();
    if !wave.can_share_warm_batch() {
        return compute();
    }
    wave.register_goroot(project_dir, &owner.goroot);
    if let Some(hit) = wave.get_warm_env_stamps(&key, &owner) {
        return hit;
    }
    warm_env_stamps_single_flight().run_or_wait(key, || {
        if let Some(hit) = wave.get_warm_env_stamps(&key, &owner) {
            return hit;
        }
        let val = compute();
        wave.insert_warm_env_stamps(key, owner, val);
        val
    })
}

/// Coalesce the strict-ancestor (`ancestor_dirs[1..]`) `go.work` absence check
/// across sibling Go projects sharing the same parent chain into one coarse
/// singleflight.
pub(super) fn validate_shared_warm_ancestors<F>(
    parent: &Utf8Path,
    key: [u8; 32],
    compute: F,
) -> Option<WarmStampStability>
where
    F: FnOnce() -> Option<WarmStampStability>,
{
    let wave = go_probe_wave();
    if !wave.can_share_warm_batch() {
        return compute();
    }
    if let Some(hit) = wave.get_warm_ancestors(&key, parent) {
        return hit;
    }
    warm_ancestors_single_flight().run_or_wait(key, || {
        if let Some(hit) = wave.get_warm_ancestors(&key, parent) {
            return hit;
        }
        let val = compute();
        wave.insert_warm_ancestors(key, parent, val);
        val
    })
}

pub(super) struct GoWaveGuard {
    id: Option<u64>,
    recheck: bool,
}

impl GoWaveGuard {
    pub(super) fn enter(project_dir: &Utf8Path, go_bin: &std::ffi::OsStr, env: &ChildEnv) -> Self {
        if scan_cache::caches_disabled(env) {
            GO_WAVE_RECHECK_DEPTH.with(|c| c.set(c.get() + 1));
            let id = go_recheck_wave().enter(project_dir, go_bin, env);
            return Self {
                id: Some(id),
                recheck: true,
            };
        }
        let id = go_probe_wave().enter(project_dir, go_bin, env);
        GO_WAVE_LOCAL_DEPTH.with(|c| c.set(c.get() + 1));
        Self {
            id: Some(id),
            recheck: false,
        }
    }
}

impl Drop for GoWaveGuard {
    fn drop(&mut self) {
        if self.recheck {
            if let Some(id) = self.id.take() {
                go_recheck_wave().exit(id);
            }
            GO_WAVE_RECHECK_DEPTH.with(|c| c.set(c.get().saturating_sub(1)));
            return;
        }
        if let Some(id) = self.id.take() {
            GO_WAVE_LOCAL_DEPTH.with(|c| c.set(c.get().saturating_sub(1)));
            go_probe_wave().exit(id);
        }
    }
}

pub(super) fn register_wave_goroot(project_dir: &Utf8Path, goroot: &Path) {
    active_wave().register_goroot(project_dir, goroot);
}

pub(super) fn register_wave_goroot_all_active(goroot: &Path) {
    active_wave().register_goroot_all_active(goroot);
}

pub(super) fn register_wave_gomodcache(project_dir: &Utf8Path, gomodcache: &Path) {
    active_wave().register_gomodcache(project_dir, gomodcache);
}

fn snapshot_wave_active() -> bool {
    !go_wave_recheck_active() && crate::cache_util::plan_snapshot_wave_active()
}

pub(super) fn snapshot_wave_is_active() -> bool {
    snapshot_wave_active()
}

fn snapshot_wave_lstat_fallback(path: &Path) -> Option<GoWaveLstat> {
    #[cfg(target_os = "linux")]
    {
        if go_wave_recheck_active() && !crate::cache_util::recheck_plan_wave_active() {
            return None;
        }
        match crate::cache_util::lookup_plan_snapshot_lstat(path) {
            crate::cache_util::PlanSnapshotLstat::NonSymlink(fp) => match fp.mode & libc::S_IFMT {
                libc::S_IFDIR => Some(GoWaveLstat::Dir(fp)),
                libc::S_IFREG => {
                    let exec = (fp.mode & 0o111) != 0;
                    Some(GoWaveLstat::RegularFile { fp, exec })
                }
                _ => Some(GoWaveLstat::Other),
            },
            crate::cache_util::PlanSnapshotLstat::Enoent => Some(GoWaveLstat::NotFound),
            crate::cache_util::PlanSnapshotLstat::Miss => None,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        None
    }
}

fn seed_snapshot_wave_lstat(path: &Path, val: &GoWaveLstat) {
    #[cfg(target_os = "linux")]
    {
        if !snapshot_wave_active() && !crate::cache_util::recheck_plan_wave_active() {
            return;
        }
        match val {
            GoWaveLstat::Dir(fp) | GoWaveLstat::RegularFile { fp, .. } => {
                crate::cache_util::record_plan_snapshot_non_symlink_lstat(path, fp);
            }
            GoWaveLstat::NotFound => {
                crate::cache_util::record_plan_snapshot_enoent(path);
            }
            GoWaveLstat::Symlink | GoWaveLstat::Other => {}
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, val);
    }
}

fn wave_lstat_shared_with<F>(path: &Path, probe: F) -> GoWaveLstat
where
    F: FnOnce(&Path) -> GoWaveLstat,
{
    let wave = active_wave();
    if !wave.has_active_scope() {
        if let Some(hit) = snapshot_wave_lstat_fallback(path) {
            return hit;
        }
        return probe(path);
    }
    if let Some(hit) = wave.get_lstat(path) {
        return hit;
    }
    if let Some(hit) = snapshot_wave_lstat_fallback(path) {
        wave.insert_lstat(path, &hit);
        return hit;
    }
    if !wave.owns_path(path) {
        return probe(path);
    }
    lstat_single_flight(wave.is_recheck).run_or_wait(path.to_path_buf(), || {
        if let Some(hit) = wave.get_lstat(path) {
            return hit;
        }
        let val = probe(path);
        wave.insert_lstat(path, &val);
        seed_snapshot_wave_lstat(path, &val);
        val
    })
}

pub(super) fn wave_lstat_shared(path: &Path) -> GoWaveLstat {
    wave_lstat_shared_with(path, GoWaveLstat::probe_live)
}

pub(super) fn get_lstat_if_cached(path: &Path) -> Option<GoWaveLstat> {
    active_wave()
        .get_lstat(path)
        .or_else(|| snapshot_wave_lstat_fallback(path))
}

pub(super) fn get_ancestor_if_cached(anc: &Utf8Path) -> Option<AncestorProbe> {
    active_wave().get_ancestor(anc)
}

pub(super) fn record_lstat_if_active(path: &Path, val: &GoWaveLstat) {
    seed_snapshot_wave_lstat(path, val);
    active_wave().insert_lstat(path, val);
}

/// Coalesce reads of immutable `GOMODCACHE/cache/download/.../@v/*.mod` files
/// across sibling Go projects in the active wave (`multi_4go`), sharing both
/// `(StatFingerprint, Vec<u8>)` and seeding `GoProbeWave` + `plan_snapshot_wave`
/// lstats. When stat elision is active (e.g., `VCI_PLAN_RECHECK=1`), coalesces
/// bytes strictly in `cached_mod_files_bytes` so `ELIDED_STAT_FINGERPRINT` can
/// never leak into non-elided callers.
pub(super) fn probe_cached_mod_file_shared(
    path: &Path,
) -> Result<(StatFingerprint, Vec<u8>), super::RegularReadErr> {
    let wave = active_wave();
    if !wave.has_active_scope() {
        return super::read_regular_non_symlink_with_stat(path);
    }
    if super::dirfd_scope::stat_elided() {
        if let Some(bytes) = wave.get_cached_mod_bytes(path) {
            return Ok((super::ELIDED_STAT_FINGERPRINT, (*bytes).clone()));
        }
        if !wave.owns_cached_mod(path) {
            return super::read_regular_non_symlink_with_stat(path);
        }
        return cached_mod_bytes_single_flight(wave.is_recheck)
            .run_or_wait(path.to_path_buf(), || {
                if let Some(hit) = wave.get_cached_mod_bytes(path) {
                    return Ok(hit);
                }
                let bytes = Arc::new(super::read_regular_non_symlink_bytes_err(path)?);
                wave.insert_cached_mod_bytes(path, &bytes);
                Ok(bytes)
            })
            .map(|bytes| (super::ELIDED_STAT_FINGERPRINT, (*bytes).clone()));
    }
    if let Some((fp, bytes)) = wave.get_cached_mod(path) {
        return Ok((fp, (*bytes).clone()));
    }
    if !wave.owns_cached_mod(path) {
        return super::read_regular_non_symlink_with_stat(path);
    }
    cached_mod_file_single_flight(wave.is_recheck)
        .run_or_wait(path.to_path_buf(), || {
            if let Some(hit) = wave.get_cached_mod(path) {
                return Ok(hit);
            }
            let res = super::read_regular_non_symlink_with_stat(path)
                .map(|(fp, bytes)| (fp, Arc::new(bytes)));
            if let Ok(ref entry) = res {
                wave.insert_cached_mod(path, entry);
            }
            res
        })
        .map(|(fp, bytes)| (fp, (*bytes).clone()))
}

/// Coalesce reads of immutable external `GOROOT` / `GOMODCACHE` files across
/// sibling Go projects in the active wave (`multi_4go`). Strictly excludes
/// project-private files and isolates `stat_elided()` callers into bytes-only
/// storage so elided zero stamps are never cached or returned to non-elided
/// callers.
pub(super) fn probe_shared_readonly_file_with_stat(
    path: &Path,
) -> Result<(StatFingerprint, Vec<u8>), super::RegularReadErr> {
    let wave = active_wave();
    if !wave.has_active_scope() {
        return super::read_regular_non_symlink_with_stat(path);
    }
    if super::dirfd_scope::stat_elided() {
        let bytes = probe_shared_readonly_file_bytes_err(path)?;
        return Ok((super::ELIDED_STAT_FINGERPRINT, bytes));
    }
    if let Some((fp, bytes)) = wave.get_shared_readonly_file(path) {
        return Ok((fp, (*bytes).clone()));
    }
    if !wave.owns_shared_readonly_external(path) {
        return super::read_regular_non_symlink_with_stat(path);
    }
    cached_mod_file_single_flight(wave.is_recheck)
        .run_or_wait(path.to_path_buf(), || {
            if let Some(hit) = wave.get_shared_readonly_file(path) {
                return Ok(hit);
            }
            let res = super::read_regular_non_symlink_with_stat(path)
                .map(|(fp, bytes)| (fp, Arc::new(bytes)));
            if let Ok(ref entry) = res {
                wave.insert_cached_mod(path, entry);
            }
            res
        })
        .map(|(fp, bytes)| (fp, (*bytes).clone()))
}

/// Bytes-only variant of [`probe_shared_readonly_file_with_stat`]: coalesces
/// and reuses external `GOROOT` / `GOMODCACHE` files (strictly excluding
/// project-private paths and symlinks) even when stat elision is active.
pub(super) fn probe_shared_readonly_file_bytes_err(
    path: &Path,
) -> Result<Vec<u8>, super::RegularReadErr> {
    let wave = active_wave();
    if !wave.has_active_scope() {
        return super::read_regular_non_symlink_bytes_err(path);
    }
    if let Some(bytes) = wave.get_shared_readonly_file_bytes(path) {
        return Ok((*bytes).clone());
    }
    if !wave.owns_shared_readonly_external(path) {
        return super::read_regular_non_symlink_bytes_err(path);
    }
    cached_mod_bytes_single_flight(wave.is_recheck)
        .run_or_wait(path.to_path_buf(), || {
            if let Some(hit) = wave.get_shared_readonly_file_bytes(path) {
                return Ok(hit);
            }
            let bytes = Arc::new(super::read_regular_non_symlink_bytes_err(path)?);
            wave.insert_cached_mod_bytes(path, &bytes);
            Ok(bytes)
        })
        .map(|bytes| (*bytes).clone())
}

/// Coalesce `open_dir_entries_fast_linux` directory snapshots strictly under
/// registered external `GOROOT` / `GOMODCACHE` roots across sibling Go
/// projects in the active wave (`multi_4go`). Strictly excludes project-private
/// directories and isolates `stat_elided()` callers into entries-only storage.
pub(super) fn probe_shared_readonly_dir_with_stat(
    dir: &Utf8Path,
) -> Result<super::DirEntriesWithStat, &'static str> {
    let wave = active_wave();
    if !wave.has_active_scope() {
        return super::read_dir_entries_fast_with_stat(dir);
    }
    if super::dirfd_scope::stat_elided() {
        let entries = probe_shared_readonly_dir(dir)?;
        return Ok((super::ELIDED_STAT_FINGERPRINT, entries));
    }
    if let Some((fp, entries, _)) = wave.get_shared_readonly_dir(dir) {
        return Ok((fp, entries.to_vec()));
    }
    if !wave.owns_shared_readonly_external(dir.as_std_path()) {
        return super::read_dir_entries_fast_with_stat(dir);
    }
    cached_shared_dir_single_flight(wave.is_recheck)
        .run_or_wait(dir.to_owned(), || {
            if let Some(hit) = wave.get_shared_readonly_dir(dir) {
                return Ok(hit);
            }
            let (fp, entries) = super::read_dir_entries_fast_with_stat(dir)?;
            let has_go_work = entries.iter().any(|(name, _)| name == "go.work");
            let snap: SharedDirSnapshot = (fp, Arc::from(entries.into_boxed_slice()), has_go_work);
            wave.insert_shared_readonly_dir(dir, &snap);
            Ok(snap)
        })
        .map(|(fp, entries, _)| (fp, entries.to_vec()))
}

/// Entries-only variant of [`probe_shared_readonly_dir_with_stat`]: coalesces
/// and reuses external `GOROOT` / `GOMODCACHE` directory listings (strictly
/// excluding project-private paths and symlinks).
pub(super) fn probe_shared_readonly_dir(
    dir: &Utf8Path,
) -> Result<Vec<(String, super::DirEntryKind)>, &'static str> {
    let wave = active_wave();
    if !wave.has_active_scope() {
        return super::read_dir_entries_fast(dir);
    }
    if let Some(entries) = wave.get_shared_readonly_dir_entries(dir) {
        return Ok(entries.to_vec());
    }
    if !wave.owns_shared_readonly_external(dir.as_std_path()) {
        return super::read_dir_entries_fast(dir);
    }
    cached_shared_dir_entries_single_flight(wave.is_recheck)
        .run_or_wait(dir.to_owned(), || {
            if let Some(hit) = wave.get_shared_readonly_dir_entries(dir) {
                return Ok(hit);
            }
            let entries: Arc<[(String, super::DirEntryKind)]> =
                Arc::from(super::read_dir_entries_fast(dir)?.into_boxed_slice());
            wave.insert_shared_readonly_dir_entries(dir, &entries);
            Ok(entries)
        })
        .map(|entries| entries.to_vec())
}

/// Fold a completed `open_dir_entries_fast_linux` directory listing into the
/// active `GoProbeWave` so subsequent `AncestorProbe` and `wave_lstat_shared`
/// lookups on `dir` or `dir/go.work` hit with 0 extra syscalls.
pub(super) fn record_ancestor_dir_snapshot(
    dir: &Utf8Path,
    fp: &StatFingerprint,
    has_go_work: bool,
) {
    let dir_val = GoWaveLstat::Dir(fp.clone());
    seed_snapshot_wave_lstat(dir.as_std_path(), &dir_val);
    if !has_go_work {
        seed_snapshot_wave_lstat(&dir.as_std_path().join("go.work"), &GoWaveLstat::NotFound);
    }
    let wave = active_wave();
    if !wave.has_active_scope() {
        return;
    }
    wave.insert_lstat(dir.as_std_path(), &dir_val);
    if !has_go_work {
        wave.insert_lstat(&dir.as_std_path().join("go.work"), &GoWaveLstat::NotFound);
    }
    if wave.owns_ancestor(dir) {
        wave.insert_ancestor(
            dir,
            &AncestorProbe::Dir {
                fp: fp.clone(),
                has_go_work,
            },
        );
    }
}

#[cfg(test)]
pub(super) struct WaveTestLockGuard {
    _plan_snap_lock: crate::cache_util::TestPlanSnapshotLockGuard,
    _wave_lock: std::sync::MutexGuard<'static, ()>,
}

/// Process-wide serialization guard for tests that mutate or evict process-global
/// `GoProbeWave` / `TestPlanSnapshotWaveGuard` state. Acquires `WAVE_TEST_LOCK`
/// before `PLAN_SNAPSHOT_TEST_LOCK` (strictly acyclic lock order) and recovers
/// cleanly from poisoned mutexes.
#[cfg(test)]
pub(super) fn lock_wave_test() -> WaveTestLockGuard {
    static WAVE_TEST_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    let wave_lock = WAVE_TEST_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let plan_snap_lock = crate::cache_util::lock_plan_snapshot_test();
    WaveTestLockGuard {
        _plan_snap_lock: plan_snap_lock,
        _wave_lock: wave_lock,
    }
}

#[cfg(test)]
pub(super) fn evict_unowned_for_test() {
    go_probe_wave().write().evict_unowned(false);
    go_recheck_wave().write().evict_unowned(true);
}

pub(super) fn probe_ancestor_dir_and_go_work_shared(anc: &Utf8Path) -> AncestorProbe {
    let wave = active_wave();
    if !wave.has_active_scope() {
        return AncestorProbe::probe_live(anc);
    }
    if let Some(hit) = wave.get_ancestor(anc) {
        return hit;
    }
    if !wave.owns_ancestor(anc) {
        return AncestorProbe::probe_live(anc);
    }
    ancestor_single_flight(wave.is_recheck).run_or_wait(anc.to_owned(), || {
        if let Some(hit) = wave.get_ancestor(anc) {
            return hit;
        }
        let val = AncestorProbe::probe_live(anc);
        wave.insert_ancestor(anc, &val);
        val
    })
}

pub(super) fn probe_user_go_env_shared(path: &Path) -> WaveUserGoEnv {
    let wave = active_wave();
    if !wave.has_active_scope() {
        return WaveUserGoEnv::probe_live(path);
    }
    if let Some(hit) = wave.get_user_go_env(path) {
        return hit;
    }
    if !wave.owns_user_go_env(path) {
        return WaveUserGoEnv::probe_live(path);
    }
    user_go_env_single_flight(wave.is_recheck).run_or_wait(path.to_path_buf(), || {
        if let Some(hit) = wave.get_user_go_env(path) {
            return hit;
        }
        let val = WaveUserGoEnv::probe_live(path);
        wave.insert_user_go_env(path, &val);
        val
    })
}

pub(super) fn probe_go_toolchain_bundle_shared<F>(
    key: GoToolchainWaveKey,
    compute: F,
) -> Result<CachedGoToolchainBundle, &'static str>
where
    F: FnOnce() -> Result<CachedGoToolchainBundle, &'static str>,
{
    let wave = active_wave();
    if !wave.has_active_scope() {
        return compute();
    }
    if let Some(hit) = wave.get_toolchain(&key) {
        return Ok(hit);
    }
    if !wave.owns_toolchain_key(&key) {
        return compute();
    }
    toolchain_single_flight(wave.is_recheck).run_or_wait(key.clone(), || {
        if let Some(hit) = wave.get_toolchain(&key) {
            return Ok(hit);
        }
        let res = compute();
        if let Ok(ref bundle) = res {
            wave.insert_toolchain(&key, bundle);
        }
        res
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::sync::Barrier;

    fn utf8_canon(p: &Path) -> Utf8PathBuf {
        Utf8PathBuf::from_path_buf(p.canonicalize().unwrap()).unwrap()
    }

    #[test]
    fn go_wave_coalesces_concurrent_lstats_evicts_on_drop_and_bypasses_on_recheck() {
        let _wave_test_lock = lock_wave_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_canon(tmp.path());
        let proj_a = root.join("proj_a");
        let proj_b = root.join("proj_b");
        let goroot = root.join("goroot");
        let path_dir = root.join("bin");
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::create_dir_all(&proj_b).unwrap();
        std::fs::create_dir_all(&goroot).unwrap();
        std::fs::create_dir_all(&path_dir).unwrap();
        let version_file = goroot.join("VERSION");
        std::fs::write(&version_file, "go1.26.2\n").unwrap();

        let env: ChildEnv = Some(vec![
            ("PATH".into(), path_dir.as_str().into()),
            ("HOME".into(), root.join("home").as_str().into()),
        ]);
        let recheck_env: ChildEnv = Some(vec![
            ("PATH".into(), path_dir.as_str().into()),
            ("HOME".into(), root.join("home").as_str().into()),
            ("VCI_PLAN_RECHECK".into(), "1".into()),
        ]);

        // 1. Concurrent singleflight coalescing across sibling Go projects.
        {
            let _ga = GoWaveGuard::enter(&proj_a, OsStr::new("go"), &env);
            let _gb = GoWaveGuard::enter(&proj_b, OsStr::new("go"), &env);
            register_wave_goroot(&proj_a, goroot.as_std_path());
            register_wave_goroot(&proj_b, goroot.as_std_path());

            let probes = Arc::new(AtomicUsize::new(0));
            let start = Arc::new(Barrier::new(6));
            let leader_entered = Arc::new(Barrier::new(1));
            let _ = leader_entered;

            let results: Vec<GoWaveLstat> = std::thread::scope(|s| {
                let mut handles = Vec::new();
                for _ in 0..6 {
                    let start = Arc::clone(&start);
                    let probes = Arc::clone(&probes);
                    let vf = version_file.as_std_path().to_path_buf();
                    handles.push(s.spawn(move || {
                        start.wait();
                        wave_lstat_shared_with(&vf, |p| {
                            probes.fetch_add(1, Ordering::SeqCst);
                            std::thread::yield_now();
                            GoWaveLstat::probe_live(p)
                        })
                    }));
                }
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            assert_eq!(
                probes.load(Ordering::SeqCst),
                1,
                "6 concurrent probes in one wave must coalesce to 1 live stat"
            );
            assert!(
                results
                    .iter()
                    .all(|r| matches!(r, GoWaveLstat::RegularFile { .. }))
            );
            assert!(go_probe_wave().contains_lstat(version_file.as_std_path()));

            // Shared ancestor probe also caches in the wave.
            assert!(matches!(
                probe_ancestor_dir_and_go_work_shared(&root),
                AncestorProbe::Dir {
                    has_go_work: false,
                    ..
                }
            ));
            assert!(go_probe_wave().contains_ancestor(&root));

            // VCI_PLAN_RECHECK=1 on a thread bypasses both singleflight and wave cache.
            let _gr = GoWaveGuard::enter(&proj_a, OsStr::new("go"), &recheck_env);
            let recheck_probes = AtomicUsize::new(0);
            let r = wave_lstat_shared_with(version_file.as_std_path(), |p| {
                recheck_probes.fetch_add(1, Ordering::SeqCst);
                GoWaveLstat::probe_live(p)
            });
            assert!(matches!(r, GoWaveLstat::RegularFile { .. }));
            assert_eq!(
                recheck_probes.load(Ordering::SeqCst),
                1,
                "VCI_PLAN_RECHECK=1 must bypass GoProbeWave cache"
            );
        }

        // 2. Drop of all guards immediately evicts every cached entry.
        assert!(
            !go_probe_wave().contains_lstat(version_file.as_std_path()),
            "lstat entry must evict on wave drop"
        );
        assert!(
            !go_probe_wave().contains_ancestor(&root),
            "ancestor entry must evict on wave drop"
        );
    }

    #[test]
    fn go_wave_coalesces_toolchain_bundle_and_evicts_on_scope_drop() {
        let _wave_test_lock = lock_wave_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_canon(tmp.path());
        let proj_a = root.join("proj_a");
        let proj_b = root.join("proj_b");
        let path_dir = root.join("bin");
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::create_dir_all(&proj_b).unwrap();
        std::fs::create_dir_all(&path_dir).unwrap();

        let env: ChildEnv = Some(vec![
            ("PATH".into(), path_dir.as_str().into()),
            ("HOME".into(), root.join("home").as_str().into()),
        ]);
        let key = GoToolchainWaveKey {
            go_bin: OsString::from("go"),
            path_env: Some(OsString::from(path_dir.as_str())),
            gotoolchain_set: false,
            cgo_override_is_some: false,
            host_goos: "linux",
            host_goarch: "amd64",
        };
        let dummy_fp = StatFingerprint {
            dev: 1,
            ino: 2,
            size: 3,
            mtime_sec: 1_700_000_000,
            mtime_nsec: 0,
            ctime_sec: 1_700_000_000,
            ctime_nsec: 0,
            mode: 0o100755,
        };
        let make_bundle = || CachedGoToolchainBundle {
            resolved_bin: path_dir.join("go").into_std_path_buf(),
            canon_bin: path_dir.join("go").into_std_path_buf(),
            canon_bin_stat: dummy_fp.clone(),
            earlier_path_dirs_raw: Vec::new(),
            goroot_utf8: root.join("goroot"),
            tool_dir_stat: dummy_fp.clone(),
            version_stat: dummy_fp.clone(),
            goversion: "go1.26.2".into(),
            local_ver: (1, 26, Some(2)),
            zbootstrap_stat: dummy_fp.clone(),
            gofips140: "off".into(),
            arch_val: "v1".into(),
            go_env_stat: None,
            goroot_go_env_sha256: None,
            cgo_enabled_default: Some("1"),
            zdefaultcc_raw: None,
        };

        {
            let _ga = GoWaveGuard::enter(&proj_a, OsStr::new("go"), &env);
            let _gb = GoWaveGuard::enter(&proj_b, OsStr::new("go"), &env);
            let calls = Arc::new(AtomicUsize::new(0));
            let start = Arc::new(Barrier::new(4));
            std::thread::scope(|s| {
                let mut hs = Vec::new();
                for _ in 0..4 {
                    let start = Arc::clone(&start);
                    let calls = Arc::clone(&calls);
                    let key = key.clone();
                    let b = make_bundle();
                    hs.push(s.spawn(move || {
                        start.wait();
                        let res = probe_go_toolchain_bundle_shared(key, || {
                            calls.fetch_add(1, Ordering::SeqCst);
                            std::thread::yield_now();
                            Ok(b)
                        });
                        assert_eq!(res.unwrap().goversion, "go1.26.2");
                    }));
                }
                for h in hs {
                    h.join().unwrap();
                }
            });
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "concurrent Go toolchain probes in one wave must coalesce to 1"
            );
            assert!(go_probe_wave().contains_toolchain(&key));
        }
        assert!(
            !go_probe_wave().contains_toolchain(&key),
            "toolchain bundle must evict when wave guards drop"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ancestor_probe_folds_open_dir_go_work_snapshot_and_bypasses_on_recheck() {
        let _wave_test_lock = lock_wave_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_canon(tmp.path());
        let parent = root.join("ws");
        let proj = parent.join("app");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(proj.join("go.mod"), "module example.com/app\n\ngo 1.25.0\n").unwrap();

        let env: ChildEnv = Some(Vec::new());
        let recheck_env: ChildEnv = Some(vec![("VCI_PLAN_RECHECK".into(), "1".into())]);
        {
            let _wg = GoWaveGuard::enter(&proj, OsStr::new("go"), &env);
            let _scope = super::super::dirfd_scope::GoDirFdScope::enter();

            // Listing `parent` records its `(StatFingerprint, has_go_work=false)`
            // snapshot in both `GoDirFdScope` and `GoProbeWave`.
            let (parent_fp, _) = super::super::read_dir_entries_fast_with_stat(&parent).unwrap();
            assert_eq!(
                super::super::dirfd_scope::cached_dir_go_work_snapshot(parent.as_std_path()),
                Some((parent_fp.clone(), false))
            );
            let expected_clean = AncestorProbe::Dir {
                fp: parent_fp.clone(),
                has_go_work: false,
            };
            assert_eq!(
                go_probe_wave().get_ancestor(&parent),
                Some(expected_clean.clone())
            );
            assert_eq!(
                probe_ancestor_dir_and_go_work_shared(&parent),
                expected_clean
            );
            assert_eq!(
                get_lstat_if_cached(&parent.join("go.work").into_std_path_buf()),
                Some(GoWaveLstat::NotFound)
            );

            // Creating `go.work` while the wave is active is observed live when
            // `VCI_PLAN_RECHECK=1` bypasses the wave & dirfd snapshot.
            std::fs::write(parent.join("go.work"), "go 1.25.0\n\nuse ./app\n").unwrap();
            {
                let _recheck = GoWaveGuard::enter(&proj, OsStr::new("go"), &recheck_env);
                assert!(
                    super::super::dirfd_scope::cached_dir_go_work_snapshot(parent.as_std_path())
                        .is_none()
                );
                assert!(matches!(
                    probe_ancestor_dir_and_go_work_shared(&parent),
                    AncestorProbe::Dir {
                        has_go_work: true,
                        ..
                    }
                ));
            }
        }

        // After wave + scope drop, `parent` is evicted and a fresh probe sees `has_go_work: true`.
        assert!(go_probe_wave().get_ancestor(&parent).is_none());
        assert!(matches!(
            probe_ancestor_dir_and_go_work_shared(&parent),
            AncestorProbe::Dir {
                has_go_work: true,
                ..
            }
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn plan_snapshot_wave_shares_canonical_non_symlink_lstat_and_ignores_symlinks_and_recheck() {
        use std::os::unix::fs::symlink;

        let _wave_test_lock = lock_wave_test();
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let real_dir = base.join("real");
        let sym_dir = base.join("sym");
        std::fs::create_dir_all(&real_dir).unwrap();
        symlink(&real_dir, &sym_dir).unwrap();

        let recheck_env: ChildEnv = Some(vec![(
            OsString::from("VCI_PLAN_RECHECK"),
            OsString::from("1"),
        )]);

        {
            let _canon = crate::cache_util::CanonWaveGuard::enter(vec![base.clone().into()]);
            let _snap = crate::cache_util::TestPlanSnapshotWaveGuard::enter();

            let (_, c_real) =
                crate::cache_util::stat_and_canonicalize_path_linux(real_dir.as_std_path())
                    .unwrap();
            assert_eq!(c_real, real_dir.as_std_path());
            let (_, c_sym) =
                crate::cache_util::stat_and_canonicalize_path_linux(sym_dir.as_std_path()).unwrap();
            assert_eq!(c_sym, real_dir.as_std_path());

            // Canonical non-symlink dir is shared into Go wave lstat with 0 extra syscalls.
            assert!(matches!(
                get_lstat_if_cached(real_dir.as_std_path()),
                Some(GoWaveLstat::Dir(_))
            ));
            // Symlinked path (`canon != path`) must NEVER be returned as a non-symlink dir.
            assert!(get_lstat_if_cached(sym_dir.as_std_path()).is_none());

            // Recheck mode bypasses snapshot fallback immediately.
            let _recheck = GoWaveGuard::enter(&real_dir, OsStr::new("go"), &recheck_env);
            assert!(get_lstat_if_cached(real_dir.as_std_path()).is_none());
        }
        assert!(get_lstat_if_cached(real_dir.as_std_path()).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn snapshot_wave_retains_warm_env_and_ancestors_across_sequential_projects_and_respects_recheck()
     {
        let _wave_test_lock = lock_wave_test();
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let proj_a = base.join("ws-a");
        let proj_b = base.join("ws-b");
        let goroot = base.join("goroot");
        let bin = goroot.join("bin").join("go");
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::create_dir_all(&proj_b).unwrap();
        std::fs::create_dir_all(goroot.join("bin")).unwrap();
        std::fs::write(&bin, b"fake").unwrap();

        let env: ChildEnv = Some(vec![(
            OsString::from("PATH"),
            goroot.join("bin").as_str().into(),
        )]);
        let recheck_env: ChildEnv = Some(vec![
            (OsString::from("PATH"), goroot.join("bin").as_str().into()),
            (OsString::from("VCI_PLAN_RECHECK"), OsString::from("1")),
        ]);
        let owner = WarmEnvOwner {
            goroot: goroot.as_std_path().to_path_buf(),
            resolved_bin: bin.as_std_path().to_path_buf(),
            user_go_env: None,
            earlier_path_dirs: Vec::new(),
        };
        let env_key = [0x42u8; 32];
        let anc_key = [0x43u8; 32];
        let env_calls = AtomicUsize::new(0);
        let anc_calls = AtomicUsize::new(0);

        {
            let _snap = crate::cache_util::TestPlanSnapshotWaveGuard::enter();

            // Project A enters and drops BEFORE Project B enters (sequential execution).
            {
                let _ga = GoWaveGuard::enter(&proj_a, OsStr::new("go"), &env);
                let s1 = validate_shared_warm_env_stamps(&proj_a, owner.clone(), env_key, || {
                    env_calls.fetch_add(1, Ordering::SeqCst);
                    Some(WarmStampStability::default())
                });
                assert!(s1.is_some());
                let a1 = validate_shared_warm_ancestors(&base, anc_key, || {
                    anc_calls.fetch_add(1, Ordering::SeqCst);
                    Some(WarmStampStability::default())
                });
                assert!(a1.is_some());
            }

            // Project B enters sequentially and hits both batches with 0 recomputes.
            {
                let _gb = GoWaveGuard::enter(&proj_b, OsStr::new("go"), &env);
                let s2 = validate_shared_warm_env_stamps(&proj_b, owner.clone(), env_key, || {
                    env_calls.fetch_add(1, Ordering::SeqCst);
                    Some(WarmStampStability::default())
                });
                assert!(s2.is_some());
                let a2 = validate_shared_warm_ancestors(&base, anc_key, || {
                    anc_calls.fetch_add(1, Ordering::SeqCst);
                    Some(WarmStampStability::default())
                });
                assert!(a2.is_some());
                assert_eq!(env_calls.load(Ordering::SeqCst), 1);
                assert_eq!(anc_calls.load(Ordering::SeqCst), 1);
            }

            // Recheck bypasses snapshot retention immediately.
            {
                let _gr = GoWaveGuard::enter(&proj_b, OsStr::new("go"), &recheck_env);
                let _ = validate_shared_warm_env_stamps(&proj_b, owner, env_key, || {
                    env_calls.fetch_add(1, Ordering::SeqCst);
                    Some(WarmStampStability::default())
                });
                let _ = validate_shared_warm_ancestors(&base, anc_key, || {
                    anc_calls.fetch_add(1, Ordering::SeqCst);
                    Some(WarmStampStability::default())
                });
                assert_eq!(env_calls.load(Ordering::SeqCst), 2);
                assert_eq!(anc_calls.load(Ordering::SeqCst), 2);
            }
        }
        evict_unowned_for_test();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn snapshot_wave_lstat_fallback_shares_enoent_and_seeds_cache_util() {
        let _wave_test_lock = lock_wave_test();
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let proj = base.join("app");
        let absent = base.join("no-such-go-work");
        std::fs::create_dir_all(&proj).unwrap();

        let env: ChildEnv = Some(vec![(OsString::from("PATH"), base.as_str().into())]);
        {
            let _snap = crate::cache_util::TestPlanSnapshotWaveGuard::enter();
            let _g = GoWaveGuard::enter(&proj, OsStr::new("go"), &env);

            // ENOENT recorded in cache_util is visible to Go wave with 0 extra syscalls.
            crate::cache_util::record_plan_snapshot_enoent(absent.as_std_path());
            assert!(matches!(
                get_lstat_if_cached(absent.as_std_path()),
                Some(GoWaveLstat::NotFound)
            ));

            // Probing an owned ancestor via Go wave seeds cache_util's snapshot lstat.
            assert!(matches!(
                wave_lstat_shared(base.as_std_path()),
                GoWaveLstat::Dir(_)
            ));
            assert!(matches!(
                crate::cache_util::lookup_plan_snapshot_lstat(base.as_std_path()),
                crate::cache_util::PlanSnapshotLstat::NonSymlink(_)
            ));
        }
        evict_unowned_for_test();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_cached_mod_file_shared_coalesces_across_siblings_and_bypasses_recheck() {
        let _wave_test_lock = lock_wave_test();
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let proj_a = base.join("go-app-a");
        let proj_b = base.join("go-app-b");
        let modcache = base.join("gomodcache/cache/download/example.com/dep/@v");
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::create_dir_all(&proj_b).unwrap();
        std::fs::create_dir_all(&modcache).unwrap();
        let mod_file = modcache.join("v1.0.0.mod");
        let original = b"module example.com/dep\n\ngo 1.24\n";
        std::fs::write(&mod_file, original).unwrap();

        let env: ChildEnv = Some(vec![(OsString::from("PATH"), base.as_str().into())]);
        let recheck_env: ChildEnv = Some(vec![
            (OsString::from("PATH"), base.as_str().into()),
            (OsString::from("VCI_PLAN_RECHECK"), OsString::from("1")),
        ]);

        {
            let _snap = crate::cache_util::TestPlanSnapshotWaveGuard::enter();
            let (fp1, bytes1) = {
                let _ga = GoWaveGuard::enter(&proj_a, OsStr::new("go"), &env);
                register_wave_gomodcache(&proj_a, base.join("gomodcache").as_std_path());
                probe_cached_mod_file_shared(mod_file.as_std_path()).unwrap()
            };
            assert_eq!(bytes1.as_slice(), original);
            assert_eq!(fp1.size, original.len() as u64);
            // `record_lstat_if_active` also seeded `cache_util`'s snapshot lstat.
            assert!(matches!(
                crate::cache_util::lookup_plan_snapshot_lstat(mod_file.as_std_path()),
                crate::cache_util::PlanSnapshotLstat::NonSymlink(_)
            ));

            // Mutate on disk while snapshot wave is active: sibling `proj_b`
            // sees the coalesced snapshot entry, while `VCI_PLAN_RECHECK=1`
            // bypasses and reads live bytes from disk.
            let updated = b"module example.com/dep\n\ngo 1.25\n";
            std::fs::write(&mod_file, updated).unwrap();
            {
                let _gb = GoWaveGuard::enter(&proj_b, OsStr::new("go"), &env);
                let (fp2, bytes2) = probe_cached_mod_file_shared(mod_file.as_std_path()).unwrap();
                assert_eq!(fp2, fp1);
                assert_eq!(bytes2.as_slice(), original);
            }
            {
                let _gr = GoWaveGuard::enter(&proj_b, OsStr::new("go"), &recheck_env);
                let (_fp_live, bytes_live) =
                    probe_cached_mod_file_shared(mod_file.as_std_path()).unwrap();
                assert_eq!(bytes_live.as_slice(), updated);
            }
        }
        evict_unowned_for_test();

        // After wave drop, cached `.mod` entries are evicted and live bytes are read.
        let (_fp_after, bytes_after) =
            probe_cached_mod_file_shared(mod_file.as_std_path()).unwrap();
        assert_eq!(
            bytes_after.as_slice(),
            b"module example.com/dep\n\ngo 1.25\n"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn snapshot_wave_cached_mod_file_survives_cross_thread_evict_unowned() {
        let _wave_test_lock = lock_wave_test();
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let proj_a = base.join("go-app-a");
        let proj_b = base.join("go-app-b");
        let modcache = base.join("gomodcache/cache/download/example.com/dep/@v");
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::create_dir_all(&proj_b).unwrap();
        std::fs::create_dir_all(&modcache).unwrap();
        let mod_file = modcache.join("v1.0.0.mod");
        let original = b"module example.com/dep\n\ngo 1.24\n";
        std::fs::write(&mod_file, original).unwrap();

        let env: ChildEnv = Some(vec![(OsString::from("PATH"), base.as_str().into())]);
        {
            let _snap = crate::cache_util::TestPlanSnapshotWaveGuard::enter();
            let (fp1, bytes1) = {
                let _ga = GoWaveGuard::enter(&proj_a, OsStr::new("go"), &env);
                register_wave_gomodcache(&proj_a, base.join("gomodcache").as_std_path());
                probe_cached_mod_file_shared(mod_file.as_std_path()).unwrap()
            };
            assert_eq!(bytes1.as_slice(), original);

            // Simulate an unrelated test thread dropping a GoWaveGuard / calling
            // `evict_unowned` where the thread-local snapshot flag is false.
            std::thread::spawn(evict_unowned_for_test).join().unwrap();

            let updated = b"module example.com/dep\n\ngo 1.25\n";
            std::fs::write(&mod_file, updated).unwrap();
            let _gb = GoWaveGuard::enter(&proj_b, OsStr::new("go"), &env);
            let (fp2, bytes2) = probe_cached_mod_file_shared(mod_file.as_std_path()).unwrap();
            assert_eq!(fp2, fp1);
            assert_eq!(bytes2.as_slice(), original);
        }
        evict_unowned_for_test();
    }

    #[test]
    fn sibling_go_wave_retains_shared_goroot_and_gomodcache_when_first_sibling_exits_and_bypasses_recheck()
     {
        let _wave_test_lock = lock_wave_test();
        let tmp = tempfile::tempdir().unwrap();
        let base = utf8_canon(tmp.path());
        let proj_a = base.join("go-1");
        let proj_b = base.join("go-2");
        let goroot = base.join("goroot");
        let gomodcache = base.join("gomodcache");
        let path_dir = base.join("bin");
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::create_dir_all(&proj_b).unwrap();
        std::fs::create_dir_all(&goroot).unwrap();
        std::fs::create_dir_all(&gomodcache).unwrap();
        std::fs::create_dir_all(&path_dir).unwrap();
        let version_file = goroot.join("VERSION");
        std::fs::write(&version_file, "go1.26.2\n").unwrap();
        let mod_file = gomodcache.join("v1.0.0.mod");
        std::fs::write(&mod_file, b"module example.com/dep\n\ngo 1.24\n").unwrap();

        let env: ChildEnv = Some(vec![
            ("PATH".into(), path_dir.as_str().into()),
            ("HOME".into(), base.join("home").as_str().into()),
        ]);
        let recheck_env: ChildEnv = Some(vec![
            ("PATH".into(), path_dir.as_str().into()),
            ("HOME".into(), base.join("home").as_str().into()),
            ("VCI_PLAN_RECHECK".into(), "1".into()),
        ]);

        // Both siblings enter concurrently with the same `(go_bin, path_env)`.
        // `proj_a` registers `goroot` and `gomodcache`, populates shared lstats
        // and cached `.mod`, and exits BEFORE `proj_b` registers them.
        {
            let _gb = GoWaveGuard::enter(&proj_b, OsStr::new("go"), &env);
            {
                let _ga = GoWaveGuard::enter(&proj_a, OsStr::new("go"), &env);
                register_wave_goroot(&proj_a, goroot.as_std_path());
                register_wave_gomodcache(&proj_a, gomodcache.as_std_path());
                assert!(matches!(
                    wave_lstat_shared(version_file.as_std_path()),
                    GoWaveLstat::RegularFile { .. }
                ));
                assert!(probe_cached_mod_file_shared(mod_file.as_std_path()).is_ok());
            }

            // `proj_a` dropped, but `proj_b` shares `(go_bin, path_env)` so both
            // `GOROOT/VERSION` lstat and `GOMODCACHE` `.mod` must remain cached.
            assert!(
                go_probe_wave().contains_lstat(version_file.as_std_path()),
                "shared GOROOT lstat must survive first sibling exiting"
            );
            let live_probes = AtomicUsize::new(0);
            let hit = wave_lstat_shared_with(version_file.as_std_path(), |p| {
                live_probes.fetch_add(1, Ordering::SeqCst);
                GoWaveLstat::probe_live(p)
            });
            assert!(matches!(hit, GoWaveLstat::RegularFile { .. }));
            assert_eq!(live_probes.load(Ordering::SeqCst), 0);

            // `VCI_PLAN_RECHECK=1` still bypasses the shared cache cleanly.
            let _gr = GoWaveGuard::enter(&proj_b, OsStr::new("go"), &recheck_env);
            let recheck_probes = AtomicUsize::new(0);
            let live = wave_lstat_shared_with(version_file.as_std_path(), |p| {
                recheck_probes.fetch_add(1, Ordering::SeqCst);
                GoWaveLstat::probe_live(p)
            });
            assert!(matches!(live, GoWaveLstat::RegularFile { .. }));
            assert_eq!(recheck_probes.load(Ordering::SeqCst), 1);
        }

        // Once the last sibling exits, every shared entry is evicted immediately.
        assert!(
            !go_probe_wave().contains_lstat(version_file.as_std_path()),
            "shared GOROOT lstat must evict once last sibling drops"
        );
    }

    #[test]
    fn shared_readonly_file_and_dir_coalesce_external_roots_exclude_project_and_bypass_recheck() {
        let _lock = lock_wave_test();
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let proj_a = base.join("svc-a");
        let proj_b = base.join("svc-b");
        let goroot = base.join("goroot");
        let gmc = base
            .join("gomodcache")
            .join("example.com")
            .join("dep@v1.0.0");
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::create_dir_all(&proj_b).unwrap();
        std::fs::create_dir_all(goroot.join("src")).unwrap();
        std::fs::create_dir_all(&gmc).unwrap();

        let ver = goroot.join("VERSION");
        let dep_go = gmc.join("dep.go");
        let proj_file = proj_a.join("main.go");
        std::fs::write(&ver, b"go1.27.5\n").unwrap();
        std::fs::write(&dep_go, b"package dep\n").unwrap();
        std::fs::write(&proj_file, b"package main\n").unwrap();

        let env: ChildEnv = Some(vec![
            ("PATH".into(), "/usr/local/bin:/usr/bin".into()),
            ("HOME".into(), base.as_str().into()),
        ]);
        let recheck_env: ChildEnv = Some(vec![
            ("PATH".into(), "/usr/local/bin:/usr/bin".into()),
            ("HOME".into(), base.as_str().into()),
            ("VCI_PLAN_RECHECK".into(), "1".into()),
        ]);

        {
            let _ga = GoWaveGuard::enter(&proj_a, OsStr::new("go"), &env);
            let _gb = GoWaveGuard::enter(&proj_b, OsStr::new("go"), &env);
            // Sibling scopes with identical env share the same `Arc<PathBuf>` for `user_go_env`.
            {
                let st = go_probe_wave().read();
                let a_env = st
                    .active_scopes
                    .iter()
                    .find(|s| s.project_dir == proj_a)
                    .and_then(|s| s.user_go_env.as_ref())
                    .unwrap();
                let b_env = st
                    .active_scopes
                    .iter()
                    .find(|s| s.project_dir == proj_b)
                    .and_then(|s| s.user_go_env.as_ref())
                    .unwrap();
                assert!(Arc::ptr_eq(a_env, b_env));
            }

            register_wave_goroot(&proj_a, goroot.as_std_path());
            register_wave_gomodcache(&proj_a, base.join("gomodcache").as_std_path());

            // External GOROOT file + GOMODCACHE dir are cached and reused across siblings.
            let (fp1, bytes1) = probe_shared_readonly_file_with_stat(ver.as_std_path()).unwrap();
            assert_eq!(bytes1, b"go1.27.5\n");
            let (dfp1, entries1) = probe_shared_readonly_dir_with_stat(&gmc).unwrap();
            assert!(entries1.iter().any(|(n, _)| n == "dep.go"));

            // Mutate on disk while active wave holds cached external entries:
            // normal wave serves cached snapshot; recheck reads live disk.
            std::fs::write(&ver, b"go1.27.6\n").unwrap();
            std::fs::write(gmc.join("extra.go"), b"package dep\n").unwrap();

            let (fp2, bytes2) = probe_shared_readonly_file_with_stat(ver.as_std_path()).unwrap();
            assert_eq!(fp2, fp1);
            assert_eq!(bytes2, b"go1.27.5\n");
            assert_eq!(
                probe_shared_readonly_file_bytes_err(ver.as_std_path()).unwrap(),
                b"go1.27.5\n"
            );
            let (dfp2, entries2) = probe_shared_readonly_dir_with_stat(&gmc).unwrap();
            assert_eq!(dfp2, dfp1);
            assert!(!entries2.iter().any(|(n, _)| n == "extra.go"));
            assert!(
                !probe_shared_readonly_dir(&gmc)
                    .unwrap()
                    .iter()
                    .any(|(n, _)| n == "extra.go")
            );

            // Project-private files and dirs are NEVER cached, even if registered.
            register_wave_gomodcache(&proj_a, proj_a.as_std_path());
            let (_, p1) = probe_shared_readonly_file_with_stat(proj_file.as_std_path()).unwrap();
            assert_eq!(p1, b"package main\n");
            std::fs::write(&proj_file, b"package main // edited\n").unwrap();
            let (_, p2) = probe_shared_readonly_file_with_stat(proj_file.as_std_path()).unwrap();
            assert_eq!(p2, b"package main // edited\n");

            // `VCI_PLAN_RECHECK=1` strictly bypasses shared file and dir caches.
            let _gr = GoWaveGuard::enter(&proj_b, OsStr::new("go"), &recheck_env);
            let (_, live_ver) = probe_shared_readonly_file_with_stat(ver.as_std_path()).unwrap();
            assert_eq!(live_ver, b"go1.27.6\n");
            let (_, live_entries) = probe_shared_readonly_dir_with_stat(&gmc).unwrap();
            assert!(live_entries.iter().any(|(n, _)| n == "extra.go"));
        }

        // After all sibling scopes for this test exit, our external entries are evicted immediately.
        {
            let st = go_probe_wave().read();
            assert!(!st.cached_mod_files.contains_key(ver.as_std_path()));
            assert!(!st.cached_shared_dirs.contains_key(&gmc));
        }
    }

    #[test]
    fn go_recheck_wave_coalesces_concurrent_siblings_isolates_from_normal_wave_and_evicts_on_drop()
    {
        let _lock = lock_wave_test();
        let tmp = tempfile::tempdir().unwrap();
        let base = utf8_canon(tmp.path());
        let proj_a = base.join("go-1");
        let proj_b = base.join("go-2");
        let goroot = base.join("goroot");
        let gmc = base.join("gomodcache/example.com/dep@v1.0.0");
        let path_dir = base.join("bin");
        let home_dir = base.join("home");
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::create_dir_all(&proj_b).unwrap();
        std::fs::create_dir_all(&goroot).unwrap();
        std::fs::create_dir_all(&gmc).unwrap();
        std::fs::create_dir_all(&path_dir).unwrap();
        std::fs::create_dir_all(&home_dir).unwrap();

        let ver = goroot.join("VERSION");
        let dep_go = gmc.join("dep.go");
        let proj_file = proj_a.join("main.go");
        std::fs::write(&ver, b"go1.26.0\n").unwrap();
        std::fs::write(&dep_go, b"package dep\n").unwrap();
        std::fs::write(&proj_file, b"package main\n").unwrap();
        #[cfg(unix)]
        let sym_file = goroot.join("VERSION.link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&ver, &sym_file).unwrap();

        let normal_env: ChildEnv = Some(vec![
            ("PATH".into(), path_dir.as_str().into()),
            ("HOME".into(), home_dir.as_str().into()),
        ]);
        let recheck_env: ChildEnv = Some(vec![
            ("PATH".into(), path_dir.as_str().into()),
            ("HOME".into(), home_dir.as_str().into()),
            ("VCI_PLAN_RECHECK".into(), "1".into()),
        ]);
        let tc_key = GoToolchainWaveKey {
            go_bin: OsString::from("go"),
            path_env: Some(OsString::from(path_dir.as_str())),
            gotoolchain_set: false,
            cgo_override_is_some: false,
            host_goos: "linux",
            host_goarch: "amd64",
        };
        let dummy_fp = StatFingerprint {
            dev: 1,
            ino: 1,
            size: 1,
            mtime_sec: 1,
            mtime_nsec: 0,
            ctime_sec: 1,
            ctime_nsec: 0,
            mode: 0o100755,
        };
        let make_bundle = |v: &str| CachedGoToolchainBundle {
            resolved_bin: path_dir.join("go").into_std_path_buf(),
            canon_bin: path_dir.join("go").into_std_path_buf(),
            canon_bin_stat: dummy_fp.clone(),
            earlier_path_dirs_raw: Vec::new(),
            goroot_utf8: goroot.clone(),
            tool_dir_stat: dummy_fp.clone(),
            version_stat: dummy_fp.clone(),
            goversion: v.to_owned(),
            local_ver: (1, 26, Some(0)),
            zbootstrap_stat: dummy_fp.clone(),
            gofips140: "off".to_owned(),
            arch_val: "v1".to_owned(),
            go_env_stat: None,
            goroot_go_env_sha256: None,
            cgo_enabled_default: Some("1"),
            zdefaultcc_raw: None,
        };

        // Populate normal `go_probe_wave` first.
        let _gn = GoWaveGuard::enter(&proj_a, OsStr::new("go"), &normal_env);
        register_wave_goroot(&proj_a, goroot.as_std_path());
        register_wave_gomodcache(&proj_a, base.join("gomodcache").as_std_path());
        let (_, normal_ver) = probe_shared_readonly_file_with_stat(ver.as_std_path()).unwrap();
        assert_eq!(normal_ver, b"go1.26.0\n");
        let tc_normal =
            probe_go_toolchain_bundle_shared(tc_key.clone(), || Ok(make_bundle("go1.26.0")))
                .unwrap();
        assert_eq!(tc_normal.goversion, "go1.26.0");

        // Mutate disk before entering concurrent sibling recheck wave.
        std::fs::write(&ver, b"go1.26.1\n").unwrap();
        std::fs::write(gmc.join("new.go"), b"package dep\n").unwrap();

        {
            let _ra = GoWaveGuard::enter(&proj_a, OsStr::new("go"), &recheck_env);
            let _rb = GoWaveGuard::enter(&proj_b, OsStr::new("go"), &recheck_env);
            register_wave_goroot(&proj_a, goroot.as_std_path());
            register_wave_gomodcache(&proj_a, base.join("gomodcache").as_std_path());

            // 1. Disjoint from normal `go_probe_wave`: reads fresh live disk state.
            let (_, live_ver) = probe_shared_readonly_file_with_stat(ver.as_std_path()).unwrap();
            assert_eq!(live_ver, b"go1.26.1\n");
            let (_, live_dir) = probe_shared_readonly_dir_with_stat(&gmc).unwrap();
            assert!(live_dir.iter().any(|(n, _)| n == "new.go"));

            // 2. Coalesces across sibling scopes inside `go_recheck_wave`.
            let fresh_goroot_file = goroot.join("go.env");
            std::fs::write(&fresh_goroot_file, b"GOPROXY=off\n").unwrap();
            let lstat_calls = AtomicUsize::new(0);
            let r1 = wave_lstat_shared_with(fresh_goroot_file.as_std_path(), |p| {
                lstat_calls.fetch_add(1, Ordering::SeqCst);
                GoWaveLstat::probe_live(p)
            });
            let r2 = wave_lstat_shared_with(fresh_goroot_file.as_std_path(), |p| {
                lstat_calls.fetch_add(1, Ordering::SeqCst);
                GoWaveLstat::probe_live(p)
            });
            assert_eq!(r1, r2);
            assert_eq!(lstat_calls.load(Ordering::SeqCst), 1);

            let tc_calls = AtomicUsize::new(0);
            let b1 = probe_go_toolchain_bundle_shared(tc_key.clone(), || {
                tc_calls.fetch_add(1, Ordering::SeqCst);
                Ok(make_bundle("go1.26.1"))
            })
            .unwrap();
            let b2 = probe_go_toolchain_bundle_shared(tc_key.clone(), || {
                tc_calls.fetch_add(1, Ordering::SeqCst);
                Ok(make_bundle("go1.26.9"))
            })
            .unwrap();
            assert_eq!(b1.goversion, "go1.26.1");
            assert_eq!(b2.goversion, "go1.26.1");
            assert_eq!(tc_calls.load(Ordering::SeqCst), 1);

            // Ancestor probe and user_go_env also coalesce inside `go_recheck_wave`.
            let anc1 = probe_ancestor_dir_and_go_work_shared(&base);
            assert!(matches!(
                anc1,
                AncestorProbe::Dir {
                    has_go_work: false,
                    ..
                }
            ));
            assert!(go_recheck_wave().contains_ancestor(&base));
            if let Some(uge) = super::super::user_go_env_path(&recheck_env) {
                assert_eq!(probe_user_go_env_shared(&uge), WaveUserGoEnv::Absent);
            }

            // 3. Symlinks fail closed (`O_NOFOLLOW`) and project-private files are never cached.
            #[cfg(unix)]
            assert!(probe_shared_readonly_file_with_stat(sym_file.as_std_path()).is_err());
            register_wave_gomodcache(&proj_a, proj_a.as_std_path());
            let (_, p1) = probe_shared_readonly_file_with_stat(proj_file.as_std_path()).unwrap();
            assert_eq!(p1, b"package main\n");
            std::fs::write(&proj_file, b"package main // live\n").unwrap();
            let (_, p2) = probe_shared_readonly_file_with_stat(proj_file.as_std_path()).unwrap();
            assert_eq!(p2, b"package main // live\n");
        }

        // 4. Dropping all recheck guards immediately evicts our `go_recheck_wave` entries.
        {
            let st = go_recheck_wave().read();
            assert!(!st.lstats.contains_key(ver.as_std_path()));
            assert!(!st.ancestors.contains_key(&base));
            assert!(!st.toolchains.contains_key(&tc_key));
            assert!(!st.cached_mod_files.contains_key(ver.as_std_path()));
            assert!(!st.cached_mod_files_bytes.contains_key(ver.as_std_path()));
            assert!(!st.cached_shared_dirs.contains_key(&gmc));
            assert!(!st.cached_shared_dirs_entries.contains_key(&gmc));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bytes_only_and_stat_elided_shared_readonly_probes_coalesce_without_leaking_elided_stamps() {
        use std::os::unix::fs::symlink;

        let _lock = lock_wave_test();
        let tmp = tempfile::tempdir().unwrap();
        let base = utf8_canon(tmp.path());
        let proj_a = base.join("go-1");
        let proj_b = base.join("go-2");
        let goroot = base.join("goroot");
        let mod_dir = base.join("gomodcache/cache/download/example.com/dep/@v");
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::create_dir_all(&proj_b).unwrap();
        std::fs::create_dir_all(&goroot).unwrap();
        std::fs::create_dir_all(&mod_dir).unwrap();

        let ver = goroot.join("VERSION");
        let mod_file = mod_dir.join("v1.0.0.mod");
        let proj_file = proj_a.join("local.go");
        let sym_ver = goroot.join("VERSION.sym");
        let sym_dir = base.join("gomodcache/symdir");
        std::fs::write(&ver, b"go1.26.2\n").unwrap();
        std::fs::write(&mod_file, b"module example.com/dep\n\ngo 1.24\n").unwrap();
        std::fs::write(&proj_file, b"package main\n").unwrap();
        symlink(&ver, &sym_ver).unwrap();
        symlink(&mod_dir, &sym_dir).unwrap();

        let env: ChildEnv = Some(vec![
            ("PATH".into(), base.as_str().into()),
            ("HOME".into(), base.as_str().into()),
        ]);

        {
            let _ga = GoWaveGuard::enter(&proj_a, OsStr::new("go"), &env);
            let _gb = GoWaveGuard::enter(&proj_b, OsStr::new("go"), &env);
            register_wave_goroot(&proj_a, goroot.as_std_path());
            register_wave_gomodcache(&proj_a, base.join("gomodcache").as_std_path());

            // Populate bytes-only and entries-only caches under `stat_elided()`.
            {
                let _elide = super::super::dirfd_scope::GoDirFdScope::enter_stat_elided();
                let (fp_m, b_m) = probe_cached_mod_file_shared(mod_file.as_std_path()).unwrap();
                assert_eq!(fp_m, super::super::ELIDED_STAT_FINGERPRINT);
                assert_eq!(b_m, b"module example.com/dep\n\ngo 1.24\n");

                let (fp_v, b_v) = probe_shared_readonly_file_with_stat(ver.as_std_path()).unwrap();
                assert_eq!(fp_v, super::super::ELIDED_STAT_FINGERPRINT);
                assert_eq!(b_v, b"go1.26.2\n");

                let (fp_d, entries_d) = probe_shared_readonly_dir_with_stat(&mod_dir).unwrap();
                assert_eq!(fp_d, super::super::ELIDED_STAT_FINGERPRINT);
                assert!(entries_d.iter().any(|(n, _)| n == "v1.0.0.mod"));

                // Symlinks fail closed even under stat elision.
                assert!(probe_shared_readonly_file_bytes_err(sym_ver.as_std_path()).is_err());
                assert!(probe_shared_readonly_dir(&sym_dir).is_err());

                // Mutate on disk: elided / bytes-only sibling calls reuse cached bytes/entries.
                std::fs::write(&ver, b"go1.26.3\n").unwrap();
                std::fs::write(&mod_file, b"module example.com/dep\n\ngo 1.25\n").unwrap();
                std::fs::write(mod_dir.join("extra.mod"), b"extra").unwrap();

                assert_eq!(
                    probe_shared_readonly_file_bytes_err(ver.as_std_path()).unwrap(),
                    b"go1.26.2\n"
                );
                let (fp_m2, b_m2) = probe_cached_mod_file_shared(mod_file.as_std_path()).unwrap();
                assert_eq!(fp_m2, super::super::ELIDED_STAT_FINGERPRINT);
                assert_eq!(b_m2, b"module example.com/dep\n\ngo 1.24\n");
                let entries_d2 = probe_shared_readonly_dir(&mod_dir).unwrap();
                assert!(!entries_d2.iter().any(|(n, _)| n == "extra.mod"));

                // Project-private file is never cached even under stat elision.
                register_wave_gomodcache(&proj_a, proj_a.as_std_path());
                assert_eq!(
                    probe_shared_readonly_file_bytes_err(proj_file.as_std_path()).unwrap(),
                    b"package main\n"
                );
                std::fs::write(&proj_file, b"package main // changed\n").unwrap();
                assert_eq!(
                    probe_shared_readonly_file_bytes_err(proj_file.as_std_path()).unwrap(),
                    b"package main // changed\n"
                );
            }

            // Non-elided caller MUST NEVER receive `ELIDED_STAT_FINGERPRINT`; it reads
            // real live `StatFingerprint` from disk.
            let (real_fp_v, real_b_v) =
                probe_shared_readonly_file_with_stat(ver.as_std_path()).unwrap();
            assert_ne!(real_fp_v, super::super::ELIDED_STAT_FINGERPRINT);
            assert_ne!(real_fp_v.ino, 0);
            assert_eq!(real_b_v, b"go1.26.3\n");

            let (real_fp_m, real_b_m) =
                probe_cached_mod_file_shared(mod_file.as_std_path()).unwrap();
            assert_ne!(real_fp_m, super::super::ELIDED_STAT_FINGERPRINT);
            assert_ne!(real_fp_m.ino, 0);
            assert_eq!(real_b_m, b"module example.com/dep\n\ngo 1.25\n");

            let (real_fp_d, real_entries_d) =
                probe_shared_readonly_dir_with_stat(&mod_dir).unwrap();
            assert_ne!(real_fp_d, super::super::ELIDED_STAT_FINGERPRINT);
            assert_ne!(real_fp_d.ino, 0);
            assert!(real_entries_d.iter().any(|(n, _)| n == "extra.mod"));
        }

        // Our external entries are evicted cleanly on guard drop.
        {
            let st = go_probe_wave().read();
            assert!(!st.cached_mod_files.contains_key(ver.as_std_path()));
            assert!(!st.cached_mod_files.contains_key(mod_file.as_std_path()));
            assert!(!st.cached_mod_files_bytes.contains_key(ver.as_std_path()));
            assert!(
                !st.cached_mod_files_bytes
                    .contains_key(mod_file.as_std_path())
            );
            assert!(!st.cached_shared_dirs.contains_key(&mod_dir));
            assert!(!st.cached_shared_dirs_entries.contains_key(&mod_dir));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn snapshot_wave_shares_goroot_gomodcache_across_siblings_and_fails_closed_on_exited_workspace()
    {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let goroot = root.join("goroot");
        let gomodcache = root.join("gomodcache");
        let proj_a = root.join("proj_a");
        let proj_b = root.join("proj_b");

        let std_dir = goroot.join("src/fmt");
        let mod_dir = gomodcache.join("example.com/dep@v1.0.0");
        std::fs::create_dir_all(&std_dir).unwrap();
        std::fs::create_dir_all(&mod_dir).unwrap();
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::create_dir_all(&proj_b).unwrap();

        let std_file = std_dir.join("print.go");
        let mod_file = mod_dir.join("go.mod");
        let sym_file = mod_dir.join("link.go");
        let proj_a_file = proj_a.join("a.go");
        std::fs::write(&std_file, b"package fmt\n").unwrap();
        std::fs::write(&mod_file, b"module example.com/dep\n\ngo 1.25\n").unwrap();
        symlink(&std_file, &sym_file).unwrap();
        std::fs::write(&proj_a_file, b"package a\n").unwrap();

        let _test_lock = lock_wave_test();
        let _snap = crate::cache_util::TestPlanSnapshotWaveGuard::enter();
        let env: ChildEnv = Some(vec![
            ("PATH".into(), root.as_str().into()),
            ("HOME".into(), root.as_str().into()),
        ]);

        // Scope A probes immutable GOROOT + GOMODCACHE dirs & files.
        let (std_fp_a, std_entries_a, mod_fp_a, mod_bytes_a) = {
            let _a = GoWaveGuard::enter(&proj_a, OsStr::new("go"), &env);
            register_wave_goroot(&proj_a, goroot.as_std_path());
            register_wave_gomodcache(&proj_a, gomodcache.as_std_path());
            {
                let st = go_probe_wave().read();
                assert!(st.owns_shared_readonly_path(std_file.as_std_path(), true));
                assert!(st.owns_shared_readonly_path(mod_file.as_std_path(), true));
                assert!(!st.owns_shared_readonly_path(proj_a_file.as_std_path(), true));
            }

            let (d_fp, d_entries) = probe_shared_readonly_dir_with_stat(&std_dir).unwrap();
            let (m_fp, m_bytes) = probe_cached_mod_file_shared(mod_file.as_std_path()).unwrap();
            let (s_fp, s_bytes) =
                probe_shared_readonly_file_with_stat(std_file.as_std_path()).unwrap();
            assert_eq!(s_bytes, b"package fmt\n");
            assert_ne!(s_fp.ino, 0);

            // Symlinks inside GOMODCACHE must fail closed.
            assert!(probe_shared_readonly_file_with_stat(sym_file.as_std_path()).is_err());

            (d_fp, d_entries, m_fp, m_bytes)
        };

        // Scope A has exited while the snapshot wave stays active; sibling Scope B must:
        // 1) reuse the shared GOROOT/GOMODCACHE dir & file entries, AND
        // 2) STILL fail closed on Scope A's workspace path (`snapshot_project_dirs`).
        {
            let _b = GoWaveGuard::enter(&proj_b, OsStr::new("go"), &env);
            register_wave_goroot(&proj_b, goroot.as_std_path());
            register_wave_gomodcache(&proj_b, gomodcache.as_std_path());

            // Even if a caller mistakenly tried to register `proj_a` as an external root,
            // `snapshot_project_dirs` rejects it fail-closed.
            register_wave_gomodcache(&proj_b, proj_a.as_std_path());
            {
                let st = go_probe_wave().read();
                assert!(!st.owns_shared_readonly_path(proj_a_file.as_std_path(), true));
                assert!(!st.owns_shared_readonly_path(proj_a.as_std_path(), true));
            }

            let (d_fp_b, d_entries_b) = probe_shared_readonly_dir_with_stat(&std_dir).unwrap();
            assert_eq!(d_fp_b, std_fp_a);
            assert_eq!(d_entries_b, std_entries_a);

            let (m_fp_b, m_bytes_b) = probe_cached_mod_file_shared(mod_file.as_std_path()).unwrap();
            assert_eq!(m_fp_b, mod_fp_a);
            assert_eq!(m_bytes_b, mod_bytes_a);

            // Mutating `proj_a_file` is always observed live (never cached).
            std::fs::write(&proj_a_file, b"package a // edited\n").unwrap();
            let (_fp, live_bytes) =
                probe_shared_readonly_file_with_stat(proj_a_file.as_std_path()).unwrap();
            assert_eq!(live_bytes, b"package a // edited\n");
        }
    }
}
