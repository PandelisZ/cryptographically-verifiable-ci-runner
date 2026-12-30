//! Shared probe-cache, native-binary identity, git-root discovery, and child
//! process helpers used across adapters (`golang`, `pytest`, `vitest`, `cargo`,
//! `rails`, `nodetest`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::hash::{BuildHasherDefault, Hash, Hasher};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
#[cfg(unix)]
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::ChildEnv;

/// Deterministic, non-`getrandom` FxHash implementation for internal caches
/// (`FxHashMap` / `FxHashSet`), eliminating per-thread `RandomState`
/// `getrandom(2)` syscalls on worker threads.
#[derive(Default)]
pub(crate) struct FxHasher {
    hash: usize,
}

impl FxHasher {
    #[cfg(target_pointer_width = "64")]
    const K: usize = 0x517c_c1b7_2722_0a95;
    #[cfg(target_pointer_width = "32")]
    const K: usize = 0x9e37_79b9;

    #[inline]
    fn add_to_hash(&mut self, i: usize) {
        self.hash = self.hash.rotate_left(5).bitxor(i).wrapping_mul(Self::K);
    }
}

trait BitXorExt {
    fn bitxor(self, rhs: Self) -> Self;
}

impl BitXorExt for usize {
    #[inline]
    fn bitxor(self, rhs: Self) -> Self {
        self ^ rhs
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        #[cfg(target_pointer_width = "64")]
        while bytes.len() >= 8 {
            let chunk = usize::from_ne_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            self.add_to_hash(chunk);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let chunk = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
            self.add_to_hash(chunk);
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let chunk = u16::from_ne_bytes([bytes[0], bytes[1]]) as usize;
            self.add_to_hash(chunk);
            bytes = &bytes[2..];
        }
        if let Some(&b) = bytes.first() {
            self.add_to_hash(usize::from(b));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add_to_hash(usize::from(i));
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.add_to_hash(usize::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add_to_hash(i as usize);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        #[cfg(target_pointer_width = "64")]
        self.add_to_hash(i as usize);
        #[cfg(target_pointer_width = "32")]
        {
            self.add_to_hash(i as usize);
            self.add_to_hash((i >> 32) as usize);
        }
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add_to_hash(i);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.hash as u64
    }
}

pub(crate) type FxBuildHasher = BuildHasherDefault<FxHasher>;
pub(crate) type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;
pub(crate) type FxHashSet<K> = HashSet<K, FxBuildHasher>;

pub(crate) const PROBE_CACHE_ENVELOPE_VERSION: u32 = 1;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GitRepo {
    /// Canonical working-tree root (ancestor containing `.git`).
    pub(crate) root: Utf8PathBuf,
    /// Uncanonicalized working-tree root as reached from `start`.
    pub(crate) raw_root: Utf8PathBuf,
    /// Resolved git common directory (e.g. `<root>/.git` or main repo's `.git`
    /// for linked worktrees).
    pub(crate) common_dir: Utf8PathBuf,
}

/// Zero-`statx` Linux target metadata captured directly from `libc::fstat` /
/// `libc::fstatat` (`StatFingerprint` + `st_mode` + `st_uid`).
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinuxStatMetaFp {
    pub(crate) fp: StatFingerprint,
    pub(crate) mode: u32,
    pub(crate) uid: u32,
}

#[cfg(target_os = "linux")]
impl LinuxStatMetaFp {
    #[allow(dead_code)]
    pub(crate) fn is_file(&self) -> bool {
        (self.mode & libc::S_IFMT) == libc::S_IFREG
    }

    #[allow(dead_code)]
    pub(crate) fn is_dir(&self) -> bool {
        (self.mode & libc::S_IFMT) == libc::S_IFDIR
    }

    #[allow(dead_code)]
    pub(crate) fn is_symlink(&self) -> bool {
        (self.mode & libc::S_IFMT) == libc::S_IFLNK
    }
}

#[cfg(unix)]
mod fs_cache {
    use std::os::unix::fs::MetadataExt as _;

    use super::*;

    const MAX_ENTRIES: usize = 2048;
    #[cfg(any(not(target_os = "linux"), test))]
    const MAX_SYMLINK_HOPS: usize = 40;
    #[cfg(any(not(target_os = "linux"), test))]
    const MAX_CANON_COMPONENTS: usize = 512;
    const MAX_WAVE_CANON_ENTRIES: usize = 2048;
    #[cfg(target_os = "linux")]
    const MAX_BUCKET_DIR_FDS: usize = 32;

    fn collect_shared_wave_user_prefixes() -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut push_if_safe = |p: PathBuf| {
            // Require at least two path components below `/` (e.g. `/home/user/...`
            // or `/tmp/vci-xdg`, never `/` or `/tmp` or `/var`) so unrelated temp
            // directories under `/tmp` are never owned accidentally.
            if p.is_absolute()
                && p.parent().and_then(Path::parent).is_some()
                && !out.iter().any(|existing: &PathBuf| existing == &p)
            {
                out.push(p);
            }
        };
        for key in [
            "XDG_CACHE_HOME",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "UV_PYTHON_INSTALL_DIR",
            "GOPATH",
            "GOMODCACHE",
            "NVM_DIR",
            "GEM_HOME",
            "RUNNER_TOOL_CACHE",
        ] {
            if let Some(val) = std::env::var_os(key)
                && !val.is_empty()
            {
                push_if_safe(PathBuf::from(val));
            }
        }
        #[cfg(target_os = "linux")]
        push_if_safe(PathBuf::from("/opt/hostedtoolcache"));
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            let home_path = PathBuf::from(home);
            if home_path.is_absolute() && home_path.parent().and_then(Path::parent).is_some() {
                for rel in [
                    ".cache/vci",
                    ".local/share/uv",
                    ".cargo",
                    ".rustup",
                    ".nvm",
                    ".rbenv",
                    ".pyenv",
                    ".asdf",
                    "go",
                ] {
                    push_if_safe(home_path.join(rel));
                }
            }
        }
        out
    }

    fn matches_shared_wave_user_prefix(path: &Path) -> bool {
        let check = |prefixes: &[PathBuf]| {
            prefixes.iter().any(|shared| {
                path.starts_with(shared)
                    || (shared.starts_with(path) && path.parent().and_then(Path::parent).is_some())
            })
        };
        #[cfg(test)]
        {
            let prefixes = collect_shared_wave_user_prefixes();
            check(&prefixes)
        }
        #[cfg(not(test))]
        {
            static SHARED: OnceLock<Vec<PathBuf>> = OnceLock::new();
            check(SHARED.get_or_init(collect_shared_wave_user_prefixes))
        }
    }

    fn git_component_parent(path: &Path) -> Option<&Path> {
        for anc in path.ancestors() {
            if anc.file_name() == Some(OsStr::new(".git")) {
                let parent = anc.parent()?;
                // Exclude `/.git` and top-level `/tmp/.git` / `/var/.git`.
                if parent.parent().and_then(Path::parent).is_some() {
                    return Some(parent);
                }
                return None;
            }
        }
        None
    }

    #[derive(Debug, Clone)]
    struct CanonWaveScope {
        id: u64,
        roots: Vec<PathBuf>,
    }

    impl CanonWaveScope {
        fn owns_path(&self, path: &Path) -> bool {
            if self
                .roots
                .iter()
                .any(|r| path.starts_with(r) || r.starts_with(path))
            {
                return true;
            }
            // Own `<repo>/.git` and descendants for any non-trivial ancestor
            // `<repo>` of an active scope root so sibling adapters share `.git`
            // / `common_dir` canonicalization across the wave.
            if let Some(git_parent) = git_component_parent(path)
                && self.roots.iter().any(|r| r.starts_with(git_parent))
            {
                return true;
            }
            // Shared read-only system toolchain/binary prefixes (e.g. `/usr`,
            // `/usr/local`, `/opt`, `/bin`, `/lib`) may be reused across scopes
            // while at least one scope is active, and are evicted once the wave ends.
            if matches!(
                path.components().nth(1),
                Some(Component::Normal(seg))
                    if matches!(
                        seg.to_str(),
                        Some("usr" | "bin" | "sbin" | "lib" | "lib64" | "opt" | "nix")
                    )
            ) {
                return true;
            }
            // Shared user cache (`XDG_CACHE_HOME`, `$HOME/.cache/vci`) and user
            // toolchain roots (`uv`, `cargo`, `rustup`, `nvm`, `go`, etc.) are
            // reused across adapters while a wave is active and cleared on drop.
            matches_shared_wave_user_prefix(path)
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum WaveOwnerToken {
        PlanSnapshot,
        RecheckPlan,
        ScopeId(u64),
    }

    #[derive(Debug, Default)]
    struct CanonWaveState {
        next_id: u64,
        scopes: Vec<CanonWaveScope>,
        /// Verified canonical prefix table active only for the duration of a
        /// wave (`CanonWaveGuard` or read-only `vci plan` snapshot), mapping
        /// clean absolute paths (and every verified canonical prefix) to their
        /// canonical `PathBuf`.
        prefixes: FxHashMap<PathBuf, PathBuf>,
        /// Confirmed `ENOENT` clean absolute paths owned by at least one active
        /// wave scope; evicted when unowned and cleared when all scopes drop.
        enoent: FxHashSet<PathBuf>,
        /// Verified `(canonical_path, target_stat_fp, metadata)` entries
        /// populated by `stat_and_canonicalize_path_linux` and suffix walks in
        /// `canonicalize_path_at` for active wave scopes.
        #[cfg(target_os = "linux")]
        stat_canon: FxHashMap<PathBuf, (PathBuf, EntryStatFp, std::fs::Metadata)>,
        /// Verified non-symlink (`!is_symlink()`) `lstat` fingerprints for clean
        /// absolute paths owned by active wave scopes. Never populated with
        /// symlink-following stats.
        #[cfg(target_os = "linux")]
        non_symlink_lstat: FxHashMap<PathBuf, StatFingerprint>,
        /// Verified `st_uid` values paired with `non_symlink_lstat` entries so
        /// zero-`statx` `stat_meta_fp_and_canonicalize_path_linux` hits in 0
        /// syscalls during snapshot waves.
        #[cfg(target_os = "linux")]
        non_symlink_uid: FxHashMap<PathBuf, u32>,
        /// Verified symlink-following `stat` fingerprints recorded strictly
        /// during single-shot read-only `vci plan` / `vci explain` snapshot
        /// waves (used by `is_executable_file`, `stat_fingerprint`,
        /// `find_git_root_fast_at`, and symlinked binary checks). `None`
        /// records follow-stat `ENOENT` (absent or dangling symlink) without
        /// polluting `enoent` used by `lstat` callers.
        #[cfg(target_os = "linux")]
        follow_stat: FxHashMap<PathBuf, Option<StatFingerprint>>,
        /// Verified `st_uid` values paired with `Some(...)` `follow_stat` entries.
        #[cfg(target_os = "linux")]
        follow_uid: FxHashMap<PathBuf, u32>,
        /// Wave-scoped open `O_PATH | O_DIRECTORY | O_CLOEXEC` cache-bucket
        /// dir-fds reused by `read_checked_cache_with_path` and
        /// `write_atomic_temp_file_in` (`openat`/`renameat`/`unlinkat`), cleared
        /// when the wave ends.
        #[cfg(target_os = "linux")]
        bucket_dir_fds: FxHashMap<PathBuf, Arc<OwnedRawFd>>,
        /// Parent cache roots (e.g. `$XDG_CACHE_HOME/vci`) confirmed absent at
        /// wave start and freshly created during this cold wave so sibling
        /// buckets skip doomed `openat(O_PATH) -> ENOENT` probes before
        /// `mkdirat`.
        #[cfg(target_os = "linux")]
        fresh_bucket_parents: FxHashSet<PathBuf>,
        /// Verified parent hints derived from `O_PATH` resolutions where
        /// `orig != canon` with matching leaf filename (`P/leaf -> Q/leaf`):
        /// maps `P -> (Q, P/leaf, (dev, ino))`. Strictly verified via 1 live
        /// `lstat(P/leaf)` (`!S_IFLNK` + `(dev, ino)` match) during read-only
        /// `plan_snapshot_wave_active()` runs.
        #[cfg(target_os = "linux")]
        parent_hints: FxHashMap<PathBuf, (PathBuf, PathBuf, (u64, u64))>,
        /// `(program, PATH)` executable resolution hits recorded strictly during
        /// single-shot read-only `vci plan` / `vci explain` snapshot waves.
        exec_resolve: FxHashMap<(OsString, OsString), Option<PathBuf>>,
    }

    impl CanonWaveState {
        fn evict_unowned(&mut self) {
            if plan_snapshot_wave_active() {
                return;
            }
            #[cfg(test)]
            if any_test_plan_snapshot_wave_active() {
                return;
            }
            if self.scopes.is_empty() {
                self.prefixes.clear();
                self.enoent.clear();
                #[cfg(target_os = "linux")]
                {
                    self.stat_canon.clear();
                    self.non_symlink_lstat.clear();
                    self.non_symlink_uid.clear();
                    self.follow_stat.clear();
                    self.follow_uid.clear();
                    self.bucket_dir_fds.clear();
                    self.fresh_bucket_parents.clear();
                    self.parent_hints.clear();
                }
                self.exec_resolve.clear();
                return;
            }
            let scopes = &self.scopes;
            self.prefixes
                .retain(|k, _| scopes.iter().any(|s| s.owns_path(k)));
            self.enoent
                .retain(|k| scopes.iter().any(|s| s.owns_path(k)));
            #[cfg(target_os = "linux")]
            {
                self.stat_canon
                    .retain(|k, _| scopes.iter().any(|s| s.owns_path(k)));
                self.non_symlink_lstat
                    .retain(|k, _| scopes.iter().any(|s| s.owns_path(k)));
                self.non_symlink_uid
                    .retain(|k, _| scopes.iter().any(|s| s.owns_path(k)));
                self.follow_stat.clear();
                self.follow_uid.clear();
                self.bucket_dir_fds
                    .retain(|k, _| scopes.iter().any(|s| s.owns_path(k)));
                self.fresh_bucket_parents
                    .retain(|k| scopes.iter().any(|s| s.owns_path(k)));
                self.parent_hints
                    .retain(|k, _| scopes.iter().any(|s| s.owns_path(k)));
            }
            self.exec_resolve.clear();
        }

        #[cfg(test)]
        fn evict_removed_roots(&mut self, removed_roots: &[PathBuf]) {
            let scopes = &self.scopes;
            let owned_by_removed = |k: &Path| {
                removed_roots.iter().any(|r| k.starts_with(r))
                    || git_component_parent(k)
                        .is_some_and(|gp| removed_roots.iter().any(|r| r.starts_with(gp)))
            };
            let keep = |k: &Path| !owned_by_removed(k) || scopes.iter().any(|s| s.owns_path(k));
            self.prefixes.retain(|k, _| keep(k));
            self.enoent.retain(|k| keep(k));
            #[cfg(target_os = "linux")]
            {
                self.stat_canon.retain(|k, _| keep(k));
                self.non_symlink_lstat.retain(|k, _| keep(k));
                self.non_symlink_uid.retain(|k, _| keep(k));
                self.bucket_dir_fds.retain(|k, _| keep(k));
                self.fresh_bucket_parents.retain(|k| keep(k));
                self.parent_hints.retain(|k, _| keep(k));
            }
        }

        fn path_owned_by_active_scope(&self, path: &Path) -> bool {
            snapshot_or_recheck_plan_active() || self.scopes.iter().any(|s| s.owns_path(path))
        }

        /// Return the owning token for `path` (preferring an explicit root
        /// match over a generic system-prefix match so unrelated concurrent
        /// scope drops never invalidate writes belonging to `path`'s own wave).
        fn owner_token_for_path(&self, path: &Path) -> Option<WaveOwnerToken> {
            if recheck_plan_wave_active() {
                return Some(WaveOwnerToken::RecheckPlan);
            }
            if plan_snapshot_wave_active() {
                return Some(WaveOwnerToken::PlanSnapshot);
            }
            if let Some(s) = self.scopes.iter().find(|s| {
                s.roots
                    .iter()
                    .any(|r| path.starts_with(r) || r.starts_with(path))
            }) {
                return Some(WaveOwnerToken::ScopeId(s.id));
            }
            self.scopes
                .iter()
                .find(|s| s.owns_path(path))
                .map(|s| WaveOwnerToken::ScopeId(s.id))
        }

        fn any_active_owner_token(&self) -> Option<WaveOwnerToken> {
            if recheck_plan_wave_active() {
                return Some(WaveOwnerToken::RecheckPlan);
            }
            if plan_snapshot_wave_active() {
                return Some(WaveOwnerToken::PlanSnapshot);
            }
            self.scopes.first().map(|s| WaveOwnerToken::ScopeId(s.id))
        }

        fn is_token_still_active(&self, token: WaveOwnerToken) -> bool {
            match token {
                WaveOwnerToken::PlanSnapshot => plan_snapshot_wave_active(),
                WaveOwnerToken::RecheckPlan => recheck_plan_wave_active(),
                WaveOwnerToken::ScopeId(id) => self.scopes.iter().any(|s| s.id == id),
            }
        }

        fn record_canonical_chain(&mut self, original: Option<&Path>, canon: &Path) {
            if self.scopes.is_empty() && !snapshot_or_recheck_plan_active() {
                return;
            }
            if !is_clean_abs_path(canon) {
                return;
            }
            if self.prefixes.len() >= MAX_WAVE_CANON_ENTRIES {
                self.prefixes.clear();
            }
            if let Some(orig) = original
                && is_clean_abs_path(orig)
                && self.path_owned_by_active_scope(orig)
            {
                self.enoent.remove(orig);
                self.prefixes
                    .insert(orig.to_path_buf(), canon.to_path_buf());
            }
            // Every non-root prefix of a verified canonical path is itself canonical.
            // Stop before `/` so unrelated 1-2 component absolute paths such as
            // `/lib/x86_64-linux-gnu` or `/lib64/ld-linux-x86-64.so.2` do not match
            // `/` as a suffix base and issue wasted `symlink_metadata` probes.
            for anc in canon.ancestors() {
                if anc.as_os_str().is_empty() || anc.parent().is_none() {
                    break;
                }
                if !self.path_owned_by_active_scope(anc) {
                    continue;
                }
                self.enoent.remove(anc);
                if self.prefixes.len() >= MAX_WAVE_CANON_ENTRIES {
                    break;
                }
                self.prefixes
                    .entry(anc.to_path_buf())
                    .or_insert_with(|| anc.to_path_buf());
            }
        }

        #[cfg(target_os = "linux")]
        fn record_parent_hint(&mut self, orig: &Path, canon: &Path, target_dev_ino: (u64, u64)) {
            if !snapshot_or_recheck_plan_active() {
                return;
            }
            if orig == canon
                || !is_clean_abs_path(orig)
                || !is_clean_abs_path(canon)
                || has_trailing_slash(orig)
            {
                return;
            }
            let (Some(orig_name), Some(canon_name)) = (orig.file_name(), canon.file_name()) else {
                return;
            };
            if orig_name != canon_name {
                return;
            }
            let (Some(orig_parent), Some(canon_parent)) = (orig.parent(), canon.parent()) else {
                return;
            };
            if orig_parent == canon_parent
                || orig_parent.parent().is_none()
                || canon_parent.parent().is_none()
                || !self.path_owned_by_active_scope(orig_parent)
            {
                return;
            }
            if self.parent_hints.len() >= MAX_WAVE_CANON_ENTRIES
                && !self.parent_hints.contains_key(orig_parent)
            {
                self.parent_hints.clear();
            }
            self.parent_hints.insert(
                orig_parent.to_path_buf(),
                (
                    canon_parent.to_path_buf(),
                    orig.to_path_buf(),
                    target_dev_ino,
                ),
            );
        }

        fn record_enoent(&mut self, path: &Path) {
            if self.scopes.is_empty() && !snapshot_or_recheck_plan_active() {
                return;
            }
            if !is_clean_abs_path(path) || has_trailing_slash(path) {
                return;
            }
            if !self.path_owned_by_active_scope(path) {
                return;
            }
            if self.enoent.len() >= MAX_WAVE_CANON_ENTRIES && !self.enoent.contains(path) {
                self.enoent.clear();
            }
            self.prefixes.remove(path);
            #[cfg(target_os = "linux")]
            {
                self.stat_canon.remove(path);
                self.non_symlink_lstat.remove(path);
                self.non_symlink_uid.remove(path);
                self.follow_stat.remove(path);
                self.follow_uid.remove(path);
                self.bucket_dir_fds.remove(path);
                self.parent_hints.remove(path);
            }
            self.enoent.insert(path.to_path_buf());
        }

        #[cfg(target_os = "linux")]
        fn record_non_symlink_lstat(&mut self, path: &Path, fp: &StatFingerprint) {
            if self.scopes.is_empty() && !snapshot_or_recheck_plan_active() {
                return;
            }
            if (fp.mode & libc::S_IFMT) == libc::S_IFLNK {
                return;
            }
            if !is_clean_abs_path(path) || has_trailing_slash(path) {
                return;
            }
            if !self.path_owned_by_active_scope(path) {
                return;
            }
            if self.non_symlink_lstat.len() >= MAX_WAVE_CANON_ENTRIES
                && !self.non_symlink_lstat.contains_key(path)
            {
                self.non_symlink_lstat.clear();
                self.non_symlink_uid.clear();
            }
            self.enoent.remove(path);
            self.non_symlink_lstat
                .insert(path.to_path_buf(), fp.clone());
        }

        #[cfg(target_os = "linux")]
        fn record_non_symlink_meta_fp(&mut self, path: &Path, meta: &LinuxStatMetaFp) {
            if self.scopes.is_empty() && !snapshot_or_recheck_plan_active() {
                return;
            }
            if (meta.mode & libc::S_IFMT) == libc::S_IFLNK {
                return;
            }
            if !is_clean_abs_path(path) || has_trailing_slash(path) {
                return;
            }
            if !self.path_owned_by_active_scope(path) {
                return;
            }
            if self.non_symlink_lstat.len() >= MAX_WAVE_CANON_ENTRIES
                && !self.non_symlink_lstat.contains_key(path)
            {
                self.non_symlink_lstat.clear();
                self.non_symlink_uid.clear();
            }
            self.enoent.remove(path);
            let key = path.to_path_buf();
            self.non_symlink_uid.insert(key.clone(), meta.uid);
            self.non_symlink_lstat.insert(key, meta.fp.clone());
        }

        #[cfg(target_os = "linux")]
        fn record_follow_stat(&mut self, path: &Path, fp: Option<StatFingerprint>) {
            if !snapshot_or_recheck_plan_active() {
                return;
            }
            if !is_clean_abs_path(path) || has_trailing_slash(path) {
                return;
            }
            if self.follow_stat.len() >= MAX_WAVE_CANON_ENTRIES
                && !self.follow_stat.contains_key(path)
            {
                self.follow_stat.clear();
                self.follow_uid.clear();
            }
            if fp.is_some() {
                self.enoent.remove(path);
            } else {
                self.follow_uid.remove(path);
            }
            self.follow_stat.insert(path.to_path_buf(), fp);
        }

        #[cfg(target_os = "linux")]
        fn record_follow_meta_fp(&mut self, path: &Path, meta: &LinuxStatMetaFp) {
            if !snapshot_or_recheck_plan_active() {
                return;
            }
            if !is_clean_abs_path(path) || has_trailing_slash(path) {
                return;
            }
            if self.follow_stat.len() >= MAX_WAVE_CANON_ENTRIES
                && !self.follow_stat.contains_key(path)
            {
                self.follow_stat.clear();
                self.follow_uid.clear();
            }
            self.enoent.remove(path);
            let key = path.to_path_buf();
            self.follow_uid.insert(key.clone(), meta.uid);
            self.follow_stat.insert(key, Some(meta.fp.clone()));
        }

        #[cfg(target_os = "linux")]
        fn record_stat_canon(
            &mut self,
            original: &Path,
            canon: &Path,
            target_fp: EntryStatFp,
            meta: std::fs::Metadata,
        ) {
            if self.scopes.is_empty() && !snapshot_or_recheck_plan_active() {
                return;
            }
            if !is_clean_abs_path(original) || has_trailing_slash(original) {
                return;
            }
            if !self.path_owned_by_active_scope(original) {
                return;
            }
            if self.stat_canon.len() >= MAX_WAVE_CANON_ENTRIES
                && !self.stat_canon.contains_key(original)
            {
                self.stat_canon.clear();
            }
            self.enoent.remove(original);
            let target_stat_fp = stat_fingerprint_from_meta(&meta);
            let target_meta_fp = LinuxStatMetaFp {
                mode: target_stat_fp.mode,
                uid: meta.uid(),
                fp: target_stat_fp,
            };
            let canon_owned = canon.to_path_buf();
            if canon != original
                && is_clean_abs_path(canon)
                && self.path_owned_by_active_scope(canon)
                && (self.stat_canon.len() < MAX_WAVE_CANON_ENTRIES
                    || self.stat_canon.contains_key(canon))
            {
                self.enoent.remove(canon);
                self.stat_canon.insert(
                    canon_owned.clone(),
                    (canon_owned.clone(), target_fp, meta.clone()),
                );
                self.record_non_symlink_meta_fp(canon, &target_meta_fp);
            } else if canon == original {
                self.record_non_symlink_meta_fp(original, &target_meta_fp);
            }
            self.stat_canon
                .insert(original.to_path_buf(), (canon_owned, target_fp, meta));
        }
    }

    fn canon_wave() -> &'static RwLock<CanonWaveState> {
        static WAVE: OnceLock<RwLock<CanonWaveState>> = OnceLock::new();
        WAVE.get_or_init(|| RwLock::new(CanonWaveState::default()))
    }

    /// Disjoint single-shot read-only `vci plan` / `vci explain` wave state used
    /// strictly under `VCI_PLAN_RECHECK=1`. Completely isolated from `canon_wave()`
    /// and never reads on-disk caches or normal non-recheck wave entries.
    fn recheck_canon_wave() -> &'static RwLock<CanonWaveState> {
        static WAVE: OnceLock<RwLock<CanonWaveState>> = OnceLock::new();
        WAVE.get_or_init(|| RwLock::new(CanonWaveState::default()))
    }

    fn active_canon_wave() -> &'static RwLock<CanonWaveState> {
        if recheck_plan_wave_active() {
            recheck_canon_wave()
        } else {
            canon_wave()
        }
    }

    fn snapshot_or_recheck_plan_active() -> bool {
        plan_snapshot_wave_active() || recheck_plan_wave_active()
    }

    /// Process-wide count of active `CanonWaveGuard::enter` scopes so Rayon and
    /// other worker threads spawned under an active wave share prefix, stat,
    /// and negative `ENOENT` memoization without thread-local misses.
    static ACTIVE_WAVE_SCOPES: AtomicUsize = AtomicUsize::new(0);

    std::thread_local! {
        static TL_CANON_WAVE_RECHECK: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    fn plan_recheck_env_active() -> bool {
        #[cfg(test)]
        {
            std::env::var_os("VCI_PLAN_RECHECK")
                .is_some_and(|v| !v.is_empty() && v != OsStr::new("0"))
        }
        #[cfg(not(test))]
        {
            static RECHECK: OnceLock<bool> = OnceLock::new();
            *RECHECK.get_or_init(|| {
                std::env::var_os("VCI_PLAN_RECHECK")
                    .is_some_and(|v| !v.is_empty() && v != OsStr::new("0"))
            })
        }
    }

    #[cfg(test)]
    static TEST_PLAN_SNAPSHOT_ACTIVE: AtomicUsize = AtomicUsize::new(0);

    #[cfg(test)]
    fn plan_snapshot_test_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    #[cfg(test)]
    thread_local! {
        static TL_TEST_PLAN_SNAPSHOT_WAVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static TL_TEST_RECHECK_PLAN_WAVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static TL_PLAN_SNAPSHOT_LOCK_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[cfg(test)]
    pub(super) fn any_test_plan_snapshot_wave_active() -> bool {
        TEST_PLAN_SNAPSHOT_ACTIVE.load(Ordering::Acquire) > 0
    }

    #[cfg(test)]
    pub(crate) struct TestPlanSnapshotLockGuard {
        _guard: Option<std::sync::MutexGuard<'static, ()>>,
    }

    #[cfg(test)]
    impl Drop for TestPlanSnapshotLockGuard {
        fn drop(&mut self) {
            TL_PLAN_SNAPSHOT_LOCK_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
        }
    }

    #[cfg(test)]
    pub(super) fn lock_plan_snapshot_test() -> TestPlanSnapshotLockGuard {
        let first = TL_PLAN_SNAPSHOT_LOCK_DEPTH.with(|d| {
            let cur = d.get();
            d.set(cur + 1);
            cur == 0
        });
        let guard = if first {
            Some(
                plan_snapshot_test_lock()
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()),
            )
        } else {
            None
        };
        TestPlanSnapshotLockGuard { _guard: guard }
    }

    /// True during single-shot, read-only `vci plan` / `vci explain` CLI runs
    /// when `VCI_PLAN_RECHECK` is unset. Always `false` in `#[cfg(test)]`
    /// unless a test explicitly activates its thread-local override, and always
    /// `false` in `vci run` and `vci ci`.
    pub(super) fn plan_snapshot_wave_active() -> bool {
        #[cfg(test)]
        {
            TL_TEST_PLAN_SNAPSHOT_WAVE.with(|f| f.get())
                && !plan_recheck_env_active()
                && TL_CANON_WAVE_RECHECK.with(|r| r.get() == 0)
        }
        #[cfg(not(test))]
        {
            static MODE: OnceLock<bool> = OnceLock::new();
            *MODE.get_or_init(|| {
                if plan_recheck_env_active() {
                    return false;
                }
                matches!(
                    std::env::args_os().nth(1).as_deref(),
                    Some(cmd) if cmd == OsStr::new("plan") || cmd == OsStr::new("explain")
                )
            }) && TL_CANON_WAVE_RECHECK.with(|r| r.get() == 0)
        }
    }

    /// True during single-shot, read-only `vci plan` / `vci explain` CLI runs
    /// when `VCI_PLAN_RECHECK` is active. Always `false` in `#[cfg(test)]`
    /// unless a test explicitly enters [`TestRecheckPlanGuard`], and always
    /// `false` in `vci run` and `vci ci`.
    pub(super) fn recheck_plan_wave_active() -> bool {
        #[cfg(test)]
        {
            TL_TEST_RECHECK_PLAN_WAVE.with(|f| f.get())
        }
        #[cfg(not(test))]
        {
            static MODE: OnceLock<bool> = OnceLock::new();
            *MODE.get_or_init(|| {
                plan_recheck_env_active()
                    && matches!(
                        std::env::args_os().nth(1).as_deref(),
                        Some(cmd) if cmd == OsStr::new("plan") || cmd == OsStr::new("explain")
                    )
            })
        }
    }

    #[cfg(test)]
    pub(super) struct TestRecheckPlanGuard {
        _lock: TestPlanSnapshotLockGuard,
    }

    #[cfg(test)]
    impl TestRecheckPlanGuard {
        pub(super) fn enter() -> Self {
            let lock = lock_plan_snapshot_test();
            if let Ok(mut st) = recheck_canon_wave().write() {
                st.scopes.clear();
                st.evict_unowned();
            }
            TL_TEST_RECHECK_PLAN_WAVE.with(|f| f.set(true));
            Self { _lock: lock }
        }
    }

    #[cfg(test)]
    impl Drop for TestRecheckPlanGuard {
        fn drop(&mut self) {
            TL_TEST_RECHECK_PLAN_WAVE.with(|f| f.set(false));
            if let Ok(mut st) = recheck_canon_wave().write() {
                st.scopes.clear();
                st.prefixes.clear();
                st.enoent.clear();
                #[cfg(target_os = "linux")]
                {
                    st.stat_canon.clear();
                    st.non_symlink_lstat.clear();
                    st.non_symlink_uid.clear();
                    st.follow_stat.clear();
                    st.follow_uid.clear();
                    st.bucket_dir_fds.clear();
                    st.fresh_bucket_parents.clear();
                    st.parent_hints.clear();
                }
                st.exec_resolve.clear();
            }
        }
    }

    #[cfg(test)]
    pub(super) struct TestPlanSnapshotGuard {
        _lock: TestPlanSnapshotLockGuard,
    }

    #[cfg(test)]
    impl TestPlanSnapshotGuard {
        pub(super) fn enter() -> Self {
            let lock = lock_plan_snapshot_test();
            TEST_PLAN_SNAPSHOT_ACTIVE.fetch_add(1, Ordering::AcqRel);
            TL_TEST_PLAN_SNAPSHOT_WAVE.with(|f| f.set(true));
            Self { _lock: lock }
        }
    }

    #[cfg(test)]
    impl Drop for TestPlanSnapshotGuard {
        fn drop(&mut self) {
            TL_TEST_PLAN_SNAPSHOT_WAVE.with(|f| f.set(false));
            TEST_PLAN_SNAPSHOT_ACTIVE.fetch_sub(1, Ordering::AcqRel);
            if let Ok(mut st) = canon_wave().write() {
                st.evict_unowned();
            }
        }
    }

    /// Short monotonic TTL for stat-validated `vci run` / `vci ci`
    /// canonicalization memoization. Every hit is ALSO validated live via
    /// `lstat` (`!is_symlink()` + `EntryStatFp` match), symlinked paths
    /// (`canon != path`) are never cached, and `ENOENT` is never cached.
    const RUN_CANON_WAVE_TTL: Duration = Duration::from_millis(250);
    const RUN_CANON_WAVE_MAX_ENTRIES: usize = 4096;

    #[derive(Debug, Default)]
    struct RunCanonWaveState {
        /// Clean canonical paths (`canon == path`) -> `(optional lstat fp, captured_at)`.
        prefixes: FxHashMap<PathBuf, (Option<EntryStatFp>, Instant)>,
        /// Clean canonical paths (`canon == path`) with verified `EntryStatFp`.
        #[cfg(target_os = "linux")]
        stat_canon: FxHashMap<PathBuf, (EntryStatFp, Instant)>,
    }

    fn run_canon_wave() -> &'static RwLock<RunCanonWaveState> {
        static WAVE: OnceLock<RwLock<RunCanonWaveState>> = OnceLock::new();
        WAVE.get_or_init(|| RwLock::new(RunCanonWaveState::default()))
    }

    #[cfg(test)]
    thread_local! {
        static TL_TEST_RUN_CANON_WAVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// True during `vci run` / `vci ci` (when `VCI_PLAN_RECHECK` is unset), and
    /// during single-shot `vci plan` / `vci explain` under `VCI_PLAN_RECHECK=1`
    /// where `plan_snapshot_wave_active()` is disabled. Every hit still performs
    /// live `lstat` validation (`!is_symlink()` + `EntryStatFp` match), symlinked
    /// paths (`canon != path`) and `ENOENT` are never cached, and explicit
    /// `CanonWaveGuard::recheck_bypass()` unconditionally disables it. Always
    /// `false` in `#[cfg(test)]` unless a test enters [`TestRunCanonWaveGuard`].
    pub(super) fn run_canon_wave_active() -> bool {
        #[cfg(test)]
        {
            TL_TEST_RUN_CANON_WAVE.with(|f| f.get())
                && !plan_recheck_env_active()
                && TL_CANON_WAVE_RECHECK.with(|r| r.get() == 0)
        }
        #[cfg(not(test))]
        {
            static MODE: OnceLock<bool> = OnceLock::new();
            let is_enabled = *MODE.get_or_init(|| {
                let cmd = std::env::args_os().nth(1);
                if matches!(
                    cmd.as_deref(),
                    Some(c) if c == OsStr::new("run") || c == OsStr::new("ci")
                ) {
                    return !plan_recheck_env_active();
                }
                plan_recheck_env_active()
                    && matches!(
                        cmd.as_deref(),
                        Some(c) if c == OsStr::new("plan") || c == OsStr::new("explain")
                    )
            });
            is_enabled && TL_CANON_WAVE_RECHECK.with(|r| r.get() == 0)
        }
    }

    #[cfg(test)]
    fn run_canon_wave_test_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    #[cfg(test)]
    pub(super) struct TestRunCanonWaveGuard {
        _plan_lock: TestPlanSnapshotLockGuard,
        _guard: std::sync::MutexGuard<'static, ()>,
    }

    #[cfg(test)]
    impl TestRunCanonWaveGuard {
        pub(super) fn enter() -> Self {
            let plan_lock = lock_plan_snapshot_test();
            let guard = run_canon_wave_test_lock()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            clear_run_canon_wave();
            TL_TEST_RUN_CANON_WAVE.with(|f| f.set(true));
            Self {
                _plan_lock: plan_lock,
                _guard: guard,
            }
        }
    }

    #[cfg(test)]
    impl Drop for TestRunCanonWaveGuard {
        fn drop(&mut self) {
            TL_TEST_RUN_CANON_WAVE.with(|f| f.set(false));
            clear_run_canon_wave();
        }
    }

    #[cfg(test)]
    pub(super) fn clear_run_canon_wave() {
        if let Ok(mut st) = run_canon_wave().write() {
            st.prefixes.clear();
            #[cfg(target_os = "linux")]
            st.stat_canon.clear();
        }
    }

    #[cfg(test)]
    pub(super) fn is_run_canon_wave_cached(path: &Path) -> bool {
        run_canon_wave()
            .read()
            .is_ok_and(|st| st.prefixes.contains_key(path))
    }

    #[cfg(test)]
    pub(super) fn expire_run_canon_wave_entry(path: &Path) {
        if let Ok(mut st) = run_canon_wave().write() {
            let expired = Instant::now()
                .checked_sub(RUN_CANON_WAVE_TTL + Duration::from_secs(1))
                .unwrap_or_else(Instant::now);
            if let Some((_, ts)) = st.prefixes.get_mut(path) {
                *ts = expired;
            }
            #[cfg(target_os = "linux")]
            if let Some((_, ts)) = st.stat_canon.get_mut(path) {
                *ts = expired;
            }
        }
    }

    fn record_run_canon_prefixes(canon: &Path, leaf_fp: Option<EntryStatFp>) {
        if !run_canon_wave_active() || !is_clean_abs_path(canon) {
            return;
        }
        let now = Instant::now();
        let Ok(mut st) = run_canon_wave().write() else {
            return;
        };
        if st.prefixes.len() >= RUN_CANON_WAVE_MAX_ENTRIES {
            st.prefixes.clear();
            #[cfg(target_os = "linux")]
            st.stat_canon.clear();
        }
        for anc in canon.ancestors() {
            if anc.as_os_str().is_empty() {
                continue;
            }
            let is_leaf = anc == canon;
            if is_leaf {
                let fp = leaf_fp.or_else(|| st.prefixes.get(anc).and_then(|(prev, _)| *prev));
                st.prefixes.insert(anc.to_path_buf(), (fp, now));
                #[cfg(target_os = "linux")]
                if let Some(fp) = fp {
                    st.stat_canon.insert(anc.to_path_buf(), (fp, now));
                }
            } else if let Some((_, ts)) = st.prefixes.get_mut(anc) {
                *ts = now;
            } else {
                st.prefixes.insert(anc.to_path_buf(), (None, now));
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn record_run_canon_non_symlink_proof(path: &Path, fp: &StatFingerprint) {
        if !run_canon_wave_active()
            || !is_clean_abs_path(path)
            || has_trailing_slash(path)
            || (fp.mode & libc::S_IFMT) == libc::S_IFLNK
        {
            return;
        }
        let Some(parent) = path.parent() else {
            return;
        };
        if parent.as_os_str().is_empty() {
            return;
        }
        let entry_fp = EntryStatFp::from_stat_fp(fp);
        let now = Instant::now();
        {
            let Ok(st) = run_canon_wave().read() else {
                return;
            };
            let parent_fresh = st
                .prefixes
                .get(parent)
                .is_some_and(|(_, ts)| now.saturating_duration_since(*ts) <= RUN_CANON_WAVE_TTL);
            if !parent_fresh {
                return;
            }
            if let Some((prev_fp, ts)) = st.stat_canon.get(path)
                && *prev_fp == entry_fp
                && now.saturating_duration_since(*ts) <= RUN_CANON_WAVE_TTL
            {
                return;
            }
        }
        let Ok(mut st) = run_canon_wave().write() else {
            return;
        };
        let parent_fresh = st
            .prefixes
            .get(parent)
            .is_some_and(|(_, ts)| now.saturating_duration_since(*ts) <= RUN_CANON_WAVE_TTL);
        if !parent_fresh {
            return;
        }
        if st.prefixes.len() >= RUN_CANON_WAVE_MAX_ENTRIES {
            st.prefixes.clear();
            st.stat_canon.clear();
        }
        st.prefixes
            .insert(path.to_path_buf(), (Some(entry_fp), now));
        st.stat_canon.insert(path.to_path_buf(), (entry_fp, now));
    }

    fn evict_run_canon_path(path: &Path) {
        if let Ok(mut st) = run_canon_wave().write() {
            st.prefixes.remove(path);
            #[cfg(target_os = "linux")]
            st.stat_canon.remove(path);
        }
    }

    /// Stack-allocated suffix of up to 4 path segments, eliminating `Vec<OsString>`
    /// heap allocations on `CanonWave` / `RunCanonWave` prefix lookups.
    struct SmallSuffix {
        segs: [OsString; 4],
        len: u8,
    }

    impl SmallSuffix {
        fn empty() -> Self {
            Self {
                segs: [
                    OsString::new(),
                    OsString::new(),
                    OsString::new(),
                    OsString::new(),
                ],
                len: 0,
            }
        }

        fn from_slice(src: &[&OsStr]) -> Option<Self> {
            match src.len() {
                0 => Some(Self::empty()),
                1 => Some(Self {
                    segs: [
                        src[0].to_os_string(),
                        OsString::new(),
                        OsString::new(),
                        OsString::new(),
                    ],
                    len: 1,
                }),
                2 => Some(Self {
                    segs: [
                        src[0].to_os_string(),
                        src[1].to_os_string(),
                        OsString::new(),
                        OsString::new(),
                    ],
                    len: 2,
                }),
                3 => Some(Self {
                    segs: [
                        src[0].to_os_string(),
                        src[1].to_os_string(),
                        src[2].to_os_string(),
                        OsString::new(),
                    ],
                    len: 3,
                }),
                4 => Some(Self {
                    segs: [
                        src[0].to_os_string(),
                        src[1].to_os_string(),
                        src[2].to_os_string(),
                        src[3].to_os_string(),
                    ],
                    len: 4,
                }),
                _ => None,
            }
        }

        fn as_slice(&self) -> &[OsString] {
            &self.segs[..usize::from(self.len)]
        }

        fn is_empty(&self) -> bool {
            self.len == 0
        }

        fn len(&self) -> usize {
            usize::from(self.len)
        }
    }

    const MAX_STACK_SUFFIX_COMPS: usize = 16;

    /// Collect normal path components of `rel` into a stack array with zero heap
    /// allocation. Returns `None` if `rel` has more than `MAX_STACK_SUFFIX_COMPS`
    /// components or any non-normal component.
    fn collect_clean_suffix_refs(rel: &Path) -> Option<([&OsStr; MAX_STACK_SUFFIX_COMPS], usize)> {
        let mut out = [OsStr::new(""); MAX_STACK_SUFFIX_COMPS];
        let mut len = 0usize;
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => {
                    if len >= MAX_STACK_SUFFIX_COMPS {
                        return None;
                    }
                    out[len] = seg;
                    len += 1;
                }
                _ => return None,
            }
        }
        Some((out, len))
    }

    /// Split a clean-except-for-`.`/`..` absolute path where all `..` appear
    /// before any trailing `Normal` components (e.g. `.../worktrees/wt78/../..`
    /// or `.../worktrees/wt78/../../HEAD`) into `(prefix, pop_count, tail)`.
    /// Returns `None` if `path` is already clean, has no `..`/`.`, has a `..`
    /// after a trailing normal segment, or has more than 2 trailing segments.
    fn split_dot_dot_abs_path(path: &Path) -> Option<(PathBuf, usize, SmallSuffix)> {
        if !path.is_absolute() || has_trailing_slash(path) {
            return None;
        }
        let mut prefix = PathBuf::new();
        let mut saw_dot = false;
        let mut pop_count = 0usize;
        let mut tail_refs = [OsStr::new(""); 2];
        let mut tail_len = 0usize;
        for comp in path.components() {
            match comp {
                Component::RootDir => {
                    if saw_dot {
                        return None;
                    }
                    prefix.push(Component::RootDir.as_os_str());
                }
                Component::Prefix(p) => {
                    if saw_dot {
                        return None;
                    }
                    prefix.push(p.as_os_str());
                }
                Component::CurDir => {
                    saw_dot = true;
                }
                Component::ParentDir => {
                    if tail_len > 0 {
                        return None;
                    }
                    saw_dot = true;
                    pop_count += 1;
                }
                Component::Normal(seg) => {
                    if !saw_dot {
                        prefix.push(seg);
                    } else {
                        if tail_len >= 2 {
                            return None;
                        }
                        tail_refs[tail_len] = seg;
                        tail_len += 1;
                    }
                }
            }
        }
        if !saw_dot || prefix.parent().is_none() || !is_clean_abs_path(&prefix) {
            return None;
        }
        let tail = SmallSuffix::from_slice(&tail_refs[..tail_len])?;
        Some((prefix, pop_count, tail))
    }

    enum RunCanonLookup {
        Exact(Option<EntryStatFp>),
        Suffix(PathBuf, SmallSuffix),
    }

    fn lookup_run_canon_wave(path: &Path) -> Option<RunCanonLookup> {
        let now = Instant::now();
        let st = run_canon_wave().read().ok()?;
        #[cfg(target_os = "linux")]
        if let Some((fp, ts)) = st.stat_canon.get(path)
            && now.saturating_duration_since(*ts) <= RUN_CANON_WAVE_TTL
        {
            return Some(RunCanonLookup::Exact(Some(*fp)));
        }
        if let Some((fp_opt, ts)) = st.prefixes.get(path)
            && now.saturating_duration_since(*ts) <= RUN_CANON_WAVE_TTL
        {
            return Some(RunCanonLookup::Exact(*fp_opt));
        }
        for anc in path.ancestors().skip(1) {
            if let Some((_, ts)) = st.prefixes.get(anc)
                && now.saturating_duration_since(*ts) <= RUN_CANON_WAVE_TTL
            {
                if let Ok(rel) = path.strip_prefix(anc)
                    && let Some((comps, count)) = collect_clean_suffix_refs(rel)
                    && count > 0
                    && count <= 3
                    && let Some(suffix) = SmallSuffix::from_slice(&comps[..count])
                {
                    return Some(RunCanonLookup::Suffix(anc.to_path_buf(), suffix));
                }
                break;
            }
        }
        None
    }

    pub(super) fn wave_potentially_active() -> bool {
        if recheck_plan_wave_active() {
            return true;
        }
        if plan_recheck_env_active() || TL_CANON_WAVE_RECHECK.with(|r| r.get() > 0) {
            return false;
        }
        ACTIVE_WAVE_SCOPES.load(Ordering::Acquire) > 0 || plan_snapshot_wave_active()
    }

    pub(super) struct CanonWaveGuardInner {
        id: Option<u64>,
        recheck: bool,
    }

    impl CanonWaveGuardInner {
        pub(super) fn enter(roots: Vec<PathBuf>) -> Self {
            let mut st = canon_wave().write().unwrap_or_else(|e| e.into_inner());
            st.next_id = st.next_id.wrapping_add(1);
            let id = st.next_id;
            st.scopes.push(CanonWaveScope { id, roots });
            ACTIVE_WAVE_SCOPES.fetch_add(1, Ordering::Release);
            drop(st);
            Self {
                id: Some(id),
                recheck: false,
            }
        }

        pub(super) fn recheck_bypass() -> Self {
            TL_CANON_WAVE_RECHECK.with(|r| r.set(r.get().saturating_add(1)));
            Self {
                id: None,
                recheck: true,
            }
        }
    }

    impl Drop for CanonWaveGuardInner {
        fn drop(&mut self) {
            if self.recheck {
                TL_CANON_WAVE_RECHECK.with(|r| r.set(r.get().saturating_sub(1)));
            }
            if let Some(id) = self.id {
                let mut st = canon_wave().write().unwrap_or_else(|e| e.into_inner());
                let removed_roots = st
                    .scopes
                    .iter()
                    .position(|s| s.id == id)
                    .map(|pos| st.scopes.swap_remove(pos).roots);
                #[cfg(test)]
                if any_test_plan_snapshot_wave_active() {
                    if let Some(roots) = removed_roots {
                        st.evict_removed_roots(&roots);
                    }
                    ACTIVE_WAVE_SCOPES.fetch_sub(1, Ordering::AcqRel);
                    return;
                }
                let _ = removed_roots;
                st.evict_unowned();
                ACTIVE_WAVE_SCOPES.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }

    pub(super) fn record_wave_canonical_prefixes(
        original: Option<&Path>,
        canon: &Path,
        owner_token: Option<WaveOwnerToken>,
    ) {
        let Some(token) = owner_token else {
            return;
        };
        if !wave_potentially_active() {
            return;
        }
        let mut st = active_canon_wave()
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if !st.is_token_still_active(token) {
            return;
        }
        st.record_canonical_chain(original, canon);
    }

    fn record_wave_enoent(path: &Path, owner_token: Option<WaveOwnerToken>) {
        let Some(token) = owner_token else {
            return;
        };
        if !wave_potentially_active() {
            return;
        }
        let mut st = active_canon_wave()
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if !st.is_token_still_active(token) {
            return;
        }
        st.record_enoent(path);
    }

    #[cfg(target_os = "linux")]
    fn record_wave_canonical_prefixes_with_lstats(
        original: Option<&Path>,
        canon: &Path,
        verified_lstats: &[(PathBuf, StatFingerprint)],
        owner_token: Option<WaveOwnerToken>,
    ) {
        let Some(token) = owner_token else {
            return;
        };
        if !wave_potentially_active() {
            return;
        }
        let mut st = active_canon_wave()
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if !st.is_token_still_active(token) {
            return;
        }
        st.record_canonical_chain(original, canon);
        for (p, fp) in verified_lstats {
            st.record_non_symlink_lstat(p, fp);
        }
    }

    #[cfg(target_os = "linux")]
    fn record_wave_canonical_prefixes_with_meta_fps(
        original: Option<&Path>,
        canon: &Path,
        verified_metas: &[(PathBuf, LinuxStatMetaFp)],
        owner_token: Option<WaveOwnerToken>,
    ) {
        let Some(token) = owner_token else {
            return;
        };
        if !wave_potentially_active() {
            return;
        }
        let mut st = active_canon_wave()
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if !st.is_token_still_active(token) {
            return;
        }
        st.record_canonical_chain(original, canon);
        for (p, meta) in verified_metas {
            st.record_non_symlink_meta_fp(p, meta);
        }
    }

    #[cfg(target_os = "linux")]
    fn record_wave_stat_canon(
        original: &Path,
        canon: &Path,
        target_fp: EntryStatFp,
        meta: std::fs::Metadata,
        owner_token: Option<WaveOwnerToken>,
    ) {
        let Some(token) = owner_token else {
            return;
        };
        if !wave_potentially_active() {
            return;
        }
        let mut st = active_canon_wave()
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if !st.is_token_still_active(token) {
            return;
        }
        st.record_canonical_chain(Some(original), canon);
        st.record_parent_hint(original, canon, (target_fp.dev, target_fp.ino));
        st.record_stat_canon(original, canon, target_fp, meta);
    }

    #[cfg(target_os = "linux")]
    fn record_wave_parent_hint(
        original: &Path,
        canon: &Path,
        target_dev_ino: (u64, u64),
        owner_token: Option<WaveOwnerToken>,
    ) {
        let Some(token) = owner_token else {
            return;
        };
        if !snapshot_or_recheck_plan_active() || !wave_potentially_active() {
            return;
        }
        let mut st = active_canon_wave()
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if !st.is_token_still_active(token) {
            return;
        }
        st.record_parent_hint(original, canon, target_dev_ino);
    }

    #[cfg(target_os = "linux")]
    fn evict_wave_path_on_disappear(path: &Path, owner_token: Option<WaveOwnerToken>) {
        let Some(token) = owner_token else {
            return;
        };
        if !wave_potentially_active() {
            return;
        }
        let mut st = active_canon_wave()
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if !st.is_token_still_active(token) {
            return;
        }
        st.prefixes.remove(path);
        st.stat_canon.remove(path);
        st.non_symlink_lstat.remove(path);
        st.non_symlink_uid.remove(path);
        st.follow_stat.remove(path);
        st.follow_uid.remove(path);
        st.bucket_dir_fds.remove(path);
        st.parent_hints.remove(path);
    }

    #[cfg(unix)]
    pub(super) fn with_stack_cstr<R>(
        bytes: &[u8],
        f: impl FnOnce(&std::ffi::CStr) -> R,
    ) -> Option<R> {
        use std::ffi::{CStr, CString};
        use std::mem::MaybeUninit;

        if bytes.contains(&0) {
            return None;
        }
        const STACK_CAP: usize = 512;
        if bytes.len() < STACK_CAP {
            let mut buf = MaybeUninit::<[u8; STACK_CAP]>::uninit();
            let ptr = buf.as_mut_ptr().cast::<u8>();
            // SAFETY: `bytes.len() < STACK_CAP`, non-overlapping, and NUL is appended.
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
                *ptr.add(bytes.len()) = 0;
                let c_slice = std::slice::from_raw_parts(ptr.cast_const(), bytes.len() + 1);
                let cstr = CStr::from_bytes_with_nul_unchecked(c_slice);
                return Some(f(cstr));
            }
        }
        let cstr = CString::new(bytes).ok()?;
        Some(f(&cstr))
    }

    #[allow(clippy::unnecessary_cast)]
    #[cfg(target_os = "linux")]
    fn stat_fp_from_libc_stat(st: &libc::stat) -> StatFingerprint {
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

    #[allow(clippy::unnecessary_cast)]
    #[cfg(target_os = "linux")]
    fn stat_meta_fp_from_libc_stat(st: &libc::stat) -> LinuxStatMetaFp {
        let fp = stat_fp_from_libc_stat(st);
        LinuxStatMetaFp {
            mode: fp.mode,
            uid: st.st_uid as u32,
            fp,
        }
    }

    #[cfg(target_os = "linux")]
    fn fstatat_meta_fp_linux(path: &Path, flags: libc::c_int) -> std::io::Result<LinuxStatMetaFp> {
        use std::os::unix::ffi::OsStrExt as _;

        let bytes = path.as_os_str().as_bytes();
        with_stack_cstr(bytes, |c_path| {
            let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: `c_path` is NUL-terminated and `st` is writable.
            if unsafe { libc::fstatat(libc::AT_FDCWD, c_path.as_ptr(), st.as_mut_ptr(), flags) }
                != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: `fstatat` returned 0 so `st` is initialized.
            Ok(stat_meta_fp_from_libc_stat(&unsafe { st.assume_init() }))
        })
        .unwrap_or_else(|| Err(std::io::Error::from_raw_os_error(libc::EINVAL)))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn lstat_meta_fp_linux(path: &Path) -> std::io::Result<LinuxStatMetaFp> {
        fstatat_meta_fp_linux(path, libc::AT_SYMLINK_NOFOLLOW)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn stat_meta_fp_linux(path: &Path) -> std::io::Result<LinuxStatMetaFp> {
        fstatat_meta_fp_linux(path, 0)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn lstat_fp_linux(path: &Path) -> std::io::Result<StatFingerprint> {
        lstat_meta_fp_linux(path).map(|m| m.fp)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn stat_fp_linux(path: &Path) -> std::io::Result<StatFingerprint> {
        stat_meta_fp_linux(path).map(|m| m.fp)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn fstat_fd_meta_fp_linux(fd: libc::c_int) -> std::io::Result<LinuxStatMetaFp> {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `fd` is a valid open file descriptor (including `O_PATH` on Linux >= 3.6)
        // and `st` is writable.
        if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fstat` returned 0 so `st` is initialized.
        Ok(stat_meta_fp_from_libc_stat(&unsafe { st.assume_init() }))
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub(super) fn fstat_fd_fp_linux(fd: libc::c_int) -> std::io::Result<StatFingerprint> {
        fstat_fd_meta_fp_linux(fd).map(|m| m.fp)
    }

    pub(super) fn evict_wave_enoent_ancestors(dir: &Path) {
        if !wave_potentially_active() {
            return;
        }
        let mut st = active_canon_wave()
            .write()
            .unwrap_or_else(|e| e.into_inner());
        #[cfg(target_os = "linux")]
        let mut saw_missing_parent = false;
        for anc in dir.ancestors() {
            if anc.as_os_str().is_empty() {
                break;
            }
            let was_enoent = st.enoent.remove(anc);
            #[cfg(target_os = "linux")]
            {
                if anc != dir && was_enoent {
                    saw_missing_parent = true;
                }
                if anc == dir || was_enoent {
                    st.bucket_dir_fds.remove(anc);
                }
            }
        }
        #[cfg(target_os = "linux")]
        if saw_missing_parent
            && let Some(parent) = dir.parent()
            && is_clean_abs_path(parent)
            && !has_trailing_slash(parent)
            && st.path_owned_by_active_scope(parent)
        {
            if st.fresh_bucket_parents.len() >= MAX_BUCKET_DIR_FDS
                && !st.fresh_bucket_parents.contains(parent)
            {
                st.fresh_bucket_parents.clear();
            }
            st.fresh_bucket_parents.insert(parent.to_path_buf());
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn is_wave_fresh_bucket_parent(parent: &Path) -> bool {
        if !wave_potentially_active() || !is_clean_abs_path(parent) || has_trailing_slash(parent) {
            return false;
        }
        active_canon_wave()
            .read()
            .ok()
            .is_some_and(|st| st.fresh_bucket_parents.contains(parent))
    }

    #[cfg(target_os = "linux")]
    fn record_wave_fresh_bucket_parent(parent: &Path) {
        if !wave_potentially_active() || !is_clean_abs_path(parent) || has_trailing_slash(parent) {
            return;
        }
        if let Ok(mut st) = active_canon_wave().write()
            && st.path_owned_by_active_scope(parent)
        {
            if st.fresh_bucket_parents.len() >= MAX_BUCKET_DIR_FDS
                && !st.fresh_bucket_parents.contains(parent)
            {
                st.fresh_bucket_parents.clear();
            }
            st.fresh_bucket_parents.insert(parent.to_path_buf());
        }
    }

    #[cfg(target_os = "linux")]
    #[derive(Debug)]
    pub(super) struct OwnedRawFd(pub(super) libc::c_int);

    #[cfg(target_os = "linux")]
    impl Drop for OwnedRawFd {
        fn drop(&mut self) {
            // SAFETY: `self.0` is an open file descriptor exclusively owned by `self`.
            unsafe {
                libc::close(self.0);
            }
        }
    }

    #[cfg(target_os = "linux")]
    const MAX_VERIFIED_DIRS: usize = 512;

    /// Process-wide bounded set of clean absolute paths already verified to
    /// exist as directories during this process. Eliminates redundant
    /// `mkdir(2) -> EEXIST` + `fstatat` syscalls in `ensure_dir_all_no_statx_linux`
    /// while remaining strictly fail-closed via `ENOENT` eviction and retry on
    /// external deletion.
    #[cfg(target_os = "linux")]
    fn verified_dirs() -> &'static RwLock<FxHashSet<PathBuf>> {
        static DIRS: OnceLock<RwLock<FxHashSet<PathBuf>>> = OnceLock::new();
        DIRS.get_or_init(|| RwLock::new(FxHashSet::default()))
    }

    #[cfg(target_os = "linux")]
    fn is_verified_dir(dir: &Path) -> bool {
        is_clean_abs_path(dir)
            && !has_trailing_slash(dir)
            && verified_dirs().read().is_ok_and(|g| g.contains(dir))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn record_verified_dir_chain(dir: &Path) {
        if !is_clean_abs_path(dir) || has_trailing_slash(dir) {
            return;
        }
        if verified_dirs().read().is_ok_and(|g| g.contains(dir)) {
            return;
        }
        if let Ok(mut g) = verified_dirs().write() {
            if g.len() >= MAX_VERIFIED_DIRS {
                g.clear();
            }
            for anc in dir.ancestors() {
                if anc.as_os_str().is_empty() || anc == Path::new("/") {
                    continue;
                }
                if g.contains(anc) {
                    break;
                }
                g.insert(anc.to_path_buf());
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn evict_verified_dir_prefix(dir: &Path) {
        if let Ok(mut g) = verified_dirs().write() {
            if g.is_empty() {
                return;
            }
            g.retain(|p| !p.starts_with(dir));
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn clear_verified_dirs() {
        if let Ok(mut g) = verified_dirs().write() {
            g.clear();
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn is_verified_dir_cached(dir: &Path) -> bool {
        is_verified_dir(dir)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn lookup_wave_bucket_dir_fd(dir: &Path) -> Option<Arc<OwnedRawFd>> {
        if !wave_potentially_active() || !is_clean_abs_path(dir) || has_trailing_slash(dir) {
            return None;
        }
        active_canon_wave()
            .read()
            .ok()
            .and_then(|st| st.bucket_dir_fds.get(dir).cloned())
    }

    #[cfg(target_os = "linux")]
    pub(super) fn evict_wave_bucket_dir_fd(dir: &Path) {
        if !wave_potentially_active() {
            return;
        }
        if let Ok(mut st) = active_canon_wave().write() {
            st.bucket_dir_fds.remove(dir);
        }
    }

    #[cfg(target_os = "linux")]
    fn cache_wave_bucket_dir_fd(dir: &Path, owned: &Arc<OwnedRawFd>) {
        if wave_potentially_active()
            && is_clean_abs_path(dir)
            && !has_trailing_slash(dir)
            && let Ok(mut st) = active_canon_wave().write()
            && st.path_owned_by_active_scope(dir)
        {
            if st.bucket_dir_fds.len() >= MAX_BUCKET_DIR_FDS && !st.bucket_dir_fds.contains_key(dir)
            {
                st.bucket_dir_fds.clear();
            }
            st.enoent.remove(dir);
            st.bucket_dir_fds
                .insert(dir.to_path_buf(), Arc::clone(owned));
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn open_bucket_dir_fd_linux(
        dir: &Path,
        no_follow: bool,
    ) -> std::io::Result<Arc<OwnedRawFd>> {
        use std::os::unix::ffi::OsStrExt as _;

        let bytes = dir.as_os_str().as_bytes();
        if bytes.is_empty() || bytes.contains(&0) {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        let mut flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
        if no_follow {
            flags |= libc::O_NOFOLLOW;
        }
        let fd = with_stack_cstr(bytes, |c_path| {
            // SAFETY: `c_path` is a valid NUL-terminated C string.
            unsafe { libc::open(c_path.as_ptr(), flags) }
        })
        .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let owned = Arc::new(OwnedRawFd(fd));
        record_verified_dir_chain(dir);
        cache_wave_bucket_dir_fd(dir, &owned);
        Ok(owned)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn open_bucket_dir_fd_coalesced_linux(
        dir: &Path,
        no_follow: bool,
    ) -> std::io::Result<Arc<OwnedRawFd>> {
        if let Some(cached) = lookup_wave_bucket_dir_fd(dir) {
            return Ok(cached);
        }
        if !no_follow
            && snapshot_or_recheck_plan_active()
            && is_clean_abs_path(dir)
            && !has_trailing_slash(dir)
        {
            return bucket_dir_sf().run_or_wait(
                dir.to_path_buf(),
                || lookup_wave_bucket_dir_fd(dir).map(Ok),
                || open_bucket_dir_fd_linux(dir, false),
            );
        }
        open_bucket_dir_fd_linux(dir, no_follow)
    }

    #[cfg(target_os = "linux")]
    fn is_known_missing_in_containment_cache(dir: &Path) -> bool {
        let Some(dir_utf8) = Utf8Path::from_path(dir) else {
            return false;
        };
        let Ok(g) = missing_containment_cache().read() else {
            return false;
        };
        if g.contains_key(dir_utf8) {
            return true;
        }
        // If any cached missing path sits at or beneath `dir_utf8` while its
        // deepest existing ancestor is a strict ancestor of `dir_utf8`, then
        // `dir_utf8` itself was proven missing on that probe.
        g.iter().any(|(k, entry)| {
            k.starts_with(dir_utf8)
                && dir_utf8 != entry.existing_dir
                && dir_utf8.starts_with(&entry.existing_dir)
        })
    }

    #[cfg(target_os = "linux")]
    fn evict_missing_containment_under(dir: &Path) {
        let Some(dir_utf8) = Utf8Path::from_path(dir) else {
            return;
        };
        let needs_evict = missing_containment_cache().read().ok().is_some_and(|g| {
            !g.is_empty()
                && g.iter().any(|(k, entry)| {
                    k == dir_utf8
                        || k.starts_with(dir_utf8)
                        || dir_utf8.starts_with(k)
                        || entry.existing_dir == dir_utf8
                })
        });
        if needs_evict && let Ok(mut g) = missing_containment_cache().write() {
            g.retain(|k, entry| {
                !(k == dir_utf8
                    || k.starts_with(dir_utf8)
                    || dir_utf8.starts_with(k)
                    || entry.existing_dir == dir_utf8)
            });
        }
    }

    /// Zero-`statx` Linux `create_dir_all` for cache directories: short-circuits
    /// directories already verified to exist in `verified_dirs()` or the active
    /// wave, calls `mkdir(2)` directly otherwise, verifies `S_IFDIR` via
    /// `stat_fp_linux` (never `statx`) on `EEXIST`, and recurses with
    /// memo-eviction on `ENOENT`. Returns `Ok(true)` when `dir` itself was newly
    /// created (`mkdir` returned `0`), `Ok(false)` when it already existed as a
    /// directory.
    #[cfg(target_os = "linux")]
    pub(super) fn ensure_dir_all_no_statx_linux(dir: &Path) -> std::io::Result<bool> {
        ensure_dir_all_no_statx_linux_inner(dir, false)
    }

    #[cfg(target_os = "linux")]
    fn ensure_dir_all_no_statx_linux_inner(dir: &Path, skip_memo: bool) -> std::io::Result<bool> {
        use std::os::unix::ffi::OsStrExt as _;

        let bytes = dir.as_os_str().as_bytes();
        if bytes.is_empty() || bytes.contains(&0) {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        if !skip_memo {
            if is_verified_dir(dir) || lookup_wave_bucket_dir_fd(dir).is_some() {
                record_verified_dir_chain(dir);
                return Ok(false);
            }
            if snapshot_or_recheck_plan_active()
                && (matches!(
                    lookup_snapshot_wave_lstat(dir),
                    super::PlanSnapshotLstat::NonSymlink(fp)
                        if (fp.mode & libc::S_IFMT) == libc::S_IFDIR
                ) || matches!(
                    lookup_snapshot_wave_follow_stat(dir),
                    WaveStatProbe::Hit(fp)
                        if (fp.mode & libc::S_IFMT) == libc::S_IFDIR
                ))
            {
                record_verified_dir_chain(dir);
                return Ok(false);
            }
        }
        // When the parent is already proven missing (in the active snapshot
        // wave or `missing_containment_cache`), create the parent first to skip
        // a doomed `mkdir(dir) -> ENOENT`.
        if let Some(parent) = dir.parent()
            && parent != dir
            && !parent.as_os_str().is_empty()
            && ((snapshot_or_recheck_plan_active()
                && matches!(
                    lookup_snapshot_wave_lstat(parent),
                    super::PlanSnapshotLstat::Enoent
                ))
                || (!skip_memo && is_known_missing_in_containment_cache(parent)))
        {
            evict_verified_dir_prefix(parent);
            let parent_created = ensure_dir_all_no_statx_linux_inner(parent, true)?;
            evict_wave_enoent_ancestors(parent);
            if parent_created {
                record_wave_fresh_bucket_parent(parent);
            }
        }
        let rc = with_stack_cstr(bytes, |c_path| {
            // SAFETY: `c_path` is NUL-terminated.
            unsafe { libc::mkdir(c_path.as_ptr(), 0o777) }
        })
        .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        if rc == 0 {
            evict_missing_containment_under(dir);
            record_verified_dir_chain(dir);
            return Ok(true);
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EEXIST) => {
                // Follow symlinks just like `std::fs::create_dir_all` (`stat`),
                // using `fstatat(..., 0)` (zero `statx`).
                let is_dir = match lookup_snapshot_wave_follow_stat(dir) {
                    WaveStatProbe::Hit(fp) => (fp.mode & libc::S_IFMT) == libc::S_IFDIR,
                    _ => match stat_fp_linux(dir) {
                        Ok(fp) => {
                            let ok = (fp.mode & libc::S_IFMT) == libc::S_IFDIR;
                            record_snapshot_wave_follow_stat(dir, fp);
                            ok
                        }
                        Err(_) => false,
                    },
                };
                if is_dir {
                    evict_missing_containment_under(dir);
                    record_verified_dir_chain(dir);
                    Ok(false)
                } else {
                    evict_verified_dir_prefix(dir);
                    Err(err)
                }
            }
            Some(libc::ENOENT) => {
                evict_verified_dir_prefix(dir);
                let Some(parent) = dir.parent() else {
                    return Err(err);
                };
                if parent == dir || parent.as_os_str().is_empty() {
                    return Err(err);
                }
                evict_verified_dir_prefix(parent);
                let parent_created = ensure_dir_all_no_statx_linux_inner(parent, true)?;
                evict_wave_enoent_ancestors(parent);
                if parent_created {
                    record_wave_fresh_bucket_parent(parent);
                }
                let rc2 = with_stack_cstr(bytes, |c_path| {
                    // SAFETY: `c_path` is NUL-terminated.
                    unsafe { libc::mkdir(c_path.as_ptr(), 0o777) }
                })
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))?;
                if rc2 == 0 {
                    evict_missing_containment_under(dir);
                    record_verified_dir_chain(dir);
                    return Ok(true);
                }
                let err2 = std::io::Error::last_os_error();
                if err2.raw_os_error() == Some(libc::EEXIST)
                    && stat_fp_linux(dir).is_ok_and(|fp| (fp.mode & libc::S_IFMT) == libc::S_IFDIR)
                {
                    evict_missing_containment_under(dir);
                    record_verified_dir_chain(dir);
                    return Ok(false);
                }
                Err(err2)
            }
            _ => Err(err),
        }
    }

    #[cfg(target_os = "linux")]
    fn ensure_dir_sf() -> &'static SingleFlight<PathBuf> {
        static SF: OnceLock<SingleFlight<PathBuf>> = OnceLock::new();
        SF.get_or_init(SingleFlight::new)
    }

    /// Coalesce concurrent `ensure_dir_all_no_statx_linux` calls outside an
    /// active `CanonWave` (e.g. `vci run` writing sibling modules into the same
    /// cold cache bucket) without opening an extra `O_PATH` dir-fd.
    #[cfg(target_os = "linux")]
    pub(super) fn ensure_dir_all_coalesced_linux(dir: &Path) -> std::io::Result<()> {
        if is_verified_dir(dir) {
            return Ok(());
        }
        if !is_clean_abs_path(dir) || has_trailing_slash(dir) {
            ensure_dir_all_no_statx_linux(dir)?;
            return Ok(());
        }
        ensure_dir_sf().run_or_wait(
            dir.to_path_buf(),
            || is_verified_dir(dir).then_some(Ok(())),
            || {
                ensure_dir_all_no_statx_linux(dir)?;
                Ok(())
            },
        )
    }

    #[cfg(target_os = "linux")]
    fn bucket_dir_sf() -> &'static SingleFlight<PathBuf> {
        static SF: OnceLock<SingleFlight<PathBuf>> = OnceLock::new();
        SF.get_or_init(SingleFlight::new)
    }

    /// Ensure cache bucket `dir` exists (zero `statx`) and cache its
    /// `O_PATH | O_DIRECTORY` dir-fd in the active wave, coalescing concurrent
    /// cold bucket creation across sibling threads via `bucket_dir_sf()`. When a
    /// brand-new bucket is created (`mkdir` returned `0`), records `dir.parent()`
    /// in `fresh_bucket_parents` so sibling buckets created in the same cold wave
    /// skip doomed `openat(O_PATH) -> ENOENT` probes before `mkdir`.
    #[cfg(target_os = "linux")]
    pub(super) fn ensure_bucket_dir_and_open_fd_linux(
        dir: &Path,
    ) -> std::io::Result<Arc<OwnedRawFd>> {
        if let Some(cached) = lookup_wave_bucket_dir_fd(dir) {
            return Ok(cached);
        }
        let compute = || {
            let mut created = ensure_dir_all_no_statx_linux(dir)?;
            evict_wave_enoent_ancestors(dir);
            let record_created = |dir: &Path| {
                if let Some(parent) = dir.parent() {
                    record_wave_fresh_bucket_parent(parent);
                    // `mkdir(dir) == 0` just proved `dir` is a brand-new real
                    // non-symlink directory; if `parent` is already verified
                    // canonical-to-self in `CanonWave` / `RunCanonWave`, `dir` is too (0 syscalls).
                    if is_clean_abs_path(dir) && !has_trailing_slash(dir) {
                        if wave_potentially_active()
                            && let Ok(mut st) = active_canon_wave().write()
                            && st.path_owned_by_active_scope(dir)
                            && st.prefixes.get(parent).map(PathBuf::as_path) == Some(parent)
                        {
                            st.record_canonical_chain(Some(dir), dir);
                        }
                        if run_canon_wave_active() {
                            let parent_fresh = run_canon_wave().read().ok().is_some_and(|st| {
                                let now = Instant::now();
                                st.prefixes.get(parent).is_some_and(|(_, ts)| {
                                    now.saturating_duration_since(*ts) <= RUN_CANON_WAVE_TTL
                                })
                            });
                            if parent_fresh {
                                record_run_canon_prefixes(dir, None);
                            }
                        }
                    }
                }
            };
            if created {
                record_created(dir);
            }
            match open_bucket_dir_fd_linux(dir, false) {
                Ok(fd) => Ok(fd),
                Err(err) if !created && err.raw_os_error() == Some(libc::ENOENT) => {
                    // Directory was removed externally after being memoized in
                    // `verified_dirs()`; evict, recreate without memo, and reopen once.
                    evict_verified_dir_prefix(dir);
                    evict_wave_bucket_dir_fd(dir);
                    created = ensure_dir_all_no_statx_linux_inner(dir, true)?;
                    evict_wave_enoent_ancestors(dir);
                    if created {
                        record_created(dir);
                    }
                    open_bucket_dir_fd_linux(dir, false)
                }
                Err(err) => Err(err),
            }
        };
        if !wave_potentially_active() || !is_clean_abs_path(dir) || has_trailing_slash(dir) {
            return compute();
        }
        bucket_dir_sf().run_or_wait(
            dir.to_path_buf(),
            || lookup_wave_bucket_dir_fd(dir).map(Ok),
            compute,
        )
    }

    /// Probe whether cache bucket `dir` is a symlink while simultaneously
    /// caching an `O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` dir-fd in the
    /// active wave when `dir` is an existing real directory, avoiding a second
    /// path lookup on subsequent cache reads and atomic writes.
    #[cfg(target_os = "linux")]
    pub(super) fn probe_bucket_dir_is_symlink_linux(dir: &Path) -> bool {
        if wave_potentially_active() && is_clean_abs_path(dir) && !has_trailing_slash(dir) {
            if let Ok(st) = active_canon_wave().read() {
                if st.bucket_dir_fds.contains_key(dir) {
                    return false;
                }
                if snapshot_or_recheck_plan_active() {
                    if st.enoent.contains(dir)
                        || dir.parent().is_some_and(|p| {
                            st.enoent.contains(p) || st.fresh_bucket_parents.contains(p)
                        })
                    {
                        return false;
                    }
                    if st.non_symlink_lstat.contains_key(dir) {
                        return false;
                    }
                }
            }
            return match open_bucket_dir_fd_linux(dir, true) {
                Ok(_) => false,
                Err(e) => match e.raw_os_error() {
                    Some(libc::ELOOP) => true,
                    Some(libc::ENOENT) => {
                        record_snapshot_wave_enoent(dir);
                        false
                    }
                    _ => lstat_fp_linux(dir)
                        .is_ok_and(|fp| (fp.mode & libc::S_IFMT) == libc::S_IFLNK),
                },
            };
        }
        match lstat_fp_linux(dir) {
            Ok(fp) => (fp.mode & libc::S_IFMT) == libc::S_IFLNK,
            Err(_) => false,
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn readlink_proc_self_fd(fd: libc::c_int) -> Option<PathBuf> {
        use std::os::unix::ffi::OsStringExt as _;

        // Format `/proc/self/fd/<fd>\0` on the stack with zero heap allocations.
        let mut proc_path = [0u8; 32];
        let prefix = b"/proc/self/fd/";
        proc_path[..prefix.len()].copy_from_slice(prefix);
        let mut pos = prefix.len();
        let mut digits = [0u8; 12];
        let mut dlen = 0usize;
        let mut v = u32::try_from(fd).ok()?;
        if v == 0 {
            digits[0] = b'0';
            dlen = 1;
        } else {
            while v > 0 {
                digits[dlen] = b'0' + (v % 10) as u8;
                v /= 10;
                dlen += 1;
            }
        }
        for i in (0..dlen).rev() {
            proc_path[pos] = digits[i];
            pos += 1;
        }
        proc_path[pos] = 0;

        let mut out = std::mem::MaybeUninit::<[u8; 4096]>::uninit();
        // SAFETY: `proc_path` is NUL-terminated and `out` is a valid writable
        // buffer of length 4096.
        let n = unsafe {
            libc::readlink(
                proc_path.as_ptr().cast::<libc::c_char>(),
                out.as_mut_ptr().cast::<libc::c_char>(),
                4096,
            )
        };
        if n <= 0 {
            return None;
        }
        let len = usize::try_from(n).ok()?;
        if len >= 4096 {
            return None;
        }
        // SAFETY: `readlink` initialized the first `len` bytes of `out`.
        let slice = unsafe { std::slice::from_raw_parts(out.as_ptr().cast::<u8>(), len) };
        if slice[0] != b'/' || slice.ends_with(b" (deleted)") {
            return None;
        }
        Some(PathBuf::from(OsString::from_vec(slice.to_vec())))
    }

    #[cfg(target_os = "linux")]
    pub(super) const OPATH_STACK_BUF_LEN: usize = 512;

    #[cfg(target_os = "linux")]
    fn open_opath_cptr(c_ptr: *const libc::c_char) -> Result<OwnedRawFd, Option<std::io::Error>> {
        // SAFETY: caller guarantees `c_ptr` points to a valid NUL-terminated C
        // string. `O_PATH` resolves all path components and symlinks in-kernel
        // without opening file contents or requiring read permission on the target.
        let fd = unsafe { libc::open(c_ptr, libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            let raw = err.raw_os_error();
            if matches!(
                raw,
                Some(libc::EMFILE | libc::ENFILE | libc::ENOSYS | libc::EINVAL)
            ) {
                return Err(None);
            }
            return Err(Some(err));
        }
        Ok(OwnedRawFd(fd))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn open_opath_linux(path: &Path) -> Result<OwnedRawFd, Option<std::io::Error>> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;

        let bytes = path.as_os_str().as_bytes();
        if bytes.contains(&0) {
            return Err(None);
        }
        if bytes.len() < OPATH_STACK_BUF_LEN {
            let mut stack = std::mem::MaybeUninit::<[u8; OPATH_STACK_BUF_LEN]>::uninit();
            let ptr = stack.as_mut_ptr().cast::<u8>();
            // SAFETY: `bytes.len() < OPATH_STACK_BUF_LEN`, so writing `bytes`
            // and the trailing NUL stays strictly inside `stack`.
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
                *ptr.add(bytes.len()) = 0;
            }
            return open_opath_cptr(ptr.cast::<libc::c_char>());
        }
        let Ok(c_path) = CString::new(bytes) else {
            return Err(None);
        };
        open_opath_cptr(c_path.as_ptr())
    }

    /// Resolve a path to its kernel-exact canonical path in 3 syscalls
    /// (`open(O_PATH | O_CLOEXEC)` + `readlink("/proc/self/fd/<fd>")` + `close`)
    /// with fail-closed fallback to `std::fs::canonicalize`.
    #[cfg(target_os = "linux")]
    fn resolve_canonical_via_proc_self_fd(path: &Path) -> std::io::Result<PathBuf> {
        let fd = match open_opath_linux(path) {
            Ok(fd) => fd,
            Err(Some(err)) => return Err(err),
            Err(None) => return std::fs::canonicalize(path),
        };
        if let Some(canon) = readlink_proc_self_fd(fd.0) {
            return Ok(canon);
        }
        drop(fd);
        std::fs::canonicalize(path)
    }

    #[cfg(target_os = "linux")]
    enum StatWaveLookup {
        Enoent,
        SnapshotHit(std::fs::Metadata, PathBuf),
        StatCanon(PathBuf, EntryStatFp),
        ExactSelf(PathBuf),
        Suffix(PathBuf, SmallSuffix),
    }

    /// Look up verified non-symlink (`canon == path`) metadata from `canon_wave`
    /// during single-shot read-only `vci plan` / `vci explain` snapshot waves
    /// (`VCI_PLAN_RECHECK` unset, non-test, non-`vci run`). Never returns
    /// symlinked entries (`canon != path`).
    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub(super) fn lookup_snapshot_wave_non_symlink_meta(path: &Path) -> Option<std::fs::Metadata> {
        if !snapshot_or_recheck_plan_active()
            || !wave_potentially_active()
            || !is_clean_abs_path(path)
            || has_trailing_slash(path)
        {
            return None;
        }
        let st = active_canon_wave().read().ok()?;
        if let Some((canon, _, meta)) = st.stat_canon.get(path)
            && canon.as_path() == path
        {
            return Some(meta.clone());
        }
        None
    }

    /// Record a confirmed `ENOENT` probe during read-only `vci plan` / `vci explain`
    /// snapshot waves so repeated absent `$PATH` probes take 0 syscalls.
    #[cfg(target_os = "linux")]
    pub(super) fn record_snapshot_wave_enoent(path: &Path) {
        if !snapshot_or_recheck_plan_active()
            || !wave_potentially_active()
            || !is_clean_abs_path(path)
            || has_trailing_slash(path)
        {
            return;
        }
        let token = if recheck_plan_wave_active() {
            WaveOwnerToken::RecheckPlan
        } else {
            WaveOwnerToken::PlanSnapshot
        };
        record_wave_enoent(path, Some(token));
    }

    #[cfg(target_os = "linux")]
    pub(super) enum WaveStatProbe {
        Hit(StatFingerprint),
        Enoent,
        Miss,
    }

    /// Look up a verified symlink-following `StatFingerprint` (or `ENOENT`)
    /// from `canon_wave` during single-shot read-only `vci plan` / `vci explain`
    /// snapshot waves (`VCI_PLAN_RECHECK` unset, non-test, non-`vci run`).
    #[cfg(target_os = "linux")]
    pub(super) fn lookup_snapshot_wave_follow_stat(path: &Path) -> WaveStatProbe {
        if !snapshot_or_recheck_plan_active()
            || !wave_potentially_active()
            || !is_clean_abs_path(path)
            || has_trailing_slash(path)
        {
            return WaveStatProbe::Miss;
        }
        let Ok(st) = active_canon_wave().read() else {
            return WaveStatProbe::Miss;
        };
        if st.enoent.contains(path) {
            return WaveStatProbe::Enoent;
        }
        if let Some(entry) = st.follow_stat.get(path) {
            return match entry {
                Some(fp) => WaveStatProbe::Hit(fp.clone()),
                None => WaveStatProbe::Enoent,
            };
        }
        if let Some(fp) = st.non_symlink_lstat.get(path) {
            return WaveStatProbe::Hit(fp.clone());
        }
        if let Some((_, _, meta)) = st.stat_canon.get(path) {
            return WaveStatProbe::Hit(stat_fingerprint_from_meta(meta));
        }
        if let Some(exact) = st.prefixes.get(path) {
            if let Some(fp) = st.non_symlink_lstat.get(exact) {
                return WaveStatProbe::Hit(fp.clone());
            }
            if let Some((_, _, meta)) = st.stat_canon.get(exact) {
                return WaveStatProbe::Hit(stat_fingerprint_from_meta(meta));
            }
        }
        WaveStatProbe::Miss
    }

    #[cfg(target_os = "linux")]
    pub(super) fn record_snapshot_wave_follow_stat(path: &Path, fp: StatFingerprint) {
        if !snapshot_or_recheck_plan_active()
            || !wave_potentially_active()
            || !is_clean_abs_path(path)
            || has_trailing_slash(path)
        {
            return;
        }
        if let Ok(mut st) = active_canon_wave().write() {
            st.record_follow_stat(path, Some(fp));
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn record_snapshot_wave_follow_meta_fp(path: &Path, meta: LinuxStatMetaFp) {
        if !snapshot_or_recheck_plan_active()
            || !wave_potentially_active()
            || !is_clean_abs_path(path)
            || has_trailing_slash(path)
        {
            return;
        }
        if let Ok(mut st) = active_canon_wave().write() {
            st.record_follow_meta_fp(path, &meta);
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn record_snapshot_wave_follow_enoent(path: &Path) {
        if !snapshot_or_recheck_plan_active()
            || !wave_potentially_active()
            || !is_clean_abs_path(path)
            || has_trailing_slash(path)
        {
            return;
        }
        if let Ok(mut st) = active_canon_wave().write() {
            st.record_follow_stat(path, None);
        }
    }

    /// Look up a verified non-symlink `lstat` `StatFingerprint` (or `ENOENT`)
    /// from `canon_wave` during single-shot read-only `vci plan` / `vci explain`
    /// snapshot waves. Never returns symlinked entries (`follow_stat` is never
    /// consulted here).
    #[cfg(target_os = "linux")]
    pub(super) fn lookup_snapshot_wave_lstat(path: &Path) -> super::PlanSnapshotLstat {
        if !snapshot_or_recheck_plan_active()
            || !wave_potentially_active()
            || !is_clean_abs_path(path)
            || has_trailing_slash(path)
        {
            return super::PlanSnapshotLstat::Miss;
        }
        let Ok(st) = active_canon_wave().read() else {
            return super::PlanSnapshotLstat::Miss;
        };
        if st.enoent.contains(path) {
            return super::PlanSnapshotLstat::Enoent;
        }
        if let Some(fp) = st.non_symlink_lstat.get(path) {
            return super::PlanSnapshotLstat::NonSymlink(fp.clone());
        }
        if let Some((canon, _, meta)) = st.stat_canon.get(path)
            && canon.as_path() == path
        {
            return super::PlanSnapshotLstat::NonSymlink(stat_fingerprint_from_meta(meta));
        }
        super::PlanSnapshotLstat::Miss
    }

    #[cfg(target_os = "linux")]
    pub(super) fn record_snapshot_wave_non_symlink_lstat(path: &Path, fp: &StatFingerprint) {
        if !snapshot_or_recheck_plan_active()
            || !wave_potentially_active()
            || !is_clean_abs_path(path)
            || has_trailing_slash(path)
            || (fp.mode & libc::S_IFMT) == libc::S_IFLNK
        {
            return;
        }
        if let Ok(mut st) = active_canon_wave().write() {
            st.record_non_symlink_lstat(path, fp);
        }
    }

    pub(super) fn lookup_snapshot_wave_exec(
        program: &OsStr,
        path_env: &OsStr,
    ) -> Option<Option<PathBuf>> {
        if !snapshot_or_recheck_plan_active() || !wave_potentially_active() {
            return None;
        }
        let st = active_canon_wave().read().ok()?;
        let key = (program.to_os_string(), path_env.to_os_string());
        st.exec_resolve.get(&key).cloned()
    }

    pub(super) fn record_snapshot_wave_exec(
        program: &OsStr,
        path_env: &OsStr,
        resolved: Option<&Path>,
    ) {
        if !snapshot_or_recheck_plan_active() || !wave_potentially_active() {
            return;
        }
        if let Ok(mut st) = active_canon_wave().write() {
            let key = (program.to_os_string(), path_env.to_os_string());
            if st.exec_resolve.len() >= MAX_WAVE_CANON_ENTRIES
                && !st.exec_resolve.contains_key(&key)
            {
                st.exec_resolve.clear();
            }
            st.exec_resolve.insert(key, resolved.map(Path::to_path_buf));
        }
    }

    /// Open `path` once with `O_PATH | O_CLOEXEC` and extract both its
    /// `stat` metadata (via `fstat` on the open fd) and its canonical path
    /// (via `readlink("/proc/self/fd/<fd>")`), saving a separate `statx` +
    /// ancestor `readlink` walk for symlinked binaries such as `cargo -> rustup`.
    /// When an active `CanonWaveScope` already knows the canonical path or
    /// parent prefix, confirms live metadata in 1 `statx`/`lstat` syscall
    /// instead of 4 (`open(O_PATH) + readlink + fstat + close`), falling back
    /// to live resolution on any symlink swap or target stat mismatch. During
    /// single-shot read-only `vci plan` snapshot waves (`plan_snapshot_wave_active`),
    /// reuses an already-verified `stat_canon` entry in 0 syscalls.
    #[cfg(target_os = "linux")]
    pub(super) fn stat_and_canonicalize_path_linux(
        path: &Path,
    ) -> std::io::Result<(std::fs::Metadata, PathBuf)> {
        use std::os::unix::io::FromRawFd as _;

        let clean = is_clean_abs_path(path) && !has_trailing_slash(path);
        let mut wave_gen: Option<WaveOwnerToken> = None;

        if wave_potentially_active() {
            if clean {
                let is_snapshot = snapshot_or_recheck_plan_active();
                let lookup = {
                    let st = active_canon_wave()
                        .read()
                        .unwrap_or_else(|e| e.into_inner());
                    if let Some(tok) = st.owner_token_for_path(path) {
                        wave_gen = Some(tok);
                        if st.enoent.contains(path) {
                            Some(StatWaveLookup::Enoent)
                        } else if let Some((canon, fp, meta)) = st.stat_canon.get(path) {
                            if is_snapshot {
                                Some(StatWaveLookup::SnapshotHit(meta.clone(), canon.clone()))
                            } else {
                                Some(StatWaveLookup::StatCanon(canon.clone(), *fp))
                            }
                        } else if is_snapshot
                            && let Some(exact) = st.prefixes.get(path)
                            && let Some((_, _, meta)) = st.stat_canon.get(exact)
                        {
                            Some(StatWaveLookup::SnapshotHit(meta.clone(), exact.clone()))
                        } else if let Some(exact) = st.prefixes.get(path)
                            && exact.as_path() == path
                        {
                            Some(StatWaveLookup::ExactSelf(exact.clone()))
                        } else {
                            let mut hit = None;
                            for anc in path.ancestors().skip(1) {
                                if st.enoent.contains(anc) {
                                    hit = Some(StatWaveLookup::Enoent);
                                    break;
                                }
                                if let Some(canon_anc) = st.prefixes.get(anc) {
                                    if let Ok(rel) = path.strip_prefix(anc)
                                        && let Some((comps, total)) = collect_clean_suffix_refs(rel)
                                        && total > 0
                                    {
                                        if is_snapshot && total > 1 {
                                            let mut consumed = 0usize;
                                            let mut probe = canon_anc.clone();
                                            for seg in &comps[..total - 1] {
                                                probe.push(seg);
                                                if st.enoent.contains(&probe) {
                                                    hit = Some(StatWaveLookup::Enoent);
                                                    consumed = total;
                                                    break;
                                                }
                                                if let Some(fp) = st.non_symlink_lstat.get(&probe)
                                                    && (fp.mode & libc::S_IFMT) == libc::S_IFDIR
                                                {
                                                    consumed += 1;
                                                } else {
                                                    probe.pop();
                                                    break;
                                                }
                                            }
                                            if hit.is_none()
                                                && consumed < total
                                                && let Some(suffix) =
                                                    SmallSuffix::from_slice(&comps[consumed..total])
                                            {
                                                hit = Some(StatWaveLookup::Suffix(probe, suffix));
                                            }
                                        } else if let Some(suffix) =
                                            SmallSuffix::from_slice(&comps[..total])
                                        {
                                            hit = Some(StatWaveLookup::Suffix(
                                                canon_anc.clone(),
                                                suffix,
                                            ));
                                        }
                                    }
                                    break;
                                }
                            }
                            hit
                        }
                    } else {
                        None
                    }
                };

                match lookup {
                    Some(StatWaveLookup::Enoent) => {
                        return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
                    }
                    Some(StatWaveLookup::SnapshotHit(meta, canon)) => {
                        return Ok((meta, canon));
                    }
                    Some(StatWaveLookup::StatCanon(canon, expected_fp)) => {
                        if canon.as_path() == path {
                            match std::fs::symlink_metadata(path) {
                                Ok(lmeta) if !lmeta.file_type().is_symlink() => {
                                    return Ok((lmeta, canon));
                                }
                                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                                    evict_wave_path_on_disappear(path, wave_gen);
                                    return Err(e);
                                }
                                _ => {}
                            }
                        } else {
                            match std::fs::metadata(path) {
                                Ok(meta) if EntryStatFp::from_meta(&meta) == expected_fp => {
                                    return Ok((meta, canon));
                                }
                                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                                    evict_wave_path_on_disappear(path, wave_gen);
                                    return Err(e);
                                }
                                _ => {}
                            }
                        }
                    }
                    Some(StatWaveLookup::ExactSelf(canon)) => {
                        match std::fs::symlink_metadata(path) {
                            Ok(lmeta) if !lmeta.file_type().is_symlink() => {
                                record_wave_stat_canon(
                                    path,
                                    &canon,
                                    EntryStatFp::from_meta(&lmeta),
                                    lmeta.clone(),
                                    wave_gen,
                                );
                                return Ok((lmeta, canon));
                            }
                            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                                evict_wave_path_on_disappear(path, wave_gen);
                                return Err(e);
                            }
                            _ => {}
                        }
                    }
                    Some(StatWaveLookup::Suffix(mut cur, suffix)) => {
                        let mut hit_symlink = false;
                        let mut last_meta: Option<std::fs::Metadata> = None;
                        let mut intermediates: Vec<(PathBuf, StatFingerprint)> = Vec::new();
                        let is_snapshot = snapshot_or_recheck_plan_active();
                        let total = suffix.len();
                        for (idx, seg) in suffix.as_slice().iter().enumerate() {
                            cur.push(seg);
                            if idx + 1 < total {
                                if is_snapshot {
                                    match lookup_snapshot_wave_lstat(&cur) {
                                        super::PlanSnapshotLstat::NonSymlink(fp) => {
                                            if (fp.mode & libc::S_IFMT) != libc::S_IFDIR {
                                                return Err(std::io::Error::from_raw_os_error(
                                                    libc::ENOTDIR,
                                                ));
                                            }
                                            continue;
                                        }
                                        super::PlanSnapshotLstat::Enoent => {
                                            record_wave_enoent(path, wave_gen);
                                            record_wave_enoent(&cur, wave_gen);
                                            return Err(std::io::Error::from_raw_os_error(
                                                libc::ENOENT,
                                            ));
                                        }
                                        super::PlanSnapshotLstat::Miss => {}
                                    }
                                }
                                let sfp = match lstat_fp_linux(&cur) {
                                    Ok(fp) => fp,
                                    Err(e) => {
                                        if e.raw_os_error() == Some(libc::ENOENT) {
                                            record_wave_enoent(path, wave_gen);
                                            record_wave_enoent(&cur, wave_gen);
                                        }
                                        return Err(e);
                                    }
                                };
                                let ftype = sfp.mode & libc::S_IFMT;
                                if ftype == libc::S_IFLNK {
                                    hit_symlink = true;
                                    break;
                                }
                                if ftype != libc::S_IFDIR {
                                    return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
                                }
                                intermediates.push((cur.clone(), sfp));
                            } else {
                                let lmeta = match std::fs::symlink_metadata(&cur) {
                                    Ok(m) => m,
                                    Err(e) => {
                                        if !intermediates.is_empty()
                                            && let Some((last_mid, _)) = intermediates.last()
                                        {
                                            record_wave_canonical_prefixes_with_lstats(
                                                None,
                                                last_mid,
                                                &intermediates,
                                                wave_gen,
                                            );
                                        }
                                        if e.raw_os_error() == Some(libc::ENOENT) {
                                            record_wave_enoent(path, wave_gen);
                                            if cur.as_path() != path {
                                                record_wave_enoent(&cur, wave_gen);
                                            }
                                        }
                                        return Err(e);
                                    }
                                };
                                if lmeta.file_type().is_symlink() {
                                    hit_symlink = true;
                                    break;
                                }
                                last_meta = Some(lmeta);
                            }
                        }
                        if !hit_symlink && let Some(meta) = last_meta {
                            if !intermediates.is_empty() {
                                record_wave_canonical_prefixes_with_lstats(
                                    None,
                                    &cur,
                                    &intermediates,
                                    wave_gen,
                                );
                            }
                            record_wave_stat_canon(
                                path,
                                &cur,
                                EntryStatFp::from_meta(&meta),
                                meta.clone(),
                                wave_gen,
                            );
                            return Ok((meta, cur));
                        }
                    }
                    None => {}
                }
            } else if let Ok(st) = active_canon_wave().read() {
                wave_gen = st.any_active_owner_token();
            }
        }
        if clean && run_canon_wave_active() {
            match lookup_run_canon_wave(path) {
                Some(RunCanonLookup::Exact(expected_fp)) => match std::fs::symlink_metadata(path) {
                    Ok(lmeta) if !lmeta.file_type().is_symlink() => {
                        let cur_fp = EntryStatFp::from_meta(&lmeta);
                        if expected_fp.is_none_or(|exp| cur_fp == exp) {
                            record_run_canon_prefixes(path, Some(cur_fp));
                            if wave_gen.is_some() {
                                record_wave_stat_canon(path, path, cur_fp, lmeta.clone(), wave_gen);
                            }
                            return Ok((lmeta, path.to_path_buf()));
                        }
                        evict_run_canon_path(path);
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                        evict_run_canon_path(path);
                        if wave_gen.is_some() {
                            record_wave_enoent(path, wave_gen);
                        }
                        return Err(e);
                    }
                    _ => evict_run_canon_path(path),
                },
                Some(RunCanonLookup::Suffix(mut cur, suffix)) => {
                    let mut hit_symlink = false;
                    let mut last_meta: Option<std::fs::Metadata> = None;
                    let mut intermediates: Vec<(PathBuf, StatFingerprint)> = Vec::new();
                    let total = suffix.len();
                    for (idx, seg) in suffix.as_slice().iter().enumerate() {
                        cur.push(seg);
                        if idx + 1 < total {
                            let sfp = lstat_fp_linux(&cur)?;
                            let ftype = sfp.mode & libc::S_IFMT;
                            if ftype == libc::S_IFLNK {
                                hit_symlink = true;
                                break;
                            }
                            if ftype != libc::S_IFDIR {
                                return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
                            }
                            intermediates.push((cur.clone(), sfp));
                        } else {
                            let lmeta = std::fs::symlink_metadata(&cur)?;
                            if lmeta.file_type().is_symlink() {
                                hit_symlink = true;
                                break;
                            }
                            last_meta = Some(lmeta);
                        }
                    }
                    if !hit_symlink && let Some(meta) = last_meta {
                        for (mid_path, mid_sfp) in intermediates {
                            record_run_canon_prefixes(
                                &mid_path,
                                Some(EntryStatFp::from_stat_fp(&mid_sfp)),
                            );
                            if wave_gen.is_some() {
                                record_snapshot_wave_non_symlink_lstat(&mid_path, &mid_sfp);
                            }
                        }
                        let leaf_fp = EntryStatFp::from_meta(&meta);
                        record_run_canon_prefixes(&cur, Some(leaf_fp));
                        if wave_gen.is_some() {
                            record_wave_stat_canon(path, &cur, leaf_fp, meta.clone(), wave_gen);
                        }
                        return Ok((meta, cur));
                    }
                }
                None => {}
            }
        }

        let fd = match open_opath_linux(path) {
            Ok(fd) => fd,
            Err(Some(err)) => {
                if clean && err.raw_os_error() == Some(libc::ENOENT) {
                    record_wave_enoent(path, wave_gen);
                }
                return Err(err);
            }
            Err(None) => {
                let meta = std::fs::metadata(path)?;
                let canon = std::fs::canonicalize(path)?;
                return Ok((meta, canon));
            }
        };
        let canon = readlink_proc_self_fd(fd.0);
        // SAFETY: transferring exclusive ownership of `fd.0` to `std::fs::File`
        // (and forgetting `fd` so it is not double-closed).
        let raw = fd.0;
        std::mem::forget(fd);
        let file = unsafe { std::fs::File::from_raw_fd(raw) };
        let meta = file.metadata()?;
        drop(file);
        let canon = match canon {
            Some(c) => c,
            None => std::fs::canonicalize(path)?,
        };
        if clean {
            let fp = EntryStatFp::from_meta(&meta);
            if wave_gen.is_some() {
                record_wave_stat_canon(path, &canon, fp, meta.clone(), wave_gen);
            }
            if run_canon_wave_active() {
                // Only cache canonical prefixes (`canon == anc`); never map a
                // symlinked `path != canon` in `run_canon_wave`.
                record_run_canon_prefixes(&canon, Some(fp));
            }
        } else {
            if wave_gen.is_some() {
                record_wave_canonical_prefixes(None, &canon, wave_gen);
            }
            if run_canon_wave_active() {
                record_run_canon_prefixes(&canon, Some(EntryStatFp::from_meta(&meta)));
            }
        }
        Ok((meta, canon))
    }

    /// Zero-`statx` Linux canonicalize + stat returning `(LinuxStatMetaFp, PathBuf)`:
    /// uses `open(O_PATH | O_CLOEXEC)` + `readlink("/proc/self/fd/<fd>")` +
    /// direct `libc::fstat(fd)` (no `std::fs::File` conversion, no `statx`),
    /// with full `canon_wave` and `run_canon_wave` fast paths.
    #[cfg(target_os = "linux")]
    pub(super) fn stat_meta_fp_and_canonicalize_path_linux(
        path: &Path,
    ) -> std::io::Result<(LinuxStatMetaFp, PathBuf)> {
        stat_meta_fp_and_canonicalize_path_linux_inner(path, true)
    }

    /// Zero-`statx` Linux canonicalize + stat returning `(StatFingerprint, PathBuf)`:
    /// shares the `O_PATH` + `libc::fstat(fd)` implementation with
    /// [`stat_meta_fp_and_canonicalize_path_linux`].
    #[cfg(target_os = "linux")]
    pub(super) fn stat_fp_and_canonicalize_path_linux(
        path: &Path,
    ) -> std::io::Result<(StatFingerprint, PathBuf)> {
        stat_meta_fp_and_canonicalize_path_linux_inner(path, false).map(|(m, canon)| (m.fp, canon))
    }

    /// Verify a recorded `parent_hints` entry (`orig_parent -> canon_parent`) by
    /// confirming that `probe_leaf` is still a non-symlink with exact `(dev, ino)`.
    /// Uses `lookup_snapshot_wave_lstat` first (0 syscalls when already proven
    /// non-symlink in this snapshot wave) and falls back to 1 live `lstat`.
    #[cfg(target_os = "linux")]
    fn verify_parent_hint_linux(probe_leaf: &Path, expected_dev_ino: (u64, u64)) -> bool {
        match lookup_snapshot_wave_lstat(probe_leaf) {
            super::PlanSnapshotLstat::NonSymlink(fp) => (fp.dev, fp.ino) == expected_dev_ino,
            super::PlanSnapshotLstat::Enoent => false,
            super::PlanSnapshotLstat::Miss => match lstat_fp_linux(probe_leaf) {
                Ok(fp)
                    if (fp.mode & libc::S_IFMT) != libc::S_IFLNK
                        && (fp.dev, fp.ino) == expected_dev_ino =>
                {
                    record_snapshot_wave_non_symlink_lstat(probe_leaf, &fp);
                    true
                }
                _ => false,
            },
        }
    }

    #[cfg(target_os = "linux")]
    fn stat_meta_fp_and_canonicalize_path_linux_inner(
        path: &Path,
        require_uid: bool,
    ) -> std::io::Result<(LinuxStatMetaFp, PathBuf)> {
        let clean = is_clean_abs_path(path) && !has_trailing_slash(path);
        let mut wave_gen: Option<WaveOwnerToken> = None;

        if wave_potentially_active() {
            if clean {
                enum StatMetaWaveLookup {
                    Enoent,
                    Hit(LinuxStatMetaFp, PathBuf),
                    ParentHint {
                        canon_parent: PathBuf,
                        probe_leaf: PathBuf,
                        expected_dev_ino: (u64, u64),
                        cached_meta: Option<LinuxStatMetaFp>,
                    },
                    ParentHintSuffix {
                        orig_anc: PathBuf,
                        canon_anc: PathBuf,
                        probe_leaf: PathBuf,
                        expected_dev_ino: (u64, u64),
                        suffix: SmallSuffix,
                    },
                    Suffix(PathBuf, SmallSuffix),
                }
                let is_snapshot = snapshot_or_recheck_plan_active();
                let lookup = {
                    let st = active_canon_wave()
                        .read()
                        .unwrap_or_else(|e| e.into_inner());
                    if let Some(tok) = st.owner_token_for_path(path) {
                        wave_gen = Some(tok);
                        let snapshot_meta = |p: &Path, canon: &Path| -> Option<LinuxStatMetaFp> {
                            if let Some(fp) = st.non_symlink_lstat.get(canon) {
                                if let Some(&uid) = st.non_symlink_uid.get(canon) {
                                    return Some(LinuxStatMetaFp {
                                        mode: fp.mode,
                                        uid,
                                        fp: fp.clone(),
                                    });
                                }
                                if !require_uid {
                                    return Some(LinuxStatMetaFp {
                                        mode: fp.mode,
                                        uid: 0,
                                        fp: fp.clone(),
                                    });
                                }
                            }
                            if let Some((_, _, m)) = st.stat_canon.get(canon) {
                                let fp = stat_fingerprint_from_meta(m);
                                return Some(LinuxStatMetaFp {
                                    mode: fp.mode,
                                    uid: m.uid(),
                                    fp,
                                });
                            }
                            if let Some(Some(fp)) = st.follow_stat.get(p) {
                                if let Some(&uid) = st.follow_uid.get(p) {
                                    return Some(LinuxStatMetaFp {
                                        mode: fp.mode,
                                        uid,
                                        fp: fp.clone(),
                                    });
                                }
                                if !require_uid {
                                    return Some(LinuxStatMetaFp {
                                        mode: fp.mode,
                                        uid: 0,
                                        fp: fp.clone(),
                                    });
                                }
                            }
                            None
                        };
                        if st.enoent.contains(path) {
                            Some(StatMetaWaveLookup::Enoent)
                        } else if is_snapshot
                            && let Some(canon) = st.prefixes.get(path)
                            && let Some(meta) = snapshot_meta(path, canon)
                        {
                            Some(StatMetaWaveLookup::Hit(meta, canon.clone()))
                        } else if let Some(exact) = st.prefixes.get(path)
                            && exact.as_path() == path
                        {
                            Some(StatMetaWaveLookup::Suffix(
                                exact.clone(),
                                SmallSuffix::empty(),
                            ))
                        } else if is_snapshot
                            && let Some((canon_parent, probe_leaf, expected_dev_ino)) =
                                st.parent_hints.get(path)
                        {
                            let cached_meta = snapshot_meta(canon_parent, canon_parent);
                            Some(StatMetaWaveLookup::ParentHint {
                                canon_parent: canon_parent.clone(),
                                probe_leaf: probe_leaf.clone(),
                                expected_dev_ino: *expected_dev_ino,
                                cached_meta,
                            })
                        } else {
                            let mut hit = None;
                            for anc in path.ancestors().skip(1) {
                                if st.enoent.contains(anc) {
                                    hit = Some(StatMetaWaveLookup::Enoent);
                                    break;
                                }
                                if let Some(canon_anc) = st.prefixes.get(anc) {
                                    if let Ok(rel) = path.strip_prefix(anc)
                                        && let Some((comps, total)) = collect_clean_suffix_refs(rel)
                                        && total > 0
                                    {
                                        if is_snapshot {
                                            let mut consumed = 0usize;
                                            let mut probe = canon_anc.clone();
                                            let last_idx = total - 1;
                                            for (i, seg) in comps[..total].iter().enumerate() {
                                                probe.push(seg);
                                                if st.enoent.contains(&probe) {
                                                    hit = Some(StatMetaWaveLookup::Enoent);
                                                    consumed = total;
                                                    break;
                                                }
                                                if let Some(fp) = st.non_symlink_lstat.get(&probe) {
                                                    if i == last_idx {
                                                        if let Some(&uid) =
                                                            st.non_symlink_uid.get(&probe)
                                                        {
                                                            hit = Some(StatMetaWaveLookup::Hit(
                                                                LinuxStatMetaFp {
                                                                    mode: fp.mode,
                                                                    uid,
                                                                    fp: fp.clone(),
                                                                },
                                                                probe.clone(),
                                                            ));
                                                            consumed = total;
                                                            break;
                                                        } else if !require_uid {
                                                            hit = Some(StatMetaWaveLookup::Hit(
                                                                LinuxStatMetaFp {
                                                                    mode: fp.mode,
                                                                    uid: 0,
                                                                    fp: fp.clone(),
                                                                },
                                                                probe.clone(),
                                                            ));
                                                            consumed = total;
                                                            break;
                                                        }
                                                    } else if (fp.mode & libc::S_IFMT)
                                                        == libc::S_IFDIR
                                                    {
                                                        consumed += 1;
                                                        continue;
                                                    }
                                                }
                                                probe.pop();
                                                break;
                                            }
                                            if hit.is_none()
                                                && consumed < total
                                                && let Some(suffix) =
                                                    SmallSuffix::from_slice(&comps[consumed..total])
                                            {
                                                hit =
                                                    Some(StatMetaWaveLookup::Suffix(probe, suffix));
                                            }
                                        } else if let Some(suffix) =
                                            SmallSuffix::from_slice(&comps[..total])
                                        {
                                            hit = Some(StatMetaWaveLookup::Suffix(
                                                canon_anc.clone(),
                                                suffix,
                                            ));
                                        }
                                    }
                                    break;
                                }
                                if is_snapshot
                                    && let Some((canon_anc, probe_leaf, expected_dev_ino)) =
                                        st.parent_hints.get(anc)
                                {
                                    if let Ok(rel) = path.strip_prefix(anc)
                                        && let Some((comps, total)) = collect_clean_suffix_refs(rel)
                                        && total > 0
                                        && let Some(suffix) =
                                            SmallSuffix::from_slice(&comps[..total])
                                    {
                                        hit = Some(StatMetaWaveLookup::ParentHintSuffix {
                                            orig_anc: anc.to_path_buf(),
                                            canon_anc: canon_anc.clone(),
                                            probe_leaf: probe_leaf.clone(),
                                            expected_dev_ino: *expected_dev_ino,
                                            suffix,
                                        });
                                    }
                                    break;
                                }
                            }
                            hit
                        }
                    } else {
                        None
                    }
                };
                let walk_suffix =
                    |mut cur: PathBuf,
                     suffix: SmallSuffix,
                     wave_gen: Option<WaveOwnerToken>|
                     -> std::io::Result<Option<(LinuxStatMetaFp, PathBuf)>> {
                        let total = suffix.len();
                        let mut verified: Vec<(PathBuf, LinuxStatMetaFp)> =
                            Vec::with_capacity(total);
                        if total >= 2 {
                            // Leaf-first symlink short-circuit: probe the full leaf
                            // path first so symlinked leaves (e.g. `.venv/bin/python`)
                            // bail straight to kernel-atomic `O_PATH + readlink`
                            // without wasting `total - 1` intermediate `lstat`s.
                            let mut target_path = cur.clone();
                            for seg in suffix.as_slice() {
                                target_path.push(seg);
                            }
                            let cached_leaf = if is_snapshot && !require_uid {
                                match lookup_snapshot_wave_lstat(&target_path) {
                                    super::PlanSnapshotLstat::NonSymlink(fp) => {
                                        Some(LinuxStatMetaFp {
                                            mode: fp.mode,
                                            uid: 0,
                                            fp,
                                        })
                                    }
                                    super::PlanSnapshotLstat::Enoent => {
                                        record_wave_enoent(path, wave_gen);
                                        if target_path.as_path() != path {
                                            record_wave_enoent(&target_path, wave_gen);
                                        }
                                        return Err(std::io::Error::from_raw_os_error(
                                            libc::ENOENT,
                                        ));
                                    }
                                    super::PlanSnapshotLstat::Miss => None,
                                }
                            } else {
                                None
                            };
                            let (leaf_meta, leaf_fresh) = match cached_leaf {
                                Some(m) => (m, false),
                                None => match lstat_meta_fp_linux(&target_path) {
                                    Ok(m) => {
                                        if (m.mode & libc::S_IFMT) == libc::S_IFLNK {
                                            return Ok(None);
                                        }
                                        (m, true)
                                    }
                                    Err(e) => {
                                        if e.raw_os_error() == Some(libc::ENOENT) {
                                            record_wave_enoent(path, wave_gen);
                                            if target_path.as_path() != path {
                                                record_wave_enoent(&target_path, wave_gen);
                                            }
                                        }
                                        return Err(e);
                                    }
                                },
                            };
                            let mut hit_symlink = false;
                            for seg in &suffix.as_slice()[..total - 1] {
                                cur.push(seg);
                                let cached_mid = if is_snapshot {
                                    match lookup_snapshot_wave_lstat(&cur) {
                                        super::PlanSnapshotLstat::NonSymlink(fp) => {
                                            Some(LinuxStatMetaFp {
                                                mode: fp.mode,
                                                uid: 0,
                                                fp,
                                            })
                                        }
                                        super::PlanSnapshotLstat::Enoent => {
                                            if !verified.is_empty()
                                                && let Some((last_mid, _)) = verified.last()
                                            {
                                                record_wave_canonical_prefixes_with_meta_fps(
                                                    None, last_mid, &verified, wave_gen,
                                                );
                                            }
                                            record_wave_enoent(path, wave_gen);
                                            if cur.as_path() != path {
                                                record_wave_enoent(&cur, wave_gen);
                                            }
                                            return Err(std::io::Error::from_raw_os_error(
                                                libc::ENOENT,
                                            ));
                                        }
                                        super::PlanSnapshotLstat::Miss => None,
                                    }
                                } else {
                                    None
                                };
                                let meta = match cached_mid {
                                    Some(meta) => meta,
                                    None => match lstat_meta_fp_linux(&cur) {
                                        Ok(meta) => {
                                            if (meta.mode & libc::S_IFMT) == libc::S_IFLNK {
                                                hit_symlink = true;
                                                break;
                                            }
                                            verified.push((cur.clone(), meta.clone()));
                                            meta
                                        }
                                        Err(e) => {
                                            if !verified.is_empty()
                                                && let Some((last_mid, _)) = verified.last()
                                            {
                                                record_wave_canonical_prefixes_with_meta_fps(
                                                    None, last_mid, &verified, wave_gen,
                                                );
                                            }
                                            if e.raw_os_error() == Some(libc::ENOENT) {
                                                record_wave_enoent(path, wave_gen);
                                                if cur.as_path() != path {
                                                    record_wave_enoent(&cur, wave_gen);
                                                }
                                            }
                                            return Err(e);
                                        }
                                    },
                                };
                                if (meta.mode & libc::S_IFMT) != libc::S_IFDIR {
                                    return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
                                }
                            }
                            if !hit_symlink {
                                if leaf_fresh {
                                    verified.push((target_path.clone(), leaf_meta.clone()));
                                }
                                record_wave_canonical_prefixes_with_meta_fps(
                                    Some(path),
                                    &target_path,
                                    &verified,
                                    wave_gen,
                                );
                                if run_canon_wave_active() {
                                    record_run_canon_prefixes(
                                        &target_path,
                                        Some(EntryStatFp::from_stat_fp(&leaf_meta.fp)),
                                    );
                                }
                                return Ok(Some((leaf_meta, target_path)));
                            }
                            return Ok(None);
                        }
                        let mut hit_symlink = false;
                        let mut last_meta: Option<LinuxStatMetaFp> = None;
                        for (idx, seg) in suffix.as_slice().iter().enumerate() {
                            cur.push(seg);
                            let is_last = idx + 1 == total;
                            let cached_meta = if is_snapshot && (!is_last || !require_uid) {
                                match lookup_snapshot_wave_lstat(&cur) {
                                    super::PlanSnapshotLstat::NonSymlink(fp) => {
                                        Some(LinuxStatMetaFp {
                                            mode: fp.mode,
                                            uid: 0,
                                            fp,
                                        })
                                    }
                                    super::PlanSnapshotLstat::Enoent => {
                                        if !verified.is_empty()
                                            && let Some((last_mid, _)) = verified.last()
                                        {
                                            record_wave_canonical_prefixes_with_meta_fps(
                                                None, last_mid, &verified, wave_gen,
                                            );
                                        }
                                        record_wave_enoent(path, wave_gen);
                                        if cur.as_path() != path {
                                            record_wave_enoent(&cur, wave_gen);
                                        }
                                        return Err(std::io::Error::from_raw_os_error(
                                            libc::ENOENT,
                                        ));
                                    }
                                    super::PlanSnapshotLstat::Miss => None,
                                }
                            } else {
                                None
                            };
                            let meta = match cached_meta {
                                Some(meta) => meta,
                                None => match lstat_meta_fp_linux(&cur) {
                                    Ok(meta) => {
                                        if (meta.mode & libc::S_IFMT) == libc::S_IFLNK {
                                            hit_symlink = true;
                                            break;
                                        }
                                        verified.push((cur.clone(), meta.clone()));
                                        meta
                                    }
                                    Err(e) => {
                                        if !verified.is_empty()
                                            && let Some((last_mid, _)) = verified.last()
                                        {
                                            record_wave_canonical_prefixes_with_meta_fps(
                                                None, last_mid, &verified, wave_gen,
                                            );
                                        }
                                        if e.raw_os_error() == Some(libc::ENOENT) {
                                            record_wave_enoent(path, wave_gen);
                                            if cur.as_path() != path {
                                                record_wave_enoent(&cur, wave_gen);
                                            }
                                        }
                                        return Err(e);
                                    }
                                },
                            };
                            if !is_last {
                                if (meta.mode & libc::S_IFMT) != libc::S_IFDIR {
                                    return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
                                }
                            } else {
                                last_meta = Some(meta);
                            }
                        }
                        if !hit_symlink && let Some(meta) = last_meta {
                            record_wave_canonical_prefixes_with_meta_fps(
                                Some(path),
                                &cur,
                                &verified,
                                wave_gen,
                            );
                            if run_canon_wave_active() {
                                record_run_canon_prefixes(
                                    &cur,
                                    Some(EntryStatFp::from_stat_fp(&meta.fp)),
                                );
                            }
                            return Ok(Some((meta, cur)));
                        }
                        Ok(None)
                    };
                match lookup {
                    Some(StatMetaWaveLookup::Enoent) => {
                        return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
                    }
                    Some(StatMetaWaveLookup::Hit(meta, canon)) => return Ok((meta, canon)),
                    Some(StatMetaWaveLookup::ParentHint {
                        canon_parent,
                        probe_leaf,
                        expected_dev_ino,
                        cached_meta,
                    }) => {
                        if verify_parent_hint_linux(&probe_leaf, expected_dev_ino) {
                            let meta = match cached_meta {
                                Some(m) => Some(m),
                                None => lstat_meta_fp_linux(&canon_parent)
                                    .ok()
                                    .filter(|m| (m.mode & libc::S_IFMT) != libc::S_IFLNK),
                            };
                            if let Some(meta) = meta {
                                record_wave_canonical_prefixes_with_meta_fps(
                                    Some(path),
                                    &canon_parent,
                                    &[(canon_parent.clone(), meta.clone())],
                                    wave_gen,
                                );
                                record_snapshot_wave_follow_meta_fp(path, meta.clone());
                                return Ok((meta, canon_parent));
                            }
                        }
                    }
                    Some(StatMetaWaveLookup::ParentHintSuffix {
                        orig_anc,
                        canon_anc,
                        probe_leaf,
                        expected_dev_ino,
                        suffix,
                    }) => {
                        if verify_parent_hint_linux(&probe_leaf, expected_dev_ino) {
                            record_wave_canonical_prefixes(Some(&orig_anc), &canon_anc, wave_gen);
                            if let Some(res) = walk_suffix(canon_anc, suffix, wave_gen)? {
                                return Ok(res);
                            }
                        }
                    }
                    Some(StatMetaWaveLookup::Suffix(cur, suffix)) => {
                        if suffix.is_empty() {
                            match lstat_meta_fp_linux(path) {
                                Ok(meta) if (meta.mode & libc::S_IFMT) != libc::S_IFLNK => {
                                    record_wave_canonical_prefixes_with_meta_fps(
                                        Some(path),
                                        &cur,
                                        &[(cur.clone(), meta.clone())],
                                        wave_gen,
                                    );
                                    if (meta.mode & libc::S_IFMT) == libc::S_IFDIR {
                                        record_verified_dir_chain(&cur);
                                    }
                                    return Ok((meta, cur));
                                }
                                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                                    evict_wave_path_on_disappear(path, wave_gen);
                                    return Err(e);
                                }
                                _ => {}
                            }
                        } else if is_snapshot && wave_gen.is_some() {
                            static STAT_META_CANON_SUFFIX_SF: OnceLock<SingleFlight<PathBuf>> =
                                OnceLock::new();
                            let sf = STAT_META_CANON_SUFFIX_SF.get_or_init(SingleFlight::new);
                            let res = sf.run_or_wait(
                                path.to_path_buf(),
                                || {
                                    let st = active_canon_wave().read().ok()?;
                                    if st.enoent.contains(path) {
                                        return Some(Err(std::io::Error::from_raw_os_error(
                                            libc::ENOENT,
                                        )));
                                    }
                                    let canon = st.prefixes.get(path)?;
                                    if let Some(fp) = st.non_symlink_lstat.get(canon) {
                                        if let Some(&uid) = st.non_symlink_uid.get(canon) {
                                            return Some(Ok(Some((
                                                LinuxStatMetaFp {
                                                    mode: fp.mode,
                                                    uid,
                                                    fp: fp.clone(),
                                                },
                                                canon.clone(),
                                            ))));
                                        }
                                        if !require_uid {
                                            return Some(Ok(Some((
                                                LinuxStatMetaFp {
                                                    mode: fp.mode,
                                                    uid: 0,
                                                    fp: fp.clone(),
                                                },
                                                canon.clone(),
                                            ))));
                                        }
                                    }
                                    None
                                },
                                || walk_suffix(cur, suffix, wave_gen),
                            )?;
                            if let Some((meta, resolved)) = res {
                                if (meta.mode & libc::S_IFMT) == libc::S_IFDIR {
                                    record_verified_dir_chain(&resolved);
                                }
                                return Ok((meta, resolved));
                            }
                        } else if let Some((meta, resolved)) = walk_suffix(cur, suffix, wave_gen)? {
                            if (meta.mode & libc::S_IFMT) == libc::S_IFDIR {
                                record_verified_dir_chain(&resolved);
                            }
                            return Ok((meta, resolved));
                        }
                    }
                    None => {}
                }
            } else if let Some((prefix, pop_count, tail)) = split_dot_dot_abs_path(path) {
                let is_snapshot = snapshot_or_recheck_plan_active();
                let prefix_hit = {
                    let st = active_canon_wave()
                        .read()
                        .unwrap_or_else(|e| e.into_inner());
                    wave_gen = st.any_active_owner_token();
                    if let Some(canon_prefix) = st.prefixes.get(&prefix) {
                        let dir_proven = is_snapshot
                            && st
                                .non_symlink_lstat
                                .get(canon_prefix)
                                .map(|fp| fp.mode)
                                .or_else(|| {
                                    st.stat_canon
                                        .get(canon_prefix)
                                        .filter(|(c, _, _)| c == canon_prefix)
                                        .map(|(_, _, m)| stat_fingerprint_from_meta(m).mode)
                                })
                                .is_some_and(|mode| (mode & libc::S_IFMT) == libc::S_IFDIR);
                        Some((canon_prefix.clone(), dir_proven))
                    } else {
                        None
                    }
                };
                if let Some((canon_prefix, dir_proven)) = prefix_hit {
                    let is_verified_dir = if dir_proven {
                        true
                    } else {
                        match lstat_fp_linux(&canon_prefix) {
                            Ok(fp) if (fp.mode & libc::S_IFMT) == libc::S_IFDIR => {
                                record_snapshot_wave_non_symlink_lstat(&canon_prefix, &fp);
                                true
                            }
                            _ => false,
                        }
                    };
                    if is_verified_dir
                        && let Some(mut base) =
                            pop_canonical_dir_components(canon_prefix, pop_count)
                    {
                        for seg in tail.as_slice() {
                            base.push(seg);
                        }
                        return stat_meta_fp_and_canonicalize_path_linux_inner(&base, require_uid);
                    }
                }
            } else if let Ok(st) = active_canon_wave().read() {
                wave_gen = st.any_active_owner_token();
            }
        }
        if !clean
            && run_canon_wave_active()
            && let Some((prefix, pop_count, tail)) = split_dot_dot_abs_path(path)
            && let Some(RunCanonLookup::Exact(expected_fp)) = lookup_run_canon_wave(&prefix)
            && let Ok(fp) = lstat_fp_linux(&prefix)
            && (fp.mode & libc::S_IFMT) == libc::S_IFDIR
        {
            let cur_fp = EntryStatFp::from_stat_fp(&fp);
            if expected_fp.is_none_or(|exp| cur_fp == exp)
                && let Some(mut base) = pop_canonical_dir_components(prefix.clone(), pop_count)
            {
                record_run_canon_prefixes(&prefix, Some(cur_fp));
                if wave_gen.is_some() {
                    record_wave_canonical_prefixes(Some(&prefix), &prefix, wave_gen);
                    record_snapshot_wave_non_symlink_lstat(&prefix, &fp);
                }
                for seg in tail.as_slice() {
                    base.push(seg);
                }
                return stat_meta_fp_and_canonicalize_path_linux_inner(&base, require_uid);
            }
        }
        if clean && run_canon_wave_active() {
            match lookup_run_canon_wave(path) {
                Some(RunCanonLookup::Exact(expected_fp)) => match lstat_meta_fp_linux(path) {
                    Ok(meta) if (meta.mode & libc::S_IFMT) != libc::S_IFLNK => {
                        let cur_fp = EntryStatFp::from_stat_fp(&meta.fp);
                        if expected_fp.is_none_or(|exp| cur_fp == exp) {
                            record_run_canon_prefixes(path, Some(cur_fp));
                            if wave_gen.is_some() {
                                record_wave_canonical_prefixes_with_meta_fps(
                                    Some(path),
                                    path,
                                    &[(path.to_path_buf(), meta.clone())],
                                    wave_gen,
                                );
                            }
                            if (meta.mode & libc::S_IFMT) == libc::S_IFDIR {
                                record_verified_dir_chain(path);
                            }
                            return Ok((meta, path.to_path_buf()));
                        }
                        evict_run_canon_path(path);
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                        evict_run_canon_path(path);
                        if wave_gen.is_some() {
                            record_wave_enoent(path, wave_gen);
                        }
                        return Err(e);
                    }
                    _ => evict_run_canon_path(path),
                },
                Some(RunCanonLookup::Suffix(mut cur, suffix)) => {
                    let mut hit_symlink = false;
                    let mut last_meta: Option<LinuxStatMetaFp> = None;
                    let mut intermediates: Vec<(PathBuf, LinuxStatMetaFp)> = Vec::new();
                    let total = suffix.len();
                    for (idx, seg) in suffix.as_slice().iter().enumerate() {
                        cur.push(seg);
                        let meta = lstat_meta_fp_linux(&cur)?;
                        let ftype = meta.mode & libc::S_IFMT;
                        if ftype == libc::S_IFLNK {
                            hit_symlink = true;
                            break;
                        }
                        if idx + 1 < total {
                            if ftype != libc::S_IFDIR {
                                return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
                            }
                            intermediates.push((cur.clone(), meta));
                        } else {
                            last_meta = Some(meta);
                        }
                    }
                    if !hit_symlink && let Some(meta) = last_meta {
                        for (mid_path, mid_meta) in &intermediates {
                            record_run_canon_prefixes(
                                mid_path,
                                Some(EntryStatFp::from_stat_fp(&mid_meta.fp)),
                            );
                        }
                        record_run_canon_prefixes(&cur, Some(EntryStatFp::from_stat_fp(&meta.fp)));
                        if wave_gen.is_some() {
                            intermediates.push((cur.clone(), meta.clone()));
                            record_wave_canonical_prefixes_with_meta_fps(
                                Some(path),
                                &cur,
                                &intermediates,
                                wave_gen,
                            );
                        }
                        if (meta.mode & libc::S_IFMT) == libc::S_IFDIR {
                            record_verified_dir_chain(&cur);
                        }
                        return Ok((meta, cur));
                    }
                }
                None => {}
            }
        }

        let resolve_and_record = || {
            let fd = match open_opath_linux(path) {
                Ok(fd) => fd,
                Err(Some(err)) => {
                    if clean && err.raw_os_error() == Some(libc::ENOENT) {
                        record_wave_enoent(path, wave_gen);
                    }
                    return Err(err);
                }
                Err(None) => {
                    let meta = stat_meta_fp_linux(path)?;
                    let canon = std::fs::canonicalize(path)?;
                    return Ok((meta, canon));
                }
            };
            let canon = readlink_proc_self_fd(fd.0);
            let meta = fstat_fd_meta_fp_linux(fd.0)?;
            drop(fd);
            let canon = match canon {
                Some(c) => c,
                None => std::fs::canonicalize(path)?,
            };
            if (meta.mode & libc::S_IFMT) == libc::S_IFDIR {
                record_verified_dir_chain(&canon);
            }
            if clean {
                if wave_gen.is_some() {
                    record_wave_canonical_prefixes_with_meta_fps(
                        Some(path),
                        &canon,
                        &[(canon.clone(), meta.clone())],
                        wave_gen,
                    );
                    if canon.as_path() != path {
                        record_snapshot_wave_follow_meta_fp(path, meta.clone());
                        record_wave_parent_hint(path, &canon, (meta.fp.dev, meta.fp.ino), wave_gen);
                    }
                }
                if run_canon_wave_active() {
                    record_run_canon_prefixes(&canon, Some(EntryStatFp::from_stat_fp(&meta.fp)));
                }
            } else {
                if wave_gen.is_some() {
                    record_wave_canonical_prefixes_with_meta_fps(
                        None,
                        &canon,
                        &[(canon.clone(), meta.clone())],
                        wave_gen,
                    );
                }
                if run_canon_wave_active() {
                    record_run_canon_prefixes(&canon, Some(EntryStatFp::from_stat_fp(&meta.fp)));
                }
            }
            Ok((meta, canon))
        };

        if clean && wave_gen.is_some() && snapshot_or_recheck_plan_active() {
            static STAT_META_CANON_OPATH_SF: OnceLock<SingleFlight<PathBuf>> = OnceLock::new();
            let sf = STAT_META_CANON_OPATH_SF.get_or_init(SingleFlight::new);
            return sf.run_or_wait(
                path.to_path_buf(),
                || {
                    let st = active_canon_wave().read().ok()?;
                    if st.enoent.contains(path) {
                        return Some(Err(std::io::Error::from_raw_os_error(libc::ENOENT)));
                    }
                    if let Some(canon) = st.prefixes.get(path) {
                        if let (Some(fp), Some(&uid)) = (
                            st.non_symlink_lstat.get(canon),
                            st.non_symlink_uid.get(canon),
                        ) {
                            return Some(Ok((
                                LinuxStatMetaFp {
                                    mode: fp.mode,
                                    uid,
                                    fp: fp.clone(),
                                },
                                canon.clone(),
                            )));
                        }
                        if canon.as_path() != path
                            && let (Some(Some(fp)), Some(&uid)) =
                                (st.follow_stat.get(path), st.follow_uid.get(path))
                        {
                            return Some(Ok((
                                LinuxStatMetaFp {
                                    mode: fp.mode,
                                    uid,
                                    fp: fp.clone(),
                                },
                                canon.clone(),
                            )));
                        }
                    }
                    None
                },
                resolve_and_record,
            );
        }
        if clean && wave_gen.is_none() && run_canon_wave_active() {
            static STAT_META_RUN_CANON_SF: OnceLock<SingleFlight<PathBuf>> = OnceLock::new();
            let sf = STAT_META_RUN_CANON_SF.get_or_init(SingleFlight::new);
            return sf.run_or_wait(
                path.to_path_buf(),
                || {
                    let Some(RunCanonLookup::Exact(expected_fp)) = lookup_run_canon_wave(path)
                    else {
                        return None;
                    };
                    match lstat_meta_fp_linux(path) {
                        Ok(meta) if (meta.mode & libc::S_IFMT) != libc::S_IFLNK => {
                            let cur_fp = EntryStatFp::from_stat_fp(&meta.fp);
                            if expected_fp.is_none_or(|exp| cur_fp == exp) {
                                return Some(Ok((meta, path.to_path_buf())));
                            }
                            evict_run_canon_path(path);
                            None
                        }
                        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                            evict_run_canon_path(path);
                            Some(Err(e))
                        }
                        _ => {
                            evict_run_canon_path(path);
                            None
                        }
                    }
                },
                resolve_and_record,
            );
        }

        resolve_and_record()
    }

    /// Component-wise canonicalizer with explicit symlink-hop cap, component
    /// bound, exact `..` resolution after symlinks, and per-call + optional
    /// wave prefix memoization. Used directly on non-Linux Unix and unit-tested
    /// on Linux as well.
    #[cfg(any(not(target_os = "linux"), test))]
    pub(super) fn resolve_canonical_componentwise(
        path: &Path,
        use_wave: bool,
    ) -> std::io::Result<PathBuf> {
        let abs = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()?.join(path)
        };
        // Per-call memo of verified canonical directories so symlink target
        // hops sharing prefixes never re-stat already verified ancestors.
        let mut local_memo: FxHashMap<PathBuf, PathBuf> = FxHashMap::default();
        local_memo.insert(PathBuf::from("/"), PathBuf::from("/"));

        let mut remaining: Vec<OsString> = Vec::new();
        let mut resolved = PathBuf::from("/");
        let mut seeded_from_wave = false;
        let clean_abs = is_clean_abs_path(&abs) && !has_trailing_slash(path);
        let mut wave_gen: Option<WaveOwnerToken> = None;

        if use_wave {
            let st = active_canon_wave()
                .read()
                .unwrap_or_else(|e| e.into_inner());
            if clean_abs && let Some(tok) = st.owner_token_for_path(&abs) {
                wave_gen = Some(tok);
                if st.enoent.contains(&abs) {
                    return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
                }
                if let Some(exact) = st.prefixes.get(&abs) {
                    return Ok(exact.clone());
                }
                for anc in abs.ancestors().skip(1) {
                    if st.enoent.contains(anc) {
                        return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
                    }
                    if let Some(canon_anc) = st.prefixes.get(anc) {
                        resolved = canon_anc.clone();
                        if let Ok(rel) = abs.strip_prefix(anc) {
                            for comp in rel.components() {
                                if let Component::Normal(seg) = comp {
                                    remaining.push(seg.to_os_string());
                                }
                            }
                            remaining.reverse();
                            seeded_from_wave = true;
                        }
                        break;
                    }
                }
            } else {
                wave_gen = st.any_active_owner_token();
            }
        }

        if !seeded_from_wave {
            for comp in abs.components() {
                match comp {
                    Component::RootDir | Component::CurDir => {}
                    Component::ParentDir => remaining.push(OsString::from("..")),
                    Component::Normal(seg) => remaining.push(seg.to_os_string()),
                    Component::Prefix(_) => return std::fs::canonicalize(path),
                }
            }
            remaining.reverse();
        }

        let mut hops = 0usize;
        let mut steps = 0usize;

        while let Some(seg) = remaining.pop() {
            steps += 1;
            if steps > MAX_CANON_COMPONENTS {
                return std::fs::canonicalize(path);
            }
            if seg == "." || seg.is_empty() {
                continue;
            }
            if seg == ".." {
                resolved.pop();
                if resolved.as_os_str().is_empty() {
                    resolved.push("/");
                }
                continue;
            }
            let candidate = resolved.join(&seg);
            if let Some(hit) = local_memo.get(&candidate) {
                resolved = hit.clone();
                continue;
            }
            if use_wave {
                let wave_hit = active_canon_wave().read().ok().and_then(|st| {
                    st.path_owned_by_active_scope(&candidate)
                        .then(|| st.prefixes.get(&candidate).cloned())
                        .flatten()
                });
                if let Some(hit) = wave_hit {
                    local_memo.insert(candidate, hit.clone());
                    resolved = hit;
                    continue;
                }
            }
            let lmeta = match std::fs::symlink_metadata(&candidate) {
                Ok(m) => m,
                Err(e) => {
                    if use_wave && clean_abs && e.raw_os_error() == Some(libc::ENOENT) {
                        record_wave_enoent(&abs, wave_gen);
                    }
                    return Err(e);
                }
            };
            if lmeta.file_type().is_symlink() {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
                }
                let target = std::fs::read_link(&candidate)?;
                if target.is_absolute() {
                    resolved = PathBuf::from("/");
                }
                let mut target_segs: Vec<OsString> = Vec::new();
                for comp in target.components() {
                    match comp {
                        Component::RootDir | Component::CurDir => {}
                        Component::ParentDir => target_segs.push(OsString::from("..")),
                        Component::Normal(s) => target_segs.push(s.to_os_string()),
                        Component::Prefix(_) => return std::fs::canonicalize(path),
                    }
                }
                for s in target_segs.into_iter().rev() {
                    remaining.push(s);
                }
                continue;
            }
            if !remaining.is_empty() && !lmeta.file_type().is_dir() {
                return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
            }
            local_memo.insert(candidate.clone(), candidate.clone());
            resolved = candidate;
        }

        // Preserve trailing-slash non-directory ENOTDIR semantics.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            let bytes = path.as_os_str().as_bytes();
            if bytes.len() > 1 && bytes.ends_with(b"/") {
                let meta = std::fs::metadata(&resolved)?;
                if !meta.is_dir() {
                    return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
                }
            }
        }

        if use_wave {
            record_wave_canonical_prefixes(clean_abs.then_some(&abs), &resolved, wave_gen);
        }
        Ok(resolved)
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub(super) struct EntryStatFp {
        dev: u64,
        ino: u64,
        mode: u32,
        size: u64,
        mtime_sec: i64,
        mtime_nsec: i64,
        ctime_sec: i64,
        ctime_nsec: i64,
    }

    impl EntryStatFp {
        pub(super) fn from_meta(meta: &std::fs::Metadata) -> Self {
            Self {
                dev: meta.dev(),
                ino: meta.ino(),
                mode: meta.mode(),
                size: meta.size(),
                mtime_sec: meta.mtime(),
                mtime_nsec: meta.mtime_nsec(),
                ctime_sec: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
            }
        }

        pub(super) fn from_stat_fp(s: &StatFingerprint) -> Self {
            Self {
                dev: s.dev,
                ino: s.ino,
                mode: s.mode,
                size: s.size,
                mtime_sec: s.mtime_sec,
                mtime_nsec: i64::from(s.mtime_nsec),
                ctime_sec: s.ctime_sec,
                ctime_nsec: i64::from(s.ctime_nsec),
            }
        }

        /// Skip cross-call caching for entries modified within the last second
        /// so same-second filesystem mutations in tests are observed immediately.
        pub(super) fn is_racy(self, now_sec: i64) -> bool {
            self.mtime_sec >= now_sec.saturating_sub(1)
                || self.ctime_sec >= now_sec.saturating_sub(1)
        }
    }

    pub(super) fn now_unix_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(i64::MAX)
    }

    pub(super) fn is_clean_abs_path(path: &Path) -> bool {
        path.is_absolute()
            && path.components().all(|c| {
                matches!(
                    c,
                    Component::RootDir | Component::Prefix(_) | Component::Normal(_)
                )
            })
    }

    #[cfg(target_os = "linux")]
    fn lstat_non_symlink_fp_or_snapshot(path: &Path) -> Option<StatFingerprint> {
        match lookup_snapshot_wave_lstat(path) {
            super::PlanSnapshotLstat::NonSymlink(fp) => return Some(fp),
            super::PlanSnapshotLstat::Enoent => return None,
            super::PlanSnapshotLstat::Miss => {}
        }
        match lstat_fp_linux(path) {
            Ok(fp) => {
                if (fp.mode & libc::S_IFMT) == libc::S_IFLNK {
                    return None;
                }
                record_snapshot_wave_non_symlink_lstat(path, &fp);
                record_run_canon_non_symlink_proof(path, &fp);
                Some(fp)
            }
            Err(e) => {
                if e.raw_os_error() == Some(libc::ENOENT) {
                    record_snapshot_wave_enoent(path);
                }
                None
            }
        }
    }

    pub(super) fn validate_non_symlink_dir(
        dir: &Path,
        expected: EntryStatFp,
        now_sec: i64,
    ) -> bool {
        #[cfg(target_os = "linux")]
        {
            let Some(sfp) = lstat_non_symlink_fp_or_snapshot(dir) else {
                return false;
            };
            if (sfp.mode & libc::S_IFMT) != libc::S_IFDIR {
                return false;
            }
            let fp = EntryStatFp::from_stat_fp(&sfp);
            fp == expected && !fp.is_racy(now_sec)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let Ok(lmeta) = std::fs::symlink_metadata(dir) else {
                return false;
            };
            if !lmeta.file_type().is_dir() {
                return false;
            }
            let fp = EntryStatFp::from_meta(&lmeta);
            fp == expected && !fp.is_racy(now_sec)
        }
    }

    pub(super) fn non_racy_dir_fp(dir: &Path, now_sec: i64) -> Option<EntryStatFp> {
        #[cfg(target_os = "linux")]
        {
            let sfp = lstat_non_symlink_fp_or_snapshot(dir)?;
            if (sfp.mode & libc::S_IFMT) != libc::S_IFDIR {
                return None;
            }
            let fp = EntryStatFp::from_stat_fp(&sfp);
            (!fp.is_racy(now_sec)).then_some(fp)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let lmeta = std::fs::symlink_metadata(dir).ok()?;
            if !lmeta.file_type().is_dir() {
                return None;
            }
            let fp = EntryStatFp::from_meta(&lmeta);
            (!fp.is_racy(now_sec)).then_some(fp)
        }
    }

    fn validate_non_symlink_file(path: &Path, expected: EntryStatFp, now_sec: i64) -> bool {
        #[cfg(target_os = "linux")]
        {
            let Some(sfp) = lstat_non_symlink_fp_or_snapshot(path) else {
                return false;
            };
            if (sfp.mode & libc::S_IFMT) != libc::S_IFREG {
                return false;
            }
            let fp = EntryStatFp::from_stat_fp(&sfp);
            fp == expected && !fp.is_racy(now_sec)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let Ok(lmeta) = std::fs::symlink_metadata(path) else {
                return false;
            };
            if !lmeta.file_type().is_file() {
                return false;
            }
            let fp = EntryStatFp::from_meta(&lmeta);
            fp == expected && !fp.is_racy(now_sec)
        }
    }

    fn non_racy_file_fp(path: &Path, now_sec: i64) -> Option<EntryStatFp> {
        #[cfg(target_os = "linux")]
        {
            let sfp = lstat_non_symlink_fp_or_snapshot(path)?;
            if (sfp.mode & libc::S_IFMT) != libc::S_IFREG {
                return None;
            }
            let fp = EntryStatFp::from_stat_fp(&sfp);
            (!fp.is_racy(now_sec)).then_some(fp)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let lmeta = std::fs::symlink_metadata(path).ok()?;
            if !lmeta.file_type().is_file() {
                return None;
            }
            let fp = EntryStatFp::from_meta(&lmeta);
            (!fp.is_racy(now_sec)).then_some(fp)
        }
    }

    #[derive(Clone, Copy)]
    pub(super) struct KnownDirStat {
        is_dir: bool,
        fp: EntryStatFp,
    }

    fn validate_known_or_stat_dir(
        dir: &Path,
        known_dir: Option<KnownDirStat>,
        expected: EntryStatFp,
        now_sec: i64,
    ) -> bool {
        if let Some(kd) = known_dir {
            if !kd.is_dir {
                return false;
            }
            return kd.fp == expected && !kd.fp.is_racy(now_sec);
        }
        validate_non_symlink_dir(dir, expected, now_sec)
    }

    fn non_racy_known_or_stat_dir_fp(
        dir: &Path,
        known_dir: Option<KnownDirStat>,
        now_sec: i64,
    ) -> Option<EntryStatFp> {
        if let Some(kd) = known_dir {
            if !kd.is_dir {
                return None;
            }
            return (!kd.fp.is_racy(now_sec)).then_some(kd.fp);
        }
        non_racy_dir_fp(dir, now_sec)
    }

    type FlightSlot = Arc<(Mutex<bool>, Condvar)>;

    struct SingleFlight<K> {
        inflight: Mutex<FxHashMap<K, FlightSlot>>,
    }

    impl<K: Eq + Hash + Clone> SingleFlight<K> {
        fn new() -> Self {
            Self {
                inflight: Mutex::new(FxHashMap::default()),
            }
        }

        /// Coalesce concurrent misses for the same key so parallel adapter
        /// threads probe shared ancestors (`demo/.git`, repo root) once.
        fn run_or_wait<T>(
            &self,
            key: K,
            lookup: impl Fn() -> Option<T>,
            compute: impl FnOnce() -> T,
        ) -> T {
            let waiter = {
                let mut guard = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(hit) = lookup() {
                    return hit;
                }
                if let Some(slot) = guard.get(&key) {
                    Some(Arc::clone(slot))
                } else {
                    guard.insert(key.clone(), Arc::new((Mutex::new(false), Condvar::new())));
                    None
                }
            };
            if let Some(slot) = waiter {
                let (m, cv) = &*slot;
                let mut done = m.lock().unwrap_or_else(|e| e.into_inner());
                while !*done {
                    done = cv.wait(done).unwrap_or_else(|e| e.into_inner());
                }
                if let Some(hit) = lookup() {
                    return hit;
                }
                return compute();
            }

            struct Cleanup<'a, K: Eq + Hash> {
                sf: &'a SingleFlight<K>,
                key: K,
            }
            impl<K: Eq + Hash> Drop for Cleanup<'_, K> {
                fn drop(&mut self) {
                    let slot = {
                        let mut guard = self.sf.inflight.lock().unwrap_or_else(|e| e.into_inner());
                        guard.remove(&self.key)
                    };
                    if let Some(slot) = slot {
                        let (m, cv) = &*slot;
                        let mut done = m.lock().unwrap_or_else(|e| e.into_inner());
                        *done = true;
                        cv.notify_all();
                    }
                }
            }
            let _cleanup = Cleanup { sf: self, key };
            compute()
        }
    }

    #[derive(Debug, Clone)]
    struct LinkedGitFileEntry {
        dir_fp: EntryStatFp,
        dot_git_fp: EntryStatFp,
        git_dir: Utf8PathBuf,
        git_dir_fp: EntryStatFp,
        worktrees_dir: Option<(Utf8PathBuf, EntryStatFp)>,
        commondir_fp: Option<EntryStatFp>,
        common_dir_fp: EntryStatFp,
        repo: GitRepo,
    }

    #[derive(Debug, Clone)]
    enum CachedDirGit {
        NoDotGit {
            dir_fp: EntryStatFp,
        },
        PlainGitDir {
            dir_fp: EntryStatFp,
            dot_git_fp: EntryStatFp,
            repo: GitRepo,
        },
        LinkedGitFile(Box<LinkedGitFileEntry>),
    }

    #[derive(Debug, Clone)]
    enum CachedCommonDir {
        Absent {
            git_dir_fp: EntryStatFp,
        },
        Present {
            git_dir_fp: EntryStatFp,
            commondir_fp: EntryStatFp,
            target: Option<Utf8PathBuf>,
        },
    }

    #[derive(Debug, Clone)]
    pub(super) struct MissingContainment {
        pub(super) existing_dir: Utf8PathBuf,
        pub(super) existing_fp: EntryStatFp,
        pub(super) resolved: Utf8PathBuf,
    }

    fn canon_cache() -> &'static RwLock<FxHashMap<PathBuf, EntryStatFp>> {
        static CACHE: OnceLock<RwLock<FxHashMap<PathBuf, EntryStatFp>>> = OnceLock::new();
        CACHE.get_or_init(|| RwLock::new(FxHashMap::default()))
    }

    fn missing_containment_cache() -> &'static RwLock<FxHashMap<Utf8PathBuf, MissingContainment>> {
        static CACHE: OnceLock<RwLock<FxHashMap<Utf8PathBuf, MissingContainment>>> =
            OnceLock::new();
        CACHE.get_or_init(|| RwLock::new(FxHashMap::default()))
    }

    fn dir_git_cache() -> &'static RwLock<FxHashMap<Utf8PathBuf, CachedDirGit>> {
        static CACHE: OnceLock<RwLock<FxHashMap<Utf8PathBuf, CachedDirGit>>> = OnceLock::new();
        CACHE.get_or_init(|| RwLock::new(FxHashMap::default()))
    }

    fn dir_git_sf() -> &'static SingleFlight<Utf8PathBuf> {
        static SF: OnceLock<SingleFlight<Utf8PathBuf>> = OnceLock::new();
        SF.get_or_init(SingleFlight::new)
    }

    fn commondir_cache() -> &'static RwLock<FxHashMap<Utf8PathBuf, CachedCommonDir>> {
        static CACHE: OnceLock<RwLock<FxHashMap<Utf8PathBuf, CachedCommonDir>>> = OnceLock::new();
        CACHE.get_or_init(|| RwLock::new(FxHashMap::default()))
    }

    fn commondir_sf() -> &'static SingleFlight<Utf8PathBuf> {
        static SF: OnceLock<SingleFlight<Utf8PathBuf>> = OnceLock::new();
        SF.get_or_init(SingleFlight::new)
    }

    type CommonDirFps = (EntryStatFp, Option<EntryStatFp>);

    fn lookup_cached_commondir_with_fps(
        git_dir: &Utf8Path,
        known_git_dir: Option<KnownDirStat>,
        now_sec: i64,
    ) -> Option<(Option<Utf8PathBuf>, Option<CommonDirFps>)> {
        let entry = commondir_cache()
            .read()
            .ok()
            .and_then(|g| g.get(git_dir).cloned())?;
        match entry {
            CachedCommonDir::Absent { git_dir_fp } => {
                if validate_known_or_stat_dir(
                    git_dir.as_std_path(),
                    known_git_dir,
                    git_dir_fp,
                    now_sec,
                ) {
                    return Some((None, Some((git_dir_fp, None))));
                }
            }
            CachedCommonDir::Present {
                git_dir_fp,
                commondir_fp,
                target,
            } => {
                if validate_known_or_stat_dir(
                    git_dir.as_std_path(),
                    known_git_dir,
                    git_dir_fp,
                    now_sec,
                ) && validate_non_symlink_file(
                    git_dir.join("commondir").as_std_path(),
                    commondir_fp,
                    now_sec,
                ) {
                    return Some((target, Some((git_dir_fp, Some(commondir_fp)))));
                }
            }
        }
        if let Ok(mut g) = commondir_cache().write() {
            g.remove(git_dir);
        }
        None
    }

    /// Zero-`statx` reader for small UTF-8 git metadata files (`.git`, `commondir`).
    /// Follows symlinks just like `std::fs::read_to_string`, uses a single 4 KiB
    /// stack `read(2)` on the common path, and drains larger files cleanly.
    pub(super) fn read_small_utf8_file_unix(path: &Path) -> std::io::Result<String> {
        use std::io::Read as _;
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::io::FromRawFd as _;

        let bytes = path.as_os_str().as_bytes();
        let fd = fs_cache::with_stack_cstr(bytes, |c_path| {
            // SAFETY: `c_path` is NUL-terminated.
            unsafe {
                libc::open(
                    c_path.as_ptr(),
                    libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            }
        })
        .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a freshly opened owned descriptor.
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        let mut buf = [0u8; 4096];
        let mut len = 0usize;
        while len < buf.len() {
            let n = loop {
                // SAFETY: `fd` is open and `&mut buf[len..]` is valid writable memory.
                let r = unsafe {
                    libc::read(
                        fd,
                        buf[len..].as_mut_ptr().cast::<libc::c_void>(),
                        buf.len() - len,
                    )
                };
                if r < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                break r as usize;
            };
            if n == 0 {
                return String::from_utf8(buf[..len].to_vec())
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e));
            }
            len += n;
        }
        let mut out = buf.to_vec();
        file.read_to_end(&mut out)?;
        String::from_utf8(out).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    fn probe_commondir_live_with_fps(
        git_dir: &Utf8Path,
        known_git_dir: Option<KnownDirStat>,
        now_sec: i64,
        can_cache: bool,
    ) -> (Option<Utf8PathBuf>, Option<CommonDirFps>) {
        let commondir_path = git_dir.join("commondir");
        match read_small_utf8_file_unix(commondir_path.as_std_path()) {
            Ok(s) => {
                let target = if !s.trim().is_empty() {
                    let c = Utf8Path::new(s.trim());
                    let resolved = if c.is_absolute() {
                        c.to_owned()
                    } else {
                        git_dir.join(c)
                    };
                    Some(resolved)
                } else {
                    None
                };
                let mut fps = None;
                if can_cache
                    && let Some(git_dir_fp) =
                        non_racy_known_or_stat_dir_fp(git_dir.as_std_path(), known_git_dir, now_sec)
                    && let Some(commondir_fp) =
                        non_racy_file_fp(commondir_path.as_std_path(), now_sec)
                {
                    fps = Some((git_dir_fp, Some(commondir_fp)));
                    if let Ok(mut g) = commondir_cache().write() {
                        if g.len() >= MAX_ENTRIES && !g.contains_key(git_dir) {
                            g.clear();
                        }
                        g.insert(
                            git_dir.to_owned(),
                            CachedCommonDir::Present {
                                git_dir_fp,
                                commondir_fp,
                                target: target.clone(),
                            },
                        );
                    }
                }
                (target, fps)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut fps = None;
                if can_cache
                    && let Some(git_dir_fp) =
                        non_racy_known_or_stat_dir_fp(git_dir.as_std_path(), known_git_dir, now_sec)
                {
                    fps = Some((git_dir_fp, None));
                    if let Ok(mut g) = commondir_cache().write() {
                        if g.len() >= MAX_ENTRIES && !g.contains_key(git_dir) {
                            g.clear();
                        }
                        g.insert(git_dir.to_owned(), CachedCommonDir::Absent { git_dir_fp });
                    }
                }
                (None, fps)
            }
            Err(_) => (None, None),
        }
    }

    fn resolve_commondir_cached_with_fps_at(
        git_dir: &Utf8Path,
        known_git_dir: Option<KnownDirStat>,
        now_sec: i64,
    ) -> (Option<Utf8PathBuf>, Option<CommonDirFps>) {
        let can_cache = is_clean_abs_path(git_dir.as_std_path());
        if !can_cache {
            return probe_commondir_live_with_fps(git_dir, known_git_dir, now_sec, false);
        }
        if let Some(hit) = lookup_cached_commondir_with_fps(git_dir, known_git_dir, now_sec) {
            return hit;
        }
        commondir_sf().run_or_wait(
            git_dir.to_owned(),
            || lookup_cached_commondir_with_fps(git_dir, known_git_dir, now_sec),
            || probe_commondir_live_with_fps(git_dir, known_git_dir, now_sec, true),
        )
    }

    pub(super) fn resolve_commondir_cached_at(
        git_dir: &Utf8Path,
        known_git_dir: Option<KnownDirStat>,
        now_sec: i64,
    ) -> Option<Utf8PathBuf> {
        resolve_commondir_cached_with_fps_at(git_dir, known_git_dir, now_sec).0
    }

    #[derive(Debug, Clone)]
    struct CachedNativeBinary {
        orig_fp: EntryStatFp,
        canon_fp: EntryStatFp,
        is_symlink: bool,
        canon_eq_orig: bool,
        id: NativeBinaryIdentity,
    }

    fn native_bin_cache() -> &'static RwLock<FxHashMap<PathBuf, CachedNativeBinary>> {
        static CACHE: OnceLock<RwLock<FxHashMap<PathBuf, CachedNativeBinary>>> = OnceLock::new();
        CACHE.get_or_init(|| RwLock::new(FxHashMap::default()))
    }

    pub(super) fn native_binary_identity_cached_at(
        original: &Path,
        now_sec: i64,
    ) -> Option<NativeBinaryIdentity> {
        native_binary_identity_cached_at_impl(original, now_sec, false)
    }

    pub(super) fn native_binary_identity_cached_exec_at(
        original: &Path,
        now_sec: i64,
    ) -> Option<NativeBinaryIdentity> {
        native_binary_identity_cached_at_impl(original, now_sec, true)
    }

    fn native_binary_identity_cached_at_impl(
        original: &Path,
        now_sec: i64,
        require_exec: bool,
    ) -> Option<NativeBinaryIdentity> {
        if !is_clean_abs_path(original) {
            let (id, _) = native_binary_identity_and_file(original)?;
            if require_exec && (id.stat.mode & 0o111) == 0 {
                return None;
            }
            return Some(id);
        }
        let cached = native_bin_cache()
            .read()
            .ok()
            .and_then(|g| g.get(original).cloned());
        if let Some(entry) = cached {
            #[cfg(target_os = "linux")]
            let lstat_fp = match lookup_snapshot_wave_lstat(original) {
                super::PlanSnapshotLstat::NonSymlink(fp) => Ok(fp),
                super::PlanSnapshotLstat::Enoent => {
                    Err(std::io::Error::from_raw_os_error(libc::ENOENT))
                }
                super::PlanSnapshotLstat::Miss => match lstat_fp_linux(original) {
                    Ok(fp) => {
                        if (fp.mode & libc::S_IFMT) != libc::S_IFLNK {
                            record_snapshot_wave_non_symlink_lstat(original, &fp);
                        }
                        Ok(fp)
                    }
                    Err(e) => Err(e),
                },
            };
            #[cfg(target_os = "linux")]
            if let Ok(lsfp) = lstat_fp {
                let is_sym = (lsfp.mode & libc::S_IFMT) == libc::S_IFLNK;
                let is_reg = (lsfp.mode & libc::S_IFMT) == libc::S_IFREG;
                let orig_fp = EntryStatFp::from_stat_fp(&lsfp);
                if is_sym == entry.is_symlink
                    && orig_fp == entry.orig_fp
                    && !orig_fp.is_racy(now_sec)
                {
                    if entry.canon_eq_orig && !is_sym && is_reg {
                        if require_exec && (entry.id.stat.mode & 0o111) == 0 {
                            return None;
                        }
                        return Some(entry.id);
                    }
                    if is_sym {
                        let csfp = match lookup_snapshot_wave_follow_stat(original) {
                            WaveStatProbe::Hit(fp) => Ok(fp),
                            WaveStatProbe::Enoent => {
                                Err(std::io::Error::from_raw_os_error(libc::ENOENT))
                            }
                            WaveStatProbe::Miss => match stat_fp_linux(original) {
                                Ok(fp) => {
                                    record_snapshot_wave_follow_stat(original, fp.clone());
                                    Ok(fp)
                                }
                                Err(e) => Err(e),
                            },
                        };
                        if let Ok(csfp) = csfp
                            && (csfp.mode & libc::S_IFMT) == libc::S_IFREG
                        {
                            let cfp = EntryStatFp::from_stat_fp(&csfp);
                            if cfp == entry.canon_fp && !cfp.is_racy(now_sec) {
                                if require_exec && (entry.id.stat.mode & 0o111) == 0 {
                                    return None;
                                }
                                return Some(entry.id);
                            }
                        }
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            if let Ok(lmeta) = std::fs::symlink_metadata(original) {
                let is_sym = lmeta.file_type().is_symlink();
                let orig_fp = EntryStatFp::from_meta(&lmeta);
                if is_sym == entry.is_symlink
                    && orig_fp == entry.orig_fp
                    && !orig_fp.is_racy(now_sec)
                {
                    if entry.canon_eq_orig && !is_sym && lmeta.file_type().is_file() {
                        if require_exec && (entry.id.stat.mode & 0o111) == 0 {
                            return None;
                        }
                        return Some(entry.id);
                    }
                    if is_sym
                        && let Ok(cmeta) = std::fs::metadata(original)
                        && cmeta.is_file()
                    {
                        let cfp = EntryStatFp::from_meta(&cmeta);
                        if cfp == entry.canon_fp && !cfp.is_racy(now_sec) {
                            if require_exec && (entry.id.stat.mode & 0o111) == 0 {
                                return None;
                            }
                            return Some(entry.id);
                        }
                    }
                }
            }
            if let Ok(mut g) = native_bin_cache().write() {
                g.remove(original);
            }
        }

        let (id, _file) = native_binary_identity_and_file(original)?;
        let canon_fp = EntryStatFp::from_stat_fp(&id.stat);
        let canon_eq_orig = Path::new(&id.canonical_path) == original;
        if !canon_fp.is_racy(now_sec) {
            if canon_eq_orig {
                // `original` itself is the canonical non-symlink regular file
                // we just `fstat`ed — no extra `symlink_metadata` syscall needed.
                if let Ok(mut g) = native_bin_cache().write() {
                    if g.len() >= MAX_ENTRIES && !g.contains_key(original) {
                        g.clear();
                    }
                    g.insert(
                        original.to_path_buf(),
                        CachedNativeBinary {
                            orig_fp: canon_fp,
                            canon_fp,
                            is_symlink: false,
                            canon_eq_orig: true,
                            id: id.clone(),
                        },
                    );
                }
            } else {
                #[cfg(target_os = "linux")]
                let orig_sym_fp = lstat_fp_linux(original)
                    .ok()
                    .filter(|sfp| (sfp.mode & libc::S_IFMT) == libc::S_IFLNK)
                    .map(|sfp| EntryStatFp::from_stat_fp(&sfp));
                #[cfg(not(target_os = "linux"))]
                let orig_sym_fp = std::fs::symlink_metadata(original)
                    .ok()
                    .filter(|m| m.file_type().is_symlink())
                    .map(|m| EntryStatFp::from_meta(&m));
                if let Some(orig_fp) = orig_sym_fp
                    && !orig_fp.is_racy(now_sec)
                    && let Ok(mut g) = native_bin_cache().write()
                {
                    if g.len() >= MAX_ENTRIES && !g.contains_key(original) {
                        g.clear();
                    }
                    g.insert(
                        original.to_path_buf(),
                        CachedNativeBinary {
                            orig_fp,
                            canon_fp,
                            is_symlink: true,
                            canon_eq_orig: false,
                            id: id.clone(),
                        },
                    );
                }
            }
        }
        if require_exec && (id.stat.mode & 0o111) == 0 {
            return None;
        }
        Some(id)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn seed_active_canon_from_fd(original: &Path, canon: &Path, stat: &StatFingerprint) {
        let clean = is_clean_abs_path(original) && !has_trailing_slash(original);
        if wave_potentially_active() {
            let wave_gen = active_canon_wave().read().ok().and_then(|st| {
                if clean {
                    st.owner_token_for_path(original)
                } else {
                    st.any_active_owner_token()
                }
            });
            if let Some(token) = wave_gen
                && let Ok(mut st) = active_canon_wave().write()
                && st.is_token_still_active(token)
            {
                st.record_canonical_chain(clean.then_some(original), canon);
                if (stat.mode & libc::S_IFMT) != libc::S_IFLNK {
                    st.record_non_symlink_lstat(canon, stat);
                    if clean && original == canon {
                        st.record_non_symlink_lstat(original, stat);
                    }
                }
                if clean {
                    st.record_follow_stat(original, Some(stat.clone()));
                }
            }
        }
        if run_canon_wave_active() {
            record_run_canon_prefixes(canon, Some(EntryStatFp::from_stat_fp(stat)));
        }
    }

    pub(super) fn find_git_root_fast_at(start: &Utf8Path, now_sec: i64) -> Option<Utf8PathBuf> {
        let start_clean = is_clean_abs_path(start.as_std_path());
        for dir in start.ancestors() {
            if start_clean
                && is_clean_abs_path(dir.as_std_path())
                && let Some(hit) = lookup_cached_dir_git(dir, now_sec)
            {
                match hit {
                    DirProbeOutcome::NoDotGit => continue,
                    DirProbeOutcome::FoundRepo(repo) => return Some(repo.raw_root),
                    DirProbeOutcome::InvalidDotGit(raw) => return Some(raw),
                }
            }
            let dot_git = dir.join(".git");
            #[cfg(target_os = "linux")]
            {
                let dg = dot_git.as_std_path();
                let check_snapshot = || -> Option<bool> {
                    match lookup_snapshot_wave_follow_stat(dg) {
                        WaveStatProbe::Hit(_) => return Some(true),
                        WaveStatProbe::Enoent => return Some(false),
                        WaveStatProbe::Miss => {}
                    }
                    match lookup_snapshot_wave_lstat(dg) {
                        super::PlanSnapshotLstat::NonSymlink(_) => Some(true),
                        super::PlanSnapshotLstat::Enoent => Some(false),
                        super::PlanSnapshotLstat::Miss => None,
                    }
                };
                if let Some(exists) = check_snapshot() {
                    if exists {
                        return Some(dir.to_owned());
                    }
                    continue;
                }
                let probe_live = || match stat_fp_linux(dg) {
                    Ok(fp) => {
                        record_snapshot_wave_follow_stat(dg, fp);
                        true
                    }
                    Err(e) => {
                        if e.raw_os_error() == Some(libc::ENOENT) {
                            record_snapshot_wave_follow_enoent(dg);
                            if start_clean
                                && is_clean_abs_path(dir.as_std_path())
                                && let super::PlanSnapshotLstat::NonSymlink(sfp) =
                                    lookup_snapshot_wave_lstat(dir.as_std_path())
                                && (sfp.mode & libc::S_IFMT) == libc::S_IFDIR
                            {
                                let dir_fp = EntryStatFp::from_stat_fp(&sfp);
                                if !dir_fp.is_racy(now_sec)
                                    && let Ok(mut g) = dir_git_cache().write()
                                {
                                    if g.len() >= MAX_ENTRIES && !g.contains_key(dir) {
                                        g.clear();
                                    }
                                    g.entry(dir.to_owned())
                                        .or_insert(CachedDirGit::NoDotGit { dir_fp });
                                }
                            }
                        }
                        false
                    }
                };
                let exists = if snapshot_or_recheck_plan_active() && is_clean_abs_path(dg) {
                    static GIT_FAST_SF: OnceLock<SingleFlight<PathBuf>> = OnceLock::new();
                    GIT_FAST_SF.get_or_init(SingleFlight::new).run_or_wait(
                        dg.to_path_buf(),
                        check_snapshot,
                        probe_live,
                    )
                } else {
                    probe_live()
                };
                if exists {
                    return Some(dir.to_owned());
                }
                continue;
            }
            #[cfg(not(target_os = "linux"))]
            if dot_git.exists() {
                return Some(dir.to_owned());
            }
        }
        None
    }

    fn has_trailing_slash(path: &Path) -> bool {
        use std::os::unix::ffi::OsStrExt as _;
        let b = path.as_os_str().as_bytes();
        b.len() > 1 && b.ends_with(b"/")
    }

    enum CanonWaveLookup {
        Enoent,
        Exact(PathBuf),
        #[cfg(target_os = "linux")]
        ParentHint {
            canon_parent: PathBuf,
            probe_leaf: PathBuf,
            expected_dev_ino: (u64, u64),
        },
        #[cfg(target_os = "linux")]
        ParentHintSuffix {
            orig_anc: PathBuf,
            canon_anc: PathBuf,
            probe_leaf: PathBuf,
            expected_dev_ino: (u64, u64),
            suffix: SmallSuffix,
        },
        #[cfg(target_os = "linux")]
        Suffix(PathBuf, SmallSuffix),
        #[cfg(not(target_os = "linux"))]
        Suffix(PathBuf, Vec<OsString>),
    }

    /// Pop `pop_count` normal components off a verified canonical directory path.
    /// Returns `None` if `pop_count` would step past the filesystem root so
    /// unusual boundary paths fall back to kernel resolution.
    fn pop_canonical_dir_components(mut base: PathBuf, pop_count: usize) -> Option<PathBuf> {
        for _ in 0..pop_count {
            if base.parent().is_none() || !base.pop() {
                return None;
            }
        }
        Some(base)
    }

    pub(super) fn canonicalize_path_at(path: &Path, now_sec: i64) -> std::io::Result<PathBuf> {
        let _ = now_sec;
        let use_wave = wave_potentially_active();
        let clean = is_clean_abs_path(path) && !has_trailing_slash(path);
        let mut wave_gen: Option<WaveOwnerToken> = None;

        if use_wave {
            if clean {
                #[cfg(target_os = "linux")]
                let is_snapshot = snapshot_or_recheck_plan_active();
                let wave_lookup = {
                    let st = active_canon_wave()
                        .read()
                        .unwrap_or_else(|e| e.into_inner());
                    if let Some(tok) = st.owner_token_for_path(path) {
                        wave_gen = Some(tok);
                        if st.enoent.contains(path) {
                            Some(CanonWaveLookup::Enoent)
                        } else if let Some(exact) = st.prefixes.get(path) {
                            Some(CanonWaveLookup::Exact(exact.clone()))
                        } else {
                            #[cfg(target_os = "linux")]
                            let mut best: Option<CanonWaveLookup> = if is_snapshot
                                && let Some((canon_parent, probe_leaf, expected_dev_ino)) =
                                    st.parent_hints.get(path)
                            {
                                Some(CanonWaveLookup::ParentHint {
                                    canon_parent: canon_parent.clone(),
                                    probe_leaf: probe_leaf.clone(),
                                    expected_dev_ino: *expected_dev_ino,
                                })
                            } else {
                                None
                            };
                            #[cfg(not(target_os = "linux"))]
                            let mut best: Option<CanonWaveLookup> = None;
                            if best.is_none() {
                                for anc in path.ancestors().skip(1) {
                                    if st.enoent.contains(anc) {
                                        best = Some(CanonWaveLookup::Enoent);
                                        break;
                                    }
                                    if let Some(canon_anc) = st.prefixes.get(anc) {
                                        #[cfg(target_os = "linux")]
                                        {
                                            if let Ok(rel) = path.strip_prefix(anc)
                                                && let Some((comps, total)) =
                                                    collect_clean_suffix_refs(rel)
                                                && total > 0
                                            {
                                                if is_snapshot {
                                                    // Advance `probe` past any consecutive suffix
                                                    // components already proven non-symlink in
                                                    // `st.non_symlink_lstat` / `st.stat_canon`
                                                    // during this read-only snapshot wave.
                                                    let mut probe = canon_anc.clone();
                                                    let mut consumed = 0usize;
                                                    let mut saw_enoent = false;
                                                    let mut saw_enotdir = false;
                                                    for (idx, seg) in
                                                        comps[..total].iter().enumerate()
                                                    {
                                                        probe.push(seg);
                                                        if st.enoent.contains(&probe) {
                                                            saw_enoent = true;
                                                            break;
                                                        }
                                                        let proven_mode = st
                                                            .non_symlink_lstat
                                                            .get(&probe)
                                                            .map(|fp| fp.mode)
                                                            .or_else(|| {
                                                                st.stat_canon
                                                                    .get(&probe)
                                                                    .filter(|(c, _, _)| {
                                                                        c.as_path() == probe
                                                                    })
                                                                    .map(|(_, _, m)| {
                                                                        stat_fingerprint_from_meta(
                                                                            m,
                                                                        )
                                                                        .mode
                                                                    })
                                                            });
                                                        let Some(mode) = proven_mode else {
                                                            probe.pop();
                                                            break;
                                                        };
                                                        if (mode & libc::S_IFMT) == libc::S_IFLNK {
                                                            probe.pop();
                                                            break;
                                                        }
                                                        if idx + 1 < total
                                                            && (mode & libc::S_IFMT)
                                                                != libc::S_IFDIR
                                                        {
                                                            saw_enotdir = true;
                                                            break;
                                                        }
                                                        consumed += 1;
                                                    }
                                                    if saw_enoent {
                                                        best = Some(CanonWaveLookup::Enoent);
                                                    } else if !saw_enotdir {
                                                        if consumed == total {
                                                            best =
                                                                Some(CanonWaveLookup::Exact(probe));
                                                        } else if let Some(suffix) =
                                                            SmallSuffix::from_slice(
                                                                &comps[consumed..total],
                                                            )
                                                        {
                                                            best = Some(CanonWaveLookup::Suffix(
                                                                probe, suffix,
                                                            ));
                                                        }
                                                    }
                                                } else if let Some(suffix) =
                                                    SmallSuffix::from_slice(&comps[..total])
                                                {
                                                    best = Some(CanonWaveLookup::Suffix(
                                                        canon_anc.clone(),
                                                        suffix,
                                                    ));
                                                }
                                            }
                                        }
                                        #[cfg(not(target_os = "linux"))]
                                        {
                                            let mut suffix = Vec::new();
                                            if let Ok(rel) = path.strip_prefix(anc) {
                                                for comp in rel.components() {
                                                    if let Component::Normal(seg) = comp {
                                                        suffix.push(seg.to_os_string());
                                                    }
                                                }
                                            }
                                            best = Some(CanonWaveLookup::Suffix(
                                                canon_anc.clone(),
                                                suffix,
                                            ));
                                        }
                                        break;
                                    }
                                    #[cfg(target_os = "linux")]
                                    if is_snapshot
                                        && let Some((canon_anc, probe_leaf, expected_dev_ino)) =
                                            st.parent_hints.get(anc)
                                    {
                                        if let Ok(rel) = path.strip_prefix(anc)
                                            && let Some((comps, total)) =
                                                collect_clean_suffix_refs(rel)
                                            && total > 0
                                            && let Some(suffix) =
                                                SmallSuffix::from_slice(&comps[..total])
                                        {
                                            best = Some(CanonWaveLookup::ParentHintSuffix {
                                                orig_anc: anc.to_path_buf(),
                                                canon_anc: canon_anc.clone(),
                                                probe_leaf: probe_leaf.clone(),
                                                expected_dev_ino: *expected_dev_ino,
                                                suffix,
                                            });
                                        }
                                        break;
                                    }
                                }
                            }
                            best
                        }
                    } else {
                        None
                    }
                };

                let walk_canon_suffix = |mut cur: PathBuf,
                                         suffix_slice: &[OsString],
                                         wave_gen: Option<WaveOwnerToken>|
                 -> std::io::Result<Option<PathBuf>> {
                    if suffix_slice.is_empty() {
                        return Ok(Some(cur));
                    }
                    let mut hit_symlink = false;
                    #[cfg(target_os = "linux")]
                    let mut verified_metas: Vec<(PathBuf, LinuxStatMetaFp)> =
                        Vec::with_capacity(suffix_slice.len());
                    let total = suffix_slice.len();
                    for (idx, seg) in suffix_slice.iter().enumerate() {
                        cur.push(seg);
                        #[cfg(target_os = "linux")]
                        {
                            if is_snapshot {
                                match lookup_snapshot_wave_lstat(&cur) {
                                    super::PlanSnapshotLstat::NonSymlink(fp) => {
                                        if idx + 1 < total
                                            && (fp.mode & libc::S_IFMT) != libc::S_IFDIR
                                        {
                                            return Err(std::io::Error::from_raw_os_error(
                                                libc::ENOTDIR,
                                            ));
                                        }
                                        continue;
                                    }
                                    super::PlanSnapshotLstat::Enoent => {
                                        if !verified_metas.is_empty()
                                            && let Some((last_mid, _)) = verified_metas.last()
                                        {
                                            record_wave_canonical_prefixes_with_meta_fps(
                                                None,
                                                last_mid,
                                                &verified_metas,
                                                wave_gen,
                                            );
                                        }
                                        record_wave_enoent(path, wave_gen);
                                        return Err(std::io::Error::from_raw_os_error(
                                            libc::ENOENT,
                                        ));
                                    }
                                    super::PlanSnapshotLstat::Miss => {}
                                }
                            }
                            let meta = match lstat_meta_fp_linux(&cur) {
                                Ok(meta) => meta,
                                Err(e) => {
                                    if !verified_metas.is_empty()
                                        && let Some((last_mid, _)) = verified_metas.last()
                                    {
                                        record_wave_canonical_prefixes_with_meta_fps(
                                            None,
                                            last_mid,
                                            &verified_metas,
                                            wave_gen,
                                        );
                                    }
                                    if e.raw_os_error() == Some(libc::ENOENT) {
                                        record_wave_enoent(path, wave_gen);
                                        if cur.as_path() != path {
                                            record_wave_enoent(&cur, wave_gen);
                                        }
                                    }
                                    return Err(e);
                                }
                            };
                            let ftype = meta.mode & libc::S_IFMT;
                            if ftype == libc::S_IFLNK {
                                hit_symlink = true;
                                break;
                            }
                            if idx + 1 < total && ftype != libc::S_IFDIR {
                                return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
                            }
                            verified_metas.push((cur.clone(), meta));
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            let lmeta = match std::fs::symlink_metadata(&cur) {
                                Ok(m) => m,
                                Err(e) => {
                                    if e.raw_os_error() == Some(libc::ENOENT) {
                                        record_wave_enoent(path, wave_gen);
                                        if cur.as_path() != path {
                                            record_wave_enoent(&cur, wave_gen);
                                        }
                                    }
                                    return Err(e);
                                }
                            };
                            if lmeta.file_type().is_symlink() {
                                hit_symlink = true;
                                break;
                            }
                            if idx + 1 < total && !lmeta.file_type().is_dir() {
                                return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
                            }
                        }
                    }
                    if !hit_symlink {
                        #[cfg(target_os = "linux")]
                        record_wave_canonical_prefixes_with_meta_fps(
                            Some(path),
                            &cur,
                            &verified_metas,
                            wave_gen,
                        );
                        #[cfg(not(target_os = "linux"))]
                        record_wave_canonical_prefixes(Some(path), &cur, wave_gen);
                        if run_canon_wave_active() {
                            #[cfg(target_os = "linux")]
                            let leaf_fp = verified_metas
                                .last()
                                .filter(|(p, _)| p == &cur)
                                .map(|(_, m)| EntryStatFp::from_stat_fp(&m.fp));
                            #[cfg(not(target_os = "linux"))]
                            let leaf_fp = None;
                            record_run_canon_prefixes(&cur, leaf_fp);
                        }
                        return Ok(Some(cur));
                    }
                    Ok(None)
                };

                match wave_lookup {
                    Some(CanonWaveLookup::Enoent) => {
                        return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
                    }
                    Some(CanonWaveLookup::Exact(exact)) => {
                        return Ok(exact);
                    }
                    #[cfg(target_os = "linux")]
                    Some(CanonWaveLookup::ParentHint {
                        canon_parent,
                        probe_leaf,
                        expected_dev_ino,
                    }) => {
                        // A prior `O_PATH` in this snapshot wave resolved
                        // `path/leaf -> canon_parent/leaf` with `orig != canon`.
                        // Confirming `lstat(path/leaf)` is NOT a symlink and
                        // matches `(dev, ino)` proves the symlink was in `path`
                        // (or its ancestors), so `realpath(path) == canon_parent`
                        // in 0-1 `lstat` syscalls instead of `O_PATH + readlink + close`.
                        if verify_parent_hint_linux(&probe_leaf, expected_dev_ino) {
                            record_wave_canonical_prefixes(Some(path), &canon_parent, wave_gen);
                            return Ok(canon_parent);
                        }
                    }
                    #[cfg(target_os = "linux")]
                    Some(CanonWaveLookup::ParentHintSuffix {
                        orig_anc,
                        canon_anc,
                        probe_leaf,
                        expected_dev_ino,
                        suffix,
                    }) => {
                        if verify_parent_hint_linux(&probe_leaf, expected_dev_ino) {
                            record_wave_canonical_prefixes(Some(&orig_anc), &canon_anc, wave_gen);
                            if let Some(resolved) =
                                walk_canon_suffix(canon_anc, suffix.as_slice(), wave_gen)?
                            {
                                return Ok(resolved);
                            }
                        }
                    }
                    Some(CanonWaveLookup::Suffix(cur, suffix)) => {
                        #[cfg(target_os = "linux")]
                        let suffix_slice: &[OsString] = suffix.as_slice();
                        #[cfg(not(target_os = "linux"))]
                        let suffix_slice: &[OsString] = &suffix;

                        #[cfg(target_os = "linux")]
                        if wave_gen.is_some() && snapshot_or_recheck_plan_active() {
                            static CANON_SUFFIX_SF: OnceLock<SingleFlight<PathBuf>> =
                                OnceLock::new();
                            let sf = CANON_SUFFIX_SF.get_or_init(SingleFlight::new);
                            let res = sf.run_or_wait(
                                path.to_path_buf(),
                                || {
                                    let st = active_canon_wave().read().ok()?;
                                    if st.enoent.contains(path) {
                                        return Some(Err(std::io::Error::from_raw_os_error(
                                            libc::ENOENT,
                                        )));
                                    }
                                    st.prefixes.get(path).cloned().map(|c| Ok(Some(c)))
                                },
                                || walk_canon_suffix(cur, suffix_slice, wave_gen),
                            )?;
                            if let Some(resolved) = res {
                                return Ok(resolved);
                            }
                        } else if let Some(resolved) =
                            walk_canon_suffix(cur, suffix_slice, wave_gen)?
                        {
                            return Ok(resolved);
                        }
                        #[cfg(not(target_os = "linux"))]
                        if let Some(resolved) = walk_canon_suffix(cur, suffix_slice, wave_gen)? {
                            return Ok(resolved);
                        }
                    }
                    None => {}
                }
            } else {
                // Fast path for clean-except-for-`.`/`..` paths such as git
                // worktree commondir (`.../.git/worktrees/<wt>/../..`) when the
                // prefix before `..` is already canonicalized and verified as a
                // non-symlink directory in `CanonWave`.
                if let Some((prefix, pop_count, tail)) = split_dot_dot_abs_path(path) {
                    #[cfg(target_os = "linux")]
                    let is_snapshot = snapshot_or_recheck_plan_active();
                    let prefix_hit = {
                        let st = active_canon_wave()
                            .read()
                            .unwrap_or_else(|e| e.into_inner());
                        wave_gen = st.any_active_owner_token();
                        if let Some(canon_prefix) = st.prefixes.get(&prefix) {
                            #[cfg(target_os = "linux")]
                            let dir_proven = is_snapshot
                                && st
                                    .non_symlink_lstat
                                    .get(canon_prefix)
                                    .map(|fp| fp.mode)
                                    .or_else(|| {
                                        st.stat_canon
                                            .get(canon_prefix)
                                            .filter(|(c, _, _)| c == canon_prefix)
                                            .map(|(_, _, m)| stat_fingerprint_from_meta(m).mode)
                                    })
                                    .is_some_and(|mode| (mode & libc::S_IFMT) == libc::S_IFDIR);
                            #[cfg(not(target_os = "linux"))]
                            let dir_proven = false;
                            Some((canon_prefix.clone(), dir_proven))
                        } else {
                            None
                        }
                    };
                    if let Some((canon_prefix, dir_proven)) = prefix_hit {
                        let is_verified_dir = if dir_proven {
                            true
                        } else {
                            #[cfg(target_os = "linux")]
                            {
                                match lstat_fp_linux(&canon_prefix) {
                                    Ok(fp) if (fp.mode & libc::S_IFMT) == libc::S_IFDIR => {
                                        record_snapshot_wave_non_symlink_lstat(&canon_prefix, &fp);
                                        true
                                    }
                                    _ => false,
                                }
                            }
                            #[cfg(not(target_os = "linux"))]
                            {
                                std::fs::symlink_metadata(&canon_prefix)
                                    .is_ok_and(|m| m.file_type().is_dir())
                            }
                        };
                        if is_verified_dir
                            && let Some(mut base) =
                                pop_canonical_dir_components(canon_prefix, pop_count)
                        {
                            if tail.is_empty() {
                                return Ok(base);
                            }
                            for seg in tail.as_slice() {
                                base.push(seg);
                            }
                            return canonicalize_path_at(&base, now_sec);
                        }
                    }
                } else if let Ok(st) = active_canon_wave().read() {
                    wave_gen = st.any_active_owner_token();
                }
            }
        }
        if !clean
            && run_canon_wave_active()
            && let Some((prefix, pop_count, tail)) = split_dot_dot_abs_path(path)
            && let Some(RunCanonLookup::Exact(expected_fp)) = lookup_run_canon_wave(&prefix)
        {
            #[cfg(target_os = "linux")]
            let probe = lstat_fp_linux(&prefix).map(|sfp| {
                (
                    (sfp.mode & libc::S_IFMT) == libc::S_IFDIR,
                    EntryStatFp::from_stat_fp(&sfp),
                    sfp,
                )
            });
            #[cfg(not(target_os = "linux"))]
            let probe = std::fs::symlink_metadata(&prefix)
                .map(|m| (m.file_type().is_dir(), EntryStatFp::from_meta(&m), ()));
            if let Ok((true, cur_fp, sfp)) = probe
                && expected_fp.is_none_or(|exp| cur_fp == exp)
                && let Some(mut base) = pop_canonical_dir_components(prefix.clone(), pop_count)
            {
                record_run_canon_prefixes(&prefix, Some(cur_fp));
                if wave_gen.is_some() {
                    record_wave_canonical_prefixes(Some(&prefix), &prefix, wave_gen);
                    #[cfg(target_os = "linux")]
                    record_snapshot_wave_non_symlink_lstat(&prefix, &sfp);
                }
                #[cfg(not(target_os = "linux"))]
                let _ = sfp;
                if tail.is_empty() {
                    return Ok(base);
                }
                for seg in tail.as_slice() {
                    base.push(seg);
                }
                return canonicalize_path_at(&base, now_sec);
            }
        }
        if clean && run_canon_wave_active() {
            match lookup_run_canon_wave(path) {
                Some(RunCanonLookup::Exact(expected_fp)) => {
                    #[cfg(target_os = "linux")]
                    let probe = lstat_fp_linux(path).map(|sfp| {
                        (
                            (sfp.mode & libc::S_IFMT) == libc::S_IFLNK,
                            EntryStatFp::from_stat_fp(&sfp),
                            sfp,
                        )
                    });
                    #[cfg(not(target_os = "linux"))]
                    let probe = std::fs::symlink_metadata(path)
                        .map(|m| (m.file_type().is_symlink(), EntryStatFp::from_meta(&m), ()));
                    match probe {
                        Ok((false, cur_fp, sfp)) => {
                            if expected_fp.is_none_or(|exp| cur_fp == exp) {
                                record_run_canon_prefixes(path, Some(cur_fp));
                                if wave_gen.is_some() {
                                    record_wave_canonical_prefixes(Some(path), path, wave_gen);
                                    #[cfg(target_os = "linux")]
                                    record_snapshot_wave_non_symlink_lstat(path, &sfp);
                                }
                                #[cfg(not(target_os = "linux"))]
                                let _ = sfp;
                                return Ok(path.to_path_buf());
                            }
                            evict_run_canon_path(path);
                        }
                        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                            evict_run_canon_path(path);
                            if wave_gen.is_some() {
                                record_wave_enoent(path, wave_gen);
                            }
                            return Err(e);
                        }
                        _ => evict_run_canon_path(path),
                    }
                }
                Some(RunCanonLookup::Suffix(mut cur, suffix)) => {
                    let mut hit_symlink = false;
                    let mut leaf_fp: Option<EntryStatFp> = None;
                    #[cfg(target_os = "linux")]
                    let mut leaf_sfp: Option<StatFingerprint> = None;
                    #[cfg(target_os = "linux")]
                    let mut intermediates: Vec<(
                        PathBuf,
                        EntryStatFp,
                        StatFingerprint,
                    )> = Vec::new();
                    #[cfg(not(target_os = "linux"))]
                    let mut intermediates: Vec<(PathBuf, EntryStatFp)> = Vec::new();
                    let total = suffix.len();
                    for (idx, seg) in suffix.as_slice().iter().enumerate() {
                        cur.push(seg);
                        #[cfg(target_os = "linux")]
                        let (is_sym, is_dir, fp, sfp) = {
                            let sfp = lstat_fp_linux(&cur)?;
                            (
                                (sfp.mode & libc::S_IFMT) == libc::S_IFLNK,
                                (sfp.mode & libc::S_IFMT) == libc::S_IFDIR,
                                EntryStatFp::from_stat_fp(&sfp),
                                sfp,
                            )
                        };
                        #[cfg(not(target_os = "linux"))]
                        let (is_sym, is_dir, fp) = {
                            let m = std::fs::symlink_metadata(&cur)?;
                            (
                                m.file_type().is_symlink(),
                                m.file_type().is_dir(),
                                EntryStatFp::from_meta(&m),
                            )
                        };
                        if is_sym {
                            hit_symlink = true;
                            break;
                        }
                        if idx + 1 < total {
                            if !is_dir {
                                return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
                            }
                            #[cfg(target_os = "linux")]
                            intermediates.push((cur.clone(), fp, sfp));
                            #[cfg(not(target_os = "linux"))]
                            intermediates.push((cur.clone(), fp));
                        } else {
                            leaf_fp = Some(fp);
                            #[cfg(target_os = "linux")]
                            {
                                leaf_sfp = Some(sfp);
                            }
                        }
                    }
                    if !hit_symlink {
                        #[cfg(target_os = "linux")]
                        for (mid_path, mid_fp, mid_sfp) in intermediates {
                            record_run_canon_prefixes(&mid_path, Some(mid_fp));
                            if wave_gen.is_some() {
                                record_snapshot_wave_non_symlink_lstat(&mid_path, &mid_sfp);
                            }
                        }
                        #[cfg(not(target_os = "linux"))]
                        for (mid_path, mid_fp) in intermediates {
                            record_run_canon_prefixes(&mid_path, Some(mid_fp));
                        }
                        record_run_canon_prefixes(&cur, leaf_fp);
                        if wave_gen.is_some() {
                            record_wave_canonical_prefixes(Some(path), &cur, wave_gen);
                            #[cfg(target_os = "linux")]
                            if let Some(sfp) = leaf_sfp {
                                record_snapshot_wave_non_symlink_lstat(&cur, &sfp);
                            }
                        }
                        return Ok(cur);
                    }
                }
                None => {}
            }
        }

        let resolve_and_record = || {
            #[cfg(target_os = "linux")]
            let res = resolve_canonical_via_proc_self_fd(path);
            #[cfg(not(target_os = "linux"))]
            let res = resolve_canonical_componentwise(path, wave_gen.is_some());

            match res {
                Ok(canon) => {
                    if wave_gen.is_some() {
                        record_wave_canonical_prefixes(clean.then_some(path), &canon, wave_gen);
                    }
                    if run_canon_wave_active() {
                        record_run_canon_prefixes(&canon, None);
                    }
                    Ok(canon)
                }
                Err(err) => {
                    if clean && wave_gen.is_some() && err.raw_os_error() == Some(libc::ENOENT) {
                        record_wave_enoent(path, wave_gen);
                    }
                    Err(err)
                }
            }
        };

        #[cfg(target_os = "linux")]
        if clean && wave_gen.is_some() {
            static CANON_OPATH_SF: OnceLock<SingleFlight<PathBuf>> = OnceLock::new();
            let sf = CANON_OPATH_SF.get_or_init(SingleFlight::new);
            return sf.run_or_wait(
                path.to_path_buf(),
                || {
                    let st = active_canon_wave().read().ok()?;
                    if st.enoent.contains(path) {
                        return Some(Err(std::io::Error::from_raw_os_error(libc::ENOENT)));
                    }
                    st.prefixes.get(path).cloned().map(Ok)
                },
                resolve_and_record,
            );
        }
        #[cfg(target_os = "linux")]
        if clean && wave_gen.is_none() && run_canon_wave_active() {
            static CANON_RUN_OPATH_SF: OnceLock<SingleFlight<PathBuf>> = OnceLock::new();
            let sf = CANON_RUN_OPATH_SF.get_or_init(SingleFlight::new);
            return sf.run_or_wait(
                path.to_path_buf(),
                || {
                    let Some(RunCanonLookup::Exact(expected_fp)) = lookup_run_canon_wave(path)
                    else {
                        return None;
                    };
                    match lstat_fp_linux(path) {
                        Ok(fp) if (fp.mode & libc::S_IFMT) != libc::S_IFLNK => {
                            let cur_fp = EntryStatFp::from_stat_fp(&fp);
                            if expected_fp.is_none_or(|exp| cur_fp == exp) {
                                return Some(Ok(path.to_path_buf()));
                            }
                            evict_run_canon_path(path);
                            None
                        }
                        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                            evict_run_canon_path(path);
                            Some(Err(e))
                        }
                        _ => {
                            evict_run_canon_path(path);
                            None
                        }
                    }
                },
                resolve_and_record,
            );
        }

        resolve_and_record()
    }

    pub(super) fn canonicalize_utf8_at(
        path: &Utf8Path,
        now_sec: i64,
    ) -> std::io::Result<Utf8PathBuf> {
        let canon = canonicalize_path_at(path.as_std_path(), now_sec)?;
        Utf8PathBuf::from_path_buf(canon).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "canonicalized path is not valid UTF-8",
            )
        })
    }

    pub(super) struct ContainmentResolution {
        pub(super) resolved: Utf8PathBuf,
        pub(super) missing_under: Option<(Utf8PathBuf, EntryStatFp)>,
    }

    pub(super) fn resolve_for_containment_at(
        path: &Utf8Path,
        now_sec: i64,
    ) -> Option<ContainmentResolution> {
        if !path.is_absolute() {
            return None;
        }
        let clean = is_clean_abs_path(path.as_std_path());
        if clean {
            let cached = missing_containment_cache()
                .read()
                .ok()
                .and_then(|g| g.get(path).cloned());
            if let Some(entry) = cached {
                if validate_non_symlink_dir(
                    entry.existing_dir.as_std_path(),
                    entry.existing_fp,
                    now_sec,
                ) {
                    #[cfg(target_os = "linux")]
                    record_verified_dir_chain(entry.existing_dir.as_std_path());
                    return Some(ContainmentResolution {
                        resolved: entry.resolved,
                        missing_under: Some((entry.existing_dir, entry.existing_fp)),
                    });
                }
                if let Ok(mut g) = missing_containment_cache().write() {
                    g.remove(path);
                }
            }
        }

        let mut existing = path.to_owned();
        let mut tail: Vec<String> = Vec::new();
        #[cfg(target_os = "linux")]
        let mut skipped_via_fresh_parent = false;
        let (canon_existing, resolved_existing_fp) = loop {
            #[cfg(target_os = "linux")]
            if clean && snapshot_or_recheck_plan_active() {
                let skip_kind = active_canon_wave().read().ok().and_then(|st| {
                    let p = existing.as_std_path();
                    if st.bucket_dir_fds.contains_key(p) {
                        return None;
                    }
                    if st.enoent.contains(p)
                        || p.parent().is_some_and(|parent| st.enoent.contains(parent))
                    {
                        return Some(false);
                    }
                    if p.parent()
                        .is_some_and(|parent| st.fresh_bucket_parents.contains(parent))
                    {
                        return Some(true);
                    }
                    None
                });
                if let Some(from_fresh_parent) = skip_kind {
                    if from_fresh_parent {
                        skipped_via_fresh_parent = true;
                    }
                    let name = existing.file_name()?.to_owned();
                    tail.push(name);
                    existing = existing.parent()?.to_owned();
                    continue;
                }
            }
            #[cfg(target_os = "linux")]
            let step_res: std::io::Result<(Utf8PathBuf, Option<StatFingerprint>)> = if clean
                && !tail.is_empty()
            {
                stat_fp_and_canonicalize_path_linux(existing.as_std_path()).and_then(|(fp, c)| {
                    Utf8PathBuf::from_path_buf(c)
                        .map(|u| (u, Some(fp)))
                        .map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "canonicalized path is not valid UTF-8",
                            )
                        })
                })
            } else {
                canonicalize_utf8_at(&existing, now_sec).map(|u| (u, None))
            };
            #[cfg(not(target_os = "linux"))]
            let step_res: std::io::Result<(Utf8PathBuf, Option<()>)> =
                canonicalize_utf8_at(&existing, now_sec).map(|u| (u, None));
            match step_res {
                Ok((c, fp_opt)) => break (c, fp_opt),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    let name = existing.file_name()?.to_owned();
                    tail.push(name);
                    existing = existing.parent()?.to_owned();
                }
                Err(_) => return None,
            }
        };
        #[cfg(not(target_os = "linux"))]
        let _ = resolved_existing_fp;
        let mut out = canon_existing.clone();
        for seg in tail.iter().rev() {
            match seg.as_str() {
                "" | "." => {}
                ".." => {
                    out.pop();
                }
                _ => out.push(seg),
            }
        }
        let mut missing_under = None;
        #[cfg(target_os = "linux")]
        let can_record_missing = !skipped_via_fresh_parent;
        #[cfg(not(target_os = "linux"))]
        let can_record_missing = true;
        if clean && can_record_missing && !tail.is_empty() && canon_existing == existing {
            #[cfg(target_os = "linux")]
            let existing_fp_opt = resolved_existing_fp
                .filter(|sfp| (sfp.mode & libc::S_IFMT) == libc::S_IFDIR)
                .map(|sfp| EntryStatFp::from_stat_fp(&sfp))
                .filter(|fp| !fp.is_racy(now_sec))
                .or_else(|| non_racy_dir_fp(existing.as_std_path(), now_sec));
            #[cfg(not(target_os = "linux"))]
            let existing_fp_opt = non_racy_dir_fp(existing.as_std_path(), now_sec);
            if let Some(existing_fp) = existing_fp_opt {
                #[cfg(target_os = "linux")]
                record_verified_dir_chain(existing.as_std_path());
                if let Ok(mut g) = missing_containment_cache().write() {
                    if g.len() >= MAX_ENTRIES && !g.contains_key(path) {
                        g.clear();
                    }
                    g.insert(
                        path.to_owned(),
                        MissingContainment {
                            existing_dir: existing.clone(),
                            existing_fp,
                            resolved: out.clone(),
                        },
                    );
                }
                missing_under = Some((existing, existing_fp));
            }
        }
        Some(ContainmentResolution {
            resolved: out,
            missing_under,
        })
    }

    #[derive(Debug, Clone)]
    enum DirProbeOutcome {
        NoDotGit,
        FoundRepo(GitRepo),
        InvalidDotGit(Utf8PathBuf),
    }

    fn lookup_cached_dir_git(dir: &Utf8Path, now_sec: i64) -> Option<DirProbeOutcome> {
        let entry = dir_git_cache()
            .read()
            .ok()
            .and_then(|g| g.get(dir).cloned())?;
        match entry {
            CachedDirGit::NoDotGit { dir_fp } => {
                if validate_non_symlink_dir(dir.as_std_path(), dir_fp, now_sec) {
                    return Some(DirProbeOutcome::NoDotGit);
                }
            }
            CachedDirGit::PlainGitDir {
                dir_fp,
                dot_git_fp,
                repo,
            } => {
                if validate_non_symlink_dir(dir.as_std_path(), dir_fp, now_sec)
                    && validate_non_symlink_dir(dir.join(".git").as_std_path(), dot_git_fp, now_sec)
                {
                    return Some(DirProbeOutcome::FoundRepo(repo));
                }
            }
            CachedDirGit::LinkedGitFile(entry) => {
                let LinkedGitFileEntry {
                    dir_fp,
                    dot_git_fp,
                    git_dir,
                    git_dir_fp,
                    worktrees_dir,
                    commondir_fp,
                    common_dir_fp,
                    repo,
                } = *entry;
                let worktrees_ok = match worktrees_dir {
                    Some((wt_parent, wt_fp)) => {
                        validate_non_symlink_dir(wt_parent.as_std_path(), wt_fp, now_sec)
                    }
                    None => true,
                };
                let commondir_ok = match commondir_fp {
                    Some(cfp) => validate_non_symlink_file(
                        git_dir.join("commondir").as_std_path(),
                        cfp,
                        now_sec,
                    ),
                    None => true,
                };
                if validate_non_symlink_dir(dir.as_std_path(), dir_fp, now_sec)
                    && validate_non_symlink_file(
                        dir.join(".git").as_std_path(),
                        dot_git_fp,
                        now_sec,
                    )
                    && worktrees_ok
                    && validate_non_symlink_dir(git_dir.as_std_path(), git_dir_fp, now_sec)
                    && commondir_ok
                    && validate_non_symlink_dir(
                        repo.common_dir.as_std_path(),
                        common_dir_fp,
                        now_sec,
                    )
                {
                    return Some(DirProbeOutcome::FoundRepo(repo));
                }
            }
        }
        if let Ok(mut g) = dir_git_cache().write() {
            g.remove(dir);
        }
        None
    }

    fn probe_dir_git_live(
        dir: &Utf8Path,
        now_sec: i64,
        can_cache: bool,
        dir_is_canonical: bool,
    ) -> DirProbeOutcome {
        let dot_git = dir.join(".git");
        let cache_no_dot_git = || {
            if can_cache
                && let Some(dir_fp) = non_racy_dir_fp(dir.as_std_path(), now_sec)
                && let Ok(mut g) = dir_git_cache().write()
            {
                if g.len() >= MAX_ENTRIES && !g.contains_key(dir) {
                    g.clear();
                }
                g.insert(dir.to_owned(), CachedDirGit::NoDotGit { dir_fp });
            }
        };

        #[cfg(target_os = "linux")]
        let (lstat_is_dir, lstat_is_file, lstat_is_symlink, dot_git_fp) = {
            let sfp = match lookup_snapshot_wave_lstat(dot_git.as_std_path()) {
                super::PlanSnapshotLstat::Enoent => {
                    cache_no_dot_git();
                    return DirProbeOutcome::NoDotGit;
                }
                super::PlanSnapshotLstat::NonSymlink(fp) => fp,
                super::PlanSnapshotLstat::Miss => match lstat_fp_linux(dot_git.as_std_path()) {
                    Ok(fp) => {
                        if (fp.mode & libc::S_IFMT) != libc::S_IFLNK {
                            record_snapshot_wave_non_symlink_lstat(dot_git.as_std_path(), &fp);
                            record_run_canon_non_symlink_proof(dot_git.as_std_path(), &fp);
                        }
                        fp
                    }
                    Err(e) => {
                        if e.raw_os_error() == Some(libc::ENOENT) {
                            record_snapshot_wave_enoent(dot_git.as_std_path());
                            cache_no_dot_git();
                        }
                        return DirProbeOutcome::NoDotGit;
                    }
                },
            };
            let ftype = sfp.mode & libc::S_IFMT;
            (
                ftype == libc::S_IFDIR,
                ftype == libc::S_IFREG,
                ftype == libc::S_IFLNK,
                EntryStatFp::from_stat_fp(&sfp),
            )
        };
        #[cfg(not(target_os = "linux"))]
        let (lstat_is_dir, lstat_is_file, lstat_is_symlink, dot_git_fp) = {
            let lmeta = match std::fs::symlink_metadata(&dot_git) {
                Ok(m) => m,
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        cache_no_dot_git();
                    }
                    return DirProbeOutcome::NoDotGit;
                }
            };
            let ft = lmeta.file_type();
            (
                ft.is_dir(),
                ft.is_file(),
                ft.is_symlink(),
                EntryStatFp::from_meta(&lmeta),
            )
        };

        #[cfg(target_os = "linux")]
        let dot_git_follow_ftype = if lstat_is_symlink {
            stat_fp_linux(dot_git.as_std_path())
                .ok()
                .map(|fp| fp.mode & libc::S_IFMT)
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        let sym_is_file = dot_git_follow_ftype == Some(libc::S_IFREG);
        #[cfg(target_os = "linux")]
        let sym_is_dir = dot_git_follow_ftype == Some(libc::S_IFDIR);
        #[cfg(not(target_os = "linux"))]
        let sym_is_file = lstat_is_symlink && dot_git.is_file();
        #[cfg(not(target_os = "linux"))]
        let sym_is_dir = lstat_is_symlink && dot_git.is_dir();

        let (git_dir, dot_git_is_real_dir) = if lstat_is_dir {
            (dot_git.clone(), true)
        } else if lstat_is_file || sym_is_file {
            let Ok(content) = read_small_utf8_file_unix(dot_git.as_std_path()) else {
                return DirProbeOutcome::InvalidDotGit(dir.to_owned());
            };
            let Some(raw) = content
                .lines()
                .next()
                .and_then(|l| l.strip_prefix("gitdir:"))
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return DirProbeOutcome::InvalidDotGit(dir.to_owned());
            };
            let p = Utf8Path::new(raw);
            let resolved = if p.is_absolute() {
                p.to_owned()
            } else {
                dir.join(p)
            };
            (resolved, false)
        } else if sym_is_dir {
            (dot_git.clone(), false)
        } else {
            return DirProbeOutcome::NoDotGit;
        };
        let known_git_dir = dot_git_is_real_dir.then_some(KnownDirStat {
            is_dir: true,
            fp: dot_git_fp,
        });
        let (resolved_commondir, commondir_fps) =
            resolve_commondir_cached_with_fps_at(&git_dir, known_git_dir, now_sec);
        let (common_dir, is_plain_dot_git) = match resolved_commondir {
            Some(resolved) => (resolved, false),
            None => (git_dir.clone(), dot_git_is_real_dir),
        };
        let raw_root = dir.to_owned();
        let mut cached_dir_fp = None;
        let root = if dir_is_canonical && can_cache {
            if let Some(dir_fp) = non_racy_dir_fp(dir.as_std_path(), now_sec) {
                cached_dir_fp = Some(dir_fp);
                if let Ok(mut g) = canon_cache().write() {
                    if g.len() >= MAX_ENTRIES && !g.contains_key(dir.as_std_path()) {
                        g.clear();
                    }
                    g.insert(dir.as_std_path().to_path_buf(), dir_fp);
                }
            }
            // Seed the active wave with the verified canonical `repo_root` (and
            // `<repo_root>/.git` when proven to be a real directory) so sibling
            // adapters resolve `<repo_root>/<subproject>` via a 1-syscall lstat
            // suffix walk instead of 3-syscall `open(O_PATH) + readlink + close`.
            if wave_potentially_active() {
                let wave_tok = active_canon_wave()
                    .read()
                    .ok()
                    .and_then(|st| st.owner_token_for_path(dir.as_std_path()));
                if wave_tok.is_some() {
                    record_wave_canonical_prefixes(
                        Some(dir.as_std_path()),
                        dir.as_std_path(),
                        wave_tok,
                    );
                    if dot_git_is_real_dir {
                        record_wave_canonical_prefixes(
                            Some(dot_git.as_std_path()),
                            dot_git.as_std_path(),
                            wave_tok,
                        );
                    }
                } else if run_canon_wave_active() {
                    record_run_canon_prefixes(dir.as_std_path(), cached_dir_fp);
                    if dot_git_is_real_dir {
                        record_run_canon_prefixes(dot_git.as_std_path(), Some(dot_git_fp));
                    }
                }
            } else if run_canon_wave_active() {
                record_run_canon_prefixes(dir.as_std_path(), cached_dir_fp);
                if dot_git_is_real_dir {
                    record_run_canon_prefixes(dot_git.as_std_path(), Some(dot_git_fp));
                }
            }
            raw_root.clone()
        } else {
            canonicalize_utf8_at(dir, now_sec).unwrap_or_else(|_| raw_root.clone())
        };
        let (common_dir, resolved_common_dir_fp) = if is_plain_dot_git {
            (root.join(".git"), None)
        } else {
            #[cfg(target_os = "linux")]
            let resolved = match stat_fp_and_canonicalize_path_linux(common_dir.as_std_path()) {
                Ok((sfp, canon_path)) => {
                    if (sfp.mode & libc::S_IFMT) != libc::S_IFDIR {
                        return DirProbeOutcome::InvalidDotGit(raw_root);
                    }
                    let c = Utf8PathBuf::from_path_buf(canon_path).unwrap_or(common_dir);
                    let fp = EntryStatFp::from_stat_fp(&sfp);
                    (c, (!fp.is_racy(now_sec)).then_some(fp))
                }
                Err(_) => return DirProbeOutcome::InvalidDotGit(raw_root),
            };
            #[cfg(not(target_os = "linux"))]
            let resolved = {
                let c = canonicalize_utf8_at(&common_dir, now_sec).unwrap_or(common_dir);
                if !c.is_dir() {
                    return DirProbeOutcome::InvalidDotGit(raw_root);
                }
                let fp = non_racy_dir_fp(c.as_std_path(), now_sec);
                (c, fp)
            };
            resolved
        };
        let repo = GitRepo {
            root,
            raw_root,
            common_dir,
        };
        if can_cache
            && dot_git_is_real_dir
            && is_plain_dot_git
            && repo.raw_root == repo.root
            && !dot_git_fp.is_racy(now_sec)
            && let Some(dir_fp) =
                cached_dir_fp.or_else(|| non_racy_dir_fp(dir.as_std_path(), now_sec))
            && let Ok(mut g) = dir_git_cache().write()
        {
            if g.len() >= MAX_ENTRIES && !g.contains_key(dir) {
                g.clear();
            }
            g.insert(
                dir.to_owned(),
                CachedDirGit::PlainGitDir {
                    dir_fp,
                    dot_git_fp,
                    repo: repo.clone(),
                },
            );
        } else if can_cache
            && lstat_is_file
            && !lstat_is_symlink
            && repo.raw_root == repo.root
            && is_clean_abs_path(git_dir.as_std_path())
            && !dot_git_fp.is_racy(now_sec)
            && let Some((git_dir_fp, commondir_fp)) = commondir_fps
            && let Some(common_dir_fp) = resolved_common_dir_fp
            && let Some(dir_fp) =
                cached_dir_fp.or_else(|| non_racy_dir_fp(dir.as_std_path(), now_sec))
        {
            // Require `git_dir` to either equal `repo.common_dir` (e.g. submodule)
            // or sit directly under `<common_dir>/<worktrees>/<name>` with a
            // verified non-symlink `<worktrees>` directory so no symlinked
            // intermediate ancestor can ever go unvalidated on cache hit.
            let worktrees_dir_opt: Option<Option<(Utf8PathBuf, EntryStatFp)>> =
                if git_dir == repo.common_dir {
                    Some(None)
                } else if let Some(parent) = git_dir.parent()
                    && parent.parent() == Some(repo.common_dir.as_path())
                {
                    non_racy_dir_fp(parent.as_std_path(), now_sec)
                        .map(|fp| Some((parent.to_owned(), fp)))
                } else {
                    None
                };
            if let Some(worktrees_dir) = worktrees_dir_opt
                && let Ok(mut g) = dir_git_cache().write()
            {
                if g.len() >= MAX_ENTRIES && !g.contains_key(dir) {
                    g.clear();
                }
                g.insert(
                    dir.to_owned(),
                    CachedDirGit::LinkedGitFile(Box::new(LinkedGitFileEntry {
                        dir_fp,
                        dot_git_fp,
                        git_dir,
                        git_dir_fp,
                        worktrees_dir,
                        commondir_fp,
                        common_dir_fp,
                        repo: repo.clone(),
                    })),
                );
            }
        }
        DirProbeOutcome::FoundRepo(repo)
    }

    fn find_git_repo_with_raw_root_impl(
        start: &Utf8Path,
        now_sec: i64,
        start_is_canonical: bool,
    ) -> (Option<GitRepo>, Option<Utf8PathBuf>) {
        let start_clean = is_clean_abs_path(start.as_std_path());
        for dir in start.ancestors() {
            let can_cache = start_clean && is_clean_abs_path(dir.as_std_path());
            let outcome = if can_cache {
                if let Some(hit) = lookup_cached_dir_git(dir, now_sec) {
                    hit
                } else {
                    dir_git_sf().run_or_wait(
                        dir.to_owned(),
                        || lookup_cached_dir_git(dir, now_sec),
                        || probe_dir_git_live(dir, now_sec, true, start_is_canonical),
                    )
                }
            } else {
                probe_dir_git_live(dir, now_sec, false, false)
            };
            match outcome {
                DirProbeOutcome::NoDotGit => continue,
                DirProbeOutcome::FoundRepo(repo) => {
                    let raw = repo.raw_root.clone();
                    return (Some(repo), Some(raw));
                }
                DirProbeOutcome::InvalidDotGit(raw) => {
                    return (None, Some(raw));
                }
            }
        }
        (None, None)
    }

    pub(super) fn find_git_repo_with_raw_root_at(
        start: &Utf8Path,
        now_sec: i64,
    ) -> (Option<GitRepo>, Option<Utf8PathBuf>) {
        find_git_repo_with_raw_root_impl(start, now_sec, false)
    }

    pub(super) fn find_git_repo_from_canonical_at(
        canonical_start: &Utf8Path,
        now_sec: i64,
    ) -> Option<GitRepo> {
        find_git_repo_with_raw_root_impl(canonical_start, now_sec, true).0
    }

    #[cfg(test)]
    pub(super) fn is_git_dir_cached(dir: &Utf8Path) -> bool {
        dir_git_cache().read().is_ok_and(|g| g.contains_key(dir))
    }

    #[cfg(test)]
    pub(super) fn is_commondir_cached(git_dir: &Utf8Path) -> bool {
        commondir_cache()
            .read()
            .is_ok_and(|g| g.contains_key(git_dir))
    }

    #[cfg(test)]
    pub(super) fn is_canon_cached(path: &Path) -> bool {
        canon_cache().read().is_ok_and(|g| g.contains_key(path))
    }

    #[cfg(test)]
    pub(super) fn is_wave_canon_cached(path: &Path) -> bool {
        canon_wave()
            .read()
            .is_ok_and(|g| g.prefixes.contains_key(path))
    }

    #[cfg(test)]
    pub(super) fn is_wave_enoent_cached(path: &Path) -> bool {
        canon_wave().read().is_ok_and(|g| g.enoent.contains(path))
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn is_wave_stat_canon_cached(path: &Path) -> bool {
        canon_wave()
            .read()
            .is_ok_and(|g| g.stat_canon.contains_key(path))
    }

    #[cfg(test)]
    pub(super) fn wave_owner_token_for(path: &Path) -> Option<WaveOwnerToken> {
        canon_wave()
            .read()
            .ok()
            .and_then(|g| g.owner_token_for_path(path))
    }

    #[cfg(test)]
    pub(super) fn is_containment_missing_cached(path: &Utf8Path) -> bool {
        missing_containment_cache()
            .read()
            .is_ok_and(|g| g.contains_key(path))
    }
}

/// Scope-refcounted wave guard that enables sound prefix memoization inside
/// [`canonicalize_path_cached`] / [`canonicalize_utf8_cached`] for the
/// duration of a single parallel adapter wave. All prefixes owned solely by
/// this guard are evicted immediately on `Drop`; [`Self::recheck_bypass`]
/// forces live resolution on the current thread (e.g. under `VCI_PLAN_RECHECK=1`).
pub(crate) struct CanonWaveGuard {
    #[cfg(unix)]
    _inner: fs_cache::CanonWaveGuardInner,
}

impl CanonWaveGuard {
    pub(crate) fn enter(roots: Vec<PathBuf>) -> Self {
        #[cfg(unix)]
        {
            Self {
                _inner: fs_cache::CanonWaveGuardInner::enter(roots),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = roots;
            Self {}
        }
    }

    pub(crate) fn recheck_bypass() -> Self {
        #[cfg(unix)]
        {
            Self {
                _inner: fs_cache::CanonWaveGuardInner::recheck_bypass(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }
}

/// Linux single-fd `open(O_PATH)` + `fstat` + `readlink("/proc/self/fd/<fd>")`
/// helper for callers that need both resolved target metadata and canonical
/// path (e.g. symlinked `cargo -> rustup` binaries).
#[cfg(target_os = "linux")]
pub(crate) fn stat_and_canonicalize_path_linux(
    path: &Path,
) -> std::io::Result<(std::fs::Metadata, PathBuf)> {
    fs_cache::stat_and_canonicalize_path_linux(path)
}

#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub(crate) fn stat_fp_and_canonicalize_path_linux(
    path: &Path,
) -> std::io::Result<(StatFingerprint, PathBuf)> {
    fs_cache::stat_fp_and_canonicalize_path_linux(path)
}

/// Zero-`statx` Linux canonicalize + stat returning `(LinuxStatMetaFp, PathBuf)`
/// (`StatFingerprint`, `st_mode`, and `st_uid` from `libc::fstat` on `O_PATH` fd).
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub(crate) fn stat_meta_fp_and_canonicalize_path_linux(
    path: &Path,
) -> std::io::Result<(LinuxStatMetaFp, PathBuf)> {
    fs_cache::stat_meta_fp_and_canonicalize_path_linux(path)
}

/// Look up already-verified non-symlink (`canon == path`) metadata during
/// single-shot read-only `vci plan` / `vci explain` snapshot waves
/// (`VCI_PLAN_RECHECK` unset, non-test, non-`vci run`).
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub(crate) fn lookup_plan_snapshot_non_symlink_meta(path: &Path) -> Option<std::fs::Metadata> {
    fs_cache::lookup_snapshot_wave_non_symlink_meta(path)
}

#[cfg(target_os = "linux")]
pub(crate) enum PlanSnapshotLstat {
    NonSymlink(StatFingerprint),
    Enoent,
    Miss,
}

pub(crate) fn plan_snapshot_wave_active() -> bool {
    #[cfg(unix)]
    {
        fs_cache::plan_snapshot_wave_active()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// True during single-shot, read-only `vci plan` / `vci explain` CLI runs when
/// `VCI_PLAN_RECHECK` is active. Always `false` in `#[cfg(test)]` unless a test
/// explicitly enters [`TestRecheckPlanWaveGuard`], and always `false` in `vci run`
/// and `vci ci`.
pub(crate) fn recheck_plan_wave_active() -> bool {
    #[cfg(unix)]
    {
        fs_cache::recheck_plan_wave_active()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn lookup_plan_snapshot_lstat(path: &Path) -> PlanSnapshotLstat {
    fs_cache::lookup_snapshot_wave_lstat(path)
}

#[cfg(target_os = "linux")]
pub(crate) fn record_plan_snapshot_non_symlink_lstat(path: &Path, fp: &StatFingerprint) {
    fs_cache::record_snapshot_wave_non_symlink_lstat(path, fp);
}

#[cfg(target_os = "linux")]
pub(crate) fn record_plan_snapshot_enoent(path: &Path) {
    fs_cache::record_snapshot_wave_enoent(path);
}

/// Returns `true` when `path` is already confirmed absent (via symlink-following
/// `stat` or `lstat` `ENOENT`) during the active read-only `vci plan` snapshot
/// wave. Strictly `false` outside snapshot waves or under `VCI_PLAN_RECHECK=1`.
#[cfg(target_os = "linux")]
pub(crate) fn lookup_plan_snapshot_follow_absent(path: &Path) -> bool {
    matches!(
        fs_cache::lookup_snapshot_wave_follow_stat(path),
        fs_cache::WaveStatProbe::Enoent
    )
}

/// Record a confirmed symlink-following `ENOENT` probe (e.g., failed `$PATH`
/// executable `open`) into `follow_stat` during the active read-only `vci plan`
/// snapshot wave without polluting `lstat`-only `enoent` tables.
#[cfg(target_os = "linux")]
pub(crate) fn record_plan_snapshot_follow_enoent(path: &Path) {
    fs_cache::record_snapshot_wave_follow_enoent(path);
}

#[cfg(target_os = "linux")]
pub(crate) fn seed_active_canon_from_fd(original: &Path, canon: &Path, stat: &StatFingerprint) {
    fs_cache::seed_active_canon_from_fd(original, canon, stat);
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) struct TestPlanSnapshotWaveGuard(#[allow(dead_code)] fs_cache::TestPlanSnapshotGuard);

#[cfg(all(test, target_os = "linux"))]
impl TestPlanSnapshotWaveGuard {
    pub(crate) fn enter() -> Self {
        Self(fs_cache::TestPlanSnapshotGuard::enter())
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) struct TestRecheckPlanWaveGuard(#[allow(dead_code)] fs_cache::TestRecheckPlanGuard);

#[cfg(all(test, target_os = "linux"))]
impl TestRecheckPlanWaveGuard {
    pub(crate) fn enter() -> Self {
        Self(fs_cache::TestRecheckPlanGuard::enter())
    }
}

#[cfg(all(test, unix))]
pub(crate) fn any_test_plan_snapshot_wave_active() -> bool {
    fs_cache::any_test_plan_snapshot_wave_active()
}

#[cfg(all(test, not(unix)))]
pub(crate) fn any_test_plan_snapshot_wave_active() -> bool {
    false
}

#[cfg(all(test, unix))]
pub(crate) type TestPlanSnapshotLockGuard = fs_cache::TestPlanSnapshotLockGuard;

#[cfg(all(test, unix))]
pub(crate) fn lock_plan_snapshot_test() -> TestPlanSnapshotLockGuard {
    fs_cache::lock_plan_snapshot_test()
}

#[cfg(all(test, not(unix)))]
pub(crate) struct TestPlanSnapshotLockGuard;

#[cfg(all(test, not(unix)))]
pub(crate) fn lock_plan_snapshot_test() -> TestPlanSnapshotLockGuard {
    TestPlanSnapshotLockGuard
}

#[cfg(not(unix))]
fn read_git_commondir_uncached(git_dir: &Utf8Path) -> Option<Utf8PathBuf> {
    match std::fs::read_to_string(git_dir.join("commondir")) {
        Ok(s) if !s.trim().is_empty() => {
            let c = Utf8Path::new(s.trim());
            Some(if c.is_absolute() {
                c.to_owned()
            } else {
                git_dir.join(c)
            })
        }
        _ => None,
    }
}

/// Stat-validated, singleflight-deduplicated lookup for `<git_dir>/commondir`.
/// Returns `Some(resolved_common_dir)` when `<git_dir>/commondir` exists and
/// contains a non-empty path (resolved relative to `git_dir` if relative), or
/// `None` when absent or empty. Automatically invalidates on parent dir
/// (`mtime`/`ctime`) or `commondir` file stat mutations and skips caching
/// within the 1-second racy window or on symlinks.
#[allow(dead_code)]
pub(crate) fn read_git_commondir_cached(git_dir: &Utf8Path) -> Option<Utf8PathBuf> {
    #[cfg(unix)]
    {
        fs_cache::resolve_commondir_cached_at(git_dir, None, fs_cache::now_unix_secs())
    }
    #[cfg(not(unix))]
    {
        read_git_commondir_uncached(git_dir)
    }
}

/// Stat-validated canonicalization cache for clean absolute paths without
/// symlinks; falls back to live `std::fs::canonicalize` on symlinks, non-clean
/// paths, or entries within the 1-second racy mtime/ctime window.
pub(crate) fn canonicalize_path_cached(path: &Path) -> std::io::Result<PathBuf> {
    #[cfg(unix)]
    {
        fs_cache::canonicalize_path_at(path, fs_cache::now_unix_secs())
    }
    #[cfg(not(unix))]
    {
        std::fs::canonicalize(path)
    }
}

/// UTF-8 wrapper over [`canonicalize_path_cached`].
pub(crate) fn canonicalize_utf8_cached(path: &Utf8Path) -> std::io::Result<Utf8PathBuf> {
    #[cfg(unix)]
    {
        fs_cache::canonicalize_utf8_at(path, fs_cache::now_unix_secs())
    }
    #[cfg(not(unix))]
    {
        path.canonicalize_utf8()
    }
}

/// Locate the enclosing git repository's working-tree root and common git dir
/// without spawning `git`, also returning the nearest ancestor containing `.git`
/// even when `.git` is malformed.
pub(crate) fn find_git_repo_with_raw_root(
    start: &Utf8Path,
) -> (Option<GitRepo>, Option<Utf8PathBuf>) {
    #[cfg(unix)]
    {
        fs_cache::find_git_repo_with_raw_root_at(start, fs_cache::now_unix_secs())
    }
    #[cfg(not(unix))]
    {
        for dir in start.ancestors() {
            let dot_git = dir.join(".git");
            let Ok(lmeta) = std::fs::symlink_metadata(&dot_git) else {
                continue;
            };
            let (git_dir, dot_git_is_real_dir) = if lmeta.file_type().is_dir() {
                (dot_git, true)
            } else if lmeta.file_type().is_file()
                || (lmeta.file_type().is_symlink() && dot_git.is_file())
            {
                let Ok(content) = std::fs::read_to_string(&dot_git) else {
                    return (None, Some(dir.to_owned()));
                };
                let Some(raw) = content
                    .lines()
                    .next()
                    .and_then(|l| l.strip_prefix("gitdir:"))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return (None, Some(dir.to_owned()));
                };
                let p = Utf8Path::new(raw);
                let resolved = if p.is_absolute() {
                    p.to_owned()
                } else {
                    dir.join(p)
                };
                (resolved, false)
            } else if lmeta.file_type().is_symlink() && dot_git.is_dir() {
                (dot_git, false)
            } else {
                continue;
            };
            let (common_dir, is_plain_dot_git) = match read_git_commondir_uncached(&git_dir) {
                Some(resolved) => (resolved, false),
                None => (git_dir, dot_git_is_real_dir),
            };
            let raw_root = dir.to_owned();
            let root = dir.canonicalize_utf8().unwrap_or_else(|_| raw_root.clone());
            let common_dir = if is_plain_dot_git {
                root.join(".git")
            } else {
                let c = common_dir.canonicalize_utf8().unwrap_or(common_dir);
                if !c.is_dir() {
                    return (None, Some(raw_root));
                }
                c
            };
            return (
                Some(GitRepo {
                    root,
                    raw_root: raw_root.clone(),
                    common_dir,
                }),
                Some(raw_root),
            );
        }
        (None, None)
    }
}

/// Locate the enclosing git repository's working-tree root and common git dir
/// without spawning `git`.
pub(crate) fn find_git_repo(start: &Utf8Path) -> Option<GitRepo> {
    find_git_repo_with_raw_root(start).0
}

/// Locate the enclosing git repository starting from an already-canonical
/// directory, sharing the process-wide `dir_git_cache`, `SingleFlight`, and
/// stat-validated `.git/commondir` cache with [`find_git_repo`] while skipping
/// redundant root canonicalization when `canonical_start` is a clean absolute
/// path.
pub(crate) fn find_git_repo_from_canonical(canonical_start: &Utf8Path) -> Option<GitRepo> {
    #[cfg(unix)]
    {
        fs_cache::find_git_repo_from_canonical_at(canonical_start, fs_cache::now_unix_secs())
    }
    #[cfg(not(unix))]
    {
        find_git_repo_with_raw_root(canonical_start).0
    }
}

/// Lightweight working-tree root lookup (`d.join(".git").exists()`) that reuses
/// the shared `find_git_repo` directory cache when already populated, without
/// probing `.git/commondir` or canonicalizing.
pub(crate) fn find_git_root_fast(start: &Utf8Path) -> Option<Utf8PathBuf> {
    #[cfg(unix)]
    {
        fs_cache::find_git_root_fast_at(start, fs_cache::now_unix_secs())
    }
    #[cfg(not(unix))]
    {
        start
            .ancestors()
            .find(|d| d.join(".git").exists())
            .map(Utf8Path::to_owned)
    }
}

pub(crate) fn env_var_ref<'a>(env: &'a ChildEnv, key: &str) -> Option<std::borrow::Cow<'a, OsStr>> {
    match env {
        Some(vars) => vars
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| std::borrow::Cow::Borrowed(v.as_os_str())),
        None => std::env::var_os(key).map(std::borrow::Cow::Owned),
    }
}

pub(crate) fn env_var(env: &ChildEnv, key: &str) -> Option<OsString> {
    env_var_ref(env, key).map(std::borrow::Cow::into_owned)
}

pub(crate) fn env_var_pub(env: &ChildEnv, key: &str) -> Option<OsString> {
    env_var(env, key)
}

/// Zero-allocation (when `env` is `Some`) check for whether `key` is set to a
/// non-empty, non-`"0"` value (standard truthy flag semantics such as
/// `VCI_PLAN_RECHECK=1`).
#[allow(dead_code)]
pub(crate) fn env_var_is_on(env: &ChildEnv, key: &str) -> bool {
    env_var_ref(env, key).is_some_and(|v| !v.is_empty() && &*v != OsStr::new("0"))
}

/// Zero-allocation (when `env` is `Some`) check for whether `key` is explicitly
/// set to `"0"`.
#[allow(dead_code)]
pub(crate) fn env_var_is_zero(env: &ChildEnv, key: &str) -> bool {
    env_var_ref(env, key).is_some_and(|v| &*v == OsStr::new("0"))
}

/// Resolve `path` for containment checks even when its leaf components do not
/// exist yet: canonicalize the deepest existing ancestor and lexically apply
/// the remaining components.
pub(crate) fn resolve_for_containment(path: &Utf8Path) -> Option<Utf8PathBuf> {
    #[cfg(unix)]
    {
        fs_cache::resolve_for_containment_at(path, fs_cache::now_unix_secs()).map(|r| r.resolved)
    }
    #[cfg(not(unix))]
    {
        if !path.is_absolute() {
            return None;
        }
        let mut existing = path.to_owned();
        let mut tail: Vec<String> = Vec::new();
        while !existing.exists() {
            let name = existing.file_name()?.to_owned();
            tail.push(name);
            existing = existing.parent()?.to_owned();
        }
        let mut out = existing.canonicalize_utf8().ok()?;
        for seg in tail.into_iter().rev() {
            match seg.as_str() {
                "" | "." => {}
                ".." => {
                    out.pop();
                }
                _ => out.push(seg),
            }
        }
        Some(out)
    }
}

pub(crate) fn is_inside_any(path: &Utf8Path, roots: &[Utf8PathBuf]) -> bool {
    if roots.iter().any(|root| path.starts_with(root)) {
        return true;
    }
    let resolved = resolve_for_containment(path);
    resolved
        .as_deref()
        .is_some_and(|r| roots.iter().any(|root| r.starts_with(root)))
}

pub(crate) fn push_unique(list: &mut Vec<Utf8PathBuf>, p: Utf8PathBuf) {
    if !list.contains(&p) {
        list.push(p);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StatFingerprint {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) size: u64,
    pub(crate) mtime_sec: i64,
    pub(crate) mtime_nsec: u32,
    pub(crate) ctime_sec: i64,
    pub(crate) ctime_nsec: u32,
    pub(crate) mode: u32,
}

impl StatFingerprint {
    pub(crate) fn hash_into(&self, h: &mut Sha256) {
        h.update(self.dev.to_le_bytes());
        h.update(self.ino.to_le_bytes());
        h.update(self.size.to_le_bytes());
        h.update(self.mtime_sec.to_le_bytes());
        h.update(self.mtime_nsec.to_le_bytes());
        h.update(self.ctime_sec.to_le_bytes());
        h.update(self.ctime_nsec.to_le_bytes());
        h.update(self.mode.to_le_bytes());
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct NativeBinaryIdentity {
    pub(crate) canonical_path: String,
    pub(crate) stat: StatFingerprint,
    pub(crate) edge_sha256: String,
}

impl NativeBinaryIdentity {
    pub(crate) fn hash_into(&self, h: &mut Sha256) {
        h.update(self.canonical_path.as_bytes());
        h.update(b"\0");
        self.stat.hash_into(h);
        h.update(self.edge_sha256.as_bytes());
        h.update(b"\0");
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct CheckedCacheEnvelope {
    version: u32,
    sha256: String,
    payload: String,
}

pub(crate) fn probe_cache_disabled(env: &ChildEnv, adapter_var: &str) -> bool {
    let check_var = |key: &str| {
        if env.is_some() {
            env_var_is_zero(env, key) || env_var_is_zero(&None, key)
        } else {
            env_var_is_zero(&None, key)
        }
    };
    check_var(adapter_var) || check_var("VCI_PROBE_CACHE")
}

pub(crate) fn stat_fingerprint_from_meta(meta: &std::fs::Metadata) -> StatFingerprint {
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

pub(crate) fn stat_fingerprint(path: &Path) -> Option<StatFingerprint> {
    #[cfg(target_os = "linux")]
    {
        match fs_cache::lookup_snapshot_wave_follow_stat(path) {
            fs_cache::WaveStatProbe::Hit(fp) => return Some(fp),
            fs_cache::WaveStatProbe::Enoent => return None,
            fs_cache::WaveStatProbe::Miss => {}
        }
        match fs_cache::stat_fp_linux(path) {
            Ok(fp) => {
                fs_cache::record_snapshot_wave_follow_stat(path, fp.clone());
                Some(fp)
            }
            Err(e) => {
                if e.raw_os_error() == Some(libc::ENOENT) {
                    fs_cache::record_snapshot_wave_follow_enoent(path);
                }
                None
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let meta = std::fs::metadata(path).ok()?;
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

pub(crate) fn looks_like_shim_path(original: &Path, canonical: &Path) -> bool {
    for comp in original.components() {
        if comp
            .as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case("shims")
        {
            return true;
        }
    }
    if let Some(name) = canonical.file_name() {
        let low = name.to_string_lossy().to_ascii_lowercase();
        let stem = low.strip_suffix(".exe").unwrap_or(&low);
        if matches!(
            stem,
            "mise" | "rtx" | "asdf" | "rbenv" | "pyenv" | "chruby" | "nodenv" | "shim"
        ) {
            return true;
        }
    }
    false
}

pub(crate) fn native_binary_identity_at(original: &Path) -> Option<NativeBinaryIdentity> {
    #[cfg(unix)]
    {
        fs_cache::native_binary_identity_cached_at(original, fs_cache::now_unix_secs())
    }
    #[cfg(not(unix))]
    {
        native_binary_identity_and_file(original).map(|(id, _)| id)
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn fstat_fd_linux(fd: libc::c_int) -> Option<libc::stat> {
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
fn open_readonly_nonblock_linux(path: &Path) -> std::io::Result<std::fs::File> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;

    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let fd = if bytes.len() < 512 {
        let mut stack = [0u8; 512];
        stack[..bytes.len()].copy_from_slice(bytes);
        stack[bytes.len()] = 0;
        // SAFETY: `stack` is NUL-terminated.
        unsafe { libc::open(stack.as_ptr().cast::<libc::c_char>(), flags) }
    } else {
        let cstr =
            CString::new(bytes).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: `cstr` is NUL-terminated.
        unsafe { libc::open(cstr.as_ptr(), flags) }
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a freshly opened owned descriptor.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

pub(crate) fn native_binary_identity_and_file(
    original: &Path,
) -> Option<(NativeBinaryIdentity, std::fs::File)> {
    #[cfg(target_os = "linux")]
    let (canonical, f, stat, file_len) = {
        use std::os::fd::AsRawFd as _;

        // Single-fd open + fstat + readlink("/proc/self/fd/<fd>") eliminates
        // the separate `open(O_PATH) + close` pair. `O_NONBLOCK` avoids
        // blocking on FIFOs; `S_IFREG` rejects dirs/FIFOs/devices.
        let f = open_readonly_nonblock_linux(original).ok()?;
        let st = fstat_fd_linux(f.as_raw_fd())?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return None;
        }
        let stat = stat_fingerprint_from_libc_stat(&st);
        let canonical = match fs_cache::readlink_proc_self_fd(f.as_raw_fd()) {
            Some(c) => {
                fs_cache::seed_active_canon_from_fd(original, &c, &stat);
                c
            }
            None => canonicalize_path_cached(original).ok()?,
        };
        if looks_like_shim_path(original, &canonical) {
            return None;
        }
        let file_len = stat.size;
        (canonical, f, stat, file_len)
    };
    #[cfg(not(target_os = "linux"))]
    let (canonical, f, stat, file_len) = {
        let canonical = canonicalize_path_cached(original).ok()?;
        if looks_like_shim_path(original, &canonical) {
            return None;
        }
        #[cfg(not(unix))]
        let mut f = std::fs::File::open(&canonical).ok()?;
        #[cfg(unix)]
        let f = std::fs::File::open(&canonical).ok()?;
        let meta = f.metadata().ok()?;
        if !meta.is_file() {
            return None;
        }
        (canonical, f, stat_fingerprint_from_meta(&meta), meta.len())
    };
    const EDGE: usize = 4096;
    let head_len = EDGE.min(usize::try_from(file_len).unwrap_or(EDGE));
    let mut head = [0u8; EDGE];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt as _;
        f.read_exact_at(&mut head[..head_len], 0).ok()?;
    }
    #[cfg(not(unix))]
    {
        f.read_exact(&mut head[..head_len]).ok()?;
    }
    if !is_native_binary_magic(&head[..head_len]) {
        return None;
    }
    let mut h = Sha256::new();
    h.update(&head[..head_len]);
    if file_len > EDGE as u64 {
        let mut tail = [0u8; EDGE];
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt as _;
            f.read_exact_at(&mut tail, file_len - EDGE as u64).ok()?;
        }
        #[cfg(not(unix))]
        {
            use std::io::{Seek as _, SeekFrom};
            f.seek(SeekFrom::End(-(EDGE as i64))).ok()?;
            f.read_exact(&mut tail).ok()?;
        }
        h.update(tail);
    }
    Some((
        NativeBinaryIdentity {
            canonical_path: canonical.to_string_lossy().into_owned(),
            stat,
            edge_sha256: hex::encode(h.finalize()),
        },
        f,
    ))
}

fn is_executable_file(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        match fs_cache::lookup_snapshot_wave_follow_stat(path) {
            fs_cache::WaveStatProbe::Hit(fp) => {
                return (fp.mode & libc::S_IFMT) == libc::S_IFREG && (fp.mode & 0o111) != 0;
            }
            fs_cache::WaveStatProbe::Enoent => return false,
            fs_cache::WaveStatProbe::Miss => {}
        }
        match fs_cache::stat_fp_linux(path) {
            Ok(fp) => {
                let exec = (fp.mode & libc::S_IFMT) == libc::S_IFREG && (fp.mode & 0o111) != 0;
                fs_cache::record_snapshot_wave_follow_stat(path, fp);
                exec
            }
            Err(e) => {
                if e.raw_os_error() == Some(libc::ENOENT) {
                    fs_cache::record_snapshot_wave_follow_enoent(path);
                }
                false
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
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
            true
        }
    }
}

pub(crate) fn resolve_executable_path(program: &OsStr, env: &ChildEnv) -> Option<PathBuf> {
    let p = Path::new(program);
    let has_sep = program.to_string_lossy().contains(['/', '\\']);
    if has_sep {
        if !p.is_absolute() || !is_executable_file(p) {
            return None;
        }
        return Some(p.to_path_buf());
    }
    let path_env = env_var_ref(env, "PATH")?;
    #[cfg(unix)]
    if let Some(hit) = fs_cache::lookup_snapshot_wave_exec(program, &path_env) {
        return hit;
    }
    let mut found = None;
    for dir in std::env::split_paths(&*path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let cand = dir.join(p);
        if is_executable_file(&cand) {
            found = Some(cand);
            break;
        }
    }
    #[cfg(unix)]
    fs_cache::record_snapshot_wave_exec(program, &path_env, found.as_deref());
    found
}

pub(crate) fn resolve_native_executable(
    program: &OsStr,
    env: &ChildEnv,
) -> Option<NativeBinaryIdentity> {
    let p = Path::new(program);
    let has_sep = program.to_string_lossy().contains(['/', '\\']);
    if has_sep {
        if !p.is_absolute() {
            return None;
        }
        #[cfg(unix)]
        {
            return fs_cache::native_binary_identity_cached_exec_at(p, fs_cache::now_unix_secs());
        }
        #[cfg(not(unix))]
        {
            if !is_executable_file(p) {
                return None;
            }
            return native_binary_identity_at(p);
        }
    }
    let resolved = resolve_executable_path(program, env)?;
    #[cfg(unix)]
    {
        fs_cache::native_binary_identity_cached_exec_at(&resolved, fs_cache::now_unix_secs())
    }
    #[cfg(not(unix))]
    {
        native_binary_identity_at(&resolved)
    }
}

#[cfg(unix)]
fn hash_file_contents_fast(
    h: &mut Sha256,
    label: &str,
    path: &Path,
    optional: bool,
) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;

    const FAST_BUF_LEN: usize = 32 * 1024;

    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    let flags = libc::O_RDONLY | libc::O_CLOEXEC;
    let raw_fd = if bytes.len() < 512 {
        let mut stack = [0u8; 512];
        stack[..bytes.len()].copy_from_slice(bytes);
        stack[bytes.len()] = 0;
        // SAFETY: `stack` is NUL-terminated.
        unsafe { libc::open(stack.as_ptr().cast::<libc::c_char>(), flags) }
    } else {
        let cstr =
            CString::new(bytes).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: `cstr` is NUL-terminated.
        unsafe { libc::open(cstr.as_ptr(), flags) }
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if optional && err.kind() == std::io::ErrorKind::NotFound {
            h.update(label.as_bytes());
            h.update(b"\0A\0");
            return Ok(());
        }
        return Err(err);
    }
    // SAFETY: `raw_fd` is a freshly opened owned descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let fd = owned.as_raw_fd();

    let mut stack_buf = MaybeUninit::<[u8; FAST_BUF_LEN]>::uninit();
    let buf_ptr = stack_buf.as_mut_ptr().cast::<libc::c_void>();
    let first_n = loop {
        // SAFETY: `fd` is open for reading and `FAST_BUF_LEN` matches `stack_buf`.
        let n = unsafe { libc::pread(fd, buf_ptr, FAST_BUF_LEN, 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if err.raw_os_error() == Some(libc::ESPIPE) {
                let mut file = std::fs::File::from(owned);
                let mut all = Vec::new();
                file.read_to_end(&mut all)?;
                h.update(label.as_bytes());
                h.update(b"\0F");
                h.update((all.len() as u64).to_le_bytes());
                h.update(&all);
                h.update(b"\0");
                return Ok(());
            }
            return Err(err);
        }
        break usize::try_from(n).map_err(|_| std::io::Error::other("negative pread"))?;
    };
    // SAFETY: kernel initialized the first `first_n` bytes of `stack_buf`.
    let first_slice =
        unsafe { std::slice::from_raw_parts(buf_ptr.cast::<u8>().cast_const(), first_n) };

    if first_n < FAST_BUF_LEN {
        h.update(label.as_bytes());
        h.update(b"\0F");
        h.update((first_n as u64).to_le_bytes());
        h.update(first_slice);
        h.update(b"\0");
        return Ok(());
    }

    let mut all = Vec::with_capacity(FAST_BUF_LEN * 2);
    all.extend_from_slice(first_slice);
    let mut off = first_n as libc::off_t;
    loop {
        // SAFETY: `fd` is open for reading and `FAST_BUF_LEN` matches `stack_buf`.
        let n = unsafe { libc::pread(fd, buf_ptr, FAST_BUF_LEN, off) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            break;
        }
        let got = usize::try_from(n).map_err(|_| std::io::Error::other("negative pread"))?;
        // SAFETY: kernel initialized the first `got` bytes of `stack_buf`.
        let chunk = unsafe { std::slice::from_raw_parts(buf_ptr.cast::<u8>().cast_const(), got) };
        all.extend_from_slice(chunk);
        off = off
            .checked_add(got as libc::off_t)
            .ok_or_else(|| std::io::Error::other("file offset overflow"))?;
    }
    h.update(label.as_bytes());
    h.update(b"\0F");
    h.update((all.len() as u64).to_le_bytes());
    h.update(&all);
    h.update(b"\0");
    Ok(())
}

pub(crate) fn hash_optional_file(h: &mut Sha256, label: &str, path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        hash_file_contents_fast(h, label, path, true)
    }
    #[cfg(not(unix))]
    {
        h.update(label.as_bytes());
        h.update(b"\0");
        match std::fs::read(path) {
            Ok(bytes) => {
                h.update(b"F");
                h.update((bytes.len() as u64).to_le_bytes());
                h.update(&bytes);
                h.update(b"\0");
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                h.update(b"A\0");
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

pub(crate) fn hash_required_file(h: &mut Sha256, label: &str, path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        hash_file_contents_fast(h, label, path, false)
    }
    #[cfg(not(unix))]
    {
        let bytes = std::fs::read(path)?;
        h.update(label.as_bytes());
        h.update(b"\0F");
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(&bytes);
        h.update(b"\0");
        Ok(())
    }
}

pub(crate) fn hash_env_matching<F>(h: &mut Sha256, env: &ChildEnv, mut pred: F)
where
    F: FnMut(&str) -> bool,
{
    let mut map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    match env {
        Some(vars) => {
            for (k, v) in vars {
                let ks = k.to_string_lossy();
                if pred(ks.as_ref()) {
                    map.insert(ks.into_owned(), os_bytes(v));
                }
            }
        }
        None => {
            for (k, v) in std::env::vars_os() {
                let ks = k.to_string_lossy();
                if pred(ks.as_ref()) {
                    map.insert(ks.into_owned(), os_bytes(&v));
                }
            }
        }
    }
    h.update((map.len() as u64).to_le_bytes());
    for (k, v) in map {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update((v.len() as u64).to_le_bytes());
        h.update(&v);
        h.update(b"\0");
    }
}

pub(crate) fn os_bytes(v: &OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        v.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        v.to_string_lossy().into_owned().into_bytes()
    }
}

fn explicit_xdg_cache_root(env: &ChildEnv) -> Option<Utf8PathBuf> {
    let v = env_var_ref(env, "XDG_CACHE_HOME")?;
    let p = Utf8Path::from_path(Path::new(&*v))?;
    p.is_absolute().then(|| p.to_owned())
}

fn default_user_cache_root(env: &ChildEnv) -> Option<Utf8PathBuf> {
    #[cfg(windows)]
    if let Some(v) = env_var_ref(env, "LOCALAPPDATA")
        && let Some(p) = Utf8Path::from_path(Path::new(&*v))
        && p.is_absolute()
    {
        return Some(p.to_owned());
    }
    let v = env_var_ref(env, "HOME")?;
    let p = Utf8Path::from_path(Path::new(&*v))?;
    p.is_absolute().then(|| p.join(".cache"))
}

#[cfg(unix)]
type ResolvedDefaultUser = (
    Option<Utf8PathBuf>,
    Option<(Utf8PathBuf, fs_cache::EntryStatFp)>,
);

/// Pre-validated external cache roots (`$XDG_CACHE_HOME`, `<git-common-dir>`,
/// `$HOME/.cache`) so `run_probe` resolves containment once across all cache
/// buckets instead of re-canonicalizing the same roots per bucket.
///
/// `$HOME/.cache/vci` (`default_user`) is resolved lazily on first use so
/// callers that only consult `xdg_first_dirs` when `$XDG_CACHE_HOME` is valid
/// avoid speculative `open(O_PATH)`/`readlink`/`fstat` syscalls on `$HOME/.cache`.
pub(crate) struct ExternalCacheRoots {
    working_tree_roots: Vec<Utf8PathBuf>,
    explicit_xdg: Option<Utf8PathBuf>,
    #[cfg(unix)]
    explicit_xdg_missing_under: Option<(Utf8PathBuf, fs_cache::EntryStatFp)>,
    git_common: Option<Utf8PathBuf>,
    default_user_raw: Option<Utf8PathBuf>,
    #[cfg(unix)]
    default_user_resolved: OnceLock<ResolvedDefaultUser>,
    #[cfg(not(unix))]
    default_user_resolved: OnceLock<Option<Utf8PathBuf>>,
}

impl ExternalCacheRoots {
    pub(crate) fn resolve(
        project_dir: &Utf8Path,
        raw_project_dir: &Utf8Path,
        git_repo: Option<&GitRepo>,
        raw_git_repo: Option<&GitRepo>,
        env: &ChildEnv,
    ) -> Self {
        let mut working_tree_roots = Vec::new();
        if let Some(g) = git_repo {
            push_unique(&mut working_tree_roots, g.root.clone());
            push_unique(&mut working_tree_roots, g.raw_root.clone());
        }
        if let Some(g) = raw_git_repo {
            push_unique(&mut working_tree_roots, g.root.clone());
            push_unique(&mut working_tree_roots, g.raw_root.clone());
        }
        push_unique(&mut working_tree_roots, project_dir.to_owned());
        push_unique(&mut working_tree_roots, raw_project_dir.to_owned());

        #[cfg(unix)]
        let (explicit_xdg, explicit_xdg_missing_under) = explicit_xdg_cache_root(env)
            .map(|root| Self::check_vci_dir_unix(root, &working_tree_roots))
            .unwrap_or((None, None));
        #[cfg(not(unix))]
        let explicit_xdg = explicit_xdg_cache_root(env)
            .and_then(|root| Self::check_vci_dir_non_unix(root, &working_tree_roots));

        let default_user_raw = default_user_cache_root(env);
        let git_common = git_repo.map(|g| g.common_dir.join("vci"));
        Self {
            working_tree_roots,
            explicit_xdg,
            #[cfg(unix)]
            explicit_xdg_missing_under,
            git_common,
            default_user_raw,
            default_user_resolved: OnceLock::new(),
        }
    }

    #[cfg(unix)]
    fn check_vci_dir_unix(
        root: Utf8PathBuf,
        working_tree_roots: &[Utf8PathBuf],
    ) -> ResolvedDefaultUser {
        let vci_dir = root.join("vci");
        if working_tree_roots.iter().any(|r| vci_dir.starts_with(r)) {
            return (None, None);
        }
        let now_sec = fs_cache::now_unix_secs();
        let Some(res) = fs_cache::resolve_for_containment_at(&vci_dir, now_sec) else {
            return (Some(vci_dir), None);
        };
        if working_tree_roots
            .iter()
            .any(|r| res.resolved.starts_with(r))
        {
            return (None, None);
        }
        (Some(vci_dir), res.missing_under)
    }

    #[cfg(not(unix))]
    fn check_vci_dir_non_unix(
        root: Utf8PathBuf,
        working_tree_roots: &[Utf8PathBuf],
    ) -> Option<Utf8PathBuf> {
        let vci_dir = root.join("vci");
        (!is_inside_any(&vci_dir, working_tree_roots)).then_some(vci_dir)
    }

    #[cfg(unix)]
    fn default_user_dir(&self) -> &ResolvedDefaultUser {
        self.default_user_resolved.get_or_init(|| {
            self.default_user_raw
                .clone()
                .map(|root| Self::check_vci_dir_unix(root, &self.working_tree_roots))
                .unwrap_or((None, None))
        })
    }

    #[cfg(not(unix))]
    fn default_user_dir(&self) -> Option<&Utf8PathBuf> {
        self.default_user_resolved
            .get_or_init(|| {
                self.default_user_raw
                    .clone()
                    .and_then(|root| Self::check_vci_dir_non_unix(root, &self.working_tree_roots))
            })
            .as_ref()
    }

    fn bucket_dir(
        &self,
        base: &Utf8Path,
        #[cfg(unix)] missing_under: Option<&(Utf8PathBuf, fs_cache::EntryStatFp)>,
        bucket: &str,
    ) -> Option<Utf8PathBuf> {
        // `base` itself was already validated against `working_tree_roots` in `resolve()`.
        if bucket.is_empty() {
            return Some(base.to_owned());
        }
        let dir = base.join(bucket);
        #[cfg(unix)]
        if let Some((parent_dir, parent_fp)) = missing_under
            && fs_cache::validate_non_symlink_dir(
                parent_dir.as_std_path(),
                *parent_fp,
                fs_cache::now_unix_secs(),
            )
        {
            #[cfg(target_os = "linux")]
            fs_cache::record_snapshot_wave_enoent(dir.as_std_path());
            return Some(dir);
        }
        #[cfg(target_os = "linux")]
        let is_symlink = fs_cache::probe_bucket_dir_is_symlink_linux(dir.as_std_path());
        #[cfg(not(target_os = "linux"))]
        let is_symlink =
            std::fs::symlink_metadata(dir.as_std_path()).is_ok_and(|m| m.file_type().is_symlink());
        if is_symlink && is_inside_any(&dir, &self.working_tree_roots) {
            return None;
        }
        Some(dir)
    }

    pub(crate) fn probe_dirs(&self, bucket: &str) -> Vec<Utf8PathBuf> {
        let mut out = Vec::new();
        if let Some(ref d) = self.explicit_xdg
            && let Some(b) = self.bucket_dir(
                d,
                #[cfg(unix)]
                self.explicit_xdg_missing_under.as_ref(),
                bucket,
            )
        {
            push_unique(&mut out, b);
        }
        if let Some(ref d) = self.git_common {
            push_unique(&mut out, d.join(bucket));
        }
        #[cfg(unix)]
        {
            let (default_user, default_user_missing_under) = self.default_user_dir();
            if let Some(ref d) = *default_user
                && let Some(b) = self.bucket_dir(d, default_user_missing_under.as_ref(), bucket)
            {
                push_unique(&mut out, b);
            }
        }
        #[cfg(not(unix))]
        if let Some(d) = self.default_user_dir()
            && let Some(b) = self.bucket_dir(d, bucket)
        {
            push_unique(&mut out, b);
        }
        out
    }

    pub(crate) fn xdg_first_dirs(&self, bucket: &str) -> Vec<Utf8PathBuf> {
        let mut out = Vec::new();
        if let Some(ref d) = self.explicit_xdg
            && let Some(b) = self.bucket_dir(
                d,
                #[cfg(unix)]
                self.explicit_xdg_missing_under.as_ref(),
                bucket,
            )
        {
            push_unique(&mut out, b);
        }
        if out.is_empty() {
            #[cfg(unix)]
            {
                let (default_user, default_user_missing_under) = self.default_user_dir();
                if let Some(ref d) = *default_user
                    && let Some(b) = self.bucket_dir(d, default_user_missing_under.as_ref(), bucket)
                {
                    push_unique(&mut out, b);
                }
            }
            #[cfg(not(unix))]
            if let Some(d) = self.default_user_dir()
                && let Some(b) = self.bucket_dir(d, bucket)
            {
                push_unique(&mut out, b);
            }
        }
        if let Some(ref d) = self.git_common {
            push_unique(&mut out, d.join(bucket));
        }
        out
    }
}

/// External cache directory candidates for probe caches, strictly outside the
/// repository working tree:
/// 1. Explicit `$XDG_CACHE_HOME/vci/<bucket>` (when set and outside the tree)
/// 2. `<git-common-dir>/vci/<bucket>` (outside the tree, shared across worktrees)
/// 3. Default user cache (`$HOME/.cache/vci/<bucket>`, when outside the tree)
pub(crate) fn probe_cache_dirs_with_git(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    git_repo: Option<&GitRepo>,
    raw_git_repo: Option<&GitRepo>,
    env: &ChildEnv,
    bucket: &str,
) -> Vec<Utf8PathBuf> {
    ExternalCacheRoots::resolve(project_dir, raw_project_dir, git_repo, raw_git_repo, env)
        .probe_dirs(bucket)
}

pub(crate) fn probe_cache_dirs(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    env: &ChildEnv,
    bucket: &str,
) -> Vec<Utf8PathBuf> {
    let git_repo = find_git_repo(project_dir);
    let raw_git_repo = if raw_project_dir != project_dir {
        find_git_repo(raw_project_dir)
    } else {
        None
    };
    probe_cache_dirs_with_git(
        project_dir,
        raw_project_dir,
        git_repo.as_ref(),
        raw_git_repo.as_ref(),
        env,
        bucket,
    )
}

#[cfg(unix)]
const CHECKED_CACHE_STACK_PREAD_CAP: usize = 32 * 1024;

#[cfg(unix)]
fn open_ro_nonblock_unix(path: &Path) -> Option<std::fs::File> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::FromRawFd as _;

    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return None;
    }
    const STACK_PATH_LEN: usize = 512;
    let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let fd = if bytes.len() < STACK_PATH_LEN {
        let mut stack = std::mem::MaybeUninit::<[u8; STACK_PATH_LEN]>::uninit();
        let ptr = stack.as_mut_ptr().cast::<u8>();
        // SAFETY: `bytes.len() < STACK_PATH_LEN`, so writing `bytes` and the
        // trailing NUL byte stays strictly inside `stack`.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
            *ptr.add(bytes.len()) = 0;
            libc::open(ptr.cast::<libc::c_char>(), flags)
        }
    } else {
        let c_path = CString::new(bytes).ok()?;
        // SAFETY: `c_path` is a valid NUL-terminated C string.
        unsafe { libc::open(c_path.as_ptr(), flags) }
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd` is a freshly opened owned descriptor; `File` closes on drop.
    Some(unsafe { std::fs::File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn pread_once_unix(fd: libc::c_int, buf: *mut libc::c_void, len: usize, off: u64) -> Option<usize> {
    let off = libc::off_t::try_from(off).ok()?;
    loop {
        // SAFETY: caller guarantees `fd` is open and `buf[..len]` is writable.
        let n = unsafe { libc::pread(fd, buf, len, off) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        return usize::try_from(n).ok();
    }
}

fn parse_and_verify_checked_envelope<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Option<T> {
    let env = serde_json::from_slice::<CheckedCacheEnvelope>(bytes).ok()?;
    if env.version != PROBE_CACHE_ENVELOPE_VERSION {
        return None;
    }
    let actual = hex::encode(Sha256::digest(env.payload.as_bytes()));
    if actual != env.sha256 {
        return None;
    }
    serde_json::from_str::<T>(&env.payload).ok()
}

pub(crate) fn read_checked_cache<T: for<'de> Deserialize<'de>>(
    dirs: &[Utf8PathBuf],
    key: &str,
) -> Option<T> {
    read_checked_cache_with_path(dirs, key).map(|(entry, _)| entry)
}

#[cfg(unix)]
fn drain_pread_tail_unix(fd: libc::c_int, out: &mut Vec<u8>, mut offset: u64) -> bool {
    loop {
        out.reserve(32 * 1024);
        let spare = out.spare_capacity_mut();
        let req = spare.len().min(64 * 1024);
        let Some(n) = pread_once_unix(fd, spare.as_mut_ptr().cast::<libc::c_void>(), req, offset)
        else {
            return false;
        };
        if n == 0 {
            return true;
        }
        // SAFETY: kernel initialized the first `n` bytes of `spare`.
        unsafe {
            let new_len = out.len() + n;
            out.set_len(new_len);
        }
        offset = offset.saturating_add(n as u64);
    }
}

#[cfg(target_os = "linux")]
fn open_ro_nonblock_at_linux(
    dir_fd: libc::c_int,
    fname: &str,
) -> Result<std::fs::File, libc::c_int> {
    use std::os::unix::io::FromRawFd as _;

    let bytes = fname.as_bytes();
    if bytes.is_empty() || bytes.contains(&0) || bytes.contains(&b'/') {
        return Err(libc::EINVAL);
    }
    let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let fd = fs_cache::with_stack_cstr(bytes, |c_name| {
        // SAFETY: `dir_fd` is an open directory fd and `c_name` is a valid NUL-terminated C string.
        unsafe { libc::openat(dir_fd, c_name.as_ptr(), flags) }
    })
    .unwrap_or(-1);
    if fd < 0 {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL));
    }
    // SAFETY: `fd` is a freshly opened owned descriptor; `File` closes on drop.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

pub(crate) fn read_checked_cache_with_path<T: for<'de> Deserialize<'de>>(
    dirs: &[Utf8PathBuf],
    key: &str,
) -> Option<(T, Utf8PathBuf)> {
    let fname = format!("{key}.json");
    for dir in dirs {
        let path = dir.join(&fname);
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd as _;

            #[cfg(target_os = "linux")]
            let file = if !fname.contains('/')
                && let Some(dir_fd) = fs_cache::lookup_wave_bucket_dir_fd(dir.as_std_path())
            {
                match open_ro_nonblock_at_linux(dir_fd.0, &fname) {
                    Ok(f) => Some(f),
                    Err(libc::ENOENT) => None,
                    Err(libc::EBADF | libc::ENOTDIR | libc::ESTALE) => {
                        fs_cache::evict_wave_bucket_dir_fd(dir.as_std_path());
                        open_ro_nonblock_unix(path.as_std_path())
                    }
                    Err(_) => None,
                }
            } else if matches!(
                fs_cache::lookup_snapshot_wave_lstat(dir.as_std_path()),
                PlanSnapshotLstat::Enoent
            ) || dir.as_std_path().parent().is_some_and(|p| {
                matches!(
                    fs_cache::lookup_snapshot_wave_lstat(p),
                    PlanSnapshotLstat::Enoent
                )
            }) {
                None
            } else {
                open_ro_nonblock_unix(path.as_std_path())
            };
            #[cfg(not(target_os = "linux"))]
            let file = open_ro_nonblock_unix(path.as_std_path());

            let Some(file) = file else {
                continue;
            };
            #[cfg(target_os = "linux")]
            fs_cache::record_verified_dir_chain(dir.as_std_path());
            let fd = file.as_raw_fd();
            let mut stack_buf =
                std::mem::MaybeUninit::<[u8; CHECKED_CACHE_STACK_PREAD_CAP]>::uninit();
            let buf_ptr = stack_buf.as_mut_ptr().cast::<libc::c_void>();
            let Some(first_n) = pread_once_unix(fd, buf_ptr, CHECKED_CACHE_STACK_PREAD_CAP, 0)
            else {
                continue;
            };
            if first_n == 0 {
                continue;
            }
            // SAFETY: kernel initialized the first `first_n` bytes of `stack_buf`.
            let first_slice =
                unsafe { std::slice::from_raw_parts(buf_ptr.cast::<u8>().cast_const(), first_n) };
            if first_n < CHECKED_CACHE_STACK_PREAD_CAP {
                if let Some(entry) = parse_and_verify_checked_envelope::<T>(first_slice) {
                    return Some((entry, path));
                }
                // Confirm EOF before giving up in case of a rare short `pread`
                // on a non-local filesystem; corrupt `< 32 KiB` files hit `0`
                // and skip without allocating.
                let mut probe = [0u8; 1];
                let Some(more) = pread_once_unix(
                    fd,
                    probe.as_mut_ptr().cast::<libc::c_void>(),
                    1,
                    first_n as u64,
                ) else {
                    continue;
                };
                if more == 0 {
                    continue;
                }
                let mut out = Vec::with_capacity(first_n.saturating_add(32 * 1024));
                out.extend_from_slice(first_slice);
                out.push(probe[0]);
                if drain_pread_tail_unix(fd, &mut out, (first_n + 1) as u64)
                    && let Some(entry) = parse_and_verify_checked_envelope::<T>(&out)
                {
                    return Some((entry, path));
                }
                continue;
            }
            let mut out = Vec::with_capacity(64 * 1024);
            out.extend_from_slice(first_slice);
            if drain_pread_tail_unix(fd, &mut out, first_n as u64)
                && let Some(entry) = parse_and_verify_checked_envelope::<T>(&out)
            {
                return Some((entry, path));
            }
        }
        #[cfg(not(unix))]
        {
            let Ok(bytes_owned) = std::fs::read(&path) else {
                continue;
            };
            if let Some(entry) = parse_and_verify_checked_envelope::<T>(&bytes_owned) {
                return Some((entry, path));
            }
        }
    }
    None
}

const MAX_CREATED_CACHE_DIRS: usize = 512;

fn created_cache_dirs() -> &'static RwLock<FxHashSet<Utf8PathBuf>> {
    static DIRS: OnceLock<RwLock<FxHashSet<Utf8PathBuf>>> = OnceLock::new();
    DIRS.get_or_init(|| RwLock::new(FxHashSet::default()))
}

fn cache_dir_is_memoized(dir: &Utf8Path) -> bool {
    dir.as_std_path().is_absolute() && created_cache_dirs().read().is_ok_and(|g| g.contains(dir))
}

fn memoize_created_cache_dir(dir: &Utf8Path) {
    if !dir.as_std_path().is_absolute() {
        return;
    }
    if let Ok(mut g) = created_cache_dirs().write() {
        if g.len() >= MAX_CREATED_CACHE_DIRS && !g.contains(dir) {
            g.clear();
        }
        g.insert(dir.to_owned());
    }
}

fn evict_memoized_cache_dir(dir: &Utf8Path) {
    if let Ok(mut g) = created_cache_dirs().write() {
        g.remove(dir);
    }
}

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct AtomicTempGuard {
    path: Option<Utf8PathBuf>,
}

impl Drop for AtomicTempGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[cfg(target_os = "linux")]
struct DirFdTempGuard<'a> {
    dir_fd: libc::c_int,
    tmp_name: Option<&'a std::ffi::CStr>,
}

#[cfg(target_os = "linux")]
impl Drop for DirFdTempGuard<'_> {
    fn drop(&mut self) {
        if let Some(name) = self.tmp_name.take() {
            // SAFETY: `dir_fd` remains open for the lifetime of the guard and
            // `name` is a valid NUL-terminated C string.
            unsafe {
                libc::unlinkat(self.dir_fd, name.as_ptr(), 0);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn write_all_raw_fd_linux(fd: libc::c_int, mut buf: &[u8]) -> std::io::Result<()> {
    while !buf.is_empty() {
        // SAFETY: `fd` is an open writable fd and `buf` is valid for `buf.len()` bytes.
        let n = unsafe { libc::write(fd, buf.as_ptr().cast::<libc::c_void>(), buf.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "short write to cache temp file",
            ));
        }
        buf = &buf[n as usize..];
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn write_atomic_temp_file_dirfd_linux(
    dir: &Utf8Path,
    prefix: &str,
    bytes: &[u8],
    dest_name: &str,
    pid: u32,
) -> Result<std::io::Result<()>, ()> {
    use std::io::Write as _;

    let (mut dir_fd, mut was_cached) =
        if let Some(cached) = fs_cache::lookup_wave_bucket_dir_fd(dir.as_std_path()) {
            (cached, true)
        } else {
            match fs_cache::open_bucket_dir_fd_coalesced_linux(dir.as_std_path(), false) {
                Ok(fd) => (fd, false),
                Err(err) => {
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::EMFILE | libc::ENFILE | libc::ENOSYS | libc::EINVAL)
                    ) {
                        return Err(());
                    }
                    return Ok(Err(err));
                }
            }
        };

    let mut last_err = None;
    let mut attempt = 0usize;
    while attempt < 8 {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut stack_name = [0u8; 256];
        let mut cursor = std::io::Cursor::new(&mut stack_name[..255]);
        let formatted_len = if write!(&mut cursor, ".{prefix}-{pid}-{seq}.tmp").is_ok() {
            Some(cursor.position() as usize)
        } else {
            None
        };
        let owned_name;
        let tmp_bytes: &[u8] = if let Some(len) = formatted_len {
            &stack_name[..len]
        } else {
            owned_name = format!(".{prefix}-{pid}-{seq}.tmp");
            owned_name.as_bytes()
        };
        let Some(open_res) = fs_cache::with_stack_cstr(tmp_bytes, |tmp_cstr| {
            let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC;
            // SAFETY: `dir_fd.0` is an open directory fd and `tmp_cstr` is NUL-terminated.
            let fd = unsafe { libc::openat(dir_fd.0, tmp_cstr.as_ptr(), flags, 0o666) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut guard = DirFdTempGuard {
                dir_fd: dir_fd.0,
                tmp_name: Some(tmp_cstr),
            };
            let write_res = write_all_raw_fd_linux(fd, bytes);
            // SAFETY: `fd` is owned here and closed exactly once.
            let close_rc = unsafe { libc::close(fd) };
            write_res?;
            if close_rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let rename_res = fs_cache::with_stack_cstr(dest_name.as_bytes(), |dest_cstr| {
                // SAFETY: `dir_fd.0` is open and both `tmp_cstr` and `dest_cstr` are NUL-terminated.
                let rc = unsafe {
                    libc::renameat(dir_fd.0, tmp_cstr.as_ptr(), dir_fd.0, dest_cstr.as_ptr())
                };
                if rc == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            })
            .unwrap_or_else(|| Err(std::io::Error::from_raw_os_error(libc::EINVAL)));
            rename_res?;
            guard.tmp_name = None;
            Ok(())
        }) else {
            return Err(());
        };

        match open_res {
            Ok(()) => return Ok(Ok(())),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
                attempt += 1;
                continue;
            }
            Err(err) if was_cached && err.raw_os_error() == Some(libc::ENOENT) => {
                // Cached dir-fd may refer to a directory that was removed and
                // recreated mid-wave; evict and re-open once before failing.
                fs_cache::evict_verified_dir_prefix(dir.as_std_path());
                fs_cache::evict_wave_bucket_dir_fd(dir.as_std_path());
                was_cached = false;
                match fs_cache::open_bucket_dir_fd_linux(dir.as_std_path(), false) {
                    Ok(fresh) => {
                        dir_fd = fresh;
                        continue;
                    }
                    Err(reopen_err) => return Ok(Err(reopen_err)),
                }
            }
            Err(err) => return Ok(Err(err)),
        }
    }
    Ok(Err(last_err.unwrap_or_else(|| {
        std::io::Error::from(std::io::ErrorKind::AlreadyExists)
    })))
}

/// Atomically create a unique temporary file in `dir` (`O_CREAT | O_EXCL`,
/// zero `getrandom` syscalls), write `bytes`, and rename it onto `dest`.
pub(crate) fn write_atomic_temp_file_in(
    dir: &Utf8Path,
    prefix: &str,
    bytes: &[u8],
    dest: &Utf8Path,
) -> std::io::Result<()> {
    static PROCESS_PID: OnceLock<u32> = OnceLock::new();
    let pid = *PROCESS_PID.get_or_init(std::process::id);

    #[cfg(target_os = "linux")]
    if fs_cache::wave_potentially_active()
        && dest.parent() == Some(dir)
        && !prefix.is_empty()
        && !prefix.contains('/')
        && !prefix.contains('\0')
        && let Some(dest_name) = dest.file_name()
        && !dest_name.is_empty()
        && !dest_name.contains('/')
        && !dest_name.contains('\0')
        && let Ok(res) = write_atomic_temp_file_dirfd_linux(dir, prefix, bytes, dest_name, pid)
    {
        return res;
    }

    let mut last_err = None;
    for _ in 0..8 {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dir.join(format!(".{prefix}-{pid}-{seq}.tmp"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(mut file) => {
                let mut guard = AtomicTempGuard {
                    path: Some(tmp_path.clone()),
                };
                file.write_all(bytes)?;
                drop(file);
                std::fs::rename(&tmp_path, dest)?;
                guard.path = None;
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::from(std::io::ErrorKind::AlreadyExists)))
}

pub(crate) fn write_checked_cache<T: Serialize>(dirs: &[Utf8PathBuf], key: &str, entry: &T) {
    let _ = write_checked_cache_returning_path(dirs, key, entry);
}

pub(crate) fn write_checked_cache_returning_path<T: Serialize>(
    dirs: &[Utf8PathBuf],
    key: &str,
    entry: &T,
) -> Option<Utf8PathBuf> {
    let payload = serde_json::to_string(entry).ok()?;
    let sha256 = hex::encode(Sha256::digest(payload.as_bytes()));
    let envelope = CheckedCacheEnvelope {
        version: PROBE_CACHE_ENVELOPE_VERSION,
        sha256,
        payload,
    };
    let bytes = serde_json::to_vec(&envelope).ok()?;
    let fname = format!("{key}.json");
    for dir in dirs {
        let was_memoized = cache_dir_is_memoized(dir);
        #[cfg(target_os = "linux")]
        let known_missing = !was_memoized
            && fs_cache::lookup_wave_bucket_dir_fd(dir.as_std_path()).is_none()
            && (matches!(
                fs_cache::lookup_snapshot_wave_lstat(dir.as_std_path()),
                PlanSnapshotLstat::Enoent
            ) || dir.as_std_path().parent().is_some_and(|p| {
                fs_cache::is_wave_fresh_bucket_parent(p)
                    || matches!(
                        fs_cache::lookup_snapshot_wave_lstat(p),
                        PlanSnapshotLstat::Enoent
                    )
            }));
        #[cfg(not(target_os = "linux"))]
        let known_missing = false;

        let ensure_bucket_dir = |bucket_dir: &Utf8Path| -> bool {
            #[cfg(target_os = "linux")]
            {
                if fs_cache::wave_potentially_active() {
                    return fs_cache::ensure_bucket_dir_and_open_fd_linux(bucket_dir.as_std_path())
                        .is_ok();
                }
                if fs_cache::ensure_dir_all_coalesced_linux(bucket_dir.as_std_path()).is_err() {
                    return false;
                }
                fs_cache::evict_wave_enoent_ancestors(bucket_dir.as_std_path());
                true
            }
            #[cfg(not(target_os = "linux"))]
            {
                if std::fs::create_dir_all(bucket_dir).is_err() {
                    return false;
                }
                #[cfg(unix)]
                fs_cache::evict_wave_enoent_ancestors(bucket_dir.as_std_path());
                true
            }
        };

        let dest = dir.join(&fname);
        if known_missing {
            if !ensure_bucket_dir(dir) {
                continue;
            }
            memoize_created_cache_dir(dir);
            if write_atomic_temp_file_in(dir, "tmp-cache", &bytes, &dest).is_ok() {
                return Some(dest);
            }
            evict_memoized_cache_dir(dir);
            #[cfg(target_os = "linux")]
            {
                fs_cache::evict_verified_dir_prefix(dir.as_std_path());
                fs_cache::evict_wave_bucket_dir_fd(dir.as_std_path());
            }
            continue;
        }

        // Optimistically attempt atomic temp-file creation without calling
        // `create_dir_all` first so existing cache directories emit zero
        // `mkdir -> EEXIST` + `statx(is_dir)` syscalls; fall back to
        // `ensure_bucket_dir` only on `ENOENT`.
        match write_atomic_temp_file_in(dir, "tmp-cache", &bytes, &dest) {
            Ok(()) => {
                if !was_memoized {
                    memoize_created_cache_dir(dir);
                }
                #[cfg(target_os = "linux")]
                fs_cache::record_verified_dir_chain(dir.as_std_path());
                return Some(dest);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if was_memoized {
                    evict_memoized_cache_dir(dir);
                }
                #[cfg(target_os = "linux")]
                {
                    fs_cache::evict_verified_dir_prefix(dir.as_std_path());
                    fs_cache::evict_wave_bucket_dir_fd(dir.as_std_path());
                }
                if !ensure_bucket_dir(dir) {
                    continue;
                }
                memoize_created_cache_dir(dir);
                if write_atomic_temp_file_in(dir, "tmp-cache", &bytes, &dest).is_ok() {
                    return Some(dest);
                }
                evict_memoized_cache_dir(dir);
                #[cfg(target_os = "linux")]
                {
                    fs_cache::evict_verified_dir_prefix(dir.as_std_path());
                    fs_cache::evict_wave_bucket_dir_fd(dir.as_std_path());
                }
            }
            Err(_) => {
                if was_memoized {
                    evict_memoized_cache_dir(dir);
                }
                #[cfg(target_os = "linux")]
                {
                    fs_cache::evict_verified_dir_prefix(dir.as_std_path());
                    fs_cache::evict_wave_bucket_dir_fd(dir.as_std_path());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct SampleEntry {
        value: String,
        count: u32,
    }

    #[test]
    fn checked_cache_roundtrip_and_integrity_checks() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let dirs = vec![dir.clone()];
        let entry = SampleEntry {
            value: "ok".into(),
            count: 7,
        };
        let written = write_checked_cache_returning_path(&dirs, "sample", &entry).unwrap();
        assert_eq!(written, dir.join("sample.json"));

        let (got, path): (SampleEntry, Utf8PathBuf) =
            read_checked_cache_with_path(&dirs, "sample").unwrap();
        assert_eq!(got, entry);
        assert_eq!(path, written);

        // Tampering with the payload invalidates the SHA-256 envelope check.
        let mut raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&written).unwrap()).unwrap();
        assert_eq!(raw["version"], PROBE_CACHE_ENVELOPE_VERSION);
        raw["payload"] = serde_json::Value::String(r#"{"value":"evil","count":7}"#.into());
        std::fs::write(&written, serde_json::to_vec(&raw).unwrap()).unwrap();
        assert!(read_checked_cache::<SampleEntry>(&dirs, "sample").is_none());

        // Unsupported envelope version is rejected fail-closed.
        let payload = serde_json::to_string(&entry).unwrap();
        let bad_ver = CheckedCacheEnvelope {
            version: PROBE_CACHE_ENVELOPE_VERSION + 1,
            sha256: hex::encode(Sha256::digest(payload.as_bytes())),
            payload,
        };
        std::fs::write(&written, serde_json::to_vec(&bad_ver).unwrap()).unwrap();
        assert!(read_checked_cache::<SampleEntry>(&dirs, "sample").is_none());
    }

    #[test]
    fn probe_cache_disabled_respects_global_and_adapter_vars() {
        let env_none: ChildEnv = Some(vec![("PATH".into(), "/usr/bin".into())]);
        assert!(!probe_cache_disabled(&env_none, "VCI_TEST_PROBE_CACHE"));

        let env_adapter: ChildEnv = Some(vec![("VCI_TEST_PROBE_CACHE".into(), "0".into())]);
        assert!(probe_cache_disabled(&env_adapter, "VCI_TEST_PROBE_CACHE"));

        let env_global: ChildEnv = Some(vec![("VCI_PROBE_CACHE".into(), "0".into())]);
        assert!(probe_cache_disabled(&env_global, "VCI_TEST_PROBE_CACHE"));
    }

    #[test]
    fn external_cache_roots_exclude_working_tree_and_preserve_ordering() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        let xdg = base.join("xdg");
        let home = base.join("home");

        let env_ok: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
            ("HOME".into(), home.as_str().into()),
        ]);
        let probe = probe_cache_dirs(&repo, &repo, &env_ok, "bkt");
        assert_eq!(
            probe,
            vec![
                xdg.join("vci").join("bkt"),
                repo.join(".git").join("vci").join("bkt"),
                home.join(".cache").join("vci").join("bkt"),
            ]
        );

        let inside_xdg = repo.join("cache");
        let env_inside: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), inside_xdg.as_str().into()),
            ("HOME".into(), home.as_str().into()),
        ]);
        let probe_inside = probe_cache_dirs(&repo, &repo, &env_inside, "bkt");
        assert_eq!(
            probe_inside,
            vec![
                repo.join(".git").join("vci").join("bkt"),
                home.join(".cache").join("vci").join("bkt"),
            ]
        );
    }

    #[test]
    fn apply_env_clears_vci_out_and_describe_formats_argv() {
        let mut cmd = Command::new("go");
        cmd.args(["test", "./..."]);
        assert_eq!(describe(&cmd), "go test ./...");

        let env: ChildEnv = Some(vec![
            ("FOO".into(), "bar".into()),
            ("VCI_OUT".into(), "/should/be/removed".into()),
        ]);
        apply_env(&mut cmd, &env);
        let envs: BTreeMap<_, _> = cmd
            .get_envs()
            .map(|(k, v)| (k.to_os_string(), v.map(OsStr::to_os_string)))
            .collect();
        assert_eq!(
            envs.get(OsStr::new("FOO")),
            Some(&Some(OsString::from("bar")))
        );
        assert_eq!(envs.get(OsStr::new("VCI_OUT")), None);

        let mut cmd_inherit = Command::new("go");
        apply_env(&mut cmd_inherit, &None);
        let envs_inherit: BTreeMap<_, _> = cmd_inherit
            .get_envs()
            .map(|(k, v)| (k.to_os_string(), v.map(OsStr::to_os_string)))
            .collect();
        assert_eq!(envs_inherit.get(OsStr::new("VCI_OUT")), Some(&None));
    }

    #[test]
    fn hash_helpers_distinguish_present_and_absent_files_and_sort_env() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, b"hello").unwrap();

        let mut h1 = Sha256::new();
        hash_optional_file(&mut h1, "a", &f).unwrap();
        let mut h2 = Sha256::new();
        hash_optional_file(&mut h2, "a", &tmp.path().join("missing.txt")).unwrap();
        assert_ne!(h1.finalize(), h2.finalize());

        let env_a: ChildEnv = Some(vec![
            ("GO_B".into(), "2".into()),
            ("GO_A".into(), "1".into()),
            ("OTHER".into(), "x".into()),
        ]);
        let env_b: ChildEnv = Some(vec![
            ("GO_A".into(), "1".into()),
            ("GO_B".into(), "2".into()),
        ]);
        let mut ha = Sha256::new();
        let mut hb = Sha256::new();
        hash_env_matching(&mut ha, &env_a, |k| k.starts_with("GO_"));
        hash_env_matching(&mut hb, &env_b, |k| k.starts_with("GO_"));
        assert_eq!(ha.finalize(), hb.finalize());
    }

    #[test]
    fn shim_path_and_native_magic_detection() {
        assert!(looks_like_shim_path(
            Path::new("/home/u/.asdf/shims/go"),
            Path::new("/usr/bin/go")
        ));
        assert!(looks_like_shim_path(
            Path::new("/usr/bin/go"),
            Path::new("/opt/mise/bin/mise")
        ));
        assert!(!looks_like_shim_path(
            Path::new("/usr/bin/go"),
            Path::new("/usr/lib/go/bin/go")
        ));
        assert!(is_native_binary_magic(b"\x7fELF\x02\x01"));
        assert!(is_native_binary_magic(b"MZ\x90\x00"));
        assert!(!is_native_binary_magic(b"#!/bin/sh\n"));
    }

    #[cfg(unix)]
    #[test]
    fn find_git_repo_cache_hits_and_invalidates_on_mutations() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        let demo = repo.join("demo");
        let app_a = demo.join("app-a");
        let app_b = demo.join("app-b");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&app_a).unwrap();
        std::fs::create_dir_all(&app_b).unwrap();

        // Fresh temp dirs are inside the 1s racy window and must not be cached.
        let r0 = find_git_repo(&app_a).unwrap();
        assert_eq!(r0.root, repo);
        assert_eq!(r0.common_dir, repo.join(".git"));
        assert!(!fs_cache::is_git_dir_cached(&demo));
        assert!(!fs_cache::is_git_dir_cached(&repo));

        // Non-racy lookup populates shared ancestor (`demo`) and repo root (`repo`).
        let future_now = fs_cache::now_unix_secs().saturating_add(3600);
        let (r1, raw1) = fs_cache::find_git_repo_with_raw_root_at(&app_a, future_now);
        assert_eq!(r1.as_ref(), Some(&r0));
        assert_eq!(raw1.as_ref(), Some(&repo));
        assert!(fs_cache::is_git_dir_cached(&demo));
        assert!(fs_cache::is_git_dir_cached(&repo));

        // Sibling project under `demo/` hits the shared cached `demo` + `repo` entries.
        let (r2, _) = fs_cache::find_git_repo_with_raw_root_at(&app_b, future_now);
        assert_eq!(r2.as_ref(), Some(&r0));

        // Creating a closer `.git` inside `demo/` immediately invalidates `demo`'s cached NoDotGit.
        std::fs::create_dir_all(demo.join(".git")).unwrap();
        let r_closer = find_git_repo(&app_b).unwrap();
        assert_eq!(r_closer.root, demo);
        assert_eq!(r_closer.common_dir, demo.join(".git"));
        std::fs::remove_dir_all(demo.join(".git")).unwrap();

        // Re-seed non-racy cache, then add `commondir` inside `repo/.git` -> immediate invalidation.
        let (r3, _) = fs_cache::find_git_repo_with_raw_root_at(&app_a, future_now);
        assert_eq!(r3.as_ref(), Some(&r0));
        assert!(fs_cache::is_git_dir_cached(&repo));

        let shared_common = base.join("shared-common-git");
        std::fs::create_dir_all(&shared_common).unwrap();
        std::fs::write(repo.join(".git/commondir"), shared_common.as_str()).unwrap();
        let r_wt = find_git_repo(&app_a).unwrap();
        assert_eq!(r_wt.root, repo);
        assert_eq!(r_wt.common_dir, shared_common);

        // Removing `repo/.git` immediately flips lookup to None (or enclosing repo if any).
        std::fs::remove_dir_all(repo.join(".git")).unwrap();
        let r_gone = find_git_repo(&app_a);
        assert_ne!(r_gone.as_ref().map(|g| &g.root), Some(&repo));
    }

    #[cfg(unix)]
    #[test]
    fn find_git_repo_singleflight_coalesces_parallel_lookups() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        let demo = repo.join("demo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        let apps: Vec<Utf8PathBuf> = (0..6)
            .map(|i| {
                let d = demo.join(format!("app-{i}"));
                std::fs::create_dir_all(&d).unwrap();
                d
            })
            .collect();

        let future_now = fs_cache::now_unix_secs().saturating_add(3600);
        let barrier = std::sync::Barrier::new(apps.len());
        std::thread::scope(|sc| {
            let mut handles = Vec::new();
            for app in &apps {
                let b = &barrier;
                handles.push(sc.spawn(move || {
                    b.wait();
                    fs_cache::find_git_repo_with_raw_root_at(app, future_now)
                }));
            }
            for h in handles {
                let (got, raw) = h.join().unwrap();
                let g = got.unwrap();
                assert_eq!(g.root, repo);
                assert_eq!(g.common_dir, repo.join(".git"));
                assert_eq!(raw.as_ref(), Some(&repo));
            }
        });
        assert!(fs_cache::is_git_dir_cached(&demo));
        assert!(fs_cache::is_git_dir_cached(&repo));
    }

    #[cfg(unix)]
    #[test]
    fn canonicalize_and_containment_caches_invalidate_on_fs_mutations() {
        let _wave_lock = lock_plan_snapshot_test();
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let real_dir = base.join("real");
        let other_dir = base.join("other");
        let sym_dir = base.join("sym");
        std::fs::create_dir_all(&real_dir).unwrap();
        std::fs::create_dir_all(&other_dir).unwrap();
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();

        let future_now = fs_cache::now_unix_secs().saturating_add(3600);

        // Fresh temp dir is racy at real wall clock -> not cached.
        assert_eq!(canonicalize_utf8_cached(&real_dir).unwrap(), real_dir);
        assert!(!fs_cache::is_canon_cached(real_dir.as_std_path()));

        // Symlinked path is never cached even at future_now.
        assert_eq!(
            fs_cache::canonicalize_utf8_at(&sym_dir, future_now).unwrap(),
            real_dir
        );
        assert!(!fs_cache::is_canon_cached(sym_dir.as_std_path()));

        // Outside a wave, canonicalization never leaves stale cross-call entries
        // and immediately observes leaf symlink swaps.
        assert_eq!(
            fs_cache::canonicalize_utf8_at(&real_dir, future_now).unwrap(),
            real_dir
        );
        assert!(!fs_cache::is_wave_canon_cached(real_dir.as_std_path()));

        std::fs::remove_dir(&real_dir).unwrap();
        std::os::unix::fs::symlink(&other_dir, &real_dir).unwrap();
        assert_eq!(canonicalize_utf8_cached(&real_dir).unwrap(), other_dir);
        assert!(!fs_cache::is_wave_canon_cached(real_dir.as_std_path()));

        // Missing containment path caches under existing parent dir and
        // invalidates immediately when created as a symlink pointing elsewhere.
        let cache_parent = base.join("home_cache");
        std::fs::create_dir_all(&cache_parent).unwrap();
        let missing_vci = cache_parent.join("vci");
        let res1 = fs_cache::resolve_for_containment_at(&missing_vci, future_now).unwrap();
        assert_eq!(res1.resolved, missing_vci);
        assert!(res1.missing_under.is_some());
        assert!(fs_cache::is_containment_missing_cached(&missing_vci));

        // Second lookup hits missing-containment cache.
        let res2 = fs_cache::resolve_for_containment_at(&missing_vci, future_now).unwrap();
        assert_eq!(res2.resolved, missing_vci);

        // Creating `vci` as a symlink to `other_dir` immediately invalidates the cache.
        std::os::unix::fs::symlink(&other_dir, &missing_vci).unwrap();
        assert_eq!(resolve_for_containment(&missing_vci).unwrap(), other_dir);
        assert!(!fs_cache::is_containment_missing_cached(&missing_vci));
    }

    #[cfg(unix)]
    #[test]
    fn external_cache_roots_empty_bucket_and_late_symlink_bucket_guard() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        let home = base.join("home");
        std::fs::create_dir_all(home.join(".cache")).unwrap();

        let env: ChildEnv = Some(vec![("HOME".into(), home.as_str().into())]);
        let git = find_git_repo(&repo);
        let roots = ExternalCacheRoots::resolve(&repo, &repo, git.as_ref(), None, &env);

        // Empty bucket returns base without spurious trailing slash or rejection.
        let empty = roots.probe_dirs("");
        assert_eq!(
            empty,
            vec![
                repo.join(".git").join("vci"),
                home.join(".cache").join("vci"),
            ]
        );

        // Creating a symlink bucket pointing inside the working tree AFTER
        // `ExternalCacheRoots::resolve` must still be rejected fail-closed.
        std::fs::create_dir_all(repo.join("evil")).unwrap();
        std::fs::create_dir_all(home.join(".cache/vci")).unwrap();
        std::os::unix::fs::symlink(repo.join("evil"), home.join(".cache/vci/bkt")).unwrap();
        let after = roots.probe_dirs("bkt");
        assert_eq!(after, vec![repo.join(".git").join("vci").join("bkt")]);
    }

    #[cfg(unix)]
    #[test]
    fn native_binary_identity_cache_invalidates_on_mutations() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let bin1 = base.join("bin1");
        let bin2 = base.join("bin2");
        std::fs::create_dir_all(&bin1).unwrap();
        std::fs::create_dir_all(&bin2).unwrap();

        let exe1 = bin1.join("tool1");
        let exe2 = bin2.join("tool2");
        std::fs::write(&exe1, b"\x7fELF\x02\x01\x01\x00v2-binary-payload").unwrap();
        std::fs::set_permissions(&exe1, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&exe2, b"\x7fELF\x02\x01\x01\x00v1-binary-payload").unwrap();
        std::fs::set_permissions(&exe2, std::fs::Permissions::from_mode(0o755)).unwrap();

        let future_now = fs_cache::now_unix_secs() + 120;

        // `native_binary_identity_cached_at` caches regular file + symlink and
        // invalidates on overwrite or symlink retarget.
        let id1 = fs_cache::native_binary_identity_cached_at(&exe2, future_now).unwrap();
        let id2 = fs_cache::native_binary_identity_cached_at(&exe2, future_now).unwrap();
        assert_eq!(id1, id2);
        assert_eq!(native_binary_identity_at(&exe2).unwrap(), id1);

        std::thread::sleep(std::time::Duration::from_millis(25));
        std::fs::write(&exe2, b"\x7fELF\x02\x01\x01\x00v1-updated-longer-payload").unwrap();
        std::fs::set_permissions(&exe2, std::fs::Permissions::from_mode(0o755)).unwrap();
        let id3 = fs_cache::native_binary_identity_cached_at(&exe2, future_now).unwrap();
        assert_ne!(id3.edge_sha256, id1.edge_sha256);

        let link = bin1.join("tool-link");
        std::os::unix::fs::symlink(&exe2, &link).unwrap();
        let lid1 = fs_cache::native_binary_identity_cached_at(&link, future_now).unwrap();
        assert_eq!(Path::new(&lid1.canonical_path), exe2.as_path());
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&exe1, &link).unwrap();
        let lid2 = fs_cache::native_binary_identity_cached_at(&link, future_now).unwrap();
        assert_eq!(Path::new(&lid2.canonical_path), exe1.as_path());
    }

    #[cfg(unix)]
    #[test]
    fn commondir_cache_memoizes_and_invalidates_across_mutations_and_racy_window() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let git_dir = base.join("wt-git");
        let common_a = base.join("common-a");
        let common_b = base.join("common-b");
        std::fs::create_dir_all(&git_dir).unwrap();
        std::fs::create_dir_all(&common_a).unwrap();
        std::fs::create_dir_all(&common_b).unwrap();

        // Within the 1-second racy window, nothing is cached.
        let racy_now = fs_cache::now_unix_secs();
        assert_eq!(
            fs_cache::resolve_commondir_cached_at(&git_dir, None, racy_now),
            None
        );
        assert!(!fs_cache::is_commondir_cached(&git_dir));

        // Outside the racy window, absent commondir is cached.
        let future_now = racy_now + 120;
        assert_eq!(
            fs_cache::resolve_commondir_cached_at(&git_dir, None, future_now),
            None
        );
        assert!(fs_cache::is_commondir_cached(&git_dir));

        // Creating commondir changes parent dir mtime/ctime -> invalidates Absent cache.
        std::thread::sleep(std::time::Duration::from_millis(25));
        std::fs::write(git_dir.join("commondir"), "../common-a\n").unwrap();
        assert_eq!(
            fs_cache::resolve_commondir_cached_at(&git_dir, None, future_now),
            Some(git_dir.join("../common-a"))
        );
        assert!(fs_cache::is_commondir_cached(&git_dir));

        // Same-length in-place overwrite changes commondir mtime/ctime -> invalidates Present cache.
        std::thread::sleep(std::time::Duration::from_millis(25));
        std::fs::write(git_dir.join("commondir"), "../common-b\n").unwrap();
        assert_eq!(
            fs_cache::resolve_commondir_cached_at(&git_dir, None, future_now),
            Some(git_dir.join("../common-b"))
        );

        // Replacing commondir with a symlink -> invalidates and refuses to cache symlink.
        std::thread::sleep(std::time::Duration::from_millis(25));
        let real_target = base.join("commondir-target");
        std::fs::write(&real_target, format!("{common_a}\n")).unwrap();
        std::fs::remove_file(git_dir.join("commondir")).unwrap();
        std::os::unix::fs::symlink(&real_target, git_dir.join("commondir")).unwrap();
        assert_eq!(
            fs_cache::resolve_commondir_cached_at(&git_dir, None, future_now),
            Some(common_a.clone())
        );
        assert!(!fs_cache::is_commondir_cached(&git_dir));

        // Removing commondir -> returns None and caches Absent again.
        std::thread::sleep(std::time::Duration::from_millis(25));
        std::fs::remove_file(git_dir.join("commondir")).unwrap();
        assert_eq!(
            fs_cache::resolve_commondir_cached_at(&git_dir, None, future_now),
            None
        );
        assert!(fs_cache::is_commondir_cached(&git_dir));
    }

    #[cfg(unix)]
    #[test]
    fn find_git_repo_from_canonical_shares_dir_git_and_commondir_caches() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        let sub = repo.join("a/b");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&sub).unwrap();

        let future_now = fs_cache::now_unix_secs() + 120;
        let found = fs_cache::find_git_repo_from_canonical_at(&sub, future_now).unwrap();
        assert_eq!(found.root, repo);
        assert_eq!(found.raw_root, repo);
        assert_eq!(found.common_dir, repo.join(".git"));
        assert!(fs_cache::is_git_dir_cached(&repo));
        assert!(fs_cache::is_git_dir_cached(&sub));
        assert!(fs_cache::is_commondir_cached(&repo.join(".git")));
        assert!(fs_cache::is_canon_cached(repo.as_std_path()));

        // Worktree `.git` file + `commondir` resolves identically to `find_git_repo`.
        let wt_root = base.join("wt");
        let wt_git = repo.join(".git/worktrees/wt");
        std::fs::create_dir_all(&wt_root).unwrap();
        std::fs::create_dir_all(&wt_git).unwrap();
        std::fs::write(wt_root.join(".git"), format!("gitdir: {wt_git}\n")).unwrap();
        std::fs::write(wt_git.join("commondir"), "../..\n").unwrap();

        let wt_found = fs_cache::find_git_repo_from_canonical_at(&wt_root, future_now).unwrap();
        assert_eq!(wt_found.root, wt_root);
        assert_eq!(wt_found.common_dir, repo.join(".git"));
        assert!(fs_cache::is_commondir_cached(&wt_git));
        assert_eq!(
            find_git_repo_from_canonical(&wt_root),
            find_git_repo(&wt_root)
        );
    }

    #[cfg(unix)]
    #[test]
    fn canonicalize_handles_symlink_prefix_ancestor_swap_dotdot_trailing_slash_and_eloop() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();

        let parent = base.join("parent");
        let child = parent.join("child");
        let nested = child.join("nested");
        let file = nested.join("leaf.txt");
        let moved_parent = base.join("parent_moved");
        let sym_prefix = base.join("sym_prefix");
        let sym_nested = base.join("sym_nested");
        let dangling = base.join("dangling");
        let loop_a = base.join("loop_a");
        let loop_b = base.join("loop_b");

        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(&file, b"hello").unwrap();
        std::os::unix::fs::symlink(&parent, &sym_prefix).unwrap();
        std::os::unix::fs::symlink(&nested, &sym_nested).unwrap();
        std::os::unix::fs::symlink(base.join("does_not_exist"), &dangling).unwrap();
        std::os::unix::fs::symlink(&loop_b, &loop_a).unwrap();
        std::os::unix::fs::symlink(&loop_a, &loop_b).unwrap();

        let check_both = |p: &Path, expected: &Path| {
            assert_eq!(
                canonicalize_path_cached(p).unwrap(),
                expected,
                "canonicalize_path_cached mismatch for {p:?}"
            );
            assert_eq!(
                fs_cache::resolve_canonical_componentwise(p, false).unwrap(),
                expected,
                "componentwise mismatch for {p:?}"
            );
        };

        // 1. Symlink prefix resolution.
        check_both(
            sym_prefix.join("child/nested/leaf.txt").as_std_path(),
            file.as_std_path(),
        );

        // 2. `..` traversal after symlink resolves relative to the symlink target,
        //    NOT the symlink's parent directory.
        check_both(sym_nested.join("..").as_std_path(), child.as_std_path());
        check_both(
            sym_nested.join("../nested/./leaf.txt").as_std_path(),
            file.as_std_path(),
        );

        // 3. Trailing slash on directory strips trailing slash; on file returns ENOTDIR.
        let dir_with_slash = PathBuf::from(format!("{nested}/"));
        check_both(&dir_with_slash, nested.as_std_path());
        let file_with_slash = PathBuf::from(format!("{file}/"));
        assert_eq!(
            canonicalize_path_cached(&file_with_slash)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOTDIR)
        );
        assert_eq!(
            fs_cache::resolve_canonical_componentwise(&file_with_slash, false)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOTDIR)
        );

        // 4. Dangling symlink returns ENOENT; symlink loop returns ELOOP.
        assert_eq!(
            canonicalize_path_cached(dangling.as_std_path())
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(
            fs_cache::resolve_canonical_componentwise(dangling.as_std_path(), false)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(
            canonicalize_path_cached(loop_a.as_std_path())
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ELOOP)
        );
        assert_eq!(
            fs_cache::resolve_canonical_componentwise(loop_a.as_std_path(), false)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ELOOP)
        );

        // 5. Ancestor symlink swap invalidation: rename `parent` -> `parent_moved`
        //    and replace `parent` with a symlink to `parent_moved`. Both resolvers
        //    must observe the new canonical ancestor immediately.
        assert_eq!(
            canonicalize_path_cached(child.as_std_path()).unwrap(),
            child.as_std_path()
        );
        std::fs::rename(&parent, &moved_parent).unwrap();
        std::os::unix::fs::symlink(&moved_parent, &parent).unwrap();
        let expected_moved = moved_parent.join("child/nested/leaf.txt");
        check_both(
            parent.join("child/nested/leaf.txt").as_std_path(),
            expected_moved.as_std_path(),
        );
    }

    #[cfg(unix)]
    #[test]
    fn canonicalize_wave_prefix_memoization_evicts_on_drop_isolates_scopes_and_respects_recheck() {
        let _wave_lock = lock_plan_snapshot_test();
        let tmp_a = tempfile::tempdir().unwrap();
        let tmp_b = tempfile::tempdir().unwrap();
        let base_a = Utf8PathBuf::from_path_buf(tmp_a.path().canonicalize().unwrap()).unwrap();
        let base_b = Utf8PathBuf::from_path_buf(tmp_b.path().canonicalize().unwrap()).unwrap();

        let demo_a = base_a.join("demo");
        let ws1 = demo_a.join("ws1");
        let ws2 = demo_a.join("ws2");
        let ws_other = base_a.join("ws_other");
        let ws_sym = demo_a.join("ws_sym");
        let b_dir = base_b.join("app");
        std::fs::create_dir_all(&ws1).unwrap();
        std::fs::create_dir_all(&ws2).unwrap();
        std::fs::create_dir_all(&ws_other).unwrap();
        std::fs::create_dir_all(&b_dir).unwrap();
        std::os::unix::fs::symlink(&ws_other, &ws_sym).unwrap();

        let guard_b = CanonWaveGuard::enter(vec![base_b.as_std_path().to_path_buf()]);
        {
            let _guard_a = CanonWaveGuard::enter(vec![base_a.as_std_path().to_path_buf()]);

            // First call seeds `ws1` and its ancestor `demo_a`.
            assert_eq!(canonicalize_utf8_cached(&ws1).unwrap(), ws1);
            assert!(fs_cache::is_wave_canon_cached(ws1.as_std_path()));
            assert!(fs_cache::is_wave_canon_cached(demo_a.as_std_path()));

            // Sibling hits the wave prefix `demo_a` and resolves via 1-component suffix check.
            assert_eq!(canonicalize_utf8_cached(&ws2).unwrap(), ws2);
            assert!(fs_cache::is_wave_canon_cached(ws2.as_std_path()));

            // Componentwise resolver also reuses wave prefixes cleanly.
            assert_eq!(
                fs_cache::resolve_canonical_componentwise(ws2.as_std_path(), true).unwrap(),
                ws2.as_std_path()
            );

            // Symlinked sibling under a wave-cached prefix still resolves its target.
            assert_eq!(canonicalize_utf8_cached(&ws_sym).unwrap(), ws_other);
            assert_eq!(
                fs_cache::resolve_canonical_componentwise(ws_sym.as_std_path(), true).unwrap(),
                ws_other.as_std_path()
            );

            // `CanonWaveGuard::recheck_bypass` bypasses wave prefix cache on the
            // current thread (`VCI_PLAN_RECHECK=1` semantics).
            std::fs::remove_dir(&ws2).unwrap();
            std::os::unix::fs::symlink(&ws_other, &ws2).unwrap();
            {
                let _recheck = CanonWaveGuard::recheck_bypass();
                assert_eq!(canonicalize_utf8_cached(&ws2).unwrap(), ws_other);
            }

            // Scope B path caches under `guard_b`.
            assert_eq!(canonicalize_utf8_cached(&b_dir).unwrap(), b_dir);
            assert!(fs_cache::is_wave_canon_cached(b_dir.as_std_path()));
        }

        // Dropping `_guard_a` immediately evicts all `base_a` prefixes while
        // preserving `guard_b`'s entries.
        assert!(!fs_cache::is_wave_canon_cached(ws1.as_std_path()));
        assert!(!fs_cache::is_wave_canon_cached(ws2.as_std_path()));
        assert!(!fs_cache::is_wave_canon_cached(demo_a.as_std_path()));
        assert!(fs_cache::is_wave_canon_cached(b_dir.as_std_path()));

        // Post-drop lookup observes the swapped symlink immediately.
        assert_eq!(canonicalize_utf8_cached(&ws2).unwrap(), ws_other);

        drop(guard_b);
        assert!(!fs_cache::is_wave_canon_cached(b_dir.as_std_path()));
    }

    #[test]
    fn read_checked_cache_handles_small_large_empty_corrupt_and_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let dirs = vec![dir.clone()];

        // Small entry (< 16 KiB stack buffer fast path).
        let small = SampleEntry {
            value: "small-payload".into(),
            count: 7,
        };
        write_checked_cache(&dirs, "small", &small);
        assert_eq!(
            read_checked_cache::<SampleEntry>(&dirs, "small"),
            Some(small)
        );

        // Large entry (> 24 KiB heap fallback `read_to_end` path).
        let large = SampleEntry {
            value: "x".repeat(24 * 1024),
            count: 99,
        };
        write_checked_cache(&dirs, "large", &large);
        assert_eq!(
            read_checked_cache::<SampleEntry>(&dirs, "large"),
            Some(large)
        );

        // Empty file, corrupt JSON, and directory at `<key>.json` all return None.
        std::fs::write(dir.join("empty.json"), b"").unwrap();
        std::fs::write(dir.join("corrupt.json"), b"{not valid json").unwrap();
        std::fs::create_dir(dir.join("as_dir.json")).unwrap();
        assert_eq!(read_checked_cache::<SampleEntry>(&dirs, "empty"), None);
        assert_eq!(read_checked_cache::<SampleEntry>(&dirs, "corrupt"), None);
        assert_eq!(read_checked_cache::<SampleEntry>(&dirs, "as_dir"), None);
    }

    #[test]
    fn native_binary_identity_and_file_uses_fstat_and_matches_edge_hashes() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();

        // Small ELF (< 4096 B): head-only hash, no tail read.
        let small_path = dir.join("small_elf");
        let mut small_bytes = b"\x7fELF".to_vec();
        small_bytes.extend_from_slice(&[0x5Au8; 512]);
        std::fs::write(&small_path, &small_bytes).unwrap();

        let (small_id, small_file) = native_binary_identity_and_file(&small_path).unwrap();
        let small_meta = small_file.metadata().unwrap();
        assert_eq!(small_id.canonical_path, small_path.to_string_lossy());
        assert_eq!(small_id.stat, stat_fingerprint_from_meta(&small_meta));
        assert_eq!(
            small_id.edge_sha256,
            hex::encode(Sha256::digest(&small_bytes))
        );

        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd as _;
            let st = fstat_fd_linux(small_file.as_raw_fd()).unwrap();
            assert_eq!(
                stat_fingerprint_from_libc_stat(&st),
                stat_fingerprint_from_meta(&small_meta)
            );
        }

        // Large ELF (> 8192 B): hashes first 4096 B + last 4096 B.
        let large_path = dir.join("large_elf");
        let mut large_bytes = b"\x7fELF".to_vec();
        large_bytes.extend_from_slice(&[0x11u8; 4092]);
        large_bytes.extend_from_slice(&[0x22u8; 3000]);
        large_bytes.extend_from_slice(&[0x33u8; 4096]);
        std::fs::write(&large_path, &large_bytes).unwrap();

        let (large_id, large_file) = native_binary_identity_and_file(&large_path).unwrap();
        let large_meta = large_file.metadata().unwrap();
        assert_eq!(large_id.stat, stat_fingerprint_from_meta(&large_meta));
        let mut expected_h = Sha256::new();
        expected_h.update(&large_bytes[..4096]);
        expected_h.update(&large_bytes[large_bytes.len() - 4096..]);
        assert_eq!(large_id.edge_sha256, hex::encode(expected_h.finalize()));

        // Non-binary files and directories must return None.
        let script_path = dir.join("script.sh");
        std::fs::write(&script_path, b"#!/bin/sh\necho hi\n").unwrap();
        assert!(native_binary_identity_and_file(&script_path).is_none());
        assert!(native_binary_identity_and_file(&dir).is_none());
    }

    #[test]
    fn env_var_pub_reads_override_and_missing_keys() {
        let env: ChildEnv = Some(vec![
            ("FOO".into(), "bar".into()),
            ("EMPTY".into(), "".into()),
        ]);
        assert_eq!(env_var_pub(&env, "FOO"), Some(OsString::from("bar")));
        assert_eq!(env_var_pub(&env, "EMPTY"), Some(OsString::from("")));
        assert_eq!(env_var_pub(&env, "MISSING_VCI_KEY_XYZ"), None);
    }

    #[cfg(unix)]
    #[test]
    fn canon_wave_cross_thread_sharing_and_drop_eviction() {
        let _wave_lock = lock_plan_snapshot_test();
        let tmp_owned = tempfile::tempdir().unwrap();
        let tmp_unowned = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp_owned.path().canonicalize().unwrap()).unwrap();
        let unowned_base =
            Utf8PathBuf::from_path_buf(tmp_unowned.path().canonicalize().unwrap()).unwrap();

        let demo = base.join("demo");
        let other = base.join("other");
        std::fs::create_dir_all(&demo).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        let subdirs: Vec<Utf8PathBuf> = (0..6)
            .map(|i| {
                let d = demo.join(format!("pkg-{i}"));
                std::fs::create_dir_all(&d).unwrap();
                d
            })
            .collect();
        let unowned_dir = unowned_base.join("isolated");
        std::fs::create_dir_all(&unowned_dir).unwrap();

        {
            let _guard = CanonWaveGuard::enter(vec![base.as_std_path().to_path_buf()]);
            let barrier = std::sync::Barrier::new(subdirs.len());
            std::thread::scope(|sc| {
                let mut handles = Vec::new();
                for dir in &subdirs {
                    let b = &barrier;
                    let unowned = &unowned_dir;
                    handles.push(sc.spawn(move || {
                        b.wait();
                        let c = canonicalize_utf8_cached(dir).unwrap();
                        assert_eq!(&c, dir);
                        #[cfg(target_os = "linux")]
                        {
                            let (meta, sc_path) =
                                stat_and_canonicalize_path_linux(dir.as_std_path()).unwrap();
                            assert!(meta.is_dir());
                            assert_eq!(sc_path, dir.as_std_path());
                        }
                        // Unowned tempdir outside the wave root must never be cached.
                        assert_eq!(canonicalize_utf8_cached(unowned).unwrap(), *unowned);
                        assert!(!fs_cache::is_wave_canon_cached(unowned.as_std_path()));
                    }));
                }
                for h in handles {
                    h.join().unwrap();
                }
            });

            // Worker threads populated the wave cache shared with the main thread.
            assert!(fs_cache::is_wave_canon_cached(demo.as_std_path()));
            for dir in &subdirs {
                assert!(fs_cache::is_wave_canon_cached(dir.as_std_path()));
                #[cfg(target_os = "linux")]
                assert!(fs_cache::is_wave_stat_canon_cached(dir.as_std_path()));
            }
            assert!(!fs_cache::is_wave_canon_cached(unowned_dir.as_std_path()));
        }

        // Guard drop immediately evicts all owned entries across prefixes and stat_canon.
        assert!(!fs_cache::is_wave_canon_cached(demo.as_std_path()));
        for dir in &subdirs {
            assert!(!fs_cache::is_wave_canon_cached(dir.as_std_path()));
            #[cfg(target_os = "linux")]
            assert!(!fs_cache::is_wave_stat_canon_cached(dir.as_std_path()));
        }

        // Post-drop symlink swap is observed immediately.
        std::fs::remove_dir(&subdirs[0]).unwrap();
        std::os::unix::fs::symlink(&other, &subdirs[0]).unwrap();
        assert_eq!(canonicalize_utf8_cached(&subdirs[0]).unwrap(), other);
    }

    #[cfg(unix)]
    #[test]
    fn canon_wave_nested_scope_drop_generation_isolation_and_symlink_swap() {
        let _wave_lock = lock_plan_snapshot_test();
        let tmp_outer = tempfile::tempdir().unwrap();
        let tmp_inner = tempfile::tempdir().unwrap();
        let outer_base = tmp_outer.path().canonicalize().unwrap();
        let inner_base = tmp_inner.path().canonicalize().unwrap();

        let outer_dir = outer_base.join("outer_pkg");
        let inner_dir = inner_base.join("inner_pkg");
        let swap_target = outer_base.join("swap_target");
        std::fs::create_dir_all(&outer_dir).unwrap();
        std::fs::create_dir_all(&inner_dir).unwrap();
        std::fs::create_dir_all(&swap_target).unwrap();

        let wave1_token = {
            let _outer = CanonWaveGuard::enter(vec![outer_base.clone()]);
            assert_eq!(canonicalize_path_cached(&outer_dir).unwrap(), outer_dir);
            assert!(fs_cache::is_wave_canon_cached(&outer_dir));

            {
                let _inner = CanonWaveGuard::enter(vec![inner_base.clone()]);
                assert_eq!(canonicalize_path_cached(&inner_dir).unwrap(), inner_dir);
                assert!(fs_cache::is_wave_canon_cached(&inner_dir));
                assert!(fs_cache::is_wave_canon_cached(&outer_dir));
            }

            // Inner scope drop evicts inner_base while preserving outer_base.
            assert!(!fs_cache::is_wave_canon_cached(&inner_dir));
            assert!(fs_cache::is_wave_canon_cached(&outer_dir));
            fs_cache::wave_owner_token_for(&outer_dir).unwrap()
        };

        // Outer scope drop evicts outer_base and invalidates Wave 1's owner token.
        assert!(!fs_cache::is_wave_canon_cached(&outer_dir));
        assert_eq!(fs_cache::wave_owner_token_for(&outer_dir), None);

        // Swap outer_dir to a symlink before starting Wave 2.
        std::fs::remove_dir(&outer_dir).unwrap();
        std::os::unix::fs::symlink(&swap_target, &outer_dir).unwrap();

        let _wave2 = CanonWaveGuard::enter(vec![outer_base]);
        assert_ne!(
            fs_cache::wave_owner_token_for(&outer_dir),
            Some(wave1_token)
        );
        // A stale write carrying Wave 1's owner token must be rejected.
        fs_cache::record_wave_canonical_prefixes(Some(&outer_dir), &outer_dir, Some(wave1_token));
        assert!(!fs_cache::is_wave_canon_cached(&outer_dir));

        // Wave 2 resolves the swapped symlink cleanly and caches the new target.
        assert_eq!(canonicalize_path_cached(&outer_dir).unwrap(), swap_target);
        assert!(fs_cache::is_wave_canon_cached(&outer_dir));
    }

    #[cfg(unix)]
    #[test]
    fn canon_wave_negative_enoent_memoization_and_post_drop_reprobe() {
        let _wave_lock = lock_plan_snapshot_test();
        let tmp = tempfile::tempdir().unwrap();
        let tmp_unowned = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let unowned_base = tmp_unowned.path().canonicalize().unwrap();

        let missing_dir = base.join("missing_dir");
        let missing_leaf = missing_dir.join("leaf.txt");
        let missing_sibling = missing_dir.join("other.txt");
        let unowned_missing = unowned_base.join("absent.txt");
        let cache_dir = base.join("xdg_vci_bkt");

        {
            let _guard = CanonWaveGuard::enter(vec![base.clone()]);

            // Worker thread probes absent paths -> memoized in wave enoent set.
            std::thread::scope(|sc| {
                sc.spawn(|| {
                    assert_eq!(
                        canonicalize_path_cached(&missing_dir).unwrap_err().kind(),
                        std::io::ErrorKind::NotFound
                    );
                    assert_eq!(
                        canonicalize_path_cached(&cache_dir).unwrap_err().kind(),
                        std::io::ErrorKind::NotFound
                    );
                    assert_eq!(
                        canonicalize_path_cached(&unowned_missing)
                            .unwrap_err()
                            .kind(),
                        std::io::ErrorKind::NotFound
                    );
                })
                .join()
                .unwrap();
            });

            assert!(fs_cache::is_wave_enoent_cached(&missing_dir));
            assert!(fs_cache::is_wave_enoent_cached(&cache_dir));
            assert!(!fs_cache::is_wave_enoent_cached(&unowned_missing));

            // Create `missing_dir/leaf.txt` while the wave is still active.
            std::fs::create_dir_all(&missing_dir).unwrap();
            std::fs::write(&missing_leaf, b"created").unwrap();

            // Active wave serves negative ENOENT for the cached dir and its descendants
            // across worker threads without re-probing.
            std::thread::scope(|sc| {
                sc.spawn(|| {
                    assert_eq!(
                        canonicalize_path_cached(&missing_dir).unwrap_err().kind(),
                        std::io::ErrorKind::NotFound
                    );
                    assert_eq!(
                        canonicalize_path_cached(&missing_leaf).unwrap_err().kind(),
                        std::io::ErrorKind::NotFound
                    );
                    assert_eq!(
                        canonicalize_path_cached(&missing_sibling)
                            .unwrap_err()
                            .kind(),
                        std::io::ErrorKind::NotFound
                    );
                })
                .join()
                .unwrap();
            });

            // `recheck_bypass` strictly bypasses negative ENOENT memoization.
            {
                let _recheck = CanonWaveGuard::recheck_bypass();
                assert_eq!(
                    canonicalize_path_cached(&missing_leaf).unwrap(),
                    missing_leaf
                );
            }

            // `write_checked_cache` evicts wave ENOENT entries for newly created cache dirs.
            let utf8_cache_dir = Utf8PathBuf::from_path_buf(cache_dir.clone()).unwrap();
            let entry = SampleEntry {
                value: "ok".into(),
                count: 1,
            };
            write_checked_cache(&[utf8_cache_dir], "k", &entry);
            assert!(!fs_cache::is_wave_enoent_cached(&cache_dir));
            assert_eq!(canonicalize_path_cached(&cache_dir).unwrap(), cache_dir);
        }

        // Guard drop clears ENOENT memoization so post-drop re-probe sees the created file.
        assert!(!fs_cache::is_wave_enoent_cached(&missing_dir));
        assert_eq!(
            canonicalize_path_cached(&missing_leaf).unwrap(),
            missing_leaf
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stat_and_canonicalize_path_linux_wave_hit_symlink_retarget_and_enoent() {
        use std::os::unix::fs::MetadataExt as _;

        let _wave_lock = lock_plan_snapshot_test();
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let dir = base.join("bin");
        let file_a = dir.join("a.bin");
        let file_b = dir.join("b.bin");
        let target_1 = base.join("target_1");
        let target_2 = base.join("target_2");
        let link = dir.join("tool_link");
        let absent = dir.join("absent.bin");

        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&file_a, b"alpha").unwrap();
        std::fs::write(&file_b, b"beta-longer").unwrap();
        std::fs::write(&target_1, b"target-one").unwrap();
        std::fs::write(&target_2, b"target-two-longer").unwrap();
        std::os::unix::fs::symlink(&target_1, &link).unwrap();

        {
            let _guard = CanonWaveGuard::enter(vec![base.clone()]);

            // First call populates `prefixes` and `stat_canon`.
            let (m1, c1) = stat_and_canonicalize_path_linux(&file_a).unwrap();
            assert_eq!(c1, file_a);
            assert_eq!(m1.len(), 5);
            assert!(fs_cache::is_wave_stat_canon_cached(&file_a));
            assert!(fs_cache::is_wave_canon_cached(&dir));

            // Repeat call hits 1-syscall wave fast path and matches metadata.
            let (m2, c2) = stat_and_canonicalize_path_linux(&file_a).unwrap();
            assert_eq!(c2, file_a);
            assert_eq!(m2.ino(), m1.ino());
            assert_eq!(m2.len(), m1.len());

            // Sibling hits cached parent `dir` (1-syscall suffix fast path) from a worker thread.
            std::thread::scope(|sc| {
                sc.spawn(|| {
                    let (mb, cb) = stat_and_canonicalize_path_linux(&file_b).unwrap();
                    assert_eq!(cb, file_b);
                    assert_eq!(mb.len(), 11);
                })
                .join()
                .unwrap();
            });
            assert!(fs_cache::is_wave_stat_canon_cached(&file_b));

            // Symlink resolution caches `(target_1, target_fp)` and confirms live stat on hit.
            let (ml1, cl1) = stat_and_canonicalize_path_linux(&link).unwrap();
            assert_eq!(cl1, target_1);
            assert_eq!(ml1.len(), 10);
            let (ml2, cl2) = stat_and_canonicalize_path_linux(&link).unwrap();
            assert_eq!(cl2, target_1);
            assert_eq!(ml2.ino(), ml1.ino());

            // Mid-wave symlink retarget to a different target inode is detected immediately.
            std::fs::remove_file(&link).unwrap();
            std::os::unix::fs::symlink(&target_2, &link).unwrap();
            let (ml3, cl3) = stat_and_canonicalize_path_linux(&link).unwrap();
            assert_eq!(cl3, target_2);
            assert_eq!(ml3.len(), 17);

            // Mid-wave regular-file-to-symlink swap is detected immediately via lstat.
            std::fs::remove_file(&file_a).unwrap();
            std::os::unix::fs::symlink(&target_2, &file_a).unwrap();
            let (ma_swapped, ca_swapped) = stat_and_canonicalize_path_linux(&file_a).unwrap();
            assert_eq!(ca_swapped, target_2);
            assert_eq!(ma_swapped.ino(), ml3.ino());

            // Missing path is negatively memoized in the wave and bypassed under recheck.
            assert_eq!(
                stat_and_canonicalize_path_linux(&absent)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::NotFound
            );
            assert!(fs_cache::is_wave_enoent_cached(&absent));

            std::fs::write(&absent, b"now-present").unwrap();
            assert_eq!(
                stat_and_canonicalize_path_linux(&absent)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::NotFound
            );
            {
                let _recheck = CanonWaveGuard::recheck_bypass();
                let (m_recheck, c_recheck) = stat_and_canonicalize_path_linux(&absent).unwrap();
                assert_eq!(c_recheck, absent);
                assert_eq!(m_recheck.len(), 11);
            }
        }

        // Post-drop re-probe immediately sees the newly created file and evicts `stat_canon`.
        assert!(!fs_cache::is_wave_stat_canon_cached(&file_b));
        assert!(!fs_cache::is_wave_enoent_cached(&absent));
        let (m_post, c_post) = stat_and_canonicalize_path_linux(&absent).unwrap();
        assert_eq!(c_post, absent);
        assert_eq!(m_post.len(), 11);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_opath_linux_stack_fast_path_long_path_heap_fallback_and_nul_rejection() {
        use std::os::unix::ffi::OsStrExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();

        // 1. Short path (< OPATH_STACK_BUF_LEN): stack buffer fast path.
        let short_file = base.join("short.txt");
        std::fs::write(&short_file, b"ok").unwrap();
        assert!(short_file.as_os_str().as_bytes().len() < fs_cache::OPATH_STACK_BUF_LEN);
        let fd_short = fs_cache::open_opath_linux(&short_file).unwrap();
        assert_eq!(
            fs_cache::readlink_proc_self_fd(fd_short.0).as_deref(),
            Some(short_file.as_path())
        );

        // 2. Long path (> OPATH_STACK_BUF_LEN, < PATH_MAX): heap CString fallback.
        let mut long_dir = base.clone();
        while long_dir.as_os_str().as_bytes().len() <= fs_cache::OPATH_STACK_BUF_LEN + 64 {
            long_dir.push("seg_0123456789abcdef0123456789abcdef");
        }
        std::fs::create_dir_all(&long_dir).unwrap();
        let long_file = long_dir.join("deep_leaf.txt");
        std::fs::write(&long_file, b"deep").unwrap();
        assert!(long_file.as_os_str().as_bytes().len() > fs_cache::OPATH_STACK_BUF_LEN);

        let fd_long = fs_cache::open_opath_linux(&long_file).unwrap();
        assert_eq!(
            fs_cache::readlink_proc_self_fd(fd_long.0).as_deref(),
            Some(long_file.as_path())
        );
        assert_eq!(canonicalize_path_cached(&long_file).unwrap(), long_file);
        let (long_meta, long_canon) = stat_and_canonicalize_path_linux(&long_file).unwrap();
        assert_eq!(long_canon, long_file);
        assert_eq!(long_meta.len(), 4);

        // 3. Exact stack boundary lengths (OPATH_STACK_BUF_LEN - 1 and OPATH_STACK_BUF_LEN),
        //    using multi-component paths so every filename stays well under NAME_MAX (255).
        for target_len in [
            fs_cache::OPATH_STACK_BUF_LEN - 1,
            fs_cache::OPATH_STACK_BUF_LEN,
        ] {
            let mut p = base.to_string_lossy().into_owned();
            while p.len() < target_len {
                p.push('/');
                let rem = target_len - p.len();
                let seg_len = rem.min(32);
                for _ in 0..seg_len {
                    p.push('a');
                }
            }
            assert_eq!(p.len(), target_len);
            let err = fs_cache::open_opath_linux(Path::new(&p))
                .err()
                .flatten()
                .expect("boundary missing path must return OS error, not None");
            assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        }

        // 4. Interior NUL byte returns Err(None); empty path returns Err(Some(ENOENT)).
        let with_nul = OsStr::from_bytes(b"/tmp/bad\0path");
        assert!(matches!(
            fs_cache::open_opath_linux(Path::new(with_nul)),
            Err(None)
        ));
        let empty_err = fs_cache::open_opath_linux(Path::new(""))
            .err()
            .flatten()
            .expect("empty path must return ENOENT");
        assert_eq!(empty_err.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn checked_cache_dir_memo_recovers_after_external_removal_and_file_replacement() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let primary = base.join("nested").join("cache_dir");
        let fallback = base.join("fallback_dir");
        let dirs = vec![primary.clone(), fallback.clone()];

        assert!(!cache_dir_is_memoized(&primary));
        let e1 = SampleEntry {
            value: "first".into(),
            count: 1,
        };
        let p1 = write_checked_cache_returning_path(&dirs, "k1", &e1).unwrap();
        assert_eq!(p1, primary.join("k1.json"));
        assert!(cache_dir_is_memoized(&primary));
        assert_eq!(read_checked_cache::<SampleEntry>(&dirs, "k1"), Some(e1));

        // Second write reuses memoized directory without failing.
        let e2 = SampleEntry {
            value: "second".into(),
            count: 2,
        };
        let p2 = write_checked_cache_returning_path(&dirs, "k2", &e2).unwrap();
        assert_eq!(p2, primary.join("k2.json"));
        assert_eq!(read_checked_cache::<SampleEntry>(&dirs, "k2"), Some(e2));

        // Remove the memoized directory externally: write must detect ENOENT,
        // evict the stale memo, recreate the directory, and succeed cleanly.
        std::fs::remove_dir_all(&primary).unwrap();
        assert!(cache_dir_is_memoized(&primary));
        let e3 = SampleEntry {
            value: "after-rm".into(),
            count: 3,
        };
        let p3 = write_checked_cache_returning_path(&dirs, "k3", &e3).unwrap();
        assert_eq!(p3, primary.join("k3.json"));
        assert!(primary.is_dir());
        assert!(cache_dir_is_memoized(&primary));
        assert_eq!(read_checked_cache::<SampleEntry>(&dirs, "k3"), Some(e3));

        // Replace memoized dir with a regular file: primary must evict and fall
        // back to the second dir cleanly.
        std::fs::remove_dir_all(&primary).unwrap();
        std::fs::write(&primary, b"not a dir").unwrap();
        let e4 = SampleEntry {
            value: "fallback".into(),
            count: 4,
        };
        let p4 = write_checked_cache_returning_path(&dirs, "k4", &e4).unwrap();
        assert_eq!(p4, fallback.join("k4.json"));
        assert!(!cache_dir_is_memoized(&primary));
        assert!(cache_dir_is_memoized(&fallback));
        assert_eq!(read_checked_cache::<SampleEntry>(&dirs, "k4"), Some(e4));
    }

    #[test]
    fn checked_cache_uninit_pread_handles_small_exact_32k_large_and_corrupt_files() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let dirs = vec![dir.clone()];

        // Small (< 32 KiB) and large (> 32 KiB, > 64 KiB) roundtrips.
        for (idx, payload_len) in [0usize, 17, 16 * 1024 + 5, 32 * 1024, 48 * 1024, 100 * 1024]
            .into_iter()
            .enumerate()
        {
            let key = format!("size_{idx}_{payload_len}");
            let entry = SampleEntry {
                value: "v".repeat(payload_len),
                count: idx as u32,
            };
            let path = write_checked_cache_returning_path(&dirs, &key, &entry).unwrap();
            let (got, got_path) = read_checked_cache_with_path::<SampleEntry>(&dirs, &key)
                .unwrap_or_else(|| panic!("expected hit for {key}"));
            assert_eq!(got, entry);
            assert_eq!(got_path, path);
        }

        // Exact 32 KiB serialized envelope boundary.
        let probe_entry = SampleEntry {
            value: "a".repeat(32 * 1024 - 200),
            count: 99,
        };
        let probe_path =
            write_checked_cache_returning_path(&dirs, "exact_probe", &probe_entry).unwrap();
        let probe_len = std::fs::metadata(&probe_path).unwrap().len() as usize;
        let delta = (32 * 1024usize).saturating_sub(probe_len);
        let exact_entry = SampleEntry {
            value: "a".repeat(32 * 1024 - 200 + delta),
            count: 99,
        };
        let exact_path =
            write_checked_cache_returning_path(&dirs, "exact_32k", &exact_entry).unwrap();
        assert_eq!(
            std::fs::metadata(&exact_path).unwrap().len() as usize,
            32 * 1024
        );
        let (got_exact, _) =
            read_checked_cache_with_path::<SampleEntry>(&dirs, "exact_32k").unwrap();
        assert_eq!(got_exact, exact_entry);

        // Empty, corrupt, tampered, and directory paths all return None safely.
        std::fs::write(dir.join("empty.json"), b"").unwrap();
        assert_eq!(read_checked_cache::<SampleEntry>(&dirs, "empty"), None);

        std::fs::write(dir.join("corrupt.json"), b"{not valid json").unwrap();
        assert_eq!(read_checked_cache::<SampleEntry>(&dirs, "corrupt"), None);

        std::fs::create_dir_all(dir.join("as_dir.json")).unwrap();
        assert_eq!(read_checked_cache::<SampleEntry>(&dirs, "as_dir"), None);

        let mut tampered = std::fs::read(&exact_path).unwrap();
        let pos = tampered.iter().position(|&b| b == b'a').unwrap();
        tampered[pos] = b'b';
        std::fs::write(dir.join("tampered_32k.json"), &tampered).unwrap();
        assert_eq!(
            read_checked_cache::<SampleEntry>(&dirs, "tampered_32k"),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn snapshot_wave_meta_reuses_stat_canon_and_respects_recheck_and_drop() {
        let _wave_lock = lock_plan_snapshot_test();
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let f = base.join("bin.sh");
        std::fs::write(&f, b"#!/bin/sh\necho ok\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        {
            let _canon = CanonWaveGuard::enter(vec![base.clone()]);
            let _snap = fs_cache::TestPlanSnapshotGuard::enter();
            let (m1, c1) = stat_and_canonicalize_path_linux(&f).unwrap();
            assert_eq!(c1, f);
            assert_eq!(m1.len(), 18);
            assert!(fs_cache::is_wave_stat_canon_cached(&f));
            assert!(is_executable_file(&f));
            assert!(stat_fingerprint(&f).is_some());

            // Recheck bypass observes live file mutation immediately.
            std::fs::write(&f, b"#!/bin/sh\necho updated\n").unwrap();
            {
                let _recheck = CanonWaveGuard::recheck_bypass();
                let (m_live, c_live) = stat_and_canonicalize_path_linux(&f).unwrap();
                assert_eq!(c_live, f);
                assert_eq!(m_live.len(), 23);
            }
        }
        assert!(!fs_cache::is_wave_stat_canon_cached(&f));
    }

    #[cfg(unix)]
    #[test]
    fn run_canon_wave_invalidates_symlink_target_and_leaf_swap_and_never_caches_enoent() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let dir_a = base.join("dir_a");
        let dir_b = base.join("dir_b");
        let dir_c = base.join("dir_c");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        std::fs::create_dir_all(&dir_c).unwrap();
        let file_a = dir_a.join("a.txt");
        let file_b = dir_b.join("b.txt");
        std::fs::write(&file_a, b"alpha").unwrap();
        std::fs::write(&file_b, b"beta").unwrap();

        let _run_wave = fs_cache::TestRunCanonWaveGuard::enter();

        // Seed canonical prefix via `canonicalize_path_cached`.
        assert_eq!(canonicalize_path_cached(&file_a).unwrap(), file_a);
        assert!(fs_cache::is_run_canon_wave_cached(&dir_a));
        assert!(fs_cache::is_run_canon_wave_cached(&file_a));

        // Suffix walk under `base` -> `dir_b` / `file_b`.
        assert_eq!(canonicalize_path_cached(&dir_b).unwrap(), dir_b);
        #[cfg(target_os = "linux")]
        {
            let (meta, canon) = stat_and_canonicalize_path_linux(&file_b).unwrap();
            assert_eq!(canon, file_b);
            assert_eq!(meta.len(), 4);
            // Exact stat_canon hit observes fresh file growth / mutation immediately.
            std::fs::write(&file_b, b"beta-updated").unwrap();
            let (meta2, canon2) = stat_and_canonicalize_path_linux(&file_b).unwrap();
            assert_eq!(canon2, file_b);
            assert_eq!(meta2.len(), 12);
        }

        // Replace cached canonical leaf with a symlink -> must invalidate immediately.
        std::fs::remove_file(&file_a).unwrap();
        symlink(&file_b, &file_a).unwrap();
        assert_eq!(canonicalize_path_cached(&file_a).unwrap(), file_b);
        #[cfg(target_os = "linux")]
        {
            let (meta_sym, canon_sym) = stat_and_canonicalize_path_linux(&file_a).unwrap();
            assert_eq!(canon_sym, file_b);
            assert_eq!(meta_sym.len(), 12);
        }

        // Repoint symlink target `link -> dir_b` to `link -> dir_c`: must NEVER leak stale target.
        let link = base.join("moving_link");
        symlink(&dir_b, &link).unwrap();
        assert_eq!(canonicalize_path_cached(&link).unwrap(), dir_b);
        assert!(
            !fs_cache::is_run_canon_wave_cached(&link),
            "symlinked path must not be cached in run_canon_wave"
        );
        std::fs::remove_file(&link).unwrap();
        symlink(&dir_c, &link).unwrap();
        assert_eq!(canonicalize_path_cached(&link).unwrap(), dir_c);
        #[cfg(target_os = "linux")]
        {
            let (_, canon_c) = stat_and_canonicalize_path_linux(&link).unwrap();
            assert_eq!(canon_c, dir_c);
        }

        // ENOENT must never be cached in run_canon_wave: creating the file afterward resolves immediately.
        let late = base.join("created_later.txt");
        assert_eq!(
            canonicalize_path_cached(&late).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        std::fs::write(&late, b"now-present").unwrap();
        assert_eq!(canonicalize_path_cached(&late).unwrap(), late);

        // Removing a cached path evicts it and returns ENOENT immediately.
        std::fs::remove_file(&late).unwrap();
        assert_eq!(
            canonicalize_path_cached(&late).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );

        // Expiring TTL forces refresh cleanly.
        fs_cache::expire_run_canon_wave_entry(&dir_c);
        assert_eq!(canonicalize_path_cached(&dir_c).unwrap(), dir_c);
    }

    #[test]
    fn hash_required_and_optional_file_pread64_exact_parity_across_boundaries_and_growth() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();

        let ref_hash_required = |label: &str, bytes: &[u8]| -> String {
            let mut h = Sha256::new();
            h.update(label.as_bytes());
            h.update(b"\0F");
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(bytes);
            h.update(b"\0");
            hex::encode(h.finalize())
        };

        let cases: &[(&str, Vec<u8>)] = &[
            ("empty", Vec::new()),
            ("tiny", b"hello pread64".to_vec()),
            ("below_32k", vec![b'x'; 32 * 1024 - 1]),
            ("exact_32k", vec![b'y'; 32 * 1024]),
            ("above_32k", vec![b'z'; 32 * 1024 + 1]),
            (
                "multi_chunk",
                (0..98_305usize).map(|i| (i % 251) as u8).collect(),
            ),
        ];

        for (name, data) in cases {
            let p = base.join(format!("{name}.bin"));
            std::fs::write(&p, data).unwrap();
            let expected = ref_hash_required(name, data);

            let mut hr = Sha256::new();
            hash_required_file(&mut hr, name, &p).unwrap();
            assert_eq!(
                hex::encode(hr.finalize()),
                expected,
                "required mismatch for {name}"
            );

            let mut ho = Sha256::new();
            hash_optional_file(&mut ho, name, &p).unwrap();
            assert_eq!(
                hex::encode(ho.finalize()),
                expected,
                "optional mismatch for {name}"
            );
        }

        // File growth from < 32 KiB to > 32 KiB updates digest accurately.
        let grow = base.join("grow.bin");
        let small = vec![b's'; 1024];
        std::fs::write(&grow, &small).unwrap();
        let mut h1 = Sha256::new();
        hash_required_file(&mut h1, "grow", &grow).unwrap();
        assert_eq!(
            hex::encode(h1.finalize()),
            ref_hash_required("grow", &small)
        );

        let large = vec![b'L'; 40 * 1024 + 17];
        std::fs::write(&grow, &large).unwrap();
        let mut h2 = Sha256::new();
        hash_required_file(&mut h2, "grow", &grow).unwrap();
        assert_eq!(
            hex::encode(h2.finalize()),
            ref_hash_required("grow", &large)
        );

        // Symlink follows target identically to `std::fs::read`.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym = base.join("grow_link.bin");
            symlink(&grow, &sym).unwrap();
            let mut hs = Sha256::new();
            hash_required_file(&mut hs, "grow", &sym).unwrap();
            assert_eq!(
                hex::encode(hs.finalize()),
                ref_hash_required("grow", &large)
            );
        }

        // Missing file: optional encodes `A\0`, required returns NotFound.
        let missing = base.join("missing.bin");
        let mut hm_req = Sha256::new();
        assert_eq!(
            hash_required_file(&mut hm_req, "miss", &missing)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );
        let mut hm_opt = Sha256::new();
        hash_optional_file(&mut hm_opt, "miss", &missing).unwrap();
        let mut hm_ref = Sha256::new();
        hm_ref.update(b"miss\0A\0");
        assert_eq!(
            hex::encode(hm_opt.finalize()),
            hex::encode(hm_ref.finalize())
        );

        // Directory fails closed on both required and optional.
        let subdir = base.join("as_dir");
        std::fs::create_dir(&subdir).unwrap();
        let mut hd1 = Sha256::new();
        assert!(hash_required_file(&mut hd1, "dir", &subdir).is_err());
        let mut hd2 = Sha256::new();
        assert!(hash_optional_file(&mut hd2, "dir", &subdir).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn resolve_native_executable_and_is_executable_file_observe_chmod_mutations() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let bin_dir = base.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let real_bin = bin_dir.join("fake_tool");
        // Write a minimal ELF magic payload (> 4 KiB to exercise head+tail pread).
        let mut payload = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        payload.resize(8192, 0xAB);
        std::fs::write(&real_bin, &payload).unwrap();
        std::fs::set_permissions(&real_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env: ChildEnv = Some(vec![(
            OsString::from("PATH"),
            bin_dir.as_os_str().to_os_string(),
        )]);

        // Executable bit present -> both absolute and PATH resolution succeed.
        assert!(is_executable_file(&real_bin));
        assert_eq!(
            resolve_executable_path(OsStr::new("fake_tool"), &env),
            Some(real_bin.clone())
        );
        let id_abs = resolve_native_executable(real_bin.as_os_str(), &env).unwrap();
        let id_path = resolve_native_executable(OsStr::new("fake_tool"), &env).unwrap();
        assert_eq!(id_abs, id_path);
        assert_eq!(Path::new(&id_abs.canonical_path), real_bin.as_path());

        // Symlink resolves to canonical target via single-fd path.
        let sym_bin = bin_dir.join("fake_tool_link");
        symlink(&real_bin, &sym_bin).unwrap();
        let id_sym = resolve_native_executable(sym_bin.as_os_str(), &env).unwrap();
        assert_eq!(id_sym.canonical_path, id_abs.canonical_path);
        assert_eq!(id_sym.edge_sha256, id_abs.edge_sha256);

        // Removing executable bit (`chmod 0o644`) invalidates immediately.
        std::fs::set_permissions(&real_bin, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!is_executable_file(&real_bin));
        assert_eq!(resolve_executable_path(OsStr::new("fake_tool"), &env), None);
        assert_eq!(resolve_native_executable(real_bin.as_os_str(), &env), None);
        assert_eq!(
            resolve_native_executable(OsStr::new("fake_tool"), &env),
            None
        );
        assert_eq!(resolve_native_executable(sym_bin.as_os_str(), &env), None);

        // Restoring executable bit (`chmod 0o755`) succeeds again immediately.
        std::fs::set_permissions(&real_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(is_executable_file(&real_bin));
        assert!(resolve_native_executable(real_bin.as_os_str(), &env).is_some());
        assert!(resolve_native_executable(OsStr::new("fake_tool"), &env).is_some());
    }

    #[test]
    fn write_atomic_temp_file_checked_cache_leaves_no_tmp_and_recovers_dir_removal() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = Utf8PathBuf::from_path_buf(tmp.path().join("atomic-cache")).unwrap();
        let dirs = vec![dir.clone()];

        let entry1 = SampleEntry {
            value: "first".into(),
            count: 1,
        };
        let p1 = write_checked_cache_returning_path(&dirs, "atomic_k", &entry1).unwrap();
        assert_eq!(
            read_checked_cache::<SampleEntry>(&dirs, "atomic_k"),
            Some(entry1)
        );

        // External removal of the memoized cache dir recovers cleanly on retry.
        std::fs::remove_dir_all(&dir).unwrap();
        let entry2 = SampleEntry {
            value: "second".into(),
            count: 2,
        };
        let p2 = write_checked_cache_returning_path(&dirs, "atomic_k", &entry2).unwrap();
        assert_eq!(p1, p2);
        assert_eq!(
            read_checked_cache::<SampleEntry>(&dirs, "atomic_k"),
            Some(entry2)
        );

        // Verify zero leftover `.tmp-cache-*` files in the directory.
        let entries: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["atomic_k.json".to_owned()]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn snapshot_wave_is_executable_file_preserves_symlink_and_recheck_semantics() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let _wave_lock = lock_plan_snapshot_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let bin_dir = root.join("bin");
        let sub_dir = root.join("subdir");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&sub_dir).unwrap();

        let real_exec = root.join("real_tool");
        std::fs::write(&real_exec, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&real_exec, std::fs::Permissions::from_mode(0o755)).unwrap();

        let real_noexec = root.join("real_noexec");
        std::fs::write(&real_noexec, b"not executable\n").unwrap();
        std::fs::set_permissions(&real_noexec, std::fs::Permissions::from_mode(0o644)).unwrap();

        let sym_exec = bin_dir.join("sym_tool");
        let sym_noexec = bin_dir.join("sym_noexec");
        let sym_dir = bin_dir.join("sym_dir");
        let sym_broken = bin_dir.join("sym_broken");
        symlink(&real_exec, &sym_exec).unwrap();
        symlink(&real_noexec, &sym_noexec).unwrap();
        symlink(&sub_dir, &sym_dir).unwrap();
        symlink(root.join("does-not-exist"), &sym_broken).unwrap();

        let env: ChildEnv = Some(vec![(OsString::from("PATH"), bin_dir.as_os_str().into())]);

        {
            let _snap = TestPlanSnapshotWaveGuard::enter();
            assert!(is_executable_file(&sym_exec));
            assert!(!is_executable_file(&sym_noexec));
            assert!(!is_executable_file(&sym_dir));
            assert!(!is_executable_file(&sym_broken));

            // Symlinks probed via `is_executable_file` (symlink-following) must
            // NEVER leak into `lookup_plan_snapshot_lstat` (non-symlink only).
            assert!(matches!(
                lookup_plan_snapshot_lstat(&sym_exec),
                PlanSnapshotLstat::Miss
            ));
            assert!(matches!(
                lookup_plan_snapshot_lstat(&sym_dir),
                PlanSnapshotLstat::Miss
            ));

            // `resolve_executable_path` caches `(program, PATH)` hits in snapshot wave.
            assert_eq!(
                resolve_executable_path(OsStr::new("sym_tool"), &env),
                Some(sym_exec.clone())
            );
            assert_eq!(
                resolve_executable_path(OsStr::new("sym_tool"), &env),
                Some(sym_exec.clone())
            );

            // `chmod -x` is immediately observed under `recheck_bypass()`.
            std::fs::set_permissions(&real_exec, std::fs::Permissions::from_mode(0o644)).unwrap();
            {
                let _recheck = CanonWaveGuard::recheck_bypass();
                assert!(!is_executable_file(&sym_exec));
                assert_eq!(resolve_executable_path(OsStr::new("sym_tool"), &env), None);
            }
        }

        // After snapshot guard drop, live probes see `chmod -x` and subsequent `chmod +x`.
        assert!(!is_executable_file(&sym_exec));
        std::fs::set_permissions(&real_exec, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(is_executable_file(&sym_exec));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn run_canon_wave_fstatat_suffix_validates_intermediates_and_observes_symlink_swap() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let mid = root.join("mid");
        let leaf = mid.join("leaf.txt");
        let alt = root.join("alt.txt");
        std::fs::create_dir_all(&mid).unwrap();
        std::fs::write(&leaf, b"v1").unwrap();
        std::fs::write(&alt, b"alt").unwrap();

        let _run_wave = fs_cache::TestRunCanonWaveGuard::enter();

        // Seed `root` in run_canon_wave, then resolve `root/mid/leaf.txt` via 2-component suffix.
        assert_eq!(canonicalize_path_cached(&root).unwrap(), root);
        assert_eq!(canonicalize_path_cached(&leaf).unwrap(), leaf);
        assert!(fs_cache::is_run_canon_wave_cached(&mid));
        assert!(fs_cache::is_run_canon_wave_cached(&leaf));

        // Exact hit validates via `lstat_fp_linux` and returns `leaf`.
        assert_eq!(canonicalize_path_cached(&leaf).unwrap(), leaf);

        // Replacing `leaf` with a symlink to `alt` invalidates immediately.
        std::fs::remove_file(&leaf).unwrap();
        symlink(&alt, &leaf).unwrap();
        assert_eq!(canonicalize_path_cached(&leaf).unwrap(), alt);
        assert!(!fs_cache::is_run_canon_wave_cached(&leaf));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn snapshot_wave_non_symlink_lstat_reuses_across_dir_git_and_canonicalize() {
        let _wave_lock = lock_plan_snapshot_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let sub = root.join("demo").join("sub");
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::create_dir_all(&sub).unwrap();

        {
            let _snap = TestPlanSnapshotWaveGuard::enter();
            let (repo, _) = find_git_repo_with_raw_root(&sub);
            assert_eq!(
                repo.as_ref().map(|r| r.root.as_path()),
                Some(root.as_path())
            );

            // Absent `.git` under `sub` was recorded as `Enoent`, and `.git` at `root`
            // was recorded as `NonSymlink` during the snapshot wave.
            assert!(matches!(
                lookup_plan_snapshot_lstat(sub.join(".git").as_std_path()),
                PlanSnapshotLstat::Enoent
            ));
            assert!(matches!(
                lookup_plan_snapshot_lstat(root.join(".git").as_std_path()),
                PlanSnapshotLstat::NonSymlink(_)
            ));

            // Canonicalizing `sub` reuses and populates snapshot lstat cleanly.
            assert_eq!(canonicalize_utf8_cached(&sub).unwrap(), sub);
            assert!(matches!(
                lookup_plan_snapshot_lstat(sub.as_std_path()),
                PlanSnapshotLstat::NonSymlink(_)
            ));

            // Recheck bypass returns `Miss` immediately.
            let _recheck = CanonWaveGuard::recheck_bypass();
            assert!(matches!(
                lookup_plan_snapshot_lstat(sub.as_std_path()),
                PlanSnapshotLstat::Miss
            ));
        }

        // After snapshot drop, entries are evicted.
        assert!(matches!(
            lookup_plan_snapshot_lstat(sub.as_std_path()),
            PlanSnapshotLstat::Miss
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn snapshot_wave_follow_enoent_on_dangling_symlink_does_not_poison_lstat() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let dangling = root.join("dangling_exec");
        symlink(root.join("missing_target"), &dangling).unwrap();

        let _snap = TestPlanSnapshotWaveGuard::enter();
        assert!(!is_executable_file(&dangling));
        assert!(stat_fingerprint(&dangling).is_none());
        // Follow-stat ENOENT must be memoized for follow-stat callers,
        // while lstat callers must NOT see `Enoent` for the dangling symlink.
        assert!(matches!(
            fs_cache::lookup_snapshot_wave_follow_stat(&dangling),
            fs_cache::WaveStatProbe::Enoent
        ));
        assert!(matches!(
            lookup_plan_snapshot_lstat(&dangling),
            PlanSnapshotLstat::Miss
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn canonicalize_path_at_snapshot_ancestor_proof_and_symlink_escape_soundness() {
        use std::os::unix::fs::symlink;

        let _wave_lock = lock_plan_snapshot_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let deep = root.join("a/b/c/d");
        std::fs::create_dir_all(&deep).unwrap();
        let leaf = deep.join("leaf.txt");
        std::fs::write(&leaf, b"hello").unwrap();

        let outside = root.join("outside_target");
        std::fs::create_dir_all(&outside).unwrap();
        let outside_leaf = outside.join("leaf.txt");
        std::fs::write(&outside_leaf, b"outside").unwrap();

        // Snapshot wave: seed `root` canonical chain and non-symlink lstat proofs
        // for `a`, `a/b`, `a/b/c`, `a/b/c/d`, `leaf.txt` (>2 levels deep), then
        // verify `canonicalize_path_cached` resolves `leaf` directly and detects
        // ENOTDIR / ENOENT cleanly.
        {
            let _snap = TestPlanSnapshotWaveGuard::enter();
            assert_eq!(canonicalize_path_cached(&root).unwrap(), root);
            for p in [
                root.join("a"),
                root.join("a/b"),
                root.join("a/b/c"),
                deep.clone(),
                leaf.clone(),
            ] {
                let fp = stat_fingerprint_from_meta(&std::fs::symlink_metadata(&p).unwrap());
                record_plan_snapshot_non_symlink_lstat(&p, &fp);
            }
            assert_eq!(canonicalize_path_cached(&leaf).unwrap(), leaf);
            // Non-dir intermediate (`leaf.txt/child`) must fail with ENOTDIR, never
            // falsely succeed as a canonical path.
            let err = canonicalize_path_cached(&leaf.join("child")).unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR));
            let err_missing = canonicalize_path_cached(&deep.join("missing")).unwrap_err();
            assert_eq!(err_missing.raw_os_error(), Some(libc::ENOENT));
        }

        // Symlink-escape soundness: replace `a/b/c/d` with a symlink to `outside`
        // outside the snapshot wave; canonicalization MUST resolve to `outside/leaf.txt`.
        std::fs::remove_dir_all(&deep).unwrap();
        symlink(&outside, &deep).unwrap();
        {
            let _wave = CanonWaveGuard::enter(vec![root.clone()]);
            assert_eq!(canonicalize_path_cached(&root).unwrap(), root);
            assert_eq!(canonicalize_path_cached(&leaf).unwrap(), outside_leaf);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stat_fp_and_canonicalize_path_linux_direct_fstat_regular_symlink_and_enoent() {
        use std::os::unix::fs::symlink;

        let _wave_lock = lock_plan_snapshot_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let real = sub.join("real.txt");
        std::fs::write(&real, b"direct-fstat-payload").unwrap();
        let link = root.join("link.txt");
        symlink(&real, &link).unwrap();
        let absent = root.join("absent.txt");

        let expected_fp = stat_fingerprint_from_meta(&std::fs::symlink_metadata(&real).unwrap());
        let expected_dir_fp = stat_fingerprint_from_meta(&std::fs::symlink_metadata(&sub).unwrap());

        {
            let _snap = TestPlanSnapshotWaveGuard::enter();
            let (fp_reg, canon_reg) = stat_fp_and_canonicalize_path_linux(&real).unwrap();
            assert_eq!(canon_reg, real);
            assert_eq!(fp_reg, expected_fp);

            // Second call inside snapshot wave hits cached `non_symlink_lstat` + prefix.
            let (fp_reg2, canon_reg2) = stat_fp_and_canonicalize_path_linux(&real).unwrap();
            assert_eq!(canon_reg2, real);
            assert_eq!(fp_reg2, expected_fp);

            let (fp_dir, canon_dir) = stat_fp_and_canonicalize_path_linux(&sub).unwrap();
            assert_eq!(canon_dir, sub);
            assert_eq!(fp_dir, expected_dir_fp);

            let (fp_sym, canon_sym) = stat_fp_and_canonicalize_path_linux(&link).unwrap();
            assert_eq!(canon_sym, real);
            assert_eq!(fp_sym, expected_fp);

            let err = stat_fp_and_canonicalize_path_linux(&absent).unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
        }

        // After snapshot drop, retargeting the symlink resolves to the new target.
        let real2 = sub.join("real2.txt");
        std::fs::write(&real2, b"retargeted").unwrap();
        std::fs::remove_file(&link).unwrap();
        symlink(&real2, &link).unwrap();
        let (fp_sym2, canon_sym2) = stat_fp_and_canonicalize_path_linux(&link).unwrap();
        assert_eq!(canon_sym2, real2);
        assert_eq!(fp_sym2.size, b"retargeted".len() as u64);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn run_canon_wave_non_symlink_proof_and_live_leaf_recheck() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let child = root.join("child");
        std::fs::create_dir_all(&child).unwrap();
        let file = child.join("item.txt");
        std::fs::write(&file, b"v1").unwrap();
        let alt = root.join("alt.txt");
        std::fs::write(&alt, b"v2").unwrap();

        let _run_wave = fs_cache::TestRunCanonWaveGuard::enter();
        // Seed `root` via canonicalization, then grow `child` via live non-symlink proof.
        assert_eq!(canonicalize_path_cached(&root).unwrap(), root);
        let child_fp = stat_fingerprint_from_meta(&std::fs::symlink_metadata(&child).unwrap());
        fs_cache::record_run_canon_non_symlink_proof(&child, &child_fp);
        assert_eq!(canonicalize_path_cached(&file).unwrap(), file);

        // Swapping `file` to a symlink must be detected immediately by live leaf lstat.
        std::fs::remove_file(&file).unwrap();
        symlink(&alt, &file).unwrap();
        assert_eq!(canonicalize_path_cached(&file).unwrap(), alt);
    }

    #[test]
    fn write_checked_cache_skips_mkdir_on_existing_dir_and_recovers_if_dir_deleted() {
        let tmp = tempfile::tempdir().unwrap();
        let cold_dir = camino::Utf8PathBuf::from_path_buf(tmp.path().join("cold-bucket")).unwrap();
        let cold_dirs = vec![cold_dir.clone()];

        // 1. Cold directory does not exist yet: optimistic open fails with
        //    ENOENT, falls back to `create_dir_all`, and persists the entry.
        let p1 = write_checked_cache_returning_path(&cold_dirs, "k1", &"v1".to_owned())
            .expect("cold write must create missing bucket dir and succeed");
        assert!(p1.is_file());
        assert_eq!(
            read_checked_cache::<String>(&cold_dirs, "k1"),
            Some("v1".to_owned())
        );

        // 2. Existing directory in a separate bucket (not yet in DIR_CACHE):
        //    optimistic write succeeds directly without needing `mkdir`.
        let pre_dir =
            camino::Utf8PathBuf::from_path_buf(tmp.path().join("preexisting-bucket")).unwrap();
        std::fs::create_dir_all(&pre_dir).unwrap();
        let pre_dirs = vec![pre_dir.clone()];
        let p2 = write_checked_cache_returning_path(&pre_dirs, "k2", &"v2".to_owned())
            .expect("write into pre-existing bucket dir must succeed");
        assert!(p2.is_file());
        assert_eq!(
            read_checked_cache::<String>(&pre_dirs, "k2"),
            Some("v2".to_owned())
        );

        // 3. Delete the directory out from under `DIR_CACHE`: next write must
        //    recover via `NotFound` fallback and recreate it cleanly.
        std::fs::remove_dir_all(&pre_dir).unwrap();
        let p3 = write_checked_cache_returning_path(&pre_dirs, "k3", &"v3".to_owned())
            .expect("write after external bucket dir deletion must recreate dir and succeed");
        assert!(p3.is_file());
        assert_eq!(
            read_checked_cache::<String>(&pre_dirs, "k3"),
            Some("v3".to_owned())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stat_fp_and_canonicalize_path_linux_advances_proven_non_symlink_prefix_and_rejects_symlink_escape()
     {
        use std::os::unix::fs::symlink;

        let _wave_lock = lock_plan_snapshot_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let deep = root.join("a").join("b").join("c");
        std::fs::create_dir_all(&deep).unwrap();
        let f1 = deep.join("one.txt");
        let f2 = deep.join("two.txt");
        std::fs::write(&f1, b"first").unwrap();
        std::fs::write(&f2, b"second").unwrap();
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let outside_f2 = outside.join("two.txt");
        std::fs::write(&outside_f2, b"escaped-target").unwrap();

        {
            let _snap = TestPlanSnapshotWaveGuard::enter();
            // First call seeds `a`, `a/b`, `a/b/c` into `non_symlink_lstat`.
            let (fp1, c1) = stat_fp_and_canonicalize_path_linux(&f1).unwrap();
            assert_eq!(c1, f1);
            assert_eq!(fp1.size, 5);

            // Sibling under the same directory advances past proven `a/b/c`
            // directly to `two.txt` with exact StatFingerprint.
            let (fp2, c2) = stat_fp_and_canonicalize_path_linux(&f2).unwrap();
            assert_eq!(c2, f2);
            assert_eq!(fp2.size, 6);
        }

        // After snapshot wave drops, replacing `a/b/c` with a symlink to `outside`
        // must be observed immediately and resolve to `outside/two.txt`.
        std::fs::remove_dir_all(&deep).unwrap();
        symlink(&outside, &deep).unwrap();
        let (fp_esc, c_esc) = stat_fp_and_canonicalize_path_linux(&f2).unwrap();
        assert_eq!(c_esc, outside_f2);
        assert_eq!(fp_esc.size, b"escaped-target".len() as u64);
    }

    #[cfg(unix)]
    #[test]
    fn read_small_utf8_file_unix_handles_regular_file_missing_and_symlink() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let small = tmp.path().join("small.txt");
        std::fs::write(&small, "gitdir: ../.git/worktrees/wt\n").unwrap();
        assert_eq!(
            fs_cache::read_small_utf8_file_unix(&small).unwrap(),
            "gitdir: ../.git/worktrees/wt\n"
        );

        let link = tmp.path().join("link.txt");
        symlink(&small, &link).unwrap();
        assert_eq!(
            fs_cache::read_small_utf8_file_unix(&link).unwrap(),
            "gitdir: ../.git/worktrees/wt\n"
        );

        let big = tmp.path().join("big.txt");
        let big_str = "x".repeat(9000);
        std::fs::write(&big, &big_str).unwrap();
        assert_eq!(fs_cache::read_small_utf8_file_unix(&big).unwrap(), big_str);

        let bad_utf8 = tmp.path().join("bad.bin");
        std::fs::write(&bad_utf8, [0xff, 0xfe, 0xfd]).unwrap();
        assert_eq!(
            fs_cache::read_small_utf8_file_unix(&bad_utf8)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        assert_eq!(
            fs_cache::read_small_utf8_file_unix(&tmp.path().join("missing"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stat_meta_fp_and_canonicalize_path_linux_preserves_uid_mode_symlink_escape_and_enoent() {
        use std::os::unix::fs::{MetadataExt as _, symlink};

        let _wave_lock = lock_plan_snapshot_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let real = sub.join("real.txt");
        std::fs::write(&real, b"meta-fp-payload").unwrap();
        let link = root.join("link.txt");
        symlink(&real, &link).unwrap();
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let outside_file = outside.join("real.txt");
        std::fs::write(&outside_file, b"escaped-meta-payload").unwrap();
        let absent = root.join("absent.txt");

        let std_real = std::fs::symlink_metadata(&real).unwrap();
        let std_sub = std::fs::symlink_metadata(&sub).unwrap();

        {
            let _snap = TestPlanSnapshotWaveGuard::enter();
            let (m_reg, c_reg) = stat_meta_fp_and_canonicalize_path_linux(&real).unwrap();
            assert_eq!(c_reg, real);
            assert!(m_reg.is_file());
            assert!(!m_reg.is_dir());
            assert!(!m_reg.is_symlink());
            assert_eq!(m_reg.uid, std_real.uid());
            assert_eq!(m_reg.fp, stat_fingerprint_from_meta(&std_real));

            let (m_dir, c_dir) = stat_meta_fp_and_canonicalize_path_linux(&sub).unwrap();
            assert_eq!(c_dir, sub);
            assert!(m_dir.is_dir());
            assert!(!m_dir.is_file());
            assert_eq!(m_dir.uid, std_sub.uid());
            assert_eq!(m_dir.fp, stat_fingerprint_from_meta(&std_sub));

            let (m_sym, c_sym) = stat_meta_fp_and_canonicalize_path_linux(&link).unwrap();
            assert_eq!(c_sym, real);
            assert!(m_sym.is_file());
            assert_eq!(m_sym.uid, std_real.uid());
            assert_eq!(m_sym.fp, stat_fingerprint_from_meta(&std_real));

            // Second lookup inside snapshot wave must return exact same uid & fp.
            let (m_sym2, c_sym2) = stat_meta_fp_and_canonicalize_path_linux(&link).unwrap();
            assert_eq!(c_sym2, real);
            assert_eq!(m_sym2, m_sym);

            let err = stat_meta_fp_and_canonicalize_path_linux(&absent).unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
        }

        // After snapshot wave drops, replacing `sub` with a symlink to `outside`
        // must be observed immediately (symlink-escape soundness).
        std::fs::remove_dir_all(&sub).unwrap();
        symlink(&outside, &sub).unwrap();
        let (m_esc, c_esc) = stat_meta_fp_and_canonicalize_path_linux(&real).unwrap();
        assert_eq!(c_esc, outside_file);
        assert!(m_esc.is_file());
        assert_eq!(m_esc.fp.size, b"escaped-meta-payload".len() as u64);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn canon_wave_widened_git_prefix_sharing_and_symlink_escape_soundness() {
        use std::os::unix::fs::symlink;

        let _wave_lock = lock_plan_snapshot_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let repo = root.join("repo");
        let sub_a = repo.join("sub-a");
        let dot_git = repo.join(".git");
        let objects = dot_git.join("objects");
        std::fs::create_dir_all(&sub_a).unwrap();
        std::fs::create_dir_all(&objects).unwrap();

        let outside = root.join("outside-git");
        std::fs::create_dir_all(outside.join("objects")).unwrap();

        {
            let _wave = CanonWaveGuard::enter(vec![sub_a.clone()]);
            // `.git` and `.git/objects` under an ancestor of `sub_a` are owned by
            // the widened `CanonWaveScope`.
            assert_eq!(canonicalize_path_cached(&dot_git).unwrap(), dot_git);
            assert_eq!(canonicalize_path_cached(&objects).unwrap(), objects);
            assert!(fs_cache::is_wave_canon_cached(&dot_git));
            assert!(fs_cache::is_wave_canon_cached(&objects));
        }
        // Wave drop must evict `.git` prefixes immediately.
        assert!(!fs_cache::is_wave_canon_cached(&dot_git));

        // Replace `.git` with a symlink pointing outside `repo`: a new wave
        // MUST resolve `.git/objects` to the outside target, never trusting
        // stale lexical paths.
        std::fs::remove_dir_all(&dot_git).unwrap();
        symlink(&outside, &dot_git).unwrap();
        {
            let _wave = CanonWaveGuard::enter(vec![sub_a]);
            assert_eq!(
                canonicalize_path_cached(&objects).unwrap(),
                outside.join("objects")
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bucket_dirfd_atomic_write_caches_dirfd_cleans_up_on_rename_error_and_recovers_midwave_removal()
     {
        let _wave_lock = lock_plan_snapshot_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let bucket = camino::Utf8PathBuf::from_path_buf(root.join("bucket")).unwrap();
        std::fs::create_dir_all(&bucket).unwrap();
        let dirs = vec![bucket.clone()];

        {
            let _snap = TestPlanSnapshotWaveGuard::enter();

            // 1. Atomic write inside wave opens & caches the bucket `O_PATH` dir-fd.
            let p1 = write_checked_cache_returning_path(&dirs, "k1", &"v1".to_owned())
                .expect("first dir-fd write must succeed");
            assert!(p1.is_file());
            assert!(
                fs_cache::lookup_wave_bucket_dir_fd(bucket.as_std_path()).is_some(),
                "bucket dir-fd must be cached in active wave"
            );
            assert_eq!(
                read_checked_cache::<String>(&dirs, "k1"),
                Some("v1".to_owned())
            );

            // 2. Second write reuses cached dir-fd cleanly.
            let p2 = write_checked_cache_returning_path(&dirs, "k2", &"v2".to_owned())
                .expect("second dir-fd write must reuse cached dir-fd");
            assert!(p2.is_file());
            assert_eq!(
                read_checked_cache::<String>(&dirs, "k2"),
                Some("v2".to_owned())
            );

            // 3. Rename onto an existing directory (`EISDIR`) must fail AND
            //    clean up the temp file via `unlinkat` (zero `.tmp-*` leftovers).
            let blocker_dir = bucket.join("dest-is-dir.json");
            std::fs::create_dir_all(&blocker_dir).unwrap();
            let err = write_atomic_temp_file_in(&bucket, "tmp-fail", b"payload", &blocker_dir)
                .unwrap_err();
            assert!(
                matches!(
                    err.raw_os_error(),
                    Some(libc::EISDIR | libc::ENOTEMPTY | libc::EEXIST)
                ),
                "unexpected error renaming onto directory: {err:?}"
            );
            let leftover_tmps: Vec<_> = std::fs::read_dir(&bucket)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp-fail-"))
                .collect();
            assert!(
                leftover_tmps.is_empty(),
                "failed dir-fd rename must unlink temp file: {leftover_tmps:?}"
            );

            // 4. Mid-wave bucket deletion and external recreation must recover
            //    by evicting the unlinked dir-fd and reopening the new directory.
            std::fs::remove_dir_all(&bucket).unwrap();
            std::fs::create_dir_all(&bucket).unwrap();
            let p3 = write_checked_cache_returning_path(&dirs, "k3", &"v3".to_owned())
                .expect("write after mid-wave dir replacement must recover");
            assert!(p3.is_file());
            assert_eq!(
                read_checked_cache::<String>(&dirs, "k3"),
                Some("v3".to_owned())
            );
        }

        // 5. Dropping the wave must release cached bucket dir-fds.
        assert!(
            fs_cache::lookup_wave_bucket_dir_fd(bucket.as_std_path()).is_none(),
            "bucket dir-fd must be evicted after wave drop"
        );
    }

    #[cfg(unix)]
    #[test]
    fn canon_wave_dot_dot_prefix_normalization_and_symlink_escape_rejection() {
        use std::os::unix::fs::symlink;

        let _wave_lock = lock_plan_snapshot_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let dot_git = root.join(".git");
        let wt_dir = dot_git.join("worktrees").join("wt1");
        let head_file = dot_git.join("HEAD");
        let existing_dir = root.join("existing");
        let outside = root.join("outside");
        let outside_deep = outside.join("a").join("b");
        std::fs::create_dir_all(&wt_dir).unwrap();
        std::fs::create_dir_all(&existing_dir).unwrap();
        std::fs::create_dir_all(&outside_deep).unwrap();
        std::fs::write(&head_file, "ref: refs/heads/main\n").unwrap();
        std::fs::write(outside.join("escaped_head"), "escaped\n").unwrap();

        let wt_commondir = wt_dir.join("..").join("..");
        let wt_head = wt_commondir.join("HEAD");
        let missing_leaf = existing_dir.join("not-here");

        {
            let _snap = TestPlanSnapshotWaveGuard::enter();
            let _wave = CanonWaveGuard::enter(vec![root.clone()]);

            // Seed `wt_dir` as canonical in `CanonWave`, then verify `..` paths
            // normalize through the verified canonical dir prefix cleanly.
            assert_eq!(canonicalize_path_cached(&wt_dir).unwrap(), wt_dir);
            assert_eq!(canonicalize_path_cached(&wt_commondir).unwrap(), dot_git);
            assert_eq!(canonicalize_path_cached(&wt_head).unwrap(), head_file);

            // Intermediate verified non-symlink dir persists even when the leaf
            // returns `ENOENT`, so resolving `existing_dir` hits without error.
            let err = canonicalize_path_cached(&missing_leaf).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
            assert_eq!(
                canonicalize_path_cached(&existing_dir).unwrap(),
                existing_dir
            );
        }

        // Symlink-escape rejection: if the prefix before `..` is a symlink to
        // `outside/a/b`, `wt_sym/../..` MUST resolve to `outside`, NOT `.git`!
        let wt_sym = dot_git.join("worktrees").join("wt_sym");
        symlink(&outside_deep, &wt_sym).unwrap();
        let head_sym = dot_git.join("head_sym");
        symlink(outside.join("escaped_head"), &head_sym).unwrap();
        {
            let _wave = CanonWaveGuard::enter(vec![root.clone()]);
            assert_eq!(canonicalize_path_cached(&wt_sym).unwrap(), outside_deep);
            assert_eq!(
                canonicalize_path_cached(&wt_sym.join("..").join("..")).unwrap(),
                outside
            );
            assert_eq!(
                canonicalize_path_cached(&wt_dir.join("..").join("..").join("head_sym")).unwrap(),
                outside.join("escaped_head")
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn canon_wave_parent_hint_verifies_non_symlink_leaf_and_rejects_leaf_symlink() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let real_bin = root.join("cpython-3.14.4").join("bin");
        std::fs::create_dir_all(&real_bin).unwrap();
        let real_py = real_bin.join("python3.14");
        std::fs::write(&real_py, b"#!/bin/sh\n").unwrap();

        // Case 1: symlinked parent directory (`cpython-3.14 -> cpython-3.14.4`).
        let sym_root = root.join("cpython-3.14");
        symlink(root.join("cpython-3.14.4"), &sym_root).unwrap();
        let sym_bin = sym_root.join("bin");
        let sym_py = sym_bin.join("python3.14");

        // Case 2: real parent directory containing a leaf symlink with the same
        // filename (`fake_bin/python3.14 -> real_bin/python3.14`). Must NEVER
        // confuse `fake_bin` with `real_bin`!
        let fake_bin = root.join("fake_bin");
        std::fs::create_dir_all(&fake_bin).unwrap();
        let fake_py = fake_bin.join("python3.14");
        symlink(&real_py, &fake_py).unwrap();

        {
            let _snap = TestPlanSnapshotWaveGuard::enter();
            let _wave = CanonWaveGuard::enter(vec![root.clone()]);

            // Seed parent hint via `stat_meta_fp_and_canonicalize_path_linux` on
            // symlinked-parent leaf, then confirm both stat+canon and plain canon
            // of `sym_bin` resolve to `real_bin`.
            let (_, py_canon) =
                fs_cache::stat_meta_fp_and_canonicalize_path_linux(&sym_py).unwrap();
            assert_eq!(py_canon, real_py);
            let (bin_meta, bin_canon) =
                fs_cache::stat_meta_fp_and_canonicalize_path_linux(&sym_bin).unwrap();
            assert_eq!(bin_canon, real_bin);
            assert_eq!(bin_meta.mode & libc::S_IFMT, libc::S_IFDIR);
            assert_eq!(canonicalize_path_cached(&sym_bin).unwrap(), real_bin);

            // Leaf symlink case: `fake_py` resolves to `real_py`, yet `fake_bin`
            // MUST resolve to `fake_bin` (NOT `real_bin`) because `lstat(fake_py)`
            // detects `S_IFLNK` and rejects the parent hint fail-closed.
            let (_, fake_py_canon) =
                fs_cache::stat_meta_fp_and_canonicalize_path_linux(&fake_py).unwrap();
            assert_eq!(fake_py_canon, real_py);
            let (_, fake_bin_canon) =
                fs_cache::stat_meta_fp_and_canonicalize_path_linux(&fake_bin).unwrap();
            assert_eq!(fake_bin_canon, fake_bin);
            assert_eq!(canonicalize_path_cached(&fake_bin).unwrap(), fake_bin);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn wave_bucket_dir_fd_cold_fresh_parent_and_concurrent_coalescing() {
        let _wave_lock = lock_plan_snapshot_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let cache_parent =
            camino::Utf8PathBuf::from_path_buf(root.join("xdg").join("vci")).unwrap();
        let shared_bucket = cache_parent.join("go-direct-plan-v1");
        let sibling_bucket = cache_parent.join("pytest-probe-v2");

        {
            let _snap = TestPlanSnapshotWaveGuard::enter();
            let _wave = CanonWaveGuard::enter(vec![root.clone()]);

            // Record missing parent in snapshot wave; reads on child buckets must
            // short-circuit cleanly without creating directories.
            fs_cache::record_snapshot_wave_enoent(cache_parent.as_std_path());
            assert_eq!(
                read_checked_cache::<String>(std::slice::from_ref(&shared_bucket), "k0"),
                None
            );
            assert!(!cache_parent.exists());

            // 4 concurrent threads write into the same cold bucket simultaneously
            // (`bucket_dir_sf` coalescing + zero `statx` `mkdir`).
            std::thread::scope(|s| {
                for i in 0..4 {
                    let b = shared_bucket.clone();
                    s.spawn(move || {
                        let key = format!("k{i}");
                        let val = format!("v{i}");
                        let p = write_checked_cache_returning_path(&[b], &key, &val)
                            .expect("concurrent cold bucket write must succeed");
                        assert!(p.is_file());
                    });
                }
            });

            assert!(fs_cache::lookup_wave_bucket_dir_fd(shared_bucket.as_std_path()).is_some());
            assert!(fs_cache::is_wave_fresh_bucket_parent(
                cache_parent.as_std_path()
            ));
            for i in 0..4 {
                assert_eq!(
                    read_checked_cache::<String>(
                        std::slice::from_ref(&shared_bucket),
                        &format!("k{i}")
                    ),
                    Some(format!("v{i}"))
                );
            }

            // Subsequent sibling bucket under the same fresh parent succeeds and
            // caches its own bucket dir-fd.
            let p_sib = write_checked_cache_returning_path(
                std::slice::from_ref(&sibling_bucket),
                "sib",
                &"ok".to_owned(),
            )
            .expect("sibling bucket under fresh parent must succeed");
            assert!(p_sib.is_file());
            assert!(fs_cache::lookup_wave_bucket_dir_fd(sibling_bucket.as_std_path()).is_some());
        }

        assert!(fs_cache::lookup_wave_bucket_dir_fd(shared_bucket.as_std_path()).is_none());
        assert!(!fs_cache::is_wave_fresh_bucket_parent(
            cache_parent.as_std_path()
        ));
    }

    #[test]
    fn env_var_ref_matches_env_var_pub_parity() {
        let env: ChildEnv = Some(vec![
            ("VCI_TEST_DUP_KEY".into(), "first".into()),
            ("VCI_TEST_DUP_KEY".into(), "second".into()),
            ("VCI_TEST_EMPTY_KEY".into(), "".into()),
        ]);

        let dup = env_var_ref(&env, "VCI_TEST_DUP_KEY");
        assert!(matches!(dup, Some(std::borrow::Cow::Borrowed(_))));
        assert_eq!(dup.as_deref(), Some(OsStr::new("second")));
        assert_eq!(
            dup.map(std::borrow::Cow::into_owned),
            env_var_pub(&env, "VCI_TEST_DUP_KEY")
        );
        assert_eq!(
            env_var(&env, "VCI_TEST_DUP_KEY"),
            env_var_pub(&env, "VCI_TEST_DUP_KEY")
        );

        let empty = env_var_ref(&env, "VCI_TEST_EMPTY_KEY");
        assert!(matches!(empty, Some(std::borrow::Cow::Borrowed(_))));
        assert_eq!(empty.as_deref(), Some(OsStr::new("")));
        assert_eq!(
            empty.map(std::borrow::Cow::into_owned),
            env_var_pub(&env, "VCI_TEST_EMPTY_KEY")
        );

        let missing_key = "VCI_DEFINITELY_UNSET_ENV_KEY_5E7E";
        assert_eq!(env_var_ref(&env, missing_key), None);
        assert_eq!(env_var(&env, missing_key), None);
        assert_eq!(env_var_pub(&env, missing_key), None);

        // Ambient process env fallback parity (e.g. PATH) when `env` is `None`.
        let ambient: ChildEnv = None;
        assert_eq!(
            env_var_ref(&ambient, "PATH").map(std::borrow::Cow::into_owned),
            env_var_pub(&ambient, "PATH")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn canon_wave_three_segment_suffix_prefix_reuse_and_symlink_escape_soundness() {
        use std::os::unix::fs::symlink;

        let _wave_lock = lock_plan_snapshot_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let real_dir = root.join("seg1").join("seg2").join("seg3");
        std::fs::create_dir_all(&real_dir).unwrap();
        let real_file = real_dir.join("leaf.txt");
        std::fs::write(&real_file, b"ok").unwrap();

        let outside_tmp = tempfile::tempdir().unwrap();
        let outside_root = outside_tmp.path().canonicalize().unwrap();
        let outside_dir = outside_root.join("escaped");
        std::fs::create_dir_all(&outside_dir).unwrap();

        {
            let _snap = TestPlanSnapshotWaveGuard::enter();
            let _wave = CanonWaveGuard::enter(vec![root.clone()]);

            // Seed `root` in `CanonWave`, then resolve 3-segment suffix `seg1/seg2/seg3`.
            assert_eq!(canonicalize_path_cached(&root).unwrap(), root);
            assert_eq!(canonicalize_path_cached(&real_dir).unwrap(), real_dir);
            // `seg1/seg2/seg3` is now canonical in the wave; `leaf.txt` under it resolves cleanly.
            assert_eq!(canonicalize_path_cached(&real_file).unwrap(), real_file);

            // Symlink at segment 2 escaping outside `root` MUST resolve to the real target
            // (never returning the spoofed uncanonicalized path under `root`).
            let sym_mid_parent = root.join("mid_a");
            std::fs::create_dir_all(&sym_mid_parent).unwrap();
            let sym_mid = sym_mid_parent.join("mid_b");
            symlink(&outside_root, &sym_mid).unwrap();
            let escaped_3seg = sym_mid.join("escaped");
            assert_eq!(
                canonicalize_path_cached(&escaped_3seg).unwrap(),
                outside_dir
            );

            // Symlink at segment 3 escaping outside `root` MUST also resolve to `outside_dir`.
            let sym_leaf_parent = root.join("leaf_a").join("leaf_b");
            std::fs::create_dir_all(&sym_leaf_parent).unwrap();
            let sym_leaf = sym_leaf_parent.join("leaf_c");
            symlink(&outside_dir, &sym_leaf).unwrap();
            assert_eq!(canonicalize_path_cached(&sym_leaf).unwrap(), outside_dir);
        }

        // After wave exit, swapping `seg1/seg2/seg3` to a symlink in a fresh wave must be observed.
        std::fs::remove_dir_all(&real_dir).unwrap();
        symlink(&outside_dir, &real_dir).unwrap();
        {
            let _snap = TestPlanSnapshotWaveGuard::enter();
            let _wave = CanonWaveGuard::enter(vec![root.clone()]);
            assert_eq!(canonicalize_path_cached(&root).unwrap(), root);
            assert_eq!(canonicalize_path_cached(&real_dir).unwrap(), outside_dir);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bucket_dir_fd_stale_recovery_and_fresh_parent_probe_soundness() {
        use std::os::unix::fs::symlink;

        let _wave_lock = lock_plan_snapshot_test();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let cache_parent =
            camino::Utf8PathBuf::from_path_buf(root.join("xdg").join("vci")).unwrap();
        let bucket = cache_parent.join("recover-bucket-v1");
        let outside_tmp = tempfile::tempdir().unwrap();
        let outside_dir = outside_tmp.path().canonicalize().unwrap();

        {
            let _snap = TestPlanSnapshotWaveGuard::enter();
            let _wave = CanonWaveGuard::enter(vec![root.clone()]);

            // Seed `cache_parent` canonical prefix via cold bucket creation.
            assert_eq!(canonicalize_path_cached(&root).unwrap(), root);
            let p1 = write_checked_cache_returning_path(
                std::slice::from_ref(&bucket),
                "k1",
                &"v1".to_owned(),
            )
            .expect("initial cold bucket write must succeed");
            assert!(p1.is_file());
            assert!(fs_cache::lookup_wave_bucket_dir_fd(bucket.as_std_path()).is_some());

            // Remove and recreate the bucket directory mid-wave so the cached dir-fd
            // points to an unlinked directory; `write_atomic_temp_file_in` must evict
            // the stale fd, re-open the recreated bucket, and persist cleanly.
            std::fs::remove_dir_all(&bucket).unwrap();
            std::fs::create_dir_all(&bucket).unwrap();
            let dest = bucket.join("recovered.json");
            write_atomic_temp_file_in(&bucket, "tmp-rec", b"{\"ok\":true}", &dest)
                .expect("stale bucket dir-fd must recover on recreated directory");
            assert_eq!(std::fs::read(&dest).unwrap(), b"{\"ok\":true}");

            // A pre-existing symlinked bucket outside `fresh_bucket_parents` must still
            // be detected by `probe_bucket_dir_is_symlink_linux` fail-closed.
            let outside_parent = root.join("other-cache");
            std::fs::create_dir_all(&outside_parent).unwrap();
            let sym_bucket = outside_parent.join("sym-bucket");
            symlink(&outside_dir, &sym_bucket).unwrap();
            assert!(fs_cache::probe_bucket_dir_is_symlink_linux(&sym_bucket));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ensure_dir_all_memoizes_and_recovers_on_deleted_dir_enoent() {
        let _wave_lock = lock_plan_snapshot_test();
        fs_cache::clear_verified_dirs();

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let cache_parent = root.join("xdg").join("vci");
        let bucket = cache_parent.join("memo-bucket-v1");
        let bucket_utf8 = camino::Utf8PathBuf::from_path_buf(bucket.clone()).unwrap();

        // 1. First creation returns `Ok(true)` and records both bucket and parent.
        assert!(fs_cache::ensure_dir_all_no_statx_linux(&bucket).unwrap());
        assert!(fs_cache::is_verified_dir_cached(&bucket));
        assert!(fs_cache::is_verified_dir_cached(&cache_parent));

        // 2. Second call hits memoization and returns `Ok(false)`.
        assert!(!fs_cache::ensure_dir_all_no_statx_linux(&bucket).unwrap());

        // 3. Externally deleting the entire parent subtree while `bucket` is
        //    memoized must recover cleanly on `ensure_bucket_dir_and_open_fd_linux`
        //    via `ENOENT` eviction + unmemoized recreation + reopen.
        std::fs::remove_dir_all(&cache_parent).unwrap();
        assert!(!bucket.exists());
        {
            let _snap = TestPlanSnapshotWaveGuard::enter();
            let _wave = CanonWaveGuard::enter(vec![root.clone()]);
            let fd = fs_cache::ensure_bucket_dir_and_open_fd_linux(&bucket)
                .expect("deleted memoized bucket must recover via ENOENT retry");
            assert!(fd.0 >= 0);
            assert!(bucket.is_dir());
            assert!(fs_cache::lookup_wave_bucket_dir_fd(&bucket).is_some());
        }

        // 4. Outside any wave (`vci run` path), deleting a previously written
        //    bucket directory must also recover on `write_checked_cache_returning_path`.
        let p1 = write_checked_cache_returning_path(
            std::slice::from_ref(&bucket_utf8),
            "before-del",
            &"v1".to_owned(),
        )
        .expect("initial write outside wave must succeed");
        assert!(p1.is_file());
        std::fs::remove_dir_all(&bucket).unwrap();
        let p2 = write_checked_cache_returning_path(
            std::slice::from_ref(&bucket_utf8),
            "after-del",
            &"v2".to_owned(),
        )
        .expect("write after external bucket deletion must recreate and succeed");
        assert!(p2.is_file());
        assert_eq!(
            read_checked_cache::<String>(std::slice::from_ref(&bucket_utf8), "after-del"),
            Some("v2".to_owned())
        );

        // 5. A regular file blocking a bucket path must fail closed and evict.
        let file_blocker = root.join("not-a-dir");
        std::fs::write(&file_blocker, b"blocker").unwrap();
        assert!(fs_cache::ensure_dir_all_no_statx_linux(&file_blocker).is_err());
        assert!(!fs_cache::is_verified_dir_cached(&file_blocker));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn canon_wave_four_segment_suffix_and_run_wave_handoff_symlink_escape_soundness() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let deep4 = root.join("s1").join("s2").join("s3").join("s4");
        std::fs::create_dir_all(&deep4).unwrap();
        let missing4 = root.join("s1").join("s2").join("s3").join("absent-bucket");

        let outside_tmp = tempfile::tempdir().unwrap();
        let outside_root = outside_tmp.path().canonicalize().unwrap();
        let outside_dir = outside_root.join("escaped-target");
        std::fs::create_dir_all(&outside_dir).unwrap();

        // 1. 4-segment suffix resolution inside snapshot wave resolves existing
        //    deep dir, records `ENOENT` on 4th segment while preserving 3 verified
        //    intermediate prefixes, and rejects symlink escapes at segments 2..4.
        {
            let _wave_lock = lock_plan_snapshot_test();
            let _snap = TestPlanSnapshotWaveGuard::enter();
            let _wave = CanonWaveGuard::enter(vec![root.clone()]);

            assert_eq!(canonicalize_path_cached(&root).unwrap(), root);
            assert_eq!(canonicalize_path_cached(&deep4).unwrap(), deep4);
            let err = canonicalize_path_cached(&missing4).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
            assert_eq!(
                canonicalize_path_cached(missing4.parent().unwrap()).unwrap(),
                root.join("s1").join("s2").join("s3")
            );

            // Symlink at segment 4 escaping outside `root` MUST resolve to `outside_dir`.
            let sym4 = root.join("s1").join("s2").join("s3").join("sym4");
            symlink(&outside_dir, &sym4).unwrap();
            assert_eq!(canonicalize_path_cached(&sym4).unwrap(), outside_dir);

            // Symlink at segment 2 escaping outside `root` MUST resolve to `outside_dir`.
            let sym2_parent = root.join("e1");
            std::fs::create_dir_all(&sym2_parent).unwrap();
            let sym2 = sym2_parent.join("e2");
            symlink(&outside_root, &sym2).unwrap();
            let escaped = sym2.join("escaped-target");
            assert_eq!(canonicalize_path_cached(&escaped).unwrap(), outside_dir);
        }

        // 2. Cross-phase `CanonWave -> RunCanonWave` handoff: resolving a canonical
        //    path inside a temporary `CanonWaveGuard` while `RunCanonWave` is active
        //    must seed `run_canon_wave` for canonical paths (never symlink aliases)
        //    and still detect mid-run symlink replacement fail-closed.
        let _run_wave = fs_cache::TestRunCanonWaveGuard::enter();
        let run_dir = root.join("run_pkg");
        std::fs::create_dir_all(&run_dir).unwrap();
        let run_leaf = run_dir.join("leaf.go");
        std::fs::write(&run_leaf, b"package p\n").unwrap();
        let run_alias = root.join("run_alias");
        symlink(&run_dir, &run_alias).unwrap();
        let outside_leaf = outside_dir.join("evil.go");
        std::fs::write(&outside_leaf, b"package evil\n").unwrap();

        {
            let _inner_wave = CanonWaveGuard::enter(vec![root.clone()]);
            assert_eq!(canonicalize_path_cached(&run_dir).unwrap(), run_dir);
            assert_eq!(canonicalize_path_cached(&run_alias).unwrap(), run_dir);
        }
        assert!(
            fs_cache::is_run_canon_wave_cached(&run_dir),
            "canonical path resolved inside CanonWave must hand off to RunCanonWave"
        );
        assert!(
            !fs_cache::is_run_canon_wave_cached(&run_alias),
            "symlink alias must never be cached as canonical in RunCanonWave"
        );
        assert_eq!(canonicalize_path_cached(&run_leaf).unwrap(), run_leaf);

        // Live symlink replacement on `run_leaf` must fail closed immediately.
        std::fs::remove_file(&run_leaf).unwrap();
        symlink(&outside_leaf, &run_leaf).unwrap();
        assert_eq!(canonicalize_path_cached(&run_leaf).unwrap(), outside_leaf);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn canon_wave_parent_hint_suffix_reuses_symlinked_prefix_and_fails_closed_on_child_symlink() {
        use std::os::unix::fs::symlink;

        let _snap = fs_cache::TestPlanSnapshotGuard::enter();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let real_wt = root.join("wt_real");
        let sym_wt = root.join("wt_sym");
        let mod_a = real_wt.join("go-1");
        let mod_b = real_wt.join("go-2");
        let outside = root.join("outside");
        std::fs::create_dir_all(&mod_a).unwrap();
        std::fs::create_dir_all(&mod_b).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let a_file = mod_a.join("go.mod");
        let b_file = mod_b.join("go.mod");
        let outside_file = outside.join("evil.mod");
        std::fs::write(&a_file, b"module a\n").unwrap();
        std::fs::write(&b_file, b"module b\n").unwrap();
        std::fs::write(&outside_file, b"module evil\n").unwrap();
        symlink(&real_wt, &sym_wt).unwrap();

        // Seed parent hint for `wt_sym/go-1/go.mod` -> `wt_real/go-1/go.mod`.
        let sym_a = sym_wt.join("go-1").join("go.mod");
        let (meta_a, canon_a) = stat_meta_fp_and_canonicalize_path_linux(&sym_a).unwrap();
        assert_eq!(canon_a, a_file);
        assert!(meta_a.is_file());

        // Sibling path under the same symlinked prefix (`wt_sym/go-2/go.mod`)
        // resolves via `ParentHintSuffix` to `wt_real/go-2/go.mod`.
        let sym_b = sym_wt.join("go-2").join("go.mod");
        assert_eq!(canonicalize_path_cached(&sym_b).unwrap(), b_file);
        let (meta_b, canon_b) = stat_meta_fp_and_canonicalize_path_linux(&sym_b).unwrap();
        assert_eq!(canon_b, b_file);
        assert!(meta_b.is_file());

        // A child symlink under the symlinked parent (`wt_sym/go-2/link.mod`)
        // must fail closed and resolve to `outside/evil.mod`.
        let child_link = mod_b.join("link.mod");
        symlink(&outside_file, &child_link).unwrap();
        let sym_child_link = sym_wt.join("go-2").join("link.mod");
        assert_eq!(
            canonicalize_path_cached(&sym_child_link).unwrap(),
            outside_file
        );
        let (_, canon_link) = stat_meta_fp_and_canonicalize_path_linux(&sym_child_link).unwrap();
        assert_eq!(canon_link, outside_file);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn run_canon_wave_coalesces_siblings_and_fails_closed_on_symlink_or_recheck_bypass() {
        use std::os::unix::fs::symlink;

        let _run_wave = fs_cache::TestRunCanonWaveGuard::enter();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let dir = root.join("pkg");
        let outside = root.join("outside");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let file = dir.join("main.go");
        let outside_file = outside.join("other.go");
        std::fs::write(&file, b"package main\n").unwrap();
        std::fs::write(&outside_file, b"package other\n").unwrap();

        let (m1, c1) = stat_meta_fp_and_canonicalize_path_linux(&file).unwrap();
        assert_eq!(c1, file);
        assert!(fs_cache::is_run_canon_wave_cached(&file));

        // Second lookup validates live `lstat` and returns matching metadata.
        let (m2, c2) = stat_meta_fp_and_canonicalize_path_linux(&file).unwrap();
        assert_eq!(c2, file);
        assert_eq!(m2, m1);

        // `CanonWaveGuard::recheck_bypass()` forces live resolution.
        {
            let _bypass = CanonWaveGuard::recheck_bypass();
            let (m3, c3) = stat_meta_fp_and_canonicalize_path_linux(&file).unwrap();
            assert_eq!(c3, file);
            assert_eq!(m3, m1);
        }

        // Replacing `file` with a symlink invalidates immediately on live `lstat`.
        std::fs::remove_file(&file).unwrap();
        symlink(&outside_file, &file).unwrap();
        let (_, c4) = stat_meta_fp_and_canonicalize_path_linux(&file).unwrap();
        assert_eq!(c4, outside_file);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn plan_snapshot_follow_absent_isolates_dangling_symlink_from_lstat() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let missing = root.join("does-not-exist");
        let dangling = root.join("dangling-bin");
        symlink(root.join("missing-target"), &dangling).unwrap();

        {
            let _snap = fs_cache::TestPlanSnapshotGuard::enter();
            assert!(!lookup_plan_snapshot_follow_absent(&missing));
            record_plan_snapshot_follow_enoent(&missing);
            assert!(lookup_plan_snapshot_follow_absent(&missing));
            // `record_plan_snapshot_follow_enoent` MUST NOT poison `lstat`
            // (because a dangling symlink returns `ENOENT` on follow-`open`
            // while still existing as `S_IFLNK` under `lstat`).
            assert!(matches!(
                lookup_plan_snapshot_lstat(&missing),
                PlanSnapshotLstat::Miss
            ));

            record_plan_snapshot_follow_enoent(&dangling);
            assert!(lookup_plan_snapshot_follow_absent(&dangling));
            assert!(matches!(
                lookup_plan_snapshot_lstat(&dangling),
                PlanSnapshotLstat::Miss
            ));

            // `recheck_bypass()` suppresses snapshot follow-absent hits.
            let _bypass = CanonWaveGuard::recheck_bypass();
            assert!(!lookup_plan_snapshot_follow_absent(&missing));
            assert!(!lookup_plan_snapshot_follow_absent(&dangling));
        }

        // After snapshot guard drops, follow-absent entries are evicted.
        assert!(!lookup_plan_snapshot_follow_absent(&missing));
        assert!(!lookup_plan_snapshot_follow_absent(&dangling));
    }

    #[test]
    fn env_var_is_on_and_is_zero_match_truthy_semantics() {
        let env: ChildEnv = Some(vec![
            ("A".into(), "1".into()),
            ("B".into(), "0".into()),
            ("C".into(), "".into()),
            ("D".into(), "0".into()),
            ("D".into(), "true".into()),
        ]);
        assert!(env_var_is_on(&env, "A"));
        assert!(!env_var_is_zero(&env, "A"));

        assert!(!env_var_is_on(&env, "B"));
        assert!(env_var_is_zero(&env, "B"));

        assert!(!env_var_is_on(&env, "C"));
        assert!(!env_var_is_zero(&env, "C"));

        // Duplicate key uses last value (matching `env_var`).
        assert!(env_var_is_on(&env, "D"));
        assert!(!env_var_is_zero(&env, "D"));

        assert!(!env_var_is_on(&env, "MISSING"));
        assert!(!env_var_is_zero(&env, "MISSING"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recheck_plan_wave_shares_prefixes_and_stats_disjointly_from_canon_wave_and_evicts_on_drop() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let real_dir = root.join("real");
        let sym_dir = root.join("sym");
        let file = real_dir.join("data.txt");
        let git_dir = root.join(".git");
        std::fs::create_dir_all(&real_dir).unwrap();
        std::fs::create_dir_all(&git_dir).unwrap();
        std::fs::write(&file, b"v1").unwrap();
        symlink(&real_dir, &sym_dir).unwrap();

        // Populate normal `CanonWave` + `PlanSnapshotWave` first.
        {
            let _canon = CanonWaveGuard::enter(vec![root.clone()]);
            let _snap = fs_cache::TestPlanSnapshotGuard::enter();
            assert!(plan_snapshot_wave_active());
            assert!(!recheck_plan_wave_active());

            let fp_snap = stat_fingerprint(&file).unwrap();
            assert_eq!(fp_snap.size, 2);
            let (_, c_real) = stat_meta_fp_and_canonicalize_path_linux(&real_dir).unwrap();
            assert_eq!(c_real, real_dir);
            assert!(matches!(
                lookup_plan_snapshot_lstat(&real_dir),
                PlanSnapshotLstat::NonSymlink(_)
            ));
        }

        // Mutate file on disk before entering `TestRecheckPlanWaveGuard`.
        std::fs::write(&file, b"v2-longer").unwrap();

        {
            let _recheck = TestRecheckPlanWaveGuard::enter();
            assert!(recheck_plan_wave_active());
            assert!(!plan_snapshot_wave_active());

            // Recheck wave starts completely empty (disjoint from prior normal wave).
            assert!(matches!(
                lookup_plan_snapshot_lstat(&real_dir),
                PlanSnapshotLstat::Miss
            ));

            // First probe sees live disk state (`v2-longer`) and populates `recheck_canon_wave`.
            let fp1 = stat_fingerprint(&file).unwrap();
            assert_eq!(fp1.size, 9);
            let (meta_real, c_real) = stat_meta_fp_and_canonicalize_path_linux(&real_dir).unwrap();
            assert_eq!(c_real, real_dir);
            assert!(matches!(
                lookup_plan_snapshot_lstat(&real_dir),
                PlanSnapshotLstat::NonSymlink(fp) if fp == meta_real.fp
            ));

            // Symlinked worktree-style path resolves to real target and is NEVER recorded
            // as a non-symlink lstat entry.
            let (_, c_sym) = stat_meta_fp_and_canonicalize_path_linux(&sym_dir).unwrap();
            assert_eq!(c_sym, real_dir);
            assert!(matches!(
                lookup_plan_snapshot_lstat(&sym_dir),
                PlanSnapshotLstat::Miss
            ));

            // Sibling adapter calling `canonicalize_path_cached`, `stat_fingerprint`,
            // and `find_git_root_fast` reuses verified `recheck_canon_wave` entries
            // even while `CanonWaveGuard::recheck_bypass()` is active.
            let _bypass = CanonWaveGuard::recheck_bypass();
            assert_eq!(canonicalize_path_cached(&real_dir).unwrap(), real_dir);
            assert_eq!(canonicalize_path_cached(&sym_dir).unwrap(), real_dir);
            std::fs::write(&file, b"v3-after-first-probe").unwrap();
            let fp2 = stat_fingerprint(&file).unwrap();
            assert_eq!(fp2.size, 9);
            let real_utf8 = Utf8PathBuf::from_path_buf(real_dir.clone()).unwrap();
            let root_utf8 = Utf8PathBuf::from_path_buf(root.clone()).unwrap();
            assert_eq!(find_git_root_fast(&real_utf8), Some(root_utf8));
        }

        // Dropping `TestRecheckPlanWaveGuard` completely clears `recheck_canon_wave`.
        assert!(!recheck_plan_wave_active());
        assert!(matches!(
            lookup_plan_snapshot_lstat(&real_dir),
            PlanSnapshotLstat::Miss
        ));
        let fp_after = stat_fingerprint(&file).unwrap();
        assert_eq!(fp_after.size, 20);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn walk_suffix_leaf_first_symlink_short_circuit_handles_regular_symlink_intermediate_and_missing()
     {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let reg_dir = root.join("a/b");
        let reg_file = reg_dir.join("file.txt");
        let venv_bin = root.join("venv/bin");
        let real_py = root.join("opt/python3");
        let venv_py = venv_bin.join("python");
        let real_mid = root.join("real_mid/sub");
        let real_mid_leaf = real_mid.join("leaf.txt");
        let sym_mid = root.join("sym_mid");
        let dangling = reg_dir.join("dangling");

        std::fs::create_dir_all(&reg_dir).unwrap();
        std::fs::create_dir_all(&venv_bin).unwrap();
        std::fs::create_dir_all(real_py.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&real_mid).unwrap();
        std::fs::write(&reg_file, b"hello").unwrap();
        std::fs::write(&real_py, b"elf").unwrap();
        std::fs::write(&real_mid_leaf, b"leaf").unwrap();
        symlink(&real_py, &venv_py).unwrap();
        symlink(root.join("real_mid"), &sym_mid).unwrap();
        symlink(root.join("no-such-target"), &dangling).unwrap();

        let _canon = CanonWaveGuard::enter(vec![root.clone()]);
        let _snap = fs_cache::TestPlanSnapshotGuard::enter();

        // Seed `root` as canonical prefix so all probes enter `walk_suffix` with `total >= 2`.
        assert_eq!(canonicalize_path_cached(&root).unwrap(), root);

        // 1. Regular non-symlink leaf (`a/b/file.txt`): resolves canonically and
        //    records verified non-symlink intermediates (`a`, `a/b`).
        let (reg_meta, reg_canon) = stat_meta_fp_and_canonicalize_path_linux(&reg_file).unwrap();
        assert_eq!(reg_canon, reg_file);
        assert_eq!(reg_meta.fp.size, 5);
        assert!(matches!(
            lookup_plan_snapshot_lstat(&root.join("a")),
            PlanSnapshotLstat::NonSymlink(_)
        ));
        assert!(matches!(
            lookup_plan_snapshot_lstat(&reg_dir),
            PlanSnapshotLstat::NonSymlink(_)
        ));

        // 2. Symlink leaf (`venv/bin/python -> opt/python3`): short-circuits to
        //    `O_PATH` without recording `venv/bin/python` as a non-symlink lstat.
        let (py_meta, py_canon) = stat_meta_fp_and_canonicalize_path_linux(&venv_py).unwrap();
        assert_eq!(py_canon, real_py);
        assert_eq!(py_meta.fp.size, 3);
        assert!(matches!(
            lookup_plan_snapshot_lstat(&venv_py),
            PlanSnapshotLstat::Miss
        ));

        // 3. Symlink intermediate (`sym_mid/sub/leaf.txt -> real_mid/sub/leaf.txt`):
        //    bails out of `walk_suffix` to `O_PATH` and resolves to canonical target.
        let via_sym_mid = sym_mid.join("sub/leaf.txt");
        let (mid_meta, mid_canon) = stat_meta_fp_and_canonicalize_path_linux(&via_sym_mid).unwrap();
        assert_eq!(mid_canon, real_mid_leaf);
        assert_eq!(mid_meta.fp.size, 4);

        // 4. Missing leaf & dangling symlink fail closed with `ENOENT`; non-dir
        //    intermediate fails closed with `ENOTDIR`.
        let err_missing =
            stat_meta_fp_and_canonicalize_path_linux(&reg_dir.join("missing.txt")).unwrap_err();
        assert_eq!(err_missing.raw_os_error(), Some(libc::ENOENT));
        let err_dangling = stat_meta_fp_and_canonicalize_path_linux(&dangling).unwrap_err();
        assert_eq!(err_dangling.raw_os_error(), Some(libc::ENOENT));
        let err_notdir =
            stat_meta_fp_and_canonicalize_path_linux(&reg_file.join("child")).unwrap_err();
        assert_eq!(err_notdir.raw_os_error(), Some(libc::ENOTDIR));
    }

    #[cfg(unix)]
    #[test]
    fn external_cache_roots_resolves_default_user_lazily_for_xdg_first_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo_root = base.join("repo");
        let xdg_root = base.join("xdg");
        let home_root = base.join("home");
        std::fs::create_dir_all(repo_root.join(".git")).unwrap();
        std::fs::create_dir_all(&xdg_root).unwrap();
        std::fs::create_dir_all(home_root.join(".cache")).unwrap();

        let git_repo = GitRepo {
            root: repo_root.clone(),
            raw_root: repo_root.clone(),
            common_dir: repo_root.join(".git"),
        };

        // Case 1: valid external `XDG_CACHE_HOME` -> `xdg_first_dirs` does NOT touch `default_user`.
        let env_with_xdg: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), xdg_root.as_str().into()),
            ("HOME".into(), home_root.as_str().into()),
        ]);
        let roots = ExternalCacheRoots::resolve(
            &repo_root,
            &repo_root,
            Some(&git_repo),
            Some(&git_repo),
            &env_with_xdg,
        );
        assert!(roots.default_user_resolved.get().is_none());
        let xdg_dirs = roots.xdg_first_dirs("pytest");
        assert_eq!(
            xdg_dirs,
            vec![
                xdg_root.join("vci/pytest"),
                repo_root.join(".git/vci/pytest")
            ]
        );
        assert!(
            roots.default_user_resolved.get().is_none(),
            "xdg_first_dirs must not eagerly resolve $HOME/.cache/vci when XDG_CACHE_HOME is valid"
        );

        // `probe_dirs` lazily resolves `default_user` on demand.
        let probe = roots.probe_dirs("pytest");
        assert!(roots.default_user_resolved.get().is_some());
        assert_eq!(
            probe,
            vec![
                xdg_root.join("vci/pytest"),
                repo_root.join(".git/vci/pytest"),
                home_root.join(".cache/vci/pytest"),
            ]
        );

        // Case 2: `XDG_CACHE_HOME` inside repo working tree -> rejected, `xdg_first_dirs`
        // falls back lazily to `$HOME/.cache/vci`.
        let env_inside_xdg: ChildEnv = Some(vec![
            (
                "XDG_CACHE_HOME".into(),
                repo_root.join("nested-xdg").as_str().into(),
            ),
            ("HOME".into(), home_root.as_str().into()),
        ]);
        let roots_fallback = ExternalCacheRoots::resolve(
            &repo_root,
            &repo_root,
            Some(&git_repo),
            Some(&git_repo),
            &env_inside_xdg,
        );
        assert!(roots_fallback.default_user_resolved.get().is_none());
        let fallback_dirs = roots_fallback.xdg_first_dirs("pytest");
        assert!(roots_fallback.default_user_resolved.get().is_some());
        assert_eq!(
            fallback_dirs,
            vec![
                home_root.join(".cache/vci/pytest"),
                repo_root.join(".git/vci/pytest"),
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linked_worktree_dir_git_cache_hits_and_fails_closed_on_mutations_and_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let main_repo = base.join("main");
        let main_git = main_repo.join(".git");
        let worktrees = main_git.join("worktrees");
        let wt1_meta = worktrees.join("wt1");
        let wt1 = base.join("wt1");
        let wt1_sub = wt1.join("go1");
        std::fs::create_dir_all(&wt1_meta).unwrap();
        std::fs::create_dir_all(&wt1_sub).unwrap();
        std::fs::write(wt1_meta.join("commondir"), "../..\n").unwrap();
        std::fs::write(wt1.join(".git"), format!("gitdir: {}\n", wt1_meta)).unwrap();

        let alt_repo = base.join("alt");
        let alt_git = alt_repo.join(".git");
        let alt_worktrees = alt_git.join("worktrees");
        let alt_wt_meta = alt_worktrees.join("wt1");
        std::fs::create_dir_all(&alt_wt_meta).unwrap();
        std::fs::write(alt_wt_meta.join("commondir"), "../..\n").unwrap();

        let future_now = fs_cache::now_unix_secs().saturating_add(3600);

        // Fresh timestamps within the 1s racy window must not populate LinkedGitFile.
        let r_racy = find_git_repo(&wt1_sub).unwrap();
        assert_eq!(r_racy.root, wt1);
        assert_eq!(r_racy.raw_root, wt1);
        assert_eq!(r_racy.common_dir, main_git);
        assert!(!fs_cache::is_git_dir_cached(&wt1));

        // Non-racy lookup caches LinkedGitFile for the canonical worktree root.
        let (r1, raw1) = fs_cache::find_git_repo_with_raw_root_at(&wt1_sub, future_now);
        assert_eq!(r1.as_ref(), Some(&r_racy));
        assert_eq!(raw1.as_ref(), Some(&wt1));
        assert!(fs_cache::is_git_dir_cached(&wt1));

        // Sibling lookup hits the cached LinkedGitFile entry.
        let wt1_sub2 = wt1.join("go2");
        std::fs::create_dir_all(&wt1_sub2).unwrap();
        let (r2, _) = fs_cache::find_git_repo_with_raw_root_at(&wt1_sub2, future_now);
        assert_eq!(r2.as_ref(), Some(&r_racy));

        // Symlinked worktree alias fails closed: raw_root != root, never cached under alias.
        let wt_sym = base.join("wt_sym");
        symlink(&wt1, &wt_sym).unwrap();
        let (r_sym, raw_sym) =
            fs_cache::find_git_repo_with_raw_root_at(&wt_sym.join("go1"), future_now);
        assert_eq!(r_sym.as_ref().map(|r| &r.root), Some(&wt1));
        assert_eq!(r_sym.as_ref().map(|r| &r.common_dir), Some(&main_git));
        assert_eq!(raw_sym.as_ref(), Some(&wt_sym));
        assert!(!fs_cache::is_git_dir_cached(&wt_sym));

        // 1. Editing `wt1/.git` to point to `alt`'s worktree invalidates immediately.
        std::fs::write(wt1.join(".git"), format!("gitdir: {}\n", alt_wt_meta)).unwrap();
        let (r_alt, _) = fs_cache::find_git_repo_with_raw_root_at(&wt1_sub, future_now);
        assert_eq!(r_alt.as_ref().map(|r| &r.common_dir), Some(&alt_git));

        // Restore and re-seed cache.
        std::fs::write(wt1.join(".git"), format!("gitdir: {}\n", wt1_meta)).unwrap();
        let (r_restored, _) = fs_cache::find_git_repo_with_raw_root_at(&wt1_sub, future_now);
        assert_eq!(r_restored.as_ref().map(|r| &r.common_dir), Some(&main_git));
        assert!(fs_cache::is_git_dir_cached(&wt1));

        // 2. Editing `commondir` to point directly at `alt_git` invalidates immediately.
        std::fs::write(wt1_meta.join("commondir"), format!("{}\n", alt_git)).unwrap();
        let (r_cd, _) = fs_cache::find_git_repo_with_raw_root_at(&wt1_sub, future_now);
        assert_eq!(r_cd.as_ref().map(|r| &r.common_dir), Some(&alt_git));

        // Restore `commondir` and re-seed cache.
        std::fs::write(wt1_meta.join("commondir"), "../..\n").unwrap();
        let (r_restored2, _) = fs_cache::find_git_repo_with_raw_root_at(&wt1_sub, future_now);
        assert_eq!(r_restored2.as_ref().map(|r| &r.common_dir), Some(&main_git));
        assert!(fs_cache::is_git_dir_cached(&wt1));

        // 3. Replacing the `worktrees` intermediate directory with a symlink to `alt_worktrees`
        //    must invalidate the cached LinkedGitFile fail-closed.
        let moved_worktrees = base.join("moved_worktrees");
        std::fs::rename(&worktrees, &moved_worktrees).unwrap();
        symlink(&alt_worktrees, &worktrees).unwrap();
        let (r_wt_sym, _) = fs_cache::find_git_repo_with_raw_root_at(&wt1_sub, future_now);
        assert_eq!(r_wt_sym.as_ref().map(|r| &r.common_dir), Some(&alt_git));
        assert!(!fs_cache::is_git_dir_cached(&wt1));

        // Restore `worktrees`, re-seed, and replace `wt1/.git` with a symlink -> fail-closed.
        std::fs::remove_file(&worktrees).unwrap();
        std::fs::rename(&moved_worktrees, &worktrees).unwrap();
        let (r_restored3, _) = fs_cache::find_git_repo_with_raw_root_at(&wt1_sub, future_now);
        assert_eq!(r_restored3.as_ref().map(|r| &r.common_dir), Some(&main_git));
        assert!(fs_cache::is_git_dir_cached(&wt1));

        let real_dot_git = base.join("alt_dot_git");
        std::fs::write(&real_dot_git, format!("gitdir: {}\n", alt_wt_meta)).unwrap();
        std::fs::remove_file(wt1.join(".git")).unwrap();
        symlink(&real_dot_git, wt1.join(".git")).unwrap();
        let (r_dot_sym, _) = fs_cache::find_git_repo_with_raw_root_at(&wt1_sub, future_now);
        assert_eq!(r_dot_sym.as_ref().map(|r| &r.common_dir), Some(&alt_git));
        assert!(!fs_cache::is_git_dir_cached(&wt1));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stat_meta_fp_dot_dot_and_run_canon_to_canon_wave_handoff_fail_closed() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let git_dir = root.join("repo/.git");
        let wt_dir = git_dir.join("worktrees/wt1");
        let sub_dir = root.join("sub");
        let leaf = sub_dir.join("a.txt");
        let alt = root.join("alt.txt");
        std::fs::create_dir_all(&wt_dir).unwrap();
        std::fs::create_dir_all(&sub_dir).unwrap();
        std::fs::write(&leaf, b"hello").unwrap();
        std::fs::write(&alt, b"world!").unwrap();

        let dot_dot_target = wt_dir.join("../..");

        // 1. `RunCanonWave` resolves `.../worktrees/wt1/../..` via `split_dot_dot_abs_path`
        //    and hands off its verified prefix to a nested `CanonWaveGuard`.
        {
            let _run_wave = fs_cache::TestRunCanonWaveGuard::enter();
            assert_eq!(canonicalize_path_cached(&wt_dir).unwrap(), wt_dir);
            assert!(fs_cache::is_run_canon_wave_cached(&root));

            let (meta_dd, canon_dd) =
                stat_meta_fp_and_canonicalize_path_linux(&dot_dot_target).unwrap();
            assert_eq!(canon_dd, git_dir);
            assert_eq!(meta_dd.mode & libc::S_IFMT, libc::S_IFDIR);

            let _canon = CanonWaveGuard::enter(vec![root.clone()]);
            // `sub/a.txt` misses empty `CanonWave`, hits `RunCanonWave` prefix `root`,
            // validates live `lstat` for `sub` and `a.txt`, and seeds `CanonWave`.
            let (meta_leaf, canon_leaf) = stat_meta_fp_and_canonicalize_path_linux(&leaf).unwrap();
            assert_eq!(canon_leaf, leaf);
            assert_eq!(meta_leaf.fp.size, 5);
            assert!(fs_cache::is_wave_canon_cached(&sub_dir));

            // Inside `CanonWave`, `../..` resolves via `split_dot_dot_abs_path` too.
            let (meta_dd2, canon_dd2) =
                stat_meta_fp_and_canonicalize_path_linux(&dot_dot_target).unwrap();
            assert_eq!(canon_dd2, git_dir);
            assert_eq!(meta_dd2.mode & libc::S_IFMT, libc::S_IFDIR);
        }

        // 2. Fail-closed on symlinked prefix under `../..` and live leaf symlink swap.
        let sym_wt = root.join("sym_wt");
        symlink(&wt_dir, &sym_wt).unwrap();
        let sym_dot_dot = sym_wt.join("../..");
        {
            let _run_wave = fs_cache::TestRunCanonWaveGuard::enter();
            assert_eq!(canonicalize_path_cached(&root).unwrap(), root);
            let (_meta, canon_sym_dd) =
                stat_meta_fp_and_canonicalize_path_linux(&sym_dot_dot).unwrap();
            assert_eq!(canon_sym_dd, git_dir);

            // Swap `leaf` to a symlink pointing at `alt` while `root` is cached in RunCanonWave.
            std::fs::remove_file(&leaf).unwrap();
            symlink(&alt, &leaf).unwrap();
            let _canon = CanonWaveGuard::enter(vec![root.clone()]);
            let (meta_swap, canon_swap) = stat_meta_fp_and_canonicalize_path_linux(&leaf).unwrap();
            assert_eq!(canon_swap, alt);
            assert_eq!(meta_swap.fp.size, 6);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ensure_dir_all_consults_and_evicts_missing_containment_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let xdg = base.join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        let parent_dir = xdg.join("vci");
        let bucket_dir = parent_dir.join("go");

        let future_now = fs_cache::now_unix_secs().saturating_add(3600);
        // Seed `missing_containment_cache` for `bucket_dir` (with `xdg` as existing ancestor).
        let res_before = fs_cache::resolve_for_containment_at(&bucket_dir, future_now).unwrap();
        assert_eq!(res_before.resolved, bucket_dir);
        assert!(res_before.missing_under.is_some());
        assert!(fs_cache::is_containment_missing_cached(&bucket_dir));

        // Creating `bucket_dir` consults `missing_containment_cache` (creating `parent_dir`
        // first) and evicts the stale negative containment entry.
        fs_cache::ensure_dir_all_no_statx_linux(bucket_dir.as_std_path()).unwrap();
        assert!(bucket_dir.is_dir());
        assert!(!fs_cache::is_containment_missing_cached(&bucket_dir));

        let res_after = fs_cache::resolve_for_containment_at(&bucket_dir, future_now).unwrap();
        assert_eq!(res_after.resolved, bucket_dir);
        assert!(res_after.missing_under.is_none());
    }
}
