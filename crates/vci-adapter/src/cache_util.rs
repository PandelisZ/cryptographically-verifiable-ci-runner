//! Shared probe-cache, native-binary identity, git-root discovery, and child
//! process helpers used across adapters (`golang`, `pytest`, `vitest`, `cargo`,
//! `rails`, `nodetest`).

use std::collections::{BTreeMap, HashMap};
use std::ffi::{OsStr, OsString};
use std::hash::Hash;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
#[cfg(unix)]
use std::time::{SystemTime, UNIX_EPOCH};

use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::ChildEnv;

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

#[cfg(unix)]
mod fs_cache {
    use std::os::unix::fs::MetadataExt as _;

    use super::*;

    const MAX_ENTRIES: usize = 2048;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub(super) struct EntryStatFp {
        dev: u64,
        ino: u64,
        mode: u32,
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

    pub(super) fn validate_non_symlink_dir(
        dir: &Path,
        expected: EntryStatFp,
        now_sec: i64,
    ) -> bool {
        let Ok(lmeta) = std::fs::symlink_metadata(dir) else {
            return false;
        };
        if !lmeta.file_type().is_dir() {
            return false;
        }
        let fp = EntryStatFp::from_meta(&lmeta);
        fp == expected && !fp.is_racy(now_sec)
    }

    pub(super) fn non_racy_dir_fp(dir: &Path, now_sec: i64) -> Option<EntryStatFp> {
        let lmeta = std::fs::symlink_metadata(dir).ok()?;
        if !lmeta.file_type().is_dir() {
            return None;
        }
        let fp = EntryStatFp::from_meta(&lmeta);
        (!fp.is_racy(now_sec)).then_some(fp)
    }

    fn validate_non_symlink_file(path: &Path, expected: EntryStatFp, now_sec: i64) -> bool {
        let Ok(lmeta) = std::fs::symlink_metadata(path) else {
            return false;
        };
        if !lmeta.file_type().is_file() {
            return false;
        }
        let fp = EntryStatFp::from_meta(&lmeta);
        fp == expected && !fp.is_racy(now_sec)
    }

    fn non_racy_file_fp(path: &Path, now_sec: i64) -> Option<EntryStatFp> {
        let lmeta = std::fs::symlink_metadata(path).ok()?;
        if !lmeta.file_type().is_file() {
            return None;
        }
        let fp = EntryStatFp::from_meta(&lmeta);
        (!fp.is_racy(now_sec)).then_some(fp)
    }

    fn validate_known_or_stat_dir(
        dir: &Path,
        known_lmeta: Option<&std::fs::Metadata>,
        expected: EntryStatFp,
        now_sec: i64,
    ) -> bool {
        if let Some(lmeta) = known_lmeta {
            if !lmeta.file_type().is_dir() {
                return false;
            }
            let fp = EntryStatFp::from_meta(lmeta);
            return fp == expected && !fp.is_racy(now_sec);
        }
        validate_non_symlink_dir(dir, expected, now_sec)
    }

    fn non_racy_known_or_stat_dir_fp(
        dir: &Path,
        known_lmeta: Option<&std::fs::Metadata>,
        now_sec: i64,
    ) -> Option<EntryStatFp> {
        if let Some(lmeta) = known_lmeta {
            if !lmeta.file_type().is_dir() {
                return None;
            }
            let fp = EntryStatFp::from_meta(lmeta);
            return (!fp.is_racy(now_sec)).then_some(fp);
        }
        non_racy_dir_fp(dir, now_sec)
    }

    type FlightSlot = Arc<(Mutex<bool>, Condvar)>;

    struct SingleFlight<K> {
        inflight: Mutex<HashMap<K, FlightSlot>>,
    }

    impl<K: Eq + Hash + Clone> SingleFlight<K> {
        fn new() -> Self {
            Self {
                inflight: Mutex::new(HashMap::new()),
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
    enum CachedDirGit {
        NoDotGit {
            dir_fp: EntryStatFp,
        },
        PlainGitDir {
            dir_fp: EntryStatFp,
            dot_git_fp: EntryStatFp,
            repo: GitRepo,
        },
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

    fn canon_cache() -> &'static RwLock<HashMap<PathBuf, EntryStatFp>> {
        static CACHE: OnceLock<RwLock<HashMap<PathBuf, EntryStatFp>>> = OnceLock::new();
        CACHE.get_or_init(|| RwLock::new(HashMap::new()))
    }

    fn missing_containment_cache() -> &'static RwLock<HashMap<Utf8PathBuf, MissingContainment>> {
        static CACHE: OnceLock<RwLock<HashMap<Utf8PathBuf, MissingContainment>>> = OnceLock::new();
        CACHE.get_or_init(|| RwLock::new(HashMap::new()))
    }

    fn dir_git_cache() -> &'static RwLock<HashMap<Utf8PathBuf, CachedDirGit>> {
        static CACHE: OnceLock<RwLock<HashMap<Utf8PathBuf, CachedDirGit>>> = OnceLock::new();
        CACHE.get_or_init(|| RwLock::new(HashMap::new()))
    }

    fn dir_git_sf() -> &'static SingleFlight<Utf8PathBuf> {
        static SF: OnceLock<SingleFlight<Utf8PathBuf>> = OnceLock::new();
        SF.get_or_init(SingleFlight::new)
    }

    fn commondir_cache() -> &'static RwLock<HashMap<Utf8PathBuf, CachedCommonDir>> {
        static CACHE: OnceLock<RwLock<HashMap<Utf8PathBuf, CachedCommonDir>>> = OnceLock::new();
        CACHE.get_or_init(|| RwLock::new(HashMap::new()))
    }

    fn commondir_sf() -> &'static SingleFlight<Utf8PathBuf> {
        static SF: OnceLock<SingleFlight<Utf8PathBuf>> = OnceLock::new();
        SF.get_or_init(SingleFlight::new)
    }

    fn lookup_cached_commondir(
        git_dir: &Utf8Path,
        known_git_dir_lmeta: Option<&std::fs::Metadata>,
        now_sec: i64,
    ) -> Option<Option<Utf8PathBuf>> {
        let entry = commondir_cache()
            .read()
            .ok()
            .and_then(|g| g.get(git_dir).cloned())?;
        match entry {
            CachedCommonDir::Absent { git_dir_fp } => {
                if validate_known_or_stat_dir(
                    git_dir.as_std_path(),
                    known_git_dir_lmeta,
                    git_dir_fp,
                    now_sec,
                ) {
                    return Some(None);
                }
            }
            CachedCommonDir::Present {
                git_dir_fp,
                commondir_fp,
                target,
            } => {
                if validate_known_or_stat_dir(
                    git_dir.as_std_path(),
                    known_git_dir_lmeta,
                    git_dir_fp,
                    now_sec,
                ) && validate_non_symlink_file(
                    git_dir.join("commondir").as_std_path(),
                    commondir_fp,
                    now_sec,
                ) {
                    return Some(target);
                }
            }
        }
        if let Ok(mut g) = commondir_cache().write() {
            g.remove(git_dir);
        }
        None
    }

    fn probe_commondir_live(
        git_dir: &Utf8Path,
        known_git_dir_lmeta: Option<&std::fs::Metadata>,
        now_sec: i64,
        can_cache: bool,
    ) -> Option<Utf8PathBuf> {
        let commondir_path = git_dir.join("commondir");
        match std::fs::read_to_string(&commondir_path) {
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
                if can_cache
                    && let Some(git_dir_fp) = non_racy_known_or_stat_dir_fp(
                        git_dir.as_std_path(),
                        known_git_dir_lmeta,
                        now_sec,
                    )
                    && let Some(commondir_fp) =
                        non_racy_file_fp(commondir_path.as_std_path(), now_sec)
                    && let Ok(mut g) = commondir_cache().write()
                {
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
                target
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if can_cache
                    && let Some(git_dir_fp) = non_racy_known_or_stat_dir_fp(
                        git_dir.as_std_path(),
                        known_git_dir_lmeta,
                        now_sec,
                    )
                    && let Ok(mut g) = commondir_cache().write()
                {
                    if g.len() >= MAX_ENTRIES && !g.contains_key(git_dir) {
                        g.clear();
                    }
                    g.insert(git_dir.to_owned(), CachedCommonDir::Absent { git_dir_fp });
                }
                None
            }
            Err(_) => None,
        }
    }

    pub(super) fn resolve_commondir_cached_at(
        git_dir: &Utf8Path,
        known_git_dir_lmeta: Option<&std::fs::Metadata>,
        now_sec: i64,
    ) -> Option<Utf8PathBuf> {
        let can_cache = is_clean_abs_path(git_dir.as_std_path());
        if !can_cache {
            return probe_commondir_live(git_dir, known_git_dir_lmeta, now_sec, false);
        }
        if let Some(hit) = lookup_cached_commondir(git_dir, known_git_dir_lmeta, now_sec) {
            return hit;
        }
        commondir_sf().run_or_wait(
            git_dir.to_owned(),
            || lookup_cached_commondir(git_dir, known_git_dir_lmeta, now_sec),
            || probe_commondir_live(git_dir, known_git_dir_lmeta, now_sec, true),
        )
    }

    #[derive(Debug, Clone)]
    struct CachedNativeBinary {
        orig_fp: EntryStatFp,
        canon_fp: EntryStatFp,
        is_symlink: bool,
        canon_eq_orig: bool,
        id: NativeBinaryIdentity,
    }

    fn native_bin_cache() -> &'static RwLock<HashMap<PathBuf, CachedNativeBinary>> {
        static CACHE: OnceLock<RwLock<HashMap<PathBuf, CachedNativeBinary>>> = OnceLock::new();
        CACHE.get_or_init(|| RwLock::new(HashMap::new()))
    }

    pub(super) fn native_binary_identity_cached_at(
        original: &Path,
        now_sec: i64,
    ) -> Option<NativeBinaryIdentity> {
        if !is_clean_abs_path(original) {
            return native_binary_identity_and_file(original).map(|(id, _)| id);
        }
        let cached = native_bin_cache()
            .read()
            .ok()
            .and_then(|g| g.get(original).cloned());
        if let Some(entry) = cached {
            if let Ok(lmeta) = std::fs::symlink_metadata(original) {
                let is_sym = lmeta.file_type().is_symlink();
                let orig_fp = EntryStatFp::from_meta(&lmeta);
                if is_sym == entry.is_symlink
                    && orig_fp == entry.orig_fp
                    && !orig_fp.is_racy(now_sec)
                {
                    if entry.canon_eq_orig && !is_sym && lmeta.file_type().is_file() {
                        return Some(entry.id);
                    }
                    if is_sym
                        && let Ok(cmeta) = std::fs::metadata(original)
                        && cmeta.is_file()
                    {
                        let cfp = EntryStatFp::from_meta(&cmeta);
                        if cfp == entry.canon_fp && !cfp.is_racy(now_sec) {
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
        if !canon_fp.is_racy(now_sec)
            && let Ok(lmeta) = std::fs::symlink_metadata(original)
        {
            let is_symlink = lmeta.file_type().is_symlink();
            let canon_eq_orig = Path::new(&id.canonical_path) == original;
            if canon_eq_orig || is_symlink {
                let orig_fp = EntryStatFp::from_meta(&lmeta);
                if !orig_fp.is_racy(now_sec)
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
                            is_symlink,
                            canon_eq_orig,
                            id: id.clone(),
                        },
                    );
                }
            }
        }
        Some(id)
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
            if dir.join(".git").exists() {
                return Some(dir.to_owned());
            }
        }
        None
    }

    pub(super) fn canonicalize_path_at(path: &Path, now_sec: i64) -> std::io::Result<PathBuf> {
        if !is_clean_abs_path(path) {
            return std::fs::canonicalize(path);
        }
        let cached_fp = canon_cache().read().ok().and_then(|g| g.get(path).copied());
        if let Some(expected_fp) = cached_fp {
            if let Ok(lmeta) = std::fs::symlink_metadata(path)
                && !lmeta.file_type().is_symlink()
            {
                let fp = EntryStatFp::from_meta(&lmeta);
                if fp == expected_fp && !fp.is_racy(now_sec) {
                    return Ok(path.to_path_buf());
                }
            }
            if let Ok(mut g) = canon_cache().write() {
                g.remove(path);
            }
        }

        let canon = std::fs::canonicalize(path)?;
        if canon == path {
            if let Ok(lmeta) = std::fs::symlink_metadata(path)
                && !lmeta.file_type().is_symlink()
            {
                let fp = EntryStatFp::from_meta(&lmeta);
                if !fp.is_racy(now_sec)
                    && let Ok(mut g) = canon_cache().write()
                {
                    if g.len() >= MAX_ENTRIES && !g.contains_key(path) {
                        g.clear();
                    }
                    g.insert(path.to_path_buf(), fp);
                }
            }
        } else if cached_fp.is_some()
            && let Ok(mut g) = canon_cache().write()
        {
            g.remove(path);
        }
        Ok(canon)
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
        while !existing.exists() {
            let name = existing.file_name()?.to_owned();
            tail.push(name);
            existing = existing.parent()?.to_owned();
        }
        let canon_existing = canonicalize_utf8_at(&existing, now_sec).ok()?;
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
        if clean
            && !tail.is_empty()
            && canon_existing == existing
            && let Some(existing_fp) = non_racy_dir_fp(existing.as_std_path(), now_sec)
        {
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
        let lmeta = match std::fs::symlink_metadata(&dot_git) {
            Ok(m) => m,
            Err(e) => {
                if can_cache
                    && e.kind() == std::io::ErrorKind::NotFound
                    && let Some(dir_fp) = non_racy_dir_fp(dir.as_std_path(), now_sec)
                    && let Ok(mut g) = dir_git_cache().write()
                {
                    if g.len() >= MAX_ENTRIES && !g.contains_key(dir) {
                        g.clear();
                    }
                    g.insert(dir.to_owned(), CachedDirGit::NoDotGit { dir_fp });
                }
                return DirProbeOutcome::NoDotGit;
            }
        };
        let (git_dir, dot_git_is_real_dir) = if lmeta.file_type().is_dir() {
            (dot_git.clone(), true)
        } else if lmeta.file_type().is_file()
            || (lmeta.file_type().is_symlink() && dot_git.is_file())
        {
            let Ok(content) = std::fs::read_to_string(&dot_git) else {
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
        } else if lmeta.file_type().is_symlink() && dot_git.is_dir() {
            (dot_git.clone(), false)
        } else {
            return DirProbeOutcome::NoDotGit;
        };
        let (common_dir, is_plain_dot_git) = match resolve_commondir_cached_at(
            &git_dir,
            dot_git_is_real_dir.then_some(&lmeta),
            now_sec,
        ) {
            Some(resolved) => (resolved, false),
            None => (git_dir, dot_git_is_real_dir),
        };
        let raw_root = dir.to_owned();
        let root = if dir_is_canonical && can_cache {
            if let Some(dir_fp) = non_racy_dir_fp(dir.as_std_path(), now_sec)
                && let Ok(mut g) = canon_cache().write()
            {
                if g.len() >= MAX_ENTRIES && !g.contains_key(dir.as_std_path()) {
                    g.clear();
                }
                g.insert(dir.as_std_path().to_path_buf(), dir_fp);
            }
            raw_root.clone()
        } else {
            canonicalize_utf8_at(dir, now_sec).unwrap_or_else(|_| raw_root.clone())
        };
        let common_dir = if is_plain_dot_git {
            root.join(".git")
        } else {
            let c = canonicalize_utf8_at(&common_dir, now_sec).unwrap_or(common_dir);
            if !c.is_dir() {
                return DirProbeOutcome::InvalidDotGit(raw_root);
            }
            c
        };
        let repo = GitRepo {
            root,
            raw_root,
            common_dir,
        };
        if can_cache && dot_git_is_real_dir && is_plain_dot_git && repo.raw_root == repo.root {
            let dot_git_fp = EntryStatFp::from_meta(&lmeta);
            if !dot_git_fp.is_racy(now_sec)
                && let Some(dir_fp) = non_racy_dir_fp(dir.as_std_path(), now_sec)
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
    pub(super) fn is_containment_missing_cached(path: &Utf8Path) -> bool {
        missing_containment_cache()
            .read()
            .is_ok_and(|g| g.contains_key(path))
    }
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

pub(crate) fn env_var(env: &ChildEnv, key: &str) -> Option<OsString> {
    match env {
        Some(vars) => vars
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone()),
        None => std::env::var_os(key),
    }
}

pub(crate) fn env_var_pub(env: &ChildEnv, key: &str) -> Option<OsString> {
    env_var(env, key)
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
    let is_zero = |v: Option<OsString>| v.as_deref() == Some(OsStr::new("0"));
    is_zero(env_var(env, adapter_var))
        || is_zero(std::env::var_os(adapter_var))
        || is_zero(env_var(env, "VCI_PROBE_CACHE"))
        || is_zero(std::env::var_os("VCI_PROBE_CACHE"))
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
    let meta = std::fs::metadata(path).ok()?;
    Some(stat_fingerprint_from_meta(&meta))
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

pub(crate) fn native_binary_identity_and_file(
    original: &Path,
) -> Option<(NativeBinaryIdentity, std::fs::File)> {
    let canonical = canonicalize_path_cached(original).ok()?;
    if looks_like_shim_path(original, &canonical) {
        return None;
    }
    let mut f = std::fs::File::open(&canonical).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let stat = stat_fingerprint_from_meta(&meta);
    const EDGE: usize = 4096;
    let mut head = vec![0u8; EDGE.min(meta.len() as usize)];
    f.read_exact(&mut head).ok()?;
    if !is_native_binary_magic(&head) {
        return None;
    }
    let mut h = Sha256::new();
    h.update(&head);
    if meta.len() > EDGE as u64 {
        let mut tail = vec![0u8; EDGE];
        f.seek(SeekFrom::End(-(EDGE as i64))).ok()?;
        f.read_exact(&mut tail).ok()?;
        h.update(&tail);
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

pub(crate) fn resolve_executable_path(program: &OsStr, env: &ChildEnv) -> Option<PathBuf> {
    let p = Path::new(program);
    let has_sep = program.to_string_lossy().contains(['/', '\\']);
    if has_sep {
        if !p.is_absolute() || !is_executable_file(p) {
            return None;
        }
        return Some(p.to_path_buf());
    }
    let path_env = env_var(env, "PATH")?;
    for dir in std::env::split_paths(&path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let cand = dir.join(p);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

pub(crate) fn resolve_native_executable(
    program: &OsStr,
    env: &ChildEnv,
) -> Option<NativeBinaryIdentity> {
    let resolved = resolve_executable_path(program, env)?;
    native_binary_identity_at(&resolved)
}

pub(crate) fn hash_optional_file(h: &mut Sha256, label: &str, path: &Path) -> std::io::Result<()> {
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

pub(crate) fn hash_required_file(h: &mut Sha256, label: &str, path: &Path) -> std::io::Result<()> {
    let bytes = std::fs::read(path)?;
    h.update(label.as_bytes());
    h.update(b"\0F");
    h.update((bytes.len() as u64).to_le_bytes());
    h.update(&bytes);
    h.update(b"\0");
    Ok(())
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
    let v = env_var(env, "XDG_CACHE_HOME")?;
    let p = Utf8PathBuf::from_path_buf(v.into()).ok()?;
    p.is_absolute().then_some(p)
}

fn default_user_cache_root(env: &ChildEnv) -> Option<Utf8PathBuf> {
    #[cfg(windows)]
    if let Some(v) = env_var(env, "LOCALAPPDATA")
        && let Ok(p) = Utf8PathBuf::from_path_buf(v.into())
        && p.is_absolute()
    {
        return Some(p);
    }
    let v = env_var(env, "HOME")?;
    let p = Utf8PathBuf::from_path_buf(v.into()).ok()?;
    p.is_absolute().then(|| p.join(".cache"))
}

/// Pre-validated external cache roots (`$XDG_CACHE_HOME`, `<git-common-dir>`,
/// `$HOME/.cache`) so `run_probe` resolves containment once across all cache
/// buckets instead of re-canonicalizing the same roots per bucket.
pub(crate) struct ExternalCacheRoots {
    working_tree_roots: Vec<Utf8PathBuf>,
    explicit_xdg: Option<Utf8PathBuf>,
    #[cfg(unix)]
    explicit_xdg_missing_under: Option<(Utf8PathBuf, fs_cache::EntryStatFp)>,
    git_common: Option<Utf8PathBuf>,
    default_user: Option<Utf8PathBuf>,
    #[cfg(unix)]
    default_user_missing_under: Option<(Utf8PathBuf, fs_cache::EntryStatFp)>,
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
        let now_sec = fs_cache::now_unix_secs();

        #[cfg(unix)]
        let check_vci_dir = |root: Utf8PathBuf| -> (
            Option<Utf8PathBuf>,
            Option<(Utf8PathBuf, fs_cache::EntryStatFp)>,
        ) {
            let vci_dir = root.join("vci");
            if working_tree_roots.iter().any(|r| vci_dir.starts_with(r)) {
                return (None, None);
            }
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
        };
        #[cfg(unix)]
        let (explicit_xdg, explicit_xdg_missing_under) = explicit_xdg_cache_root(env)
            .map(check_vci_dir)
            .unwrap_or((None, None));
        #[cfg(unix)]
        let (default_user, default_user_missing_under) = default_user_cache_root(env)
            .map(check_vci_dir)
            .unwrap_or((None, None));

        #[cfg(not(unix))]
        let check_vci_dir = |root: Utf8PathBuf| -> Option<Utf8PathBuf> {
            let vci_dir = root.join("vci");
            (!is_inside_any(&vci_dir, &working_tree_roots)).then_some(vci_dir)
        };
        #[cfg(not(unix))]
        let explicit_xdg = explicit_xdg_cache_root(env).and_then(check_vci_dir);
        #[cfg(not(unix))]
        let default_user = default_user_cache_root(env).and_then(check_vci_dir);

        let git_common = git_repo.map(|g| g.common_dir.join("vci"));
        Self {
            working_tree_roots,
            explicit_xdg,
            #[cfg(unix)]
            explicit_xdg_missing_under,
            git_common,
            default_user,
            #[cfg(unix)]
            default_user_missing_under,
        }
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
            return Some(dir);
        }
        if std::fs::symlink_metadata(dir.as_std_path()).is_ok_and(|m| m.file_type().is_symlink())
            && is_inside_any(&dir, &self.working_tree_roots)
        {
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
        if let Some(ref d) = self.default_user
            && let Some(b) = self.bucket_dir(
                d,
                #[cfg(unix)]
                self.default_user_missing_under.as_ref(),
                bucket,
            )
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
        if out.is_empty()
            && let Some(ref d) = self.default_user
            && let Some(b) = self.bucket_dir(
                d,
                #[cfg(unix)]
                self.default_user_missing_under.as_ref(),
                bucket,
            )
        {
            push_unique(&mut out, b);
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

pub(crate) fn read_checked_cache<T: for<'de> Deserialize<'de>>(
    dirs: &[Utf8PathBuf],
    key: &str,
) -> Option<T> {
    read_checked_cache_with_path(dirs, key).map(|(entry, _)| entry)
}

pub(crate) fn read_checked_cache_with_path<T: for<'de> Deserialize<'de>>(
    dirs: &[Utf8PathBuf],
    key: &str,
) -> Option<(T, Utf8PathBuf)> {
    let fname = format!("{key}.json");
    for dir in dirs {
        let path = dir.join(&fname);
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let Ok(env) = serde_json::from_slice::<CheckedCacheEnvelope>(&bytes) else {
            continue;
        };
        if env.version != PROBE_CACHE_ENVELOPE_VERSION {
            continue;
        }
        let actual = hex::encode(Sha256::digest(env.payload.as_bytes()));
        if actual != env.sha256 {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<T>(&env.payload) {
            return Some((entry, path));
        }
    }
    None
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
        if std::fs::create_dir_all(dir).is_err() {
            continue;
        }
        let Ok(mut tmp) = tempfile::NamedTempFile::new_in(dir) else {
            continue;
        };
        if tmp.write_all(&bytes).is_err() {
            continue;
        }
        let dest = dir.join(&fname);
        if tmp.persist(&dest).is_ok() {
            return Some(dest);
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

        // Canonical real dir caches at future_now, then invalidates immediately
        // when replaced with a symlink to another directory.
        assert_eq!(
            fs_cache::canonicalize_utf8_at(&real_dir, future_now).unwrap(),
            real_dir
        );
        assert!(fs_cache::is_canon_cached(real_dir.as_std_path()));

        std::fs::remove_dir(&real_dir).unwrap();
        std::os::unix::fs::symlink(&other_dir, &real_dir).unwrap();
        assert_eq!(canonicalize_utf8_cached(&real_dir).unwrap(), other_dir);
        assert!(!fs_cache::is_canon_cached(real_dir.as_std_path()));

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
}
