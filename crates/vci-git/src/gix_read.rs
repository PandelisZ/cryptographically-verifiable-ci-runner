//! In-process read-only Git inspection backed by `gix`.
//!
//! Every entry point returns `Option<...>` so any unsupported repository
//! format (SHA-256, reftable, custom environment overrides, unreadable config,
//! or missing objects) falls back cleanly to the `git` CLI.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

use camino::{Utf8Path, Utf8PathBuf};
use gix::bstr::ByteSlice as _;
use gix::objs::{Find as _, FindHeader as _, Kind};

const ZERO_OID: &str = "0000000000000000000000000000000000000000";

/// Environment variables scrubbed by `cmd::Git` that redirect repository
/// location or object storage. If any is set in this process, fall back to
/// `git` so repository location cannot diverge.
///
/// Discovery-only variables (`GIT_CEILING_DIRECTORIES`,
/// `GIT_DISCOVERY_ACROSS_FILESYSTEM`, `GIT_PREFIX`) are intentionally excluded
/// because `gix::open_opts` and `gix::discover::upwards` do not read them.
const SCRUBBED_GIT_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_QUARANTINE_PATH",
];

/// Repository layout discovered in-process without spawning `git rev-parse`.
pub(crate) struct DiscoveredRepo {
    pub root: Utf8PathBuf,
    pub git_dir: Utf8PathBuf,
    pub linked_common: Option<Utf8PathBuf>,
    pub bare: bool,
    pub gix_repo: Option<gix::Repository>,
    pub has_full_config: bool,
    pub pack_stamp: Option<Option<FileStamp>>,
}

const THREAD_REPO_CACHE_MAX: usize = 8;

/// Pre-allocate enough ODB pack-index slots to avoid `gix`'s initial throwaway
/// `read_dir(objects/pack)` during `open_opts` while still comfortably covering
/// large repositories (falling back to stock `git` on `InsufficientSlots`).
const ODB_DEFAULT_SLOTS: u16 = 512;

fn isolated_open_options() -> gix::open::Options {
    gix::open::Options::isolated()
        .object_store_slots(gix::odb::store::init::Slots::Given(ODB_DEFAULT_SLOTS))
}

fn full_config_open_options() -> gix::open::Options {
    gix::open::Options::default()
        .strict_config(true)
        .object_store_slots(gix::odb::store::init::Slots::Given(ODB_DEFAULT_SLOTS))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileStamp {
    #[cfg(unix)]
    pub(crate) dev: u64,
    #[cfg(unix)]
    pub(crate) ino: u64,
    pub(crate) len: u64,
    pub(crate) mtime: Option<std::time::SystemTime>,
    #[cfg(unix)]
    pub(crate) ctime: (i64, i64),
}

pub(crate) fn file_stamp_from_meta(meta: &std::fs::Metadata) -> FileStamp {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        FileStamp {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime: meta.modified().ok(),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        }
    }
    #[cfg(not(unix))]
    {
        FileStamp {
            len: meta.len(),
            mtime: meta.modified().ok(),
        }
    }
}

pub(crate) fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    Some(file_stamp_from_meta(&meta))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConfigEnvKey {
    global: Option<std::ffi::OsString>,
    system: Option<std::ffi::OsString>,
    no_system: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
    xdg: Option<std::ffi::OsString>,
    count: Option<std::ffi::OsString>,
    kv: Vec<(Option<std::ffi::OsString>, Option<std::ffi::OsString>)>,
}

#[derive(Clone)]
struct CachedConfigRepo {
    stamp: Option<FileStamp>,
    extra_stamps: Vec<(std::path::PathBuf, Option<FileStamp>)>,
    has_includes: bool,
    env: ConfigEnvKey,
    repo: gix::Repository,
}

fn config_env_key() -> ConfigEnvKey {
    let count = std::env::var_os("GIT_CONFIG_COUNT");
    let mut kv = Vec::new();
    if let Some(c) = count.as_ref().and_then(|s| s.to_str())
        && let Ok(n) = c.parse::<usize>()
    {
        let cap = n.min(64);
        kv.reserve(cap);
        for i in 0..cap {
            kv.push((
                std::env::var_os(format!("GIT_CONFIG_KEY_{i}")),
                std::env::var_os(format!("GIT_CONFIG_VALUE_{i}")),
            ));
        }
    }
    ConfigEnvKey {
        global: std::env::var_os("GIT_CONFIG_GLOBAL"),
        system: std::env::var_os("GIT_CONFIG_SYSTEM"),
        no_system: std::env::var_os("GIT_CONFIG_NOSYSTEM"),
        home: std::env::var_os("HOME"),
        xdg: std::env::var_os("XDG_CONFIG_HOME"),
        count,
        kv,
    }
}

pub(crate) fn config_mentions_worktree_config(bytes: &[u8]) -> bool {
    const NEEDLE: &[u8] = b"worktreeconfig";
    bytes
        .windows(NEEDLE.len())
        .any(|w| w.eq_ignore_ascii_case(NEEDLE))
}

fn extra_config_stamps(
    git_dir: &Path,
    common_dir: &Path,
    include_worktree_config: bool,
) -> Vec<(std::path::PathBuf, Option<FileStamp>)> {
    let mut paths = Vec::with_capacity(5);
    if git_dir != common_dir {
        paths.push(git_dir.join("config"));
    }
    if include_worktree_config {
        paths.push(git_dir.join("config.worktree"));
    }
    if std::env::var_os("GIT_CONFIG_NOSYSTEM").is_none() {
        if let Some(sys) = std::env::var_os("GIT_CONFIG_SYSTEM") {
            if !sys.is_empty() {
                paths.push(std::path::PathBuf::from(sys));
            }
        } else {
            paths.push(std::path::PathBuf::from("/etc/gitconfig"));
        }
    }
    if let Some(global) = std::env::var_os("GIT_CONFIG_GLOBAL") {
        if !global.is_empty() {
            paths.push(std::path::PathBuf::from(global));
        }
    } else {
        if let Some(home) = std::env::var_os("HOME") {
            paths.push(std::path::PathBuf::from(&home).join(".gitconfig"));
        }
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            paths.push(std::path::PathBuf::from(xdg).join("git/config"));
        } else if let Some(home) = std::env::var_os("HOME") {
            paths.push(std::path::PathBuf::from(home).join(".config/git/config"));
        }
    }
    paths
        .into_iter()
        .map(|p| {
            let s = file_stamp(&p);
            (p, s)
        })
        .collect()
}

fn config_has_includes(repo: &gix::Repository) -> bool {
    let snap = repo.config_snapshot();
    let plumbing = snap.plumbing();
    plumbing.sections_by_name("include").is_some()
        || plumbing.sections_by_name("includeIf").is_some()
}

fn cached_config_valid(
    config_path: &Path,
    cached: &CachedConfigRepo,
    env_key: &ConfigEnvKey,
) -> bool {
    !cached.has_includes
        && cached.env == *env_key
        && file_stamp(config_path) == cached.stamp
        && cached.extra_stamps.iter().all(|(p, s)| file_stamp(p) == *s)
}

fn build_cached_config_repo(repo: gix::Repository, env: ConfigEnvKey) -> CachedConfigRepo {
    let common_dir = repo.common_dir();
    let git_dir = repo.git_dir();
    let config_path = common_dir.join("config");
    let stamp = file_stamp(&config_path);
    let include_worktree_config = repo
        .config_snapshot()
        .boolean("extensions.worktreeConfig")
        .unwrap_or(false);
    let extra_stamps = extra_config_stamps(git_dir, common_dir, include_worktree_config);
    let has_includes = config_has_includes(&repo);
    CachedConfigRepo {
        stamp,
        extra_stamps,
        has_includes,
        env,
        repo,
    }
}

struct IsolatedCacheEntry {
    cache_id: u64,
    root: std::path::PathBuf,
    git_dir: std::path::PathBuf,
    common_dir: std::path::PathBuf,
    bare: bool,
    pack_dir: std::path::PathBuf,
    pack_stamp: Option<FileStamp>,
    config_path: std::path::PathBuf,
    repo: Option<gix::Repository>,
    odb: Option<gix::OdbHandleArc>,
    local_odb: Option<gix::OdbHandle>,
    odb_alternates_stamp: Option<FileStamp>,
    odb_dirty: bool,
    config_repo: Option<CachedConfigRepo>,
}

struct SharedRepoEntry {
    cache_id: u64,
    root: std::path::PathBuf,
    git_dir: std::path::PathBuf,
    common_dir: std::path::PathBuf,
    bare: bool,
    pack_dir: std::path::PathBuf,
    pack_stamp: Option<FileStamp>,
    odb: Option<gix::OdbHandleArc>,
    odb_pack_stamp: Option<FileStamp>,
    odb_alternates_stamp: Option<FileStamp>,
    odb_dirty: bool,
}

struct ParsedPackedRefs {
    has_replace: bool,
    refs: HashMap<String, gix::ObjectId>,
}

struct CachedFastConfig {
    common_dir: std::path::PathBuf,
    env: ConfigEnvKey,
    stamps: Vec<(std::path::PathBuf, Option<FileStamp>)>,
    parsed: Option<std::rc::Rc<gix::config::File>>,
}

/// Unified repo-scoped `.git` directory metadata and file-content cache.
///
/// - Directory-entry flags (`has_commondir`, `has_reftable`, `has_shallow`,
///   `has_remotes`, `has_branches`) are cached only against a settled
///   directory `FileStamp` (older than [`DIR_STAMP_SETTLE_WINDOW`]) so a
///   single `statx(dir)` serves multi-flag callers across threads while
///   same-tick creates/unlinks still fail closed.
/// - File-content caches (`HEAD`, `packed-refs`, local `config`, loose refs)
///   skip pre-open `statx` on cold first access and validate against each
///   file's own `FileStamp` on subsequent calls so edits/renames invalidate
///   immediately; inside an active `REPO_SCOPE`, scoped entries avoid even
///   the validation `statx` and are cleared on every mutation hook.
const GIT_DIR_INFO_MAX_LOOSE_REFS: usize = 64;
const GIT_DIR_INFO_MAX_REF_DIRS: usize = 32;
const REF_DIR_SCAN_MAX_ENTRIES: usize = 256;
const SCOPED_RESOLVED_SIMPLE_REFS_MAX: usize = 64;

#[derive(Clone)]
enum CachedLooseRef {
    Oid(gix::ObjectId),
    Symref(String),
    Missing,
}

#[derive(Clone)]
enum RefDirContents {
    /// Entry name -> `true` when known regular file (`ft.is_file()`), `false`
    /// for directories, symlinks, or unknown entry types.
    Entries(std::sync::Arc<HashMap<String, bool>>),
    /// Directory exceeded `REF_DIR_SCAN_MAX_ENTRIES`; probe disk directly.
    Overflow,
}

#[derive(Clone)]
struct CachedRefDir {
    stamp: FileStamp,
    contents: RefDirContents,
}

struct GitDirInfo {
    dir: std::path::PathBuf,
    dir_stamp: Option<FileStamp>,
    has_commondir: Option<bool>,
    has_reftable: Option<bool>,
    has_shallow: Option<bool>,
    has_remotes: Option<bool>,
    has_branches: Option<bool>,
    has_packed_refs: Option<bool>,
    info_dir_stamp: Option<FileStamp>,
    has_info_grafts: Option<bool>,
    refs_dir_stamp: Option<FileStamp>,
    has_replace_dir: Option<bool>,
    head: Option<(FileStamp, String)>,
    packed_refs: Option<(FileStamp, std::sync::Arc<ParsedPackedRefs>)>,
    local_config: Option<(FileStamp, std::sync::Arc<Vec<u8>>)>,
    loose_refs: HashMap<String, (FileStamp, CachedLooseRef)>,
    ref_dirs: HashMap<String, CachedRefDir>,
}

impl GitDirInfo {
    fn new(dir: std::path::PathBuf, dir_stamp: Option<FileStamp>) -> Self {
        Self {
            dir,
            dir_stamp,
            has_commondir: None,
            has_reftable: None,
            has_shallow: None,
            has_remotes: None,
            has_branches: None,
            has_packed_refs: None,
            info_dir_stamp: None,
            has_info_grafts: None,
            refs_dir_stamp: None,
            has_replace_dir: None,
            head: None,
            packed_refs: None,
            local_config: None,
            loose_refs: HashMap::new(),
            ref_dirs: HashMap::new(),
        }
    }

    fn sync_dir_stamp(&mut self, stamp: FileStamp) {
        if self.dir_stamp != Some(stamp) {
            self.dir_stamp = Some(stamp);
            self.has_commondir = None;
            self.has_reftable = None;
            self.has_shallow = None;
            self.has_remotes = None;
            self.has_branches = None;
            self.has_packed_refs = None;
        }
    }

    fn sync_info_dir_stamp(&mut self, stamp: FileStamp) {
        if self.info_dir_stamp != Some(stamp) {
            self.info_dir_stamp = Some(stamp);
            self.has_info_grafts = None;
        }
    }

    fn sync_refs_dir_stamp(&mut self, stamp: FileStamp) {
        if self.refs_dir_stamp != Some(stamp) {
            self.refs_dir_stamp = Some(stamp);
            self.has_replace_dir = None;
            self.ref_dirs.remove("refs");
        }
    }
}

static EMPTY_PACKED_REFS: std::sync::LazyLock<std::sync::Arc<ParsedPackedRefs>> =
    std::sync::LazyLock::new(|| {
        std::sync::Arc::new(ParsedPackedRefs {
            has_replace: false,
            refs: HashMap::new(),
        })
    });

const ODB_OBJ_CACHE_MAX_REPOS: usize = 16;
const ODB_OBJ_CACHE_MAX_COMMITS: usize = 256;
const ODB_OBJ_CACHE_MAX_TREES: usize = 2048;
const ODB_OBJ_CACHE_MAX_TREE_BYTES: usize = 64 * 1024;
const ODB_OBJ_CACHE_MAX_RAW_TREES: usize = 2048;
const ODB_OBJ_CACHE_MAX_RAW_TREE_BYTES: usize = 8 * 1024 * 1024;
const ODB_OBJ_CACHE_MAX_LOOSE_OBJECTS: usize = 2048;
const ODB_OBJ_CACHE_MAX_LOOSE_BYTES: usize = 8 * 1024 * 1024;
const ODB_OBJ_CACHE_MAX_LOOSE_SINGLE_BYTES: usize = 64 * 1024;

struct LruNode<K, V> {
    key: K,
    val: V,
    bytes: usize,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Compact O(1) bounded LRU cache backed by an intrusive index-linked arena
/// (no external dependencies, optional byte cap alongside entry-count cap).
struct BoundedLru<K, V> {
    map: HashMap<K, usize>,
    nodes: Vec<Option<LruNode<K, V>>>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    max_entries: usize,
    max_bytes: usize,
    bytes: usize,
}

impl<K: Eq + std::hash::Hash + Clone, V> BoundedLru<K, V> {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            map: HashMap::new(),
            nodes: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
            max_entries: max_entries.max(1),
            max_bytes,
            bytes: 0,
        }
    }

    fn clear(&mut self) {
        self.map.clear();
        self.nodes.clear();
        self.free.clear();
        self.head = None;
        self.tail = None;
        self.bytes = 0;
    }

    #[allow(dead_code)]
    fn len(&self) -> usize {
        self.map.len()
    }

    fn unlink(&mut self, idx: usize) {
        let (prev, next) = {
            let n = self.nodes[idx].as_ref().expect("live lru node");
            (n.prev, n.next)
        };
        if let Some(p) = prev {
            self.nodes[p].as_mut().expect("live prev node").next = next;
        } else {
            self.head = next;
        }
        if let Some(nx) = next {
            self.nodes[nx].as_mut().expect("live next node").prev = prev;
        } else {
            self.tail = prev;
        }
        let n = self.nodes[idx].as_mut().expect("live lru node");
        n.prev = None;
        n.next = None;
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        {
            let n = self.nodes[idx].as_mut().expect("live lru node");
            n.prev = None;
            n.next = old_head;
        }
        if let Some(h) = old_head {
            self.nodes[h].as_mut().expect("live head node").prev = Some(idx);
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.unlink(idx);
        self.push_front(idx);
    }

    fn pop_back(&mut self) {
        let Some(tail_idx) = self.tail else {
            return;
        };
        self.unlink(tail_idx);
        if let Some(node) = self.nodes[tail_idx].take() {
            self.map.remove(&node.key);
            self.bytes = self.bytes.saturating_sub(node.bytes);
            self.free.push(tail_idx);
        }
    }

    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let idx = *self.map.get(key)?;
        self.move_to_front(idx);
        self.nodes[idx].as_mut().map(|n| &mut n.val)
    }

    fn insert(&mut self, key: K, val: V, item_bytes: usize) {
        if self.max_bytes != usize::MAX && item_bytes > self.max_bytes {
            return;
        }
        if let Some(&idx) = self.map.get(&key) {
            let old_bytes = self.nodes[idx].as_ref().expect("live lru node").bytes;
            self.bytes = self.bytes.saturating_sub(old_bytes);
            if let Some(node) = self.nodes[idx].as_mut() {
                node.val = val;
                node.bytes = item_bytes;
            }
            self.bytes = self.bytes.saturating_add(item_bytes);
            self.move_to_front(idx);
            while self.map.len() > 1 && self.bytes > self.max_bytes {
                self.pop_back();
            }
            return;
        }
        while !self.map.is_empty()
            && (self.map.len() >= self.max_entries
                || (self.max_bytes != usize::MAX
                    && self.bytes.saturating_add(item_bytes) > self.max_bytes))
        {
            self.pop_back();
        }
        let node = LruNode {
            key: key.clone(),
            val,
            bytes: item_bytes,
            prev: None,
            next: None,
        };
        let idx = if let Some(slot) = self.free.pop() {
            self.nodes[slot] = Some(node);
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(Some(node));
            slot
        };
        self.map.insert(key, idx);
        self.bytes = self.bytes.saturating_add(item_bytes);
        self.push_front(idx);
    }
}

struct OdbObjCacheEntry {
    common_dir: std::path::PathBuf,
    commits: BoundedLru<gix::ObjectId, gix::ObjectId>,
    commit_parents: BoundedLru<gix::ObjectId, std::sync::Arc<[gix::ObjectId]>>,
    trees: BoundedLru<gix::ObjectId, std::sync::Arc<Vec<OwnedEntry>>>,
    raw_trees: BoundedLru<gix::ObjectId, std::sync::Arc<[u8]>>,
    loose_objects: BoundedLru<gix::ObjectId, (Kind, std::sync::Arc<[u8]>)>,
}

impl OdbObjCacheEntry {
    fn new(common_dir: std::path::PathBuf) -> Self {
        Self {
            common_dir,
            commits: BoundedLru::new(ODB_OBJ_CACHE_MAX_COMMITS, usize::MAX),
            commit_parents: BoundedLru::new(ODB_OBJ_CACHE_MAX_COMMITS, usize::MAX),
            trees: BoundedLru::new(ODB_OBJ_CACHE_MAX_TREES, usize::MAX),
            raw_trees: BoundedLru::new(
                ODB_OBJ_CACHE_MAX_RAW_TREES,
                ODB_OBJ_CACHE_MAX_RAW_TREE_BYTES,
            ),
            loose_objects: BoundedLru::new(
                ODB_OBJ_CACHE_MAX_LOOSE_OBJECTS,
                ODB_OBJ_CACHE_MAX_LOOSE_BYTES,
            ),
        }
    }
}

static LIVE_SHARED_REPOS: std::sync::Mutex<Vec<SharedRepoEntry>> =
    std::sync::Mutex::new(Vec::new());
static GIT_DIR_INFO_CACHE: std::sync::Mutex<Vec<GitDirInfo>> = std::sync::Mutex::new(Vec::new());
static ODB_OBJ_CACHE: std::sync::Mutex<Vec<OdbObjCacheEntry>> = std::sync::Mutex::new(Vec::new());

thread_local! {
    static FAST_CONFIG_CACHE: std::cell::RefCell<Vec<CachedFastConfig>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// Per-`(common_dir, subdir)` probe counter so `resolve_simple_ref_direct`
    /// avoids paying a 5-syscall `read_dir` on `refs` and `refs/{tags,heads,remotes}`
    /// during short 1–2 ref lookups while lazily scanning & caching on repeated probes.
    static REF_DIR_PROBE_COUNTS: std::cell::RefCell<
        HashMap<(std::path::PathBuf, &'static str), u8>,
    > = std::cell::RefCell::new(HashMap::new());
}

fn bump_ref_dir_probe(common_dir: &Path, sub: &'static str) -> u8 {
    REF_DIR_PROBE_COUNTS.with(|cell| {
        let mut map = cell.borrow_mut();
        if map.len() >= 64 && !map.contains_key(&(common_dir.to_path_buf(), sub)) {
            map.clear();
        }
        let count = map.entry((common_dir.to_path_buf(), sub)).or_insert(0);
        *count = count.saturating_add(1);
        *count
    })
}

fn clear_ref_dir_probe_counts() {
    REF_DIR_PROBE_COUNTS.with(|cell| {
        cell.borrow_mut().clear();
    });
}

fn with_git_dir_info_mut<R>(dir: &Path, f: impl FnOnce(&mut GitDirInfo) -> R) -> R {
    let mut cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let entry = if let Some(pos) = cache.iter().position(|e| e.dir == dir) {
        let last = cache.len() - 1;
        if pos != last {
            let e = cache.remove(pos);
            cache.push(e);
        }
        cache.last_mut().expect("non-empty cache")
    } else {
        if cache.len() >= ODB_OBJ_CACHE_MAX_REPOS {
            cache.remove(0);
        }
        cache.push(GitDirInfo::new(dir.to_path_buf(), None));
        cache.last_mut().expect("just pushed")
    };
    f(entry)
}

pub(crate) fn invalidate_git_dir_info(dir: &Path) {
    clear_ref_dir_probe_counts();
    {
        let mut cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        cache.retain(|e| e.dir != dir);
    }
    REPO_SCOPE.with(|cell| {
        if let Ok(mut scopes) = cell.try_borrow_mut() {
            for entry in scopes.iter_mut() {
                if entry.common_dir.as_deref() == Some(dir) || entry.git_dir.as_deref() == Some(dir)
                {
                    entry.local_config = None;
                    entry.fast_config = None;
                    entry.config_stamp = None;
                }
                entry.extra_local_configs.retain(|(d, _)| d != dir);
                entry.extra_fast_configs.retain(|(d, _, _)| d != dir);
                entry
                    .inspected_local_remotes
                    .retain(|(p, c)| p != dir && c != dir);
                entry.remote_dir_flags.retain(|(d, _, _)| d != dir);
                entry.remote_objects_fanout_masks.retain(|(d, _)| d != dir);
            }
        }
    });
}

fn invalidate_ref_cache_for_dir(dir: &Path, refname: &str, invalidate_packed: bool) {
    clear_ref_dir_probe_counts();
    let is_replace = refname.starts_with("refs/replace/");
    {
        let mut cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        for entry in cache.iter_mut().filter(|e| e.dir == dir) {
            entry.loose_refs.remove(refname);
            entry.ref_dirs.clear();
            if invalidate_packed {
                entry.packed_refs = None;
                entry.has_packed_refs = None;
            }
            if is_replace {
                entry.refs_dir_stamp = None;
                entry.has_replace_dir = None;
            }
            if refname == "HEAD" {
                entry.head = None;
            }
        }
    }
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        for entry in scopes
            .iter_mut()
            .filter(|e| e.common_dir.as_deref() == Some(dir) || e.root == dir)
        {
            entry.loose_refs.remove(refname);
            entry.ref_dirs.clear();
            entry.resolved_simple_refs.clear();
            if invalidate_packed {
                entry.packed_refs = None;
            }
            if is_replace {
                entry.has_loose_replace = None;
            }
            if refname == "HEAD" {
                entry.head = None;
            }
        }
    });
}

fn update_ref_cache_for_dir(
    dir: &Path,
    refname: &str,
    new_oid: Option<gix::ObjectId>,
    invalidate_packed: bool,
) {
    invalidate_ref_cache_for_dir(dir, refname, invalidate_packed);
    let cached = match new_oid {
        Some(oid) => CachedLooseRef::Oid(oid),
        None => CachedLooseRef::Missing,
    };
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        for entry in scopes
            .iter_mut()
            .filter(|e| e.common_dir.as_deref() == Some(dir) || e.root == dir)
        {
            entry.loose_refs.insert(refname.to_owned(), cached.clone());
        }
    });
}

/// Minimum age for a directory `FileStamp` before caching directory-entry
/// presence against it. Linux coarse filesystem timestamps advance on 1-10 ms
/// ticks and adding/removing a file inside an allocated directory block leaves
/// `ino` and `len` unchanged; requiring the directory stamp to be strictly
/// older than this window guarantees any subsequent create/unlink advances
/// `mtime`/`ctime` and invalidates the cache.
const DIR_STAMP_SETTLE_WINDOW: std::time::Duration = std::time::Duration::from_millis(20);

fn stamp_is_settled(stamp: FileStamp) -> bool {
    let now = std::time::SystemTime::now();
    let Some(mtime) = stamp.mtime else {
        return false;
    };
    let Ok(age) = now.duration_since(mtime) else {
        return false;
    };
    if age < DIR_STAMP_SETTLE_WINDOW {
        return false;
    }
    #[cfg(unix)]
    {
        if stamp.ctime.0 < 0 || stamp.ctime.1 < 0 {
            return false;
        }
        let ctime = std::time::UNIX_EPOCH
            + std::time::Duration::new(stamp.ctime.0 as u64, stamp.ctime.1 as u32);
        let Ok(c_age) = now.duration_since(ctime) else {
            return false;
        };
        if c_age < DIR_STAMP_SETTLE_WINDOW {
            return false;
        }
    }
    true
}

pub(crate) fn settled_dir_stamp(dir: &Path) -> Option<FileStamp> {
    let stamp = file_stamp(dir)?;
    stamp_is_settled(stamp).then_some(stamp)
}

fn dir_entry_exists_with_stamp(
    dir: &Path,
    settled_stamp: Option<FileStamp>,
    name: &str,
    get: impl Fn(&GitDirInfo) -> Option<bool>,
    set: impl FnOnce(&mut GitDirInfo, bool),
) -> bool {
    let Some(stamp) = settled_stamp else {
        return dir.join(name).exists();
    };
    {
        let cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = cache
            .iter()
            .rev()
            .find(|e| e.dir == dir && e.dir_stamp == Some(stamp))
            && let Some(val) = get(entry)
        {
            return val;
        }
    }
    let exists = dir.join(name).exists();
    with_git_dir_info_mut(dir, |entry| {
        entry.sync_dir_stamp(stamp);
        set(entry, exists);
    });
    exists
}

fn has_commondir_with_meta(git_dir: &Path, meta: &std::fs::Metadata) -> bool {
    let raw = file_stamp_from_meta(meta);
    let stamp = stamp_is_settled(raw).then_some(raw);
    dir_entry_exists_with_stamp(
        git_dir,
        stamp,
        "commondir",
        |e| e.has_commondir,
        |e, v| e.has_commondir = Some(v),
    )
}

#[cfg(test)]
pub(crate) fn has_commondir_cached(git_dir: &Path) -> bool {
    let stamp = settled_dir_stamp(git_dir);
    dir_entry_exists_with_stamp(
        git_dir,
        stamp,
        "commondir",
        |e| e.has_commondir,
        |e, v| e.has_commondir = Some(v),
    )
}

fn has_any_active_repo_scope() -> bool {
    REPO_SCOPE.with(|cell| !cell.borrow().is_empty())
}

fn has_active_scope_for_common_dir(common_dir: &Path) -> bool {
    REPO_SCOPE.with(|cell| {
        cell.borrow()
            .iter()
            .any(|e| e.common_dir.as_deref() == Some(common_dir))
    })
}

fn scoped_has_reftable_get(common_dir: &Path) -> Option<bool> {
    REPO_SCOPE.with(|cell| {
        let scopes = cell.borrow();
        if let Some(val) = scopes
            .iter()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(common_dir))
            .and_then(|e| e.has_reftable)
        {
            return Some(val);
        }
        scopes.iter().rev().find_map(|e| {
            e.remote_dir_flags
                .iter()
                .rev()
                .find(|(d, _, _)| d == common_dir)
                .and_then(|(_, rt, _)| *rt)
        })
    })
}

fn scoped_has_reftable_set(common_dir: &Path, val: bool) {
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        let mut matched_primary = false;
        for entry in scopes
            .iter_mut()
            .filter(|e| e.common_dir.as_deref() == Some(common_dir))
        {
            entry.has_reftable = Some(val);
            matched_primary = true;
        }
        if !matched_primary && let Some(entry) = scopes.last_mut() {
            if let Some(slot) = entry
                .remote_dir_flags
                .iter_mut()
                .find(|(d, _, _)| d == common_dir)
            {
                slot.1 = Some(val);
            } else {
                if entry.remote_dir_flags.len() >= 8 {
                    entry.remote_dir_flags.remove(0);
                }
                entry
                    .remote_dir_flags
                    .push((common_dir.to_path_buf(), Some(val), None));
            }
        }
    });
}

fn has_reftable_and_dir_stamp(common_dir: &Path) -> (bool, Option<FileStamp>) {
    if let Some(cached) = scoped_has_reftable_get(common_dir) {
        return (cached, None);
    }
    if has_any_active_repo_scope() {
        let val = common_dir.join("reftable").exists();
        scoped_has_reftable_set(common_dir, val);
        return (val, None);
    }
    let stamp = settled_dir_stamp(common_dir);
    let val = dir_entry_exists_with_stamp(
        common_dir,
        stamp,
        "reftable",
        |e| e.has_reftable,
        |e, v| e.has_reftable = Some(v),
    );
    scoped_has_reftable_set(common_dir, val);
    (val, stamp)
}

pub(crate) fn has_reftable_cached(common_dir: &Path) -> bool {
    has_reftable_and_dir_stamp(common_dir).0
}

fn scoped_has_shallow_get(common_dir: &Path) -> Option<bool> {
    REPO_SCOPE.with(|cell| {
        let scopes = cell.borrow();
        if let Some(val) = scopes
            .iter()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(common_dir))
            .and_then(|e| e.has_shallow)
        {
            return Some(val);
        }
        scopes.iter().rev().find_map(|e| {
            e.remote_dir_flags
                .iter()
                .rev()
                .find(|(d, _, _)| d == common_dir)
                .and_then(|(_, _, sh)| *sh)
        })
    })
}

fn scoped_has_shallow_set(common_dir: &Path, val: bool) {
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        let mut matched_primary = false;
        for entry in scopes
            .iter_mut()
            .filter(|e| e.common_dir.as_deref() == Some(common_dir))
        {
            entry.has_shallow = Some(val);
            if !val {
                entry.has_non_empty_shallow = Some(false);
            }
            matched_primary = true;
        }
        if !matched_primary && let Some(entry) = scopes.last_mut() {
            if let Some(slot) = entry
                .remote_dir_flags
                .iter_mut()
                .find(|(d, _, _)| d == common_dir)
            {
                slot.2 = Some(val);
            } else {
                if entry.remote_dir_flags.len() >= 8 {
                    entry.remote_dir_flags.remove(0);
                }
                entry
                    .remote_dir_flags
                    .push((common_dir.to_path_buf(), None, Some(val)));
            }
        }
    });
}

fn scoped_has_non_empty_shallow_get(common_dir: &Path) -> Option<bool> {
    REPO_SCOPE.with(|cell| {
        cell.borrow()
            .iter()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(common_dir))
            .and_then(|e| e.has_non_empty_shallow)
    })
}

fn scoped_has_non_empty_shallow_set(common_dir: &Path, val: bool) {
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        for entry in scopes
            .iter_mut()
            .filter(|e| e.common_dir.as_deref() == Some(common_dir))
        {
            entry.has_non_empty_shallow = Some(val);
            if val {
                entry.has_shallow = Some(true);
            }
        }
    });
}

pub(crate) fn has_shallow_file_cached(common_dir: &Path) -> bool {
    if let Some(cached) = scoped_has_shallow_get(common_dir) {
        return cached;
    }
    if has_any_active_repo_scope() {
        let val = common_dir.join("shallow").exists();
        scoped_has_shallow_set(common_dir, val);
        return val;
    }
    let stamp = settled_dir_stamp(common_dir);
    let val = dir_entry_exists_with_stamp(
        common_dir,
        stamp,
        "shallow",
        |e| e.has_shallow,
        |e, v| e.has_shallow = Some(v),
    );
    scoped_has_shallow_set(common_dir, val);
    val
}

fn has_reftable_or_shallow_cached(common_dir: &Path) -> bool {
    let scoped_rt = scoped_has_reftable_get(common_dir);
    let scoped_sh = scoped_has_shallow_get(common_dir);
    if scoped_rt == Some(true) || scoped_sh == Some(true) {
        return true;
    }
    if scoped_rt == Some(false) && scoped_sh == Some(false) {
        return false;
    }
    if has_any_active_repo_scope() {
        let rt = match scoped_rt {
            Some(v) => v,
            None => {
                let v = common_dir.join("reftable").exists();
                scoped_has_reftable_set(common_dir, v);
                v
            }
        };
        if rt {
            return true;
        }
        return match scoped_sh {
            Some(v) => v,
            None => {
                let v = common_dir.join("shallow").exists();
                scoped_has_shallow_set(common_dir, v);
                v
            }
        };
    }
    let stamp = settled_dir_stamp(common_dir);
    let rt = match scoped_rt {
        Some(v) => v,
        None => {
            let v = dir_entry_exists_with_stamp(
                common_dir,
                stamp,
                "reftable",
                |e| e.has_reftable,
                |e, v| e.has_reftable = Some(v),
            );
            scoped_has_reftable_set(common_dir, v);
            v
        }
    };
    if rt {
        return true;
    }
    match scoped_sh {
        Some(v) => v,
        None => {
            let v = dir_entry_exists_with_stamp(
                common_dir,
                stamp,
                "shallow",
                |e| e.has_shallow,
                |e, v| e.has_shallow = Some(v),
            );
            scoped_has_shallow_set(common_dir, v);
            v
        }
    }
}

fn has_non_empty_shallow_cached(common_dir: &Path) -> Option<bool> {
    if let Some(cached) = scoped_has_non_empty_shallow_get(common_dir) {
        return Some(cached);
    }
    let res = match std::fs::metadata(common_dir.join("shallow")) {
        Ok(m) => Some(m.len() > 0),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    };
    if let Some(val) = res {
        scoped_has_non_empty_shallow_set(common_dir, val);
    }
    res
}

fn has_reftable_or_non_empty_shallow(common_dir: &Path) -> Option<bool> {
    let scoped_rt = scoped_has_reftable_get(common_dir);
    if scoped_rt == Some(true) {
        return Some(true);
    }
    let scoped_ne_sh = scoped_has_non_empty_shallow_get(common_dir);
    if scoped_rt == Some(false)
        && let Some(ne_sh) = scoped_ne_sh
    {
        return Some(ne_sh);
    }
    if has_any_active_repo_scope() {
        if scoped_rt.is_none() {
            let rt = common_dir.join("reftable").exists();
            scoped_has_reftable_set(common_dir, rt);
            if rt {
                return Some(true);
            }
        }
        if let Some(ne_sh) = scoped_ne_sh {
            return Some(ne_sh);
        }
        let has_sh = match scoped_has_shallow_get(common_dir) {
            Some(v) => v,
            None => {
                let v = common_dir.join("shallow").exists();
                scoped_has_shallow_set(common_dir, v);
                v
            }
        };
        if !has_sh {
            return Some(false);
        }
        return has_non_empty_shallow_cached(common_dir);
    }
    let stamp = if scoped_rt.is_none() || scoped_ne_sh.is_none() {
        settled_dir_stamp(common_dir)
    } else {
        None
    };
    if scoped_rt.is_none() {
        let rt = dir_entry_exists_with_stamp(
            common_dir,
            stamp,
            "reftable",
            |e| e.has_reftable,
            |e, v| e.has_reftable = Some(v),
        );
        scoped_has_reftable_set(common_dir, rt);
        if rt {
            return Some(true);
        }
    }
    if let Some(ne_sh) = scoped_ne_sh {
        return Some(ne_sh);
    }
    let has_sh = match scoped_has_shallow_get(common_dir) {
        Some(v) => v,
        None => {
            let v = dir_entry_exists_with_stamp(
                common_dir,
                stamp,
                "shallow",
                |e| e.has_shallow,
                |e, v| e.has_shallow = Some(v),
            );
            scoped_has_shallow_set(common_dir, v);
            v
        }
    };
    if !has_sh {
        return Some(false);
    }
    has_non_empty_shallow_cached(common_dir)
}

fn has_remotes_dir_cached(common_dir: &Path) -> bool {
    let stamp = settled_dir_stamp(common_dir);
    dir_entry_exists_with_stamp(
        common_dir,
        stamp,
        "remotes",
        |e| e.has_remotes,
        |e, v| e.has_remotes = Some(v),
    )
}

fn has_branches_dir_cached(common_dir: &Path) -> bool {
    let stamp = settled_dir_stamp(common_dir);
    dir_entry_exists_with_stamp(
        common_dir,
        stamp,
        "branches",
        |e| e.has_branches,
        |e, v| e.has_branches = Some(v),
    )
}

fn has_namesake_legacy_dirs(common_dir: &Path) -> (bool, bool, bool) {
    let stamp = settled_dir_stamp(common_dir);
    if dir_entry_exists_with_stamp(
        common_dir,
        stamp,
        "reftable",
        |e| e.has_reftable,
        |e, v| e.has_reftable = Some(v),
    ) {
        return (true, false, false);
    }
    let has_remotes = dir_entry_exists_with_stamp(
        common_dir,
        stamp,
        "remotes",
        |e| e.has_remotes,
        |e, v| e.has_remotes = Some(v),
    );
    let has_branches = dir_entry_exists_with_stamp(
        common_dir,
        stamp,
        "branches",
        |e| e.has_branches,
        |e, v| e.has_branches = Some(v),
    );
    (false, has_remotes, has_branches)
}

fn has_info_grafts_cached(common_dir: &Path) -> bool {
    let mut in_scope = false;
    let scoped = REPO_SCOPE.with(|cell| {
        cell.borrow()
            .iter()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(common_dir))
            .and_then(|e| {
                in_scope = true;
                e.has_info_grafts
            })
    });
    if let Some(val) = scoped {
        return val;
    }
    let info_dir = common_dir.join("info");
    let info_stamp = if in_scope {
        None
    } else {
        settled_dir_stamp(&info_dir)
    };
    if let Some(stamp) = info_stamp {
        let cached = {
            let cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
            cache
                .iter()
                .rev()
                .find(|e| e.dir == common_dir && e.info_dir_stamp == Some(stamp))
                .and_then(|e| e.has_info_grafts)
        };
        if let Some(val) = cached {
            return val;
        }
    }
    let exists = info_dir.join("grafts").exists();
    if let Some(stamp) = info_stamp {
        with_git_dir_info_mut(common_dir, |entry| {
            entry.sync_info_dir_stamp(stamp);
            entry.has_info_grafts = Some(exists);
        });
    }
    if in_scope {
        REPO_SCOPE.with(|cell| {
            let mut scopes = cell.borrow_mut();
            for entry in scopes
                .iter_mut()
                .filter(|e| e.common_dir.as_deref() == Some(common_dir))
            {
                entry.has_info_grafts = Some(exists);
            }
        });
    }
    exists
}

fn has_loose_replace_refs_cached(dir: &Path) -> bool {
    let mut in_scope = false;
    let scoped = REPO_SCOPE.with(|cell| {
        cell.borrow()
            .iter()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(dir))
            .and_then(|e| {
                in_scope = true;
                if let Some(v) = e.has_loose_replace {
                    return Some(v);
                }
                match e.ref_dirs.get("refs") {
                    Some(None) => Some(false),
                    Some(Some(RefDirContents::Entries(map))) if !map.contains_key("replace") => {
                        Some(false)
                    }
                    _ => None,
                }
            })
    });
    if let Some(val) = scoped {
        return val;
    }
    let refs_dir = dir.join("refs");
    let refs_stamp = if in_scope {
        None
    } else {
        settled_dir_stamp(&refs_dir)
    };
    if let Some(stamp) = refs_stamp {
        let cached = {
            let cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
            cache.iter().rev().find(|e| e.dir == dir).and_then(|e| {
                if e.refs_dir_stamp == Some(stamp)
                    && let Some(has) = e.has_replace_dir
                {
                    return Some(has);
                }
                e.ref_dirs.get("refs").and_then(|rd| {
                    (rd.stamp == stamp).then(|| match &rd.contents {
                        RefDirContents::Entries(map) => map.contains_key("replace"),
                        RefDirContents::Overflow => true,
                    })
                })
            })
        };
        if cached == Some(false) {
            return false;
        }
    }
    let replace_dir = refs_dir.join("replace");
    let (dir_exists, non_empty) = match std::fs::read_dir(&replace_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (false, false),
        Ok(mut it) => (true, it.next().is_some()),
        Err(_) => (true, true),
    };
    if let Some(stamp) = refs_stamp {
        with_git_dir_info_mut(dir, |entry| {
            entry.sync_refs_dir_stamp(stamp);
            entry.has_replace_dir = Some(dir_exists);
        });
    }
    if in_scope {
        REPO_SCOPE.with(|cell| {
            let mut scopes = cell.borrow_mut();
            for entry in scopes
                .iter_mut()
                .filter(|e| e.common_dir.as_deref() == Some(dir))
            {
                entry.has_loose_replace = Some(non_empty);
            }
        });
    }
    non_empty
}

fn scoped_alternates_stamp_get(common_dir: &Path) -> Option<Option<FileStamp>> {
    REPO_SCOPE.with(|cell| {
        let scopes = cell.borrow();
        if let Some(stamp) = scopes
            .iter()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(common_dir))
            .and_then(|e| e.alternates_stamp)
        {
            return Some(stamp);
        }
        scopes.iter().rev().find_map(|e| {
            e.remote_alternates
                .iter()
                .find(|(p, _)| p == common_dir)
                .map(|(_, s)| *s)
        })
    })
}

fn scoped_alternates_stamp_set(common_dir: &Path, stamp: Option<FileStamp>) {
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        let mut matched_local = false;
        for entry in scopes
            .iter_mut()
            .filter(|e| e.common_dir.as_deref() == Some(common_dir))
        {
            entry.alternates_stamp = Some(stamp);
            matched_local = true;
        }
        if !matched_local && let Some(inner) = scopes.last_mut() {
            if let Some(slot) = inner
                .remote_alternates
                .iter_mut()
                .find(|(p, _)| p == common_dir)
            {
                slot.1 = stamp;
            } else {
                if inner.remote_alternates.len() >= 4 {
                    inner.remote_alternates.remove(0);
                }
                inner
                    .remote_alternates
                    .push((common_dir.to_path_buf(), stamp));
            }
        }
    });
}

fn has_alternates_cached(common_dir: &Path) -> bool {
    alternates_stamp_for_common_dir(common_dir).is_some()
}

fn alternates_stamp_for_common_dir(common_dir: &Path) -> Option<FileStamp> {
    if let Some(cached) = scoped_alternates_stamp_get(common_dir) {
        return cached;
    }
    let stamp = file_stamp(&common_dir.join("objects").join("info").join("alternates"));
    scoped_alternates_stamp_set(common_dir, stamp);
    stamp
}

fn is_known_sha1_common_dir(common_dir: &Path) -> bool {
    let from_tls = ISOLATED_REPO_CACHE.with(|cell| {
        cell.borrow()
            .iter()
            .rev()
            .any(|e| e.common_dir == common_dir)
    });
    if from_tls {
        return true;
    }
    LIVE_SHARED_REPOS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .rev()
        .any(|e| e.common_dir == common_dir)
}

fn common_dir_is_sha1(common_dir: &Path) -> bool {
    if is_known_sha1_common_dir(common_dir) {
        return true;
    }
    let Some((_, cfg_bytes)) = read_local_config_bytes_cached(common_dir) else {
        return false;
    };
    let Ok(cfg_str) = std::str::from_utf8(cfg_bytes.as_slice()) else {
        return false;
    };
    for line in cfg_str.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with(';') || l.starts_with('[') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=')
            && k.trim().eq_ignore_ascii_case("objectformat")
            && !v.trim().trim_matches('"').eq_ignore_ascii_case("sha1")
        {
            return false;
        }
    }
    true
}

fn open_odb_store_at_common_dir(common_dir: &Path) -> Option<gix::odb::Store> {
    if !common_dir_is_sha1(common_dir) {
        return None;
    }
    let objects_dir = common_dir.join("objects");
    let opts = gix::odb::store::init::Options {
        slots: gix::odb::store::init::Slots::Given(ODB_DEFAULT_SLOTS),
        use_multi_pack_index: true,
        current_dir: Some(common_dir.to_path_buf()),
        ..Default::default()
    };
    gix::odb::Store::at_opts(
        objects_dir,
        gix::hash::Kind::Sha1,
        &mut std::iter::empty(),
        opts,
    )
    .ok()
}

fn odb_arc_from_store(store: std::sync::Arc<gix::odb::Store>) -> gix::OdbHandleArc {
    let mut odb = gix::odb::memory::Proxy::new(
        gix::odb::HandleArc::from(store.to_handle_arc()),
        gix::hash::Kind::Sha1,
    );
    odb.refresh_never();
    odb
}

fn open_odb_arc_at_common_dir(common_dir: &Path) -> Option<gix::OdbHandleArc> {
    let store = open_odb_store_at_common_dir(common_dir)?;
    Some(odb_arc_from_store(std::sync::Arc::new(store)))
}

fn open_odb_local_at_common_dir(common_dir: &Path) -> Option<gix::OdbHandle> {
    let store = open_odb_store_at_common_dir(common_dir)?;
    let mut odb: gix::OdbHandle =
        gix::odb::Handle::from(std::rc::Rc::new(store).to_handle()).into();
    odb.refresh_never();
    Some(odb)
}

/// Read a regular file and its `FileStamp` from a single `File::open` + one
/// `metadata()` call, avoiding `File::read_to_end`'s extra internal `fstat` +
/// `lseek`.
fn read_file_and_stamp(path: &Path) -> std::io::Result<(FileStamp, Vec<u8>)> {
    use std::io::Read as _;
    let mut f = std::fs::File::open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let stamp = file_stamp_from_meta(&meta);
    let expected_len = meta.len();
    let cap = usize::try_from(expected_len).unwrap_or(0).saturating_add(1);
    let mut buf = Vec::with_capacity(cap.min(16 * 1024 * 1024));
    let mut chunk = [0u8; 8192];
    loop {
        match f.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                // On a regular file smaller than `chunk.len()`, a single read
                // returning exactly `expected_len` bytes has already reached
                // EOF, avoiding a redundant trailing `read() == 0` syscall.
                if expected_len > 0
                    && expected_len < chunk.len() as u64
                    && buf.len() as u64 == expected_len
                    && n < chunk.len()
                {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok((stamp, buf))
}

/// Read a small loose ref / HEAD file using a stack buffer so common 41-byte
/// OIDs and short symrefs complete in one `openat` + one `read` + `close`
/// (avoiding `std::fs::read_to_string`'s `statx(fd)` + EOF `read(0)`).
fn read_small_ref_file(path: &Path) -> std::io::Result<String> {
    use std::io::Read as _;
    let mut f = std::fs::File::open(path)?;
    let mut stack = [0u8; 256];
    let mut filled = 0usize;
    loop {
        match f.read(&mut stack[filled..]) {
            Ok(0) => {
                return String::from_utf8(stack[..filled].to_vec())
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e));
            }
            Ok(n) => {
                filled += n;
                if filled < stack.len() && stack[filled - 1] == b'\n' {
                    return String::from_utf8(stack[..filled].to_vec())
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e));
                }
                if filled == stack.len() {
                    let mut rest = Vec::with_capacity(512);
                    rest.extend_from_slice(&stack);
                    f.read_to_end(&mut rest)?;
                    return String::from_utf8(rest)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Stat-validated cached read of `<common_dir>/config`. Skips pre-open `statx`
/// on cold first access; subsequent calls validate via one `statx` (or 0 inside
/// an active `REPO_SCOPE`) and share raw bytes across `discover`,
/// `load_config_fast`, `local_config_get`, and `meta::config_stamp`.
pub(crate) fn read_local_config_bytes_cached(
    common_dir: &Path,
) -> Option<(FileStamp, std::sync::Arc<Vec<u8>>)> {
    if let Some(hit) = REPO_SCOPE.with(|cell| {
        let scopes = cell.borrow();
        if let Some(hit) = scopes
            .iter()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(common_dir))
            .and_then(|e| e.local_config.clone())
        {
            return Some(hit);
        }
        scopes.iter().rev().find_map(|e| {
            e.extra_local_configs
                .iter()
                .rev()
                .find(|(d, _)| d == common_dir)
                .map(|(_, hit)| hit.clone())
        })
    }) {
        return Some(hit);
    }
    let cfg_path = common_dir.join("config");
    let cached = {
        let cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .iter()
            .rev()
            .find(|e| e.dir == common_dir)
            .and_then(|e| e.local_config.clone())
    };
    if let Some((cached_stamp, bytes)) = cached {
        let stamp = file_stamp(&cfg_path)?;
        if cached_stamp == stamp {
            REPO_SCOPE.with(|cell| {
                let mut scopes = cell.borrow_mut();
                let mut matched_primary = false;
                for entry in scopes
                    .iter_mut()
                    .filter(|e| e.common_dir.as_deref() == Some(common_dir))
                {
                    entry.local_config = Some((stamp, std::sync::Arc::clone(&bytes)));
                    matched_primary = true;
                }
                if !matched_primary && let Some(entry) = scopes.last_mut() {
                    if let Some(slot) = entry
                        .extra_local_configs
                        .iter_mut()
                        .find(|(d, _)| d == common_dir)
                    {
                        slot.1 = (stamp, std::sync::Arc::clone(&bytes));
                    } else {
                        if entry.extra_local_configs.len() >= 8 {
                            entry.extra_local_configs.remove(0);
                        }
                        entry.extra_local_configs.push((
                            common_dir.to_path_buf(),
                            (stamp, std::sync::Arc::clone(&bytes)),
                        ));
                    }
                }
            });
            return Some((stamp, bytes));
        }
    }
    let (fd_stamp, buf) = read_file_and_stamp(&cfg_path).ok()?;
    let bytes = std::sync::Arc::new(buf);
    with_git_dir_info_mut(common_dir, |entry| {
        entry.local_config = Some((fd_stamp, std::sync::Arc::clone(&bytes)));
    });
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        let mut matched_primary = false;
        for entry in scopes
            .iter_mut()
            .filter(|e| e.common_dir.as_deref() == Some(common_dir))
        {
            entry.local_config = Some((fd_stamp, std::sync::Arc::clone(&bytes)));
            matched_primary = true;
        }
        if !matched_primary && let Some(entry) = scopes.last_mut() {
            if let Some(slot) = entry
                .extra_local_configs
                .iter_mut()
                .find(|(d, _)| d == common_dir)
            {
                slot.1 = (fd_stamp, std::sync::Arc::clone(&bytes));
            } else {
                if entry.extra_local_configs.len() >= 8 {
                    entry.extra_local_configs.remove(0);
                }
                entry.extra_local_configs.push((
                    common_dir.to_path_buf(),
                    (fd_stamp, std::sync::Arc::clone(&bytes)),
                ));
            }
        }
    });
    Some((fd_stamp, bytes))
}

fn read_head_raw_cached(git_dir: &Path) -> Option<String> {
    if let Some(raw) = REPO_SCOPE.with(|cell| {
        cell.borrow()
            .iter()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(git_dir))
            .and_then(|e| e.head.clone())
    }) {
        return Some(raw);
    }
    let head_path = git_dir.join("HEAD");
    let cached = {
        let cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .iter()
            .rev()
            .find(|e| e.dir == git_dir)
            .and_then(|e| e.head.clone())
    };
    if let Some((cached_stamp, raw)) = cached {
        let stamp = file_stamp(&head_path)?;
        if cached_stamp == stamp {
            REPO_SCOPE.with(|cell| {
                let mut scopes = cell.borrow_mut();
                for entry in scopes
                    .iter_mut()
                    .filter(|e| e.common_dir.as_deref() == Some(git_dir))
                {
                    entry.head = Some(raw.clone());
                }
            });
            return Some(raw);
        }
    }
    let (fd_stamp, bytes) = read_file_and_stamp(&head_path).ok()?;
    let raw = String::from_utf8(bytes).ok()?;
    with_git_dir_info_mut(git_dir, |entry| {
        entry.head = Some((fd_stamp, raw.clone()));
    });
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        for entry in scopes
            .iter_mut()
            .filter(|e| e.common_dir.as_deref() == Some(git_dir))
        {
            entry.head = Some(raw.clone());
        }
    });
    Some(raw)
}

/// Stat-validated cached read of a direct 40-hex loose ref file under
/// `<dir>/<refname>`. Returns:
/// - `Some(Ok(oid))` when the loose ref exists and holds a 40-hex OID;
fn read_ref_dir_cached(
    common_dir: &Path,
    rel_dir: &str,
    local_cache: &mut HashMap<String, Option<RefDirContents>>,
) -> Option<RefDirContents> {
    if let Some(hit) = local_cache.get(rel_dir) {
        return hit.clone();
    }
    let mut in_scope = false;
    let scoped = REPO_SCOPE.with(|cell| {
        cell.borrow()
            .iter()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(common_dir))
            .and_then(|e| {
                in_scope = true;
                e.ref_dirs.get(rel_dir).cloned()
            })
    });
    if let Some(val) = scoped {
        local_cache.insert(rel_dir.to_owned(), val.clone());
        return val;
    }

    let dir_path = common_dir.join(rel_dir);
    let live_stamp = if in_scope {
        None
    } else {
        let st = file_stamp(&dir_path);
        let Some(stamp) = st else {
            with_git_dir_info_mut(common_dir, |entry| {
                entry.ref_dirs.remove(rel_dir);
            });
            local_cache.insert(rel_dir.to_owned(), None);
            return None;
        };
        let cached = {
            let cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
            cache
                .iter()
                .rev()
                .find(|e| e.dir == common_dir)
                .and_then(|e| e.ref_dirs.get(rel_dir))
                .filter(|rd| rd.stamp == stamp)
                .map(|rd| rd.contents.clone())
        };
        if let Some(contents) = cached {
            local_cache.insert(rel_dir.to_owned(), Some(contents.clone()));
            return Some(contents);
        }
        Some(stamp)
    };

    let contents = match std::fs::read_dir(&dir_path) {
        Ok(rd) => {
            let mut map = HashMap::new();
            let mut overflow = false;
            for entry in rd {
                let Ok(entry) = entry else {
                    overflow = true;
                    break;
                };
                if map.len() >= REF_DIR_SCAN_MAX_ENTRIES {
                    overflow = true;
                    break;
                }
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                let is_file = entry.file_type().is_ok_and(|ft| ft.is_file());
                map.insert(name, is_file);
            }
            if overflow {
                Some(RefDirContents::Overflow)
            } else {
                Some(RefDirContents::Entries(std::sync::Arc::new(map)))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => Some(RefDirContents::Overflow),
    };

    if let (Some(stamp), Some(c)) = (live_stamp, &contents)
        && stamp_is_settled(stamp)
    {
        with_git_dir_info_mut(common_dir, |entry| {
            if entry.ref_dirs.len() >= GIT_DIR_INFO_MAX_REF_DIRS
                && !entry.ref_dirs.contains_key(rel_dir)
            {
                entry.ref_dirs.clear();
            }
            if rel_dir == "refs" {
                entry.sync_refs_dir_stamp(stamp);
                if let RefDirContents::Entries(map) = c {
                    entry.has_replace_dir = Some(map.contains_key("replace"));
                }
            }
            entry.ref_dirs.insert(
                rel_dir.to_owned(),
                CachedRefDir {
                    stamp,
                    contents: c.clone(),
                },
            );
        });
    }
    if in_scope {
        REPO_SCOPE.with(|cell| {
            let mut scopes = cell.borrow_mut();
            for entry in scopes
                .iter_mut()
                .filter(|e| e.common_dir.as_deref() == Some(common_dir))
            {
                if entry.ref_dirs.len() >= GIT_DIR_INFO_MAX_REF_DIRS
                    && !entry.ref_dirs.contains_key(rel_dir)
                {
                    entry.ref_dirs.clear();
                }
                if rel_dir == "refs"
                    && let Some(RefDirContents::Entries(map)) = &contents
                    && !map.contains_key("replace")
                {
                    entry.has_loose_replace = Some(false);
                }
                entry.ref_dirs.insert(rel_dir.to_owned(), contents.clone());
            }
        });
    }
    local_cache.insert(rel_dir.to_owned(), contents.clone());
    contents
}

fn is_ref_dir_cached(
    common_dir: &Path,
    rel_dir: &str,
    local_cache: &HashMap<String, Option<RefDirContents>>,
) -> bool {
    if local_cache.contains_key(rel_dir) {
        return true;
    }
    let in_scope = REPO_SCOPE.with(|cell| {
        cell.borrow()
            .iter()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(common_dir))
            .is_some_and(|e| e.ref_dirs.contains_key(rel_dir))
    });
    if in_scope {
        return true;
    }
    let cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    cache
        .iter()
        .rev()
        .find(|e| e.dir == common_dir)
        .is_some_and(|e| e.ref_dirs.contains_key(rel_dir))
}

/// Fast directory-stamp-validated check for whether a loose ref under `refs/`
/// could possibly exist on disk. Returns `false` only when an ancestor `refs/`
/// directory listing proves the path absent (or an interior path component is
/// a regular file).
fn ref_dir_may_contain(
    common_dir: &Path,
    cand: &str,
    eager_refs_scan: bool,
    eager_leaf_scan: bool,
    local_cache: &mut HashMap<String, Option<RefDirContents>>,
) -> bool {
    let Some(rest) = cand.strip_prefix("refs/") else {
        return true;
    };
    let mut parts = rest.split('/');
    let Some(c0) = parts.next() else {
        return true;
    };
    let c1 = parts.next();
    let c2 = parts.next();
    let has_more_after_c2 = parts.next().is_some();

    if eager_refs_scan || is_ref_dir_cached(common_dir, "refs", local_cache) {
        match read_ref_dir_cached(common_dir, "refs", local_cache) {
            None => return false,
            Some(RefDirContents::Overflow) => return true,
            Some(RefDirContents::Entries(map)) => match map.get(c0) {
                None => return false,
                Some(&true) if c1.is_some() => return false,
                Some(_) => {}
            },
        }
    }
    let Some(c1_name) = c1 else {
        return true;
    };
    if !matches!(c0, "tags" | "heads" | "remotes") {
        return true;
    }
    let sub1 = match c0 {
        "tags" => "refs/tags",
        "heads" => "refs/heads",
        "remotes" => "refs/remotes",
        _ => unreachable!(),
    };
    if !eager_leaf_scan && !is_ref_dir_cached(common_dir, sub1, local_cache) {
        return true;
    }
    match read_ref_dir_cached(common_dir, sub1, local_cache) {
        None => return false,
        Some(RefDirContents::Overflow) => return true,
        Some(RefDirContents::Entries(map)) => match map.get(c1_name) {
            None => return false,
            Some(&true) if c2.is_some() => return false,
            Some(_) => {}
        },
    }
    let Some(c2_name) = c2 else {
        return true;
    };
    if c0 != "remotes" {
        return true;
    }
    let sub2 = format!("refs/remotes/{c1_name}");
    if !eager_leaf_scan && !is_ref_dir_cached(common_dir, &sub2, local_cache) {
        return true;
    }
    match read_ref_dir_cached(common_dir, &sub2, local_cache) {
        None => false,
        Some(RefDirContents::Overflow) => true,
        Some(RefDirContents::Entries(map)) => match map.get(c2_name) {
            None => false,
            Some(&true) if has_more_after_c2 => false,
            Some(_) => true,
        },
    }
}

/// Stat-validated loose-ref lookup for `<dir>/<refname>` (supporting both
/// direct 40-hex OIDs and `ref: refs/...` symrefs).
/// - `Some(CachedLooseRef::Oid(id))` / `Some(CachedLooseRef::Symref(target))` on hit;
/// - `Some(CachedLooseRef::Missing)` when absent;
/// - `None` on malformed content or unexpected I/O error.
fn read_loose_ref_cached(dir: &Path, refname: &str) -> Option<CachedLooseRef> {
    if let Some(cached) = REPO_SCOPE.with(|cell| {
        let scopes = cell.borrow();
        let entry = scopes
            .iter()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(dir))?;
        if let Some(val) = entry.loose_refs.get(refname) {
            return Some(val.clone());
        }
        // Check already-populated scoped ref_dirs without issuing any syscall.
        if let Some(rest) = refname.strip_prefix("refs/") {
            let mut parts = rest.split('/');
            if let Some(c0) = parts.next() {
                let c1 = parts.next();
                if let Some(top) = entry.ref_dirs.get("refs") {
                    match top {
                        None => return Some(CachedLooseRef::Missing),
                        Some(RefDirContents::Entries(map)) => match map.get(c0) {
                            None => return Some(CachedLooseRef::Missing),
                            Some(&true) if c1.is_some() => return Some(CachedLooseRef::Missing),
                            _ => {}
                        },
                        Some(RefDirContents::Overflow) => {}
                    }
                }
                if let Some(c1_name) = c1
                    && matches!(c0, "tags" | "heads" | "remotes")
                {
                    let c2 = parts.next();
                    let sub1 = match c0 {
                        "tags" => "refs/tags",
                        "heads" => "refs/heads",
                        "remotes" => "refs/remotes",
                        _ => unreachable!(),
                    };
                    if let Some(sub) = entry.ref_dirs.get(sub1) {
                        match sub {
                            None => return Some(CachedLooseRef::Missing),
                            Some(RefDirContents::Entries(map)) => match map.get(c1_name) {
                                None => return Some(CachedLooseRef::Missing),
                                Some(&true) if c2.is_some() => {
                                    return Some(CachedLooseRef::Missing);
                                }
                                _ => {}
                            },
                            Some(RefDirContents::Overflow) => {}
                        }
                    }
                }
            }
        }
        None
    }) {
        return Some(cached);
    }
    let ref_path = dir.join(refname);
    let cached = {
        let cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .iter()
            .rev()
            .find(|e| e.dir == dir)
            .and_then(|e| e.loose_refs.get(refname).cloned())
    };
    if let Some((cached_stamp, val)) = cached {
        match file_stamp(&ref_path) {
            Some(stamp) if stamp == cached_stamp => {
                REPO_SCOPE.with(|cell| {
                    let mut scopes = cell.borrow_mut();
                    for entry in scopes
                        .iter_mut()
                        .filter(|e| e.common_dir.as_deref() == Some(dir))
                    {
                        entry.loose_refs.insert(refname.to_owned(), val.clone());
                    }
                });
                return Some(val);
            }
            None => {
                with_git_dir_info_mut(dir, |entry| {
                    entry.loose_refs.remove(refname);
                });
                REPO_SCOPE.with(|cell| {
                    let mut scopes = cell.borrow_mut();
                    for entry in scopes
                        .iter_mut()
                        .filter(|e| e.common_dir.as_deref() == Some(dir))
                    {
                        entry
                            .loose_refs
                            .insert(refname.to_owned(), CachedLooseRef::Missing);
                    }
                });
                return Some(CachedLooseRef::Missing);
            }
            Some(_) => {}
        }
    }
    match read_file_and_stamp(&ref_path) {
        Ok((fd_stamp, bytes)) => {
            let s = std::str::from_utf8(&bytes).ok()?;
            let t = s.trim_end_matches(['\r', '\n']);
            let parsed = if t.len() == 40
                && let Ok(oid) = gix::ObjectId::from_hex(t.as_bytes())
            {
                CachedLooseRef::Oid(oid)
            } else {
                let rest = t.strip_prefix("ref:")?;
                let target = rest.trim();
                if target.starts_with("refs/") {
                    CachedLooseRef::Symref(target.to_owned())
                } else {
                    return None;
                }
            };
            with_git_dir_info_mut(dir, |entry| {
                if entry.loose_refs.len() >= GIT_DIR_INFO_MAX_LOOSE_REFS
                    && !entry.loose_refs.contains_key(refname)
                {
                    entry.loose_refs.clear();
                }
                entry
                    .loose_refs
                    .insert(refname.to_owned(), (fd_stamp, parsed.clone()));
            });
            REPO_SCOPE.with(|cell| {
                let mut scopes = cell.borrow_mut();
                for entry in scopes
                    .iter_mut()
                    .filter(|e| e.common_dir.as_deref() == Some(dir))
                {
                    entry.loose_refs.insert(refname.to_owned(), parsed.clone());
                }
            });
            Some(parsed)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            REPO_SCOPE.with(|cell| {
                let mut scopes = cell.borrow_mut();
                for entry in scopes
                    .iter_mut()
                    .filter(|e| e.common_dir.as_deref() == Some(dir))
                {
                    entry
                        .loose_refs
                        .insert(refname.to_owned(), CachedLooseRef::Missing);
                }
            });
            Some(CachedLooseRef::Missing)
        }
        Err(_) => None,
    }
}

/// Stat-validated loose-ref lookup for `<dir>/<refname>`.
/// - `Some(Ok(oid))` on a direct 40-hex loose ref;
/// - `Some(Err(NotFound))` when absent;
/// - `None` on symrefs, non-40-hex content, or unexpected I/O error.
fn read_loose_ref_oid_cached(
    dir: &Path,
    refname: &str,
) -> Option<Result<gix::ObjectId, std::io::ErrorKind>> {
    match read_loose_ref_cached(dir, refname)? {
        CachedLooseRef::Oid(oid) => Some(Ok(oid)),
        CachedLooseRef::Missing => Some(Err(std::io::ErrorKind::NotFound)),
        CachedLooseRef::Symref(_) => None,
    }
}

fn read_packed_refs_cached(common_dir: &Path) -> Option<std::sync::Arc<ParsedPackedRefs>> {
    read_packed_refs_cached_with_dir_stamp(common_dir, None)
}

fn read_packed_refs_cached_with_dir_stamp(
    common_dir: &Path,
    pre_dir_stamp: Option<FileStamp>,
) -> Option<std::sync::Arc<ParsedPackedRefs>> {
    let scoped = REPO_SCOPE.with(|cell| {
        cell.borrow()
            .iter()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(common_dir))
            .and_then(|e| e.packed_refs.clone())
    });
    if let Some(parsed) = scoped {
        return Some(parsed);
    }
    let set_scoped = |parsed: &std::sync::Arc<ParsedPackedRefs>| {
        REPO_SCOPE.with(|cell| {
            let mut scopes = cell.borrow_mut();
            for entry in scopes
                .iter_mut()
                .filter(|e| e.common_dir.as_deref() == Some(common_dir))
            {
                entry.packed_refs = Some(std::sync::Arc::clone(parsed));
            }
        });
    };
    let packed_path = common_dir.join("packed-refs");
    let (cached, cached_absent) = {
        let cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        match cache.iter().rev().find(|e| e.dir == common_dir) {
            Some(e) => (
                e.packed_refs.clone(),
                e.dir_stamp.filter(|_| e.has_packed_refs == Some(false)),
            ),
            None => (None, None),
        }
    };
    if let Some((cached_st, parsed)) = cached {
        match file_stamp(&packed_path) {
            None => {
                let dir_stamp = pre_dir_stamp.or_else(|| settled_dir_stamp(common_dir));
                with_git_dir_info_mut(common_dir, |entry| {
                    entry.packed_refs = None;
                    if let Some(st) = dir_stamp {
                        entry.sync_dir_stamp(st);
                        entry.has_packed_refs = Some(false);
                    } else {
                        entry.has_packed_refs = None;
                    }
                });
                let empty = std::sync::Arc::clone(&EMPTY_PACKED_REFS);
                set_scoped(&empty);
                return Some(empty);
            }
            Some(st) if st == cached_st => {
                set_scoped(&parsed);
                return Some(parsed);
            }
            Some(_) => {}
        }
    } else if let Some(expected_dir_stamp) = cached_absent
        && pre_dir_stamp.or_else(|| settled_dir_stamp(common_dir)) == Some(expected_dir_stamp)
    {
        let empty = std::sync::Arc::clone(&EMPTY_PACKED_REFS);
        set_scoped(&empty);
        return Some(empty);
    }
    let (fd_stamp, bytes) = match read_file_and_stamp(&packed_path) {
        Ok(pair) => pair,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !has_active_scope_for_common_dir(common_dir)
                && let Some(st) = pre_dir_stamp.or_else(|| settled_dir_stamp(common_dir))
            {
                with_git_dir_info_mut(common_dir, |entry| {
                    entry.sync_dir_stamp(st);
                    entry.packed_refs = None;
                    entry.has_packed_refs = Some(false);
                });
            }
            let empty = std::sync::Arc::clone(&EMPTY_PACKED_REFS);
            set_scoped(&empty);
            return Some(empty);
        }
        Err(_) => return None,
    };
    let text = std::str::from_utf8(&bytes).ok()?;
    let mut has_replace = false;
    let mut refs = HashMap::new();
    for line in text.lines() {
        if line.starts_with('#') || line.starts_with('^') || line.is_empty() {
            continue;
        }
        if let Some((oid, refname)) = line.split_once(' ') {
            if refname.starts_with("refs/replace/") {
                has_replace = true;
            }
            if oid.len() == 40
                && let Ok(id) = gix::ObjectId::from_hex(oid.as_bytes())
            {
                refs.insert(refname.to_owned(), id);
            }
        }
    }
    let parsed = std::sync::Arc::new(ParsedPackedRefs { has_replace, refs });
    with_git_dir_info_mut(common_dir, |entry| {
        entry.packed_refs = Some((fd_stamp, std::sync::Arc::clone(&parsed)));
        if entry.dir_stamp.is_some() {
            entry.has_packed_refs = Some(true);
        }
    });
    set_scoped(&parsed);
    Some(parsed)
}

fn odb_cache_get_commit_tree(common_dir: &Path, commit_id: gix::ObjectId) -> Option<gix::ObjectId> {
    let mut cache = ODB_OBJ_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    cache
        .iter_mut()
        .rev()
        .find(|e| e.common_dir == common_dir)
        .and_then(|e| e.commits.get_mut(&commit_id).copied())
}

fn odb_cache_put_commit_tree(common_dir: &Path, commit_id: gix::ObjectId, tree_id: gix::ObjectId) {
    let mut cache = ODB_OBJ_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = cache.iter_mut().rev().find(|e| e.common_dir == common_dir) {
        entry.commits.insert(commit_id, tree_id, 0);
        return;
    }
    if cache.len() >= ODB_OBJ_CACHE_MAX_REPOS {
        cache.remove(0);
    }
    let mut entry = OdbObjCacheEntry::new(common_dir.to_path_buf());
    entry.commits.insert(commit_id, tree_id, 0);
    cache.push(entry);
}

fn odb_cache_get_commit_parents(
    common_dir: &Path,
    commit_id: gix::ObjectId,
) -> Option<std::sync::Arc<[gix::ObjectId]>> {
    let mut cache = ODB_OBJ_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    cache
        .iter_mut()
        .rev()
        .find(|e| e.common_dir == common_dir)
        .and_then(|e| e.commit_parents.get_mut(&commit_id).cloned())
}

fn odb_cache_put_commit_parents(
    common_dir: &Path,
    commit_id: gix::ObjectId,
    tree_id: Option<gix::ObjectId>,
    parents: &[gix::ObjectId],
) {
    let parents_arc: std::sync::Arc<[gix::ObjectId]> = std::sync::Arc::from(parents);
    let mut cache = ODB_OBJ_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = cache.iter_mut().rev().find(|e| e.common_dir == common_dir) {
        entry.commit_parents.insert(commit_id, parents_arc, 0);
        if let Some(tid) = tree_id {
            entry.commits.insert(commit_id, tid, 0);
        }
        return;
    }
    if cache.len() >= ODB_OBJ_CACHE_MAX_REPOS {
        cache.remove(0);
    }
    let mut entry = OdbObjCacheEntry::new(common_dir.to_path_buf());
    if let Some(tid) = tree_id {
        entry.commits.insert(commit_id, tid, 0);
    }
    entry.commit_parents.insert(commit_id, parents_arc, 0);
    cache.push(entry);
}

fn odb_cache_get_tree(
    common_dir: &Path,
    tree_id: gix::ObjectId,
) -> Option<std::sync::Arc<Vec<OwnedEntry>>> {
    let mut cache = ODB_OBJ_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    cache
        .iter_mut()
        .rev()
        .find(|e| e.common_dir == common_dir)
        .and_then(|e| e.trees.get_mut(&tree_id).cloned())
}

fn odb_cache_clear_common_dir(common_dir: &Path) {
    let mut cache = ODB_OBJ_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    cache.retain(|e| e.common_dir != common_dir);
}

fn odb_cache_put_tree(
    common_dir: &Path,
    tree_id: gix::ObjectId,
    entries: std::sync::Arc<Vec<OwnedEntry>>,
) {
    let mut cache = ODB_OBJ_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = cache.iter_mut().rev().find(|e| e.common_dir == common_dir) {
        entry.trees.insert(tree_id, entries, 0);
        return;
    }
    if cache.len() >= ODB_OBJ_CACHE_MAX_REPOS {
        cache.remove(0);
    }
    let mut entry = OdbObjCacheEntry::new(common_dir.to_path_buf());
    entry.trees.insert(tree_id, entries, 0);
    cache.push(entry);
}

fn odb_cache_put_raw_tree(common_dir: &Path, tree_id: gix::ObjectId, raw: std::sync::Arc<[u8]>) {
    let len = raw.len();
    if len > ODB_OBJ_CACHE_MAX_TREE_BYTES {
        return;
    }
    let mut cache = ODB_OBJ_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = cache.iter_mut().rev().find(|e| e.common_dir == common_dir) {
        entry.raw_trees.insert(tree_id, raw, len);
        return;
    }
    if cache.len() >= ODB_OBJ_CACHE_MAX_REPOS {
        cache.remove(0);
    }
    let mut entry = OdbObjCacheEntry::new(common_dir.to_path_buf());
    entry.raw_trees.insert(tree_id, raw, len);
    cache.push(entry);
}

fn odb_cache_get_raw_object(
    common_dir: &Path,
    oid: gix::ObjectId,
) -> Option<(Kind, std::sync::Arc<[u8]>)> {
    let mut cache = ODB_OBJ_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let entry = cache
        .iter_mut()
        .rev()
        .find(|e| e.common_dir == common_dir)?;
    if let Some(raw) = entry.raw_trees.get_mut(&oid) {
        return Some((Kind::Tree, std::sync::Arc::clone(raw)));
    }
    entry
        .loose_objects
        .get_mut(&oid)
        .map(|(k, b)| (*k, std::sync::Arc::clone(b)))
}

fn odb_cache_put_raw_object(
    common_dir: &Path,
    oid: gix::ObjectId,
    kind: Kind,
    raw: std::sync::Arc<[u8]>,
) {
    let len = raw.len();
    if len > ODB_OBJ_CACHE_MAX_LOOSE_SINGLE_BYTES {
        return;
    }
    if kind == Kind::Tree {
        odb_cache_put_raw_tree(common_dir, oid, raw);
        return;
    }
    let commit_meta = if kind == Kind::Commit {
        gix::objs::CommitRef::from_bytes(&raw, gix::hash::Kind::Sha1)
            .ok()
            .map(|c| {
                let parents: std::sync::Arc<[gix::ObjectId]> =
                    std::sync::Arc::from(c.parents().collect::<Vec<_>>());
                (c.tree(), parents)
            })
    } else {
        None
    };
    let mut cache = ODB_OBJ_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let entry = if let Some(e) = cache.iter_mut().rev().find(|e| e.common_dir == common_dir) {
        e
    } else {
        if cache.len() >= ODB_OBJ_CACHE_MAX_REPOS {
            cache.remove(0);
        }
        cache.push(OdbObjCacheEntry::new(common_dir.to_path_buf()));
        cache.last_mut().expect("just pushed")
    };
    if let Some((tree_id, parents)) = commit_meta {
        entry.commits.insert(oid, tree_id, 0);
        entry.commit_parents.insert(oid, parents, 0);
    }
    entry.loose_objects.insert(oid, (kind, raw), len);
}

struct CachedPackSlot {
    idx: gix::odb::pack::index::File,
    pack_path: std::path::PathBuf,
    #[cfg(unix)]
    idx_ino: Option<u64>,
    #[cfg(unix)]
    pack_ino: Option<u64>,
    pack: std::sync::OnceLock<Option<gix::odb::pack::data::File<gix::odb::pack::MMap>>>,
}

impl CachedPackSlot {
    fn pack(&self) -> Option<&gix::odb::pack::data::File<gix::odb::pack::MMap>> {
        self.pack
            .get_or_init(|| {
                gix::odb::pack::data::File::at(&self.pack_path, gix::hash::Kind::Sha1).ok()
            })
            .as_ref()
    }
}

struct CachedPacks {
    packs: Vec<std::sync::Arc<CachedPackSlot>>,
}

struct PackCacheEntry {
    objects_dir: std::path::PathBuf,
    pack_dir_stamp: Option<FileStamp>,
    packs: std::sync::Arc<CachedPacks>,
}

static PACK_CACHE: std::sync::Mutex<Vec<PackCacheEntry>> = std::sync::Mutex::new(Vec::new());

struct PackDirSigCacheEntry {
    common_dir: std::path::PathBuf,
    pack_dir_stamp: Option<FileStamp>,
    sig: String,
    idx_count: usize,
}

static PACK_DIR_SIG_CACHE: std::sync::Mutex<Vec<PackDirSigCacheEntry>> =
    std::sync::Mutex::new(Vec::new());

fn clear_pack_dir_sig_cache_for_common_dir(common_dir: &Path) {
    let mut cache = PACK_DIR_SIG_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    cache.retain(|e| e.common_dir != common_dir);
}

/// Return the already-mmapped `CachedPacks` for `objects_dir` without issuing
/// a `statx(objects/pack)` syscall. Used by content-addressed object readers
/// that re-validate via [`open_cached_packs`] only on an object miss.
fn peek_cached_packs(objects_dir: &Path) -> Option<std::sync::Arc<CachedPacks>> {
    if let Some(cached) = REPO_SCOPE.with(|cell| {
        cell.borrow().iter().find_map(|e| {
            e.packs
                .as_ref()
                .filter(|(dir, _)| dir == objects_dir)
                .map(|(_, p)| p.clone())
        })
    }) {
        return cached;
    }
    let cache = PACK_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    cache
        .iter()
        .rev()
        .find(|e| e.objects_dir == objects_dir)
        .map(|e| std::sync::Arc::clone(&e.packs))
}

fn update_scoped_packs(objects_dir: &Path, result: &Option<std::sync::Arc<CachedPacks>>) {
    REPO_SCOPE.with(|cell| {
        if let Ok(mut scopes) = cell.try_borrow_mut() {
            for entry in scopes.iter_mut() {
                if entry
                    .common_dir
                    .as_deref()
                    .is_some_and(|cd| objects_dir.parent() == Some(cd))
                {
                    entry.packs = Some((objects_dir.to_path_buf(), result.clone()));
                }
            }
        }
    });
}

fn open_cached_packs(objects_dir: &Path) -> Option<std::sync::Arc<CachedPacks>> {
    if let Some(cached) = REPO_SCOPE.with(|cell| {
        cell.borrow().iter().find_map(|e| {
            e.packs
                .as_ref()
                .filter(|(dir, _)| dir == objects_dir)
                .map(|(_, p)| p.clone())
        })
    }) {
        return cached;
    }
    let result = open_cached_packs_uncached(objects_dir, false, false, None, None);
    update_scoped_packs(objects_dir, &result);
    result
}

/// Re-validate `objects/pack` after an object miss, bypassing any stale
/// thread-local `REPO_SCOPE.packs` snapshot (e.g., when another thread or a
/// `git` subprocess appended a new packfile while this thread held a
/// `RepoScope`).
fn refresh_cached_packs(
    objects_dir: &Path,
    prev: Option<&std::sync::Arc<CachedPacks>>,
) -> Option<std::sync::Arc<CachedPacks>> {
    let pack_dir = objects_dir.join("pack");
    let live_stamp = file_stamp(&pack_dir);
    if let Some(cd) = objects_dir.parent() {
        scoped_set_pack_dir_stamp_for_common_dir(cd, live_stamp);
    }
    let settled = live_stamp.is_some_and(stamp_is_settled);
    let result = if settled {
        open_cached_packs_uncached(objects_dir, false, true, Some(live_stamp), prev)
    } else {
        // Directory was touched within the settle window: rescan entries
        // once with the already-fetched `live_stamp` and reuse unchanged
        // `CachedPackSlot`s (preserving both mmapped `.idx`/`.pack` handles
        // and `Arc::ptr_eq` when the pack set did not change).
        open_cached_packs_uncached(objects_dir, true, true, Some(live_stamp), prev)
    };
    update_scoped_packs(objects_dir, &result);
    result
}

fn open_cached_packs_uncached(
    objects_dir: &Path,
    force_rescan: bool,
    bypass_scoped_stamp: bool,
    precomputed_stamp: Option<Option<FileStamp>>,
    prev_hint: Option<&std::sync::Arc<CachedPacks>>,
) -> Option<std::sync::Arc<CachedPacks>> {
    const MAX_PACKS: usize = 32;
    let pack_dir = objects_dir.join("pack");
    let common_dir = objects_dir.parent();
    let stamp = if let Some(s) = precomputed_stamp {
        s
    } else if !force_rescan
        && !bypass_scoped_stamp
        && let Some(cd) = common_dir
        && let Some(cached_stamp) = scoped_pack_dir_stamp_for_common_dir(cd)
    {
        cached_stamp
    } else {
        let live_stamp = file_stamp(&pack_dir);
        if let Some(cd) = common_dir {
            scoped_set_pack_dir_stamp_for_common_dir(cd, live_stamp);
        }
        live_stamp
    };
    let existing_cached = {
        let cache = PACK_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        let found = cache.iter().rev().find(|e| e.objects_dir == objects_dir);
        if !force_rescan
            && let Some(entry) = found
            && entry.pack_dir_stamp == stamp
        {
            return Some(std::sync::Arc::clone(&entry.packs));
        }
        found.map(|e| std::sync::Arc::clone(&e.packs))
    };
    let reuse_source = prev_hint.or(existing_cached.as_ref());
    let entries = std::fs::read_dir(&pack_dir).ok()?;
    #[cfg(unix)]
    let (idx_entries, pack_inos): (
        Vec<(std::path::PathBuf, u64)>,
        std::collections::HashMap<std::ffi::OsString, u64>,
    ) = {
        use std::os::unix::fs::DirEntryExt as _;
        let mut idx_entries = Vec::new();
        let mut pack_inos = std::collections::HashMap::new();
        for entry in entries.flatten() {
            let path = entry.path();
            match path.extension().and_then(|s| s.to_str()) {
                Some("idx") => idx_entries.push((path, entry.ino())),
                Some("pack") => {
                    if let Some(stem) = path.file_stem() {
                        pack_inos.insert(stem.to_os_string(), entry.ino());
                    }
                }
                _ => {}
            }
        }
        (idx_entries, pack_inos)
    };
    #[cfg(not(unix))]
    let (idx_entries, pack_stems): (
        Vec<std::path::PathBuf>,
        std::collections::HashSet<std::ffi::OsString>,
    ) = {
        let mut idx_entries = Vec::new();
        let mut pack_stems = std::collections::HashSet::new();
        for entry in entries.flatten() {
            let path = entry.path();
            match path.extension().and_then(|s| s.to_str()) {
                Some("idx") => idx_entries.push(path),
                Some("pack") => {
                    if let Some(stem) = path.file_stem() {
                        pack_stems.insert(stem.to_os_string());
                    }
                }
                _ => {}
            }
        }
        (idx_entries, pack_stems)
    };

    let mut packs = Vec::new();
    let mut reused_count = 0usize;
    let mut newly_opened = 0usize;

    #[cfg(unix)]
    for (path, idx_ino) in idx_entries {
        let Some(stem) = path.file_stem() else {
            continue;
        };
        let Some(&pack_ino) = pack_inos.get(stem) else {
            continue;
        };
        let pack_path = path.with_extension("pack");
        if let Some(existing) = reuse_source.and_then(|src| {
            src.packs.iter().find(|slot| {
                slot.pack_path == pack_path
                    && slot.idx_ino.is_none_or(|ino| ino == idx_ino)
                    && slot.pack_ino.is_none_or(|ino| ino == pack_ino)
            })
        }) {
            packs.push(std::sync::Arc::clone(existing));
            reused_count += 1;
        } else {
            let Ok(idx) = gix::odb::pack::index::File::at(&path, gix::hash::Kind::Sha1) else {
                continue;
            };
            packs.push(std::sync::Arc::new(CachedPackSlot {
                idx,
                pack_path,
                idx_ino: Some(idx_ino),
                pack_ino: Some(pack_ino),
                pack: std::sync::OnceLock::new(),
            }));
            newly_opened += 1;
        }
        if packs.len() >= MAX_PACKS {
            break;
        }
    }

    #[cfg(not(unix))]
    for path in idx_entries {
        let Some(stem) = path.file_stem() else {
            continue;
        };
        if !pack_stems.contains(stem) {
            continue;
        }
        let pack_path = path.with_extension("pack");
        let Ok(idx) = gix::odb::pack::index::File::at(&path, gix::hash::Kind::Sha1) else {
            continue;
        };
        packs.push(std::sync::Arc::new(CachedPackSlot {
            idx,
            pack_path,
            pack: std::sync::OnceLock::new(),
        }));
        newly_opened += 1;
        if packs.len() >= MAX_PACKS {
            break;
        }
    }

    // If every single pack slot matched `reuse_source` by `(pack_path, idx_ino, pack_ino)`
    // and the count is identical, return the existing `Arc<CachedPacks>` verbatim so
    // callers keep `Arc::ptr_eq`, avoid re-probing, and keep every mmapped `.pack` handle.
    let arc = if newly_opened == 0
        && let Some(src) = reuse_source
        && reused_count == src.packs.len()
    {
        std::sync::Arc::clone(src)
    } else {
        packs.sort_unstable_by_key(|a| std::cmp::Reverse(a.idx.num_objects()));
        std::sync::Arc::new(CachedPacks { packs })
    };
    let mut cache = PACK_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(pos) = cache.iter().position(|e| e.objects_dir == objects_dir) {
        cache.remove(pos);
    } else if cache.len() >= ODB_OBJ_CACHE_MAX_REPOS {
        cache.remove(0);
    }
    cache.push(PackCacheEntry {
        objects_dir: objects_dir.to_path_buf(),
        pack_dir_stamp: stamp,
        packs: std::sync::Arc::clone(&arc),
    });
    Some(arc)
}

/// Incrementally append a newly written packfile's `.idx` to `PACK_CACHE` and
/// `REPO_SCOPE.packs` without re-scanning `objects/pack` or re-mmapping
/// existing `.idx` files whenever `objects/pack`'s stamp matched `pre_stamp`
/// before our write. Fails closed (drops cached entry so the next read rescans)
/// if any concurrent mutation occurred or if the pack count reaches `MAX_PACKS`.
fn try_append_cached_pack(
    objects_dir: &Path,
    idx_path: &Path,
    pre_stamp: Option<FileStamp>,
) -> Option<(std::sync::Arc<CachedPacks>, Option<FileStamp>)> {
    const MAX_PACKS: usize = 32;
    let pack_dir = objects_dir.join("pack");
    let post_stamp = file_stamp(&pack_dir);
    let pack_path = idx_path.with_extension("pack");
    if let Some(cd) = objects_dir.parent() {
        clear_pack_dir_sig_cache_for_common_dir(cd);
    }
    let idx = gix::odb::pack::index::File::at(idx_path, gix::hash::Kind::Sha1).ok()?;
    let new_slot = std::sync::Arc::new(CachedPackSlot {
        idx,
        pack_path: pack_path.clone(),
        #[cfg(unix)]
        idx_ino: None,
        #[cfg(unix)]
        pack_ino: None,
        pack: std::sync::OnceLock::new(),
    });
    let mut cache = PACK_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let pos = cache.iter().position(|e| e.objects_dir == objects_dir)?;
    if cache[pos].pack_dir_stamp != pre_stamp || cache[pos].packs.packs.len() >= MAX_PACKS {
        cache.remove(pos);
        return None;
    }
    let mut packs = cache[pos].packs.packs.clone();
    if !packs.iter().any(|p| p.pack_path == pack_path) {
        packs.push(new_slot);
        packs.sort_unstable_by_key(|a| std::cmp::Reverse(a.idx.num_objects()));
    }
    let arc = std::sync::Arc::new(CachedPacks { packs });
    cache[pos].pack_dir_stamp = post_stamp;
    cache[pos].packs = std::sync::Arc::clone(&arc);
    drop(cache);
    update_scoped_packs(objects_dir, &Some(std::sync::Arc::clone(&arc)));
    if let Some(cd) = objects_dir.parent() {
        scoped_set_pack_dir_stamp_for_common_dir(cd, post_stamp);
        scoped_clear_missing_loose_for_common_dir(cd);
    }
    Some((arc, post_stamp))
}

fn clear_odb_and_packed_caches_for_common_dir(common_dir: &Path) {
    clear_pack_dir_sig_cache_for_common_dir(common_dir);
    {
        let mut cache = ODB_OBJ_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        cache.retain(|e| e.common_dir != common_dir);
    }
    {
        let objects_dir = common_dir.join("objects");
        let mut cache = PACK_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        cache.retain(|e| e.objects_dir != objects_dir);
    }
    {
        let info_dir = common_dir.join("objects").join("info");
        let mut cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        cache.retain(|e| e.dir != common_dir && e.dir != info_dir);
    }
    FAST_CONFIG_CACHE.with(|cell| {
        cell.borrow_mut().retain(|e| e.common_dir != common_dir);
    });
    REPO_SCOPE.with(|cell| {
        if let Ok(mut stack) = cell.try_borrow_mut() {
            for entry in stack.iter_mut() {
                if entry.common_dir.as_deref() == Some(common_dir) {
                    entry.has_shallow = None;
                    entry.has_non_empty_shallow = None;
                    entry.has_info_grafts = None;
                    entry.has_loose_replace = None;
                    entry.packed_refs = None;
                    entry.ref_dirs.clear();
                    entry.resolved_simple_refs.clear();
                    entry.objects_fanout_mask = None;
                    entry.packs = None;
                    entry.pack_dir_stamp = None;
                    entry.missing_loose.clear();
                    entry.scoped_objects.clear();
                    entry.recent_written = RecentWrittenCache::default();
                }
            }
        }
    });
}

fn clear_odb_cache_for_root(target: &Path) {
    let mut dirs: Vec<std::path::PathBuf> = Vec::new();
    let push_dir = |dirs: &mut Vec<std::path::PathBuf>, d: std::path::PathBuf| {
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    };
    {
        let shared = LIVE_SHARED_REPOS.lock().unwrap_or_else(|e| e.into_inner());
        for e in shared.iter().filter(|e| e.root == target) {
            push_dir(&mut dirs, e.common_dir.clone());
            push_dir(&mut dirs, e.git_dir.clone());
        }
    }
    ISOLATED_REPO_CACHE.with(|cell| {
        for e in cell.borrow().iter().filter(|e| e.root == target) {
            push_dir(&mut dirs, e.common_dir.clone());
            push_dir(&mut dirs, e.git_dir.clone());
        }
    });
    REPO_SCOPE.with(|cell| {
        if let Ok(scopes) = cell.try_borrow() {
            for e in scopes.iter().filter(|e| e.root == target) {
                if let Some(cd) = e.common_dir.as_ref() {
                    push_dir(&mut dirs, cd.clone());
                }
                if let Some(gd) = e.git_dir.as_ref() {
                    push_dir(&mut dirs, gd.clone());
                }
            }
        }
    });
    if dirs.is_empty() {
        if let Some((gd, cd)) = resolve_git_dirs_fast(target) {
            push_dir(&mut dirs, cd);
            push_dir(&mut dirs, gd);
        } else {
            push_dir(&mut dirs, target.join(".git"));
        }
    } else {
        push_dir(&mut dirs, target.join(".git"));
    }
    if !dirs.is_empty() {
        {
            let mut cache = ODB_OBJ_CACHE.lock().unwrap_or_else(|e| e.into_inner());
            cache.retain(|e| !dirs.contains(&e.common_dir));
        }
        {
            let mut cache = PACK_CACHE.lock().unwrap_or_else(|e| e.into_inner());
            cache.retain(|e| !dirs.iter().any(|cd| cd.join("objects") == e.objects_dir));
        }
        {
            let mut cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
            cache.retain(|e| {
                !dirs.contains(&e.dir)
                    && !dirs
                        .iter()
                        .any(|cd| cd.join("objects").join("info") == e.dir)
            });
        }
        FAST_CONFIG_CACHE.with(|cell| {
            cell.borrow_mut().retain(|e| !dirs.contains(&e.common_dir));
        });
    }
}

struct RecentSerializedPack {
    commit_id: gix::ObjectId,
    base_commit_id: Option<gix::ObjectId>,
    referenced_by_oid: Vec<gix::ObjectId>,
    pack: std::rc::Rc<Vec<u8>>,
    idx: Vec<u8>,
    pack_checksum: gix::ObjectId,
    object_count: usize,
    total_bytes: usize,
}

const RECENT_WRITTEN_MAX_PACKS: usize = 4;
const RECENT_WRITTEN_MAX_PACK_BYTES: usize = 8 * 1024 * 1024;
const RECENT_WRITTEN_MAX_RAW_OBJECTS: usize = 4096;
const RECENT_WRITTEN_MAX_RAW_BYTES: usize = 4 * 1024 * 1024;
const RECENT_WRITTEN_MAX_LOOSE_BATCHES: usize = 8;
const RECENT_WRITTEN_MAX_LOOSE_BYTES: usize = 8 * 1024 * 1024;
const SCOPED_OBJECTS_MAX_ENTRIES: usize = 2048;
const SCOPED_OBJECTS_MAX_BYTES: usize = 8 * 1024 * 1024;
const SCOPED_OBJECT_MAX_SINGLE_BYTES: usize = 64 * 1024;

type LooseObjectBatch = HashMap<gix::ObjectId, (Kind, std::rc::Rc<[u8]>)>;

/// A v2 packfile just encoded inside the active `RepoScope` together with each
/// object's `(kind, uncompressed_len, start_off, end_off, crc32)` slice so a
/// subsequent `direct_local_push` (e.g. after a diverged merge or parent
/// override) can splice pre-verified, pre-deflated entries straight into the
/// remote pack without re-reading, re-hashing, or re-deflating them.
struct RecentPreencodedPack {
    pack_path: std::path::PathBuf,
    pack: std::rc::Rc<Vec<u8>>,
    entries: HashMap<gix::ObjectId, (Kind, usize, u32, u32, u32)>,
    raw: HashMap<gix::ObjectId, (Kind, std::rc::Rc<[u8]>)>,
}

#[derive(Default)]
struct RecentWrittenCache {
    packs: Vec<std::rc::Rc<RecentPreencodedPack>>,
    pack_bytes: usize,
    loose_batches: Vec<(usize, std::rc::Rc<LooseObjectBatch>)>,
    loose_bytes: usize,
}

impl RecentWrittenCache {
    fn clear(&mut self) {
        self.packs.clear();
        self.pack_bytes = 0;
        self.loose_batches.clear();
        self.loose_bytes = 0;
    }

    fn insert_pack(&mut self, pack: std::rc::Rc<RecentPreencodedPack>) {
        let len = pack.pack.len();
        if len > RECENT_WRITTEN_MAX_PACK_BYTES {
            return;
        }
        while !self.packs.is_empty()
            && (self.packs.len() >= RECENT_WRITTEN_MAX_PACKS
                || self.pack_bytes.saturating_add(len) > RECENT_WRITTEN_MAX_PACK_BYTES)
        {
            let evicted = self.packs.remove(0);
            self.pack_bytes = self.pack_bytes.saturating_sub(evicted.pack.len());
        }
        self.pack_bytes += len;
        self.packs.push(pack);
    }

    fn insert_loose(&mut self, objects: &[(Kind, gix::ObjectId, &[u8])]) {
        if objects.is_empty() {
            return;
        }
        let mut batch: LooseObjectBatch = HashMap::with_capacity(objects.len());
        let mut bytes = 0usize;
        for &(kind, oid, raw) in objects {
            // Only cache structural commit/tree objects in memory; blobs must
            // remain backed by disk checks so repair paths detect deleted
            // loose blobs.
            if !matches!(kind, Kind::Commit | Kind::Tree) {
                continue;
            }
            if raw.len() > RECENT_WRITTEN_MAX_LOOSE_BYTES {
                continue;
            }
            if bytes.saturating_add(raw.len()) > RECENT_WRITTEN_MAX_LOOSE_BYTES {
                break;
            }
            bytes += raw.len();
            batch.insert(oid, (kind, std::rc::Rc::from(raw)));
        }
        if batch.is_empty() {
            return;
        }
        while !self.loose_batches.is_empty()
            && (self.loose_batches.len() >= RECENT_WRITTEN_MAX_LOOSE_BATCHES
                || self.loose_bytes.saturating_add(bytes) > RECENT_WRITTEN_MAX_LOOSE_BYTES)
        {
            let (evicted_bytes, _) = self.loose_batches.remove(0);
            self.loose_bytes = self.loose_bytes.saturating_sub(evicted_bytes);
        }
        self.loose_bytes += bytes;
        self.loose_batches.push((bytes, std::rc::Rc::new(batch)));
    }
}

#[derive(Clone, Default)]
struct RecentWrittenSnapshot {
    packs: Vec<std::rc::Rc<RecentPreencodedPack>>,
    loose_batches: Vec<std::rc::Rc<LooseObjectBatch>>,
}

impl RecentWrittenSnapshot {
    fn find_preencoded(
        &self,
        oid: &gix::ObjectId,
        expected_kind: Kind,
    ) -> Option<(usize, usize, u32, u32, u32)> {
        for (idx, p) in self.packs.iter().enumerate().rev() {
            if let Some(&(kind, uncomp_len, start, end, crc)) = p.entries.get(oid)
                && kind == expected_kind
            {
                return Some((idx, uncomp_len, start, end, crc));
            }
        }
        None
    }

    fn find_raw(&self, oid: &gix::ObjectId, expected_kind: Kind) -> Option<&[u8]> {
        for batch in self.loose_batches.iter().rev() {
            if let Some((k, bytes)) = batch.get(oid)
                && *k == expected_kind
            {
                return Some(bytes.as_ref());
            }
        }
        for p in self.packs.iter().rev() {
            if let Some((k, bytes)) = p.raw.get(oid)
                && *k == expected_kind
            {
                return Some(bytes.as_ref());
            }
        }
        None
    }
}

/// Lightweight git-compatible `<resource>.lock` exclusive file lock that
/// acquires via `O_CREAT | O_EXCL` without initializing `gix_tempfile`'s
/// process-global `DashMap` (which invokes `std::thread::available_parallelism`
/// and walks `/proc/self/cgroup` + `cpu.max` on first use).
struct DotLockFile {
    resource_path: std::path::PathBuf,
    lock_path: std::path::PathBuf,
    file: Option<std::fs::File>,
    committed: bool,
}

impl DotLockFile {
    fn acquire(resource_path: &Path) -> std::io::Result<Self> {
        let mut os = resource_path.as_os_str().to_os_string();
        os.push(".lock");
        let lock_path = std::path::PathBuf::from(os);
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)?;
        Ok(Self {
            resource_path: resource_path.to_path_buf(),
            lock_path,
            file: Some(file),
            committed: false,
        })
    }

    fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write as _;
        let Some(f) = self.file.as_mut() else {
            return Err(std::io::Error::other("lock file already closed"));
        };
        f.write_all(bytes)
    }

    fn commit(mut self) -> std::io::Result<()> {
        drop(self.file.take());
        std::fs::rename(&self.lock_path, &self.resource_path)?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for DotLockFile {
    fn drop(&mut self) {
        if !self.committed {
            drop(self.file.take());
            let _ = std::fs::remove_file(&self.lock_path);
        }
    }
}

const SCOPED_MISSING_LOOSE_MAX: usize = 4096;

type CachedLocalConfigBytes = (FileStamp, std::sync::Arc<Vec<u8>>);
type ScopedExtraFastConfig = (
    std::path::PathBuf,
    ConfigEnvKey,
    Option<std::rc::Rc<gix::config::File>>,
);

struct ScopedRepoEntry {
    root: std::path::PathBuf,
    git_dir: Option<std::path::PathBuf>,
    common_dir: Option<std::path::PathBuf>,
    depth: usize,
    repo: Option<gix::Repository>,
    odb: Option<gix::OdbHandleArc>,
    odb_dirty: bool,
    config_repo: Option<gix::Repository>,
    fast_config: Option<(ConfigEnvKey, Option<std::rc::Rc<gix::config::File>>)>,
    local_config: Option<CachedLocalConfigBytes>,
    extra_local_configs: Vec<(std::path::PathBuf, CachedLocalConfigBytes)>,
    extra_fast_configs: Vec<ScopedExtraFastConfig>,
    inspected_local_remotes: Vec<(std::path::PathBuf, std::path::PathBuf)>,
    remote_dir_flags: Vec<(std::path::PathBuf, Option<bool>, Option<bool>)>,
    config_stamp: Option<(Vec<u8>, Option<Vec<u8>>)>,
    has_reftable: Option<bool>,
    has_shallow: Option<bool>,
    has_non_empty_shallow: Option<bool>,
    has_info_grafts: Option<bool>,
    has_loose_replace: Option<bool>,
    packed_refs: Option<std::sync::Arc<ParsedPackedRefs>>,
    alternates_stamp: Option<Option<FileStamp>>,
    remote_alternates: Vec<(std::path::PathBuf, Option<FileStamp>)>,
    head: Option<String>,
    loose_refs: HashMap<String, CachedLooseRef>,
    ref_dirs: HashMap<String, Option<RefDirContents>>,
    resolved_simple_refs: HashMap<String, Option<gix::ObjectId>>,
    objects_fanout_mask: Option<[u64; 4]>,
    remote_objects_fanout_masks: Vec<(std::path::PathBuf, [u64; 4])>,
    packs: Option<(std::path::PathBuf, Option<std::sync::Arc<CachedPacks>>)>,
    pack_dir_stamp: Option<Option<FileStamp>>,
    missing_loose: std::collections::HashSet<gix::ObjectId>,
    recent_pack: Option<RecentSerializedPack>,
    recent_written: RecentWrittenCache,
    scoped_objects: BoundedLru<gix::ObjectId, (Kind, std::rc::Rc<[u8]>)>,
}

/// Process-cached [`std::thread::available_parallelism`], falling back to `1`
/// if the OS query fails.
///
/// Linux `std::thread::available_parallelism` reads cgroup v1/v2 quota files
/// (~28 syscalls per call), so sharing one `OnceLock` across `vci-git` and
/// downstream crates avoids repeating those probes while preserving caller
/// environment overrides such as `VCI_JOBS`.
pub fn available_parallelism_cached() -> usize {
    static AVAIL_PAR: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *AVAIL_PAR.get_or_init(|| {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
    })
}

thread_local! {
    static ISOLATED_REPO_CACHE: std::cell::RefCell<Vec<IsolatedCacheEntry>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static REPO_SCOPE: std::cell::RefCell<Vec<ScopedRepoEntry>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static ODB_DIRTY_PROBE: std::cell::RefCell<Vec<(std::path::PathBuf, gix::ObjectId)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Keeps a single isolated `gix::ThreadSafeRepository` (and its loaded pack
/// `.idx` mmaps) alive on the current thread across a multi-step `vci-git`
/// operation (`fetch`, `push`, `prune`, `serialize`).
///
/// Scopes nest cleanly and drop the cached handle when the outermost guard for
/// `root` exits so tests or external `git` commands running between operations
/// never observe stale ODB state. Any packfile write or external `git`
/// mutation calls [`refresh_repo_scope`] to evict the cached handle immediately.
pub(crate) struct RepoScopeGuard {
    root: std::path::PathBuf,
}

impl Drop for RepoScopeGuard {
    fn drop(&mut self) {
        REPO_SCOPE.with(|cell| {
            let mut scopes = cell.borrow_mut();
            if let Some(pos) = scopes.iter().position(|e| e.root == self.root) {
                if scopes[pos].depth > 1 {
                    scopes[pos].depth -= 1;
                } else {
                    scopes.remove(pos);
                }
            }
        });
    }
}

pub(crate) fn repo_scope(root: &Utf8Path) -> RepoScopeGuard {
    let root_buf = root.as_std_path().to_path_buf();
    let dirs = lookup_known_git_and_common_dir_for_root(&root_buf)
        .map(|(g, c, _)| (g, c))
        .or_else(|| {
            (!has_scrubbed_git_env())
                .then(|| resolve_git_dirs_fast(&root_buf))
                .flatten()
        });
    let (git_dir, common_dir) = match dirs {
        Some((g, c)) => (Some(g), Some(c)),
        None => (None, None),
    };
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        if let Some(entry) = scopes.iter_mut().find(|e| e.root == root_buf) {
            entry.depth += 1;
            if entry.git_dir.is_none() {
                entry.git_dir = git_dir;
            }
            if entry.common_dir.is_none() {
                entry.common_dir = common_dir;
            }
        } else {
            scopes.push(ScopedRepoEntry {
                root: root_buf.clone(),
                git_dir,
                common_dir,
                depth: 1,
                repo: None,
                odb: None,
                odb_dirty: false,
                config_repo: None,
                fast_config: None,
                local_config: None,
                extra_local_configs: Vec::new(),
                extra_fast_configs: Vec::new(),
                inspected_local_remotes: Vec::new(),
                remote_dir_flags: Vec::new(),
                config_stamp: None,
                has_reftable: None,
                has_shallow: None,
                has_non_empty_shallow: None,
                has_info_grafts: None,
                has_loose_replace: None,
                packed_refs: None,
                alternates_stamp: None,
                remote_alternates: Vec::new(),
                head: None,
                loose_refs: HashMap::new(),
                ref_dirs: HashMap::new(),
                resolved_simple_refs: HashMap::new(),
                objects_fanout_mask: None,
                remote_objects_fanout_masks: Vec::new(),
                packs: None,
                pack_dir_stamp: None,
                missing_loose: std::collections::HashSet::new(),
                recent_pack: None,
                recent_written: RecentWrittenCache::default(),
                scoped_objects: BoundedLru::new(
                    SCOPED_OBJECTS_MAX_ENTRIES,
                    SCOPED_OBJECTS_MAX_BYTES,
                ),
            });
        }
    });
    RepoScopeGuard { root: root_buf }
}

fn has_active_repo_scope(root: &Utf8Path) -> bool {
    let target = root.as_std_path();
    REPO_SCOPE.with(|cell| cell.borrow().iter().any(|e| e.root == target))
}

fn stash_recent_serialized_pack(root: &Utf8Path, pack: RecentSerializedPack) {
    let target = root.as_std_path();
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        if let Some(entry) = scopes.iter_mut().find(|e| e.root == target) {
            entry.recent_pack = Some(pack);
        }
    });
}

fn stash_recent_preencoded_pack(root: &Utf8Path, pack: std::rc::Rc<RecentPreencodedPack>) {
    let target = root.as_std_path();
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        if let Some(entry) = scopes.iter_mut().find(|e| e.root == target) {
            entry.recent_written.insert_pack(pack);
        }
    });
}

fn stash_recent_loose_objects(
    root: &Utf8Path,
    common_dir: Option<&Path>,
    objects: &[(Kind, gix::ObjectId, &[u8])],
) {
    let target = root.as_std_path();
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        if let Some(entry) = scopes.iter_mut().find(|e| e.root == target) {
            entry.recent_written.insert_loose(objects);
            if !entry.missing_loose.is_empty() {
                for &(_, oid, _) in objects {
                    entry.missing_loose.remove(&oid);
                }
            }
        }
    });
    if let Some(cd) = common_dir {
        let mut parents = Vec::with_capacity(4);
        for &(kind, oid, raw) in objects {
            if matches!(kind, Kind::Commit | Kind::Tree)
                && raw.len() <= SCOPED_OBJECT_MAX_SINGLE_BYTES
            {
                scoped_object_put(cd, oid, kind, raw);
            }
            if kind == Kind::Commit
                && let Ok(c) = gix::objs::CommitRef::from_bytes(raw, gix::hash::Kind::Sha1)
            {
                parents.clear();
                parents.extend(c.parents());
                odb_cache_put_commit_parents(cd, oid, Some(c.tree()), &parents);
            }
        }
    }
}

pub(crate) fn scoped_config_stamp_get(root: &Utf8Path, env_key: &[u8]) -> Option<Option<Vec<u8>>> {
    let target = root.as_std_path();
    REPO_SCOPE.with(|cell| {
        let scopes = cell.borrow();
        let entry = scopes.iter().rev().find(|e| e.root == target)?;
        let (cached_env, cached_stamp) = entry.config_stamp.as_ref()?;
        if cached_env.as_slice() == env_key {
            Some(cached_stamp.clone())
        } else {
            None
        }
    })
}

pub(crate) fn scoped_config_stamp_put(root: &Utf8Path, env_key: Vec<u8>, stamp: Option<Vec<u8>>) {
    let target = root.as_std_path();
    REPO_SCOPE.with(|cell| {
        if let Ok(mut scopes) = cell.try_borrow_mut()
            && let Some(entry) = scopes.iter_mut().rev().find(|e| e.root == target)
        {
            entry.config_stamp = Some((env_key, stamp));
        }
    });
}

pub(crate) fn clear_scoped_config_stamps() {
    REPO_SCOPE.with(|cell| {
        if let Ok(mut scopes) = cell.try_borrow_mut() {
            for entry in scopes.iter_mut() {
                entry.config_stamp = None;
            }
        }
    });
}

fn scoped_object_get(common_dir: &Path, oid: &gix::ObjectId) -> Option<(Kind, std::rc::Rc<[u8]>)> {
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        let entry = scopes
            .iter_mut()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(common_dir))?;
        if let Some((k, b)) = entry.scoped_objects.get_mut(oid) {
            return Some((*k, std::rc::Rc::clone(b)));
        }
        for (_, batch) in entry.recent_written.loose_batches.iter().rev() {
            if let Some((k, b)) = batch.get(oid) {
                return Some((*k, std::rc::Rc::clone(b)));
            }
        }
        for p in entry.recent_written.packs.iter().rev() {
            if let Some((k, b)) = p.raw.get(oid) {
                return Some((*k, std::rc::Rc::clone(b)));
            }
        }
        None
    })
}

fn scoped_object_put(common_dir: &Path, oid: gix::ObjectId, kind: Kind, data: &[u8]) {
    if !matches!(kind, Kind::Commit | Kind::Tree | Kind::Blob)
        || data.len() > SCOPED_OBJECT_MAX_SINGLE_BYTES
    {
        return;
    }
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        let Some(entry) = scopes
            .iter_mut()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(common_dir))
        else {
            return;
        };
        if entry.scoped_objects.get_mut(&oid).is_some() {
            return;
        }
        entry
            .scoped_objects
            .insert(oid, (kind, std::rc::Rc::from(data)), data.len());
    });
}

fn scoped_pack_dir_stamp_for_common_dir(common_dir: &Path) -> Option<Option<FileStamp>> {
    REPO_SCOPE.with(|cell| {
        let scopes = cell.borrow();
        scopes
            .iter()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(common_dir))
            .and_then(|e| e.pack_dir_stamp)
    })
}

fn scoped_set_pack_dir_stamp_for_common_dir(common_dir: &Path, stamp: Option<FileStamp>) {
    REPO_SCOPE.with(|cell| {
        if let Ok(mut scopes) = cell.try_borrow_mut() {
            for entry in scopes.iter_mut() {
                if entry.common_dir.as_deref() == Some(common_dir) {
                    if entry.pack_dir_stamp.is_some_and(|prev| prev != stamp) {
                        entry.missing_loose.clear();
                    }
                    entry.pack_dir_stamp = Some(stamp);
                }
            }
        }
    });
}

fn scoped_pack_dir_stamp_or_stat(common_dir: &Path, pack_dir: &Path) -> Option<FileStamp> {
    if let Some(cached) = scoped_pack_dir_stamp_for_common_dir(common_dir) {
        return cached;
    }
    let live = file_stamp(pack_dir);
    scoped_set_pack_dir_stamp_for_common_dir(common_dir, live);
    live
}

fn scoped_is_missing_loose(common_dir: &Path, oid: gix::ObjectId) -> bool {
    REPO_SCOPE.with(|cell| {
        let scopes = cell.borrow();
        scopes
            .iter()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(common_dir))
            .is_some_and(|e| e.missing_loose.contains(&oid))
    })
}

fn scoped_mark_missing_loose(common_dir: &Path, oid: gix::ObjectId) {
    REPO_SCOPE.with(|cell| {
        if let Ok(mut scopes) = cell.try_borrow_mut()
            && let Some(entry) = scopes
                .iter_mut()
                .rev()
                .find(|e| e.common_dir.as_deref() == Some(common_dir))
            && entry.missing_loose.len() < SCOPED_MISSING_LOOSE_MAX
        {
            entry.missing_loose.insert(oid);
        }
    });
}

fn scoped_objects_fanout_mask_get(common_dir: &Path) -> Option<[u64; 4]> {
    REPO_SCOPE.with(|cell| {
        let scopes = cell.borrow();
        if let Some(mask) = scopes
            .iter()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(common_dir))
            .and_then(|e| e.objects_fanout_mask)
        {
            return Some(mask);
        }
        scopes.iter().rev().find_map(|e| {
            e.remote_objects_fanout_masks
                .iter()
                .rev()
                .find(|(d, _)| d == common_dir)
                .map(|(_, mask)| *mask)
        })
    })
}

fn scoped_objects_fanout_mask_put(common_dir: &Path, mask: [u64; 4]) {
    REPO_SCOPE.with(|cell| {
        if let Ok(mut scopes) = cell.try_borrow_mut() {
            let mut matched_primary = false;
            for entry in scopes
                .iter_mut()
                .filter(|e| e.common_dir.as_deref() == Some(common_dir))
            {
                entry.objects_fanout_mask = Some(mask);
                matched_primary = true;
            }
            if !matched_primary && let Some(entry) = scopes.last_mut() {
                if let Some(slot) = entry
                    .remote_objects_fanout_masks
                    .iter_mut()
                    .find(|(d, _)| d == common_dir)
                {
                    slot.1 = mask;
                } else {
                    if entry.remote_objects_fanout_masks.len() >= 8 {
                        entry.remote_objects_fanout_masks.remove(0);
                    }
                    entry
                        .remote_objects_fanout_masks
                        .push((common_dir.to_path_buf(), mask));
                }
            }
        }
    });
}

fn scoped_objects_fanout_mask_mark(common_dir: &Path, bucket: u8) {
    REPO_SCOPE.with(|cell| {
        if let Ok(mut scopes) = cell.try_borrow_mut() {
            for entry in scopes.iter_mut() {
                if entry.common_dir.as_deref() == Some(common_dir)
                    && let Some(mask) = entry.objects_fanout_mask.as_mut()
                {
                    mask[(bucket >> 6) as usize] |= 1u64 << (bucket & 63);
                }
                for (d, mask) in &mut entry.remote_objects_fanout_masks {
                    if d == common_dir {
                        mask[(bucket >> 6) as usize] |= 1u64 << (bucket & 63);
                    }
                }
            }
        }
    });
}

fn scoped_clear_missing_loose_oids(common_dir: &Path, oids: &[(Kind, gix::ObjectId, &[u8])]) {
    REPO_SCOPE.with(|cell| {
        if let Ok(mut scopes) = cell.try_borrow_mut() {
            for entry in scopes.iter_mut() {
                if entry.common_dir.as_deref() == Some(common_dir)
                    && !entry.missing_loose.is_empty()
                {
                    for &(_, oid, _) in oids {
                        entry.missing_loose.remove(&oid);
                    }
                }
            }
        }
    });
}

fn scoped_clear_missing_loose_for_common_dir(common_dir: &Path) {
    REPO_SCOPE.with(|cell| {
        if let Ok(mut scopes) = cell.try_borrow_mut() {
            for entry in scopes.iter_mut() {
                if entry.common_dir.as_deref() == Some(common_dir) {
                    entry.missing_loose.clear();
                }
            }
        }
    });
}

fn snapshot_recent_written(root: &Utf8Path) -> RecentWrittenSnapshot {
    let target = root.as_std_path();
    REPO_SCOPE.with(|cell| {
        let scopes = cell.borrow();
        let Some(entry) = scopes.iter().find(|e| e.root == target) else {
            return RecentWrittenSnapshot::default();
        };
        let live_packs: Vec<std::rc::Rc<RecentPreencodedPack>> = entry
            .recent_written
            .packs
            .iter()
            .filter(|p| p.pack_path.exists())
            .cloned()
            .collect();
        let loose_batches: Vec<std::rc::Rc<LooseObjectBatch>> = entry
            .recent_written
            .loose_batches
            .iter()
            .map(|(_, b)| std::rc::Rc::clone(b))
            .collect();
        RecentWrittenSnapshot {
            packs: live_packs,
            loose_batches,
        }
    })
}

fn with_matching_recent_pack<R>(
    root: &Utf8Path,
    commit_id: gix::ObjectId,
    base_commit_id: Option<gix::ObjectId>,
    f: impl FnOnce(&RecentSerializedPack) -> R,
) -> Option<R> {
    let target = root.as_std_path();
    REPO_SCOPE.with(|cell| {
        let scopes = cell.borrow();
        let pack = scopes
            .iter()
            .find(|e| e.root == target)
            .and_then(|e| e.recent_pack.as_ref())?;
        if pack.commit_id == commit_id && pack.base_commit_id == base_commit_id {
            Some(f(pack))
        } else {
            None
        }
    })
}

/// Clear only scoped ref caches (loose refs, HEAD, packed-refs) for `root`
/// while preserving immutable content-addressed object and pack caches.
/// Used right after acquiring an exclusive repository sync lock so ref reads
/// are strictly linearizable with a writer that released the lock just before.
pub(crate) fn refresh_repo_scope_refs(root: &Utf8Path) {
    clear_ref_dir_probe_counts();
    let target = root.as_std_path();
    let mut dirs_to_clear: Vec<std::path::PathBuf> = Vec::new();
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        if let Some(entry) = scopes.iter_mut().find(|e| e.root == target) {
            if let Some(cd) = entry.common_dir.as_ref() {
                dirs_to_clear.push(cd.clone());
            }
            if let Some(gd) = entry.git_dir.as_ref()
                && !dirs_to_clear.iter().any(|d| d == gd)
            {
                dirs_to_clear.push(gd.clone());
            }
            entry.head = None;
            entry.loose_refs.clear();
            entry.ref_dirs.clear();
            entry.resolved_simple_refs.clear();
            entry.packed_refs = None;
            entry.has_loose_replace = None;
        }
    });
    if !dirs_to_clear.is_empty() {
        let mut cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        for entry in cache
            .iter_mut()
            .filter(|e| dirs_to_clear.iter().any(|d| d == &e.dir))
        {
            entry.head = None;
            entry.loose_refs.clear();
            entry.ref_dirs.clear();
            entry.packed_refs = None;
            entry.has_packed_refs = None;
            entry.refs_dir_stamp = None;
            entry.has_replace_dir = None;
        }
    }
}

/// Evict any cached scoped `gix` repository handle for `root` so the next
/// `gix_read` call picks up newly written packs or repository mutations.
pub(crate) fn refresh_repo_scope(root: &Utf8Path) {
    let target = root.as_std_path();
    clear_odb_cache_for_root(target);
    let mut dirs_to_invalidate: Vec<std::path::PathBuf> = Vec::new();
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        if let Some(entry) = scopes.iter_mut().find(|e| e.root == target) {
            if let Some(r) = entry.repo.as_ref() {
                dirs_to_invalidate.push(r.git_dir().to_path_buf());
            }
            let dot_git = entry.root.join(".git");
            if !dirs_to_invalidate.iter().any(|d| d == &dot_git) {
                dirs_to_invalidate.push(dot_git);
            }
            if let Some(cd) = entry.common_dir.as_ref()
                && !dirs_to_invalidate.iter().any(|d| d == cd)
            {
                dirs_to_invalidate.push(cd.clone());
            }
            entry.repo = None;
            entry.odb = None;
            entry.odb_dirty = false;
            entry.extra_local_configs.clear();
            entry.extra_fast_configs.clear();
            entry.inspected_local_remotes.clear();
            entry.remote_dir_flags.clear();
            entry.config_stamp = None;
            entry.has_reftable = None;
            entry.has_shallow = None;
            entry.has_non_empty_shallow = None;
            entry.has_info_grafts = None;
            entry.has_loose_replace = None;
            entry.packed_refs = None;
            entry.alternates_stamp = None;
            entry.remote_alternates.clear();
            entry.head = None;
            entry.loose_refs.clear();
            entry.ref_dirs.clear();
            entry.resolved_simple_refs.clear();
            entry.objects_fanout_mask = None;
            entry.remote_objects_fanout_masks.clear();
            entry.packs = None;
            entry.pack_dir_stamp = None;
            entry.missing_loose.clear();
            entry.recent_pack = None;
            entry.recent_written.clear();
            entry.scoped_objects.clear();
        }
    });
    for d in &dirs_to_invalidate {
        invalidate_git_dir_info(d);
    }
    ISOLATED_REPO_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        for entry in cache.iter_mut().filter(|e| e.root == target) {
            entry.repo = None;
            entry.odb = None;
            entry.local_odb = None;
            entry.odb_alternates_stamp = None;
            entry.odb_dirty = false;
            entry.pack_stamp = None;
        }
    });
    {
        let mut shared = LIVE_SHARED_REPOS.lock().unwrap_or_else(|e| e.into_inner());
        shared.retain(|e| e.root != target);
    }
    let _ = take_odb_dirty_probe(target);
}

/// Notify cached `gix` handles for `root` that `vci-git` itself appended a
/// new packfile to `objects/pack`. Keeps the open `gix::Repository` (and its
/// already-mmapped `.idx` slots) alive so ref updates never reopen `.git/config`
/// and subsequent ODB lookups incrementally consolidate only the new `.idx`.
fn notify_pack_added_with_idx(
    root: &Utf8Path,
    sample_oid: Option<gix::ObjectId>,
    added_idx: Option<(&Path, &Path, Option<FileStamp>)>,
) {
    let target = root.as_std_path();
    let mut needs_refresh = false;
    let appended_post_stamp = added_idx.and_then(|(objects_dir, idx_path, pre_stamp)| {
        try_append_cached_pack(objects_dir, idx_path, pre_stamp)
            .map(|(_, post_stamp)| (objects_dir.join("pack"), post_stamp))
    });
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        if let Some(entry) = scopes.iter_mut().find(|e| e.root == target) {
            entry.missing_loose.clear();
            if let Some((_, post_stamp)) = &appended_post_stamp {
                entry.pack_dir_stamp = Some(*post_stamp);
            } else {
                entry.packs = None;
                entry.pack_dir_stamp = None;
            }
            let loaded = entry
                .repo
                .as_ref()
                .is_some_and(|r| r.objects.store_ref().metrics().num_refreshes > 0)
                || entry
                    .odb
                    .as_ref()
                    .is_some_and(|o| o.store_ref().metrics().num_refreshes > 0);
            if loaded {
                entry.odb_dirty = true;
                needs_refresh = true;
            }
        }
    });
    let mut known_pack_stamp: Option<(std::path::PathBuf, Option<FileStamp>)> = appended_post_stamp;
    ISOLATED_REPO_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        for entry in cache.iter_mut().filter(|e| e.root == target) {
            let cur_stamp = match &known_pack_stamp {
                Some((p, s)) if *p == entry.pack_dir => *s,
                _ => {
                    let s = file_stamp(&entry.pack_dir);
                    known_pack_stamp = Some((entry.pack_dir.clone(), s));
                    s
                }
            };
            entry.pack_stamp = cur_stamp;
            let loaded = entry
                .repo
                .as_ref()
                .is_some_and(|r| r.objects.store_ref().metrics().num_refreshes > 0)
                || entry
                    .odb
                    .as_ref()
                    .is_some_and(|o| o.store_ref().metrics().num_refreshes > 0)
                || entry
                    .local_odb
                    .as_ref()
                    .is_some_and(|o| o.store_ref().metrics().num_refreshes > 0);
            if loaded || needs_refresh {
                entry.odb_dirty = true;
                needs_refresh = true;
            }
        }
    });
    {
        let mut shared = LIVE_SHARED_REPOS.lock().unwrap_or_else(|e| e.into_inner());
        let known_common = shared
            .iter()
            .rev()
            .find(|e| e.root == target)
            .map(|e| e.common_dir.clone());
        for entry in shared.iter_mut().filter(|e| {
            e.root == target || known_common.as_deref().is_some_and(|c| e.common_dir == c)
        }) {
            let cur_stamp = match &known_pack_stamp {
                Some((p, s)) if *p == entry.pack_dir => *s,
                _ => {
                    let s = file_stamp(&entry.pack_dir);
                    known_pack_stamp = Some((entry.pack_dir.clone(), s));
                    s
                }
            };
            entry.pack_stamp = cur_stamp;
            entry.odb_pack_stamp = cur_stamp;
            let loaded = entry
                .odb
                .as_ref()
                .is_some_and(|o| o.store_ref().metrics().num_refreshes > 0);
            if loaded || needs_refresh {
                entry.odb_dirty = true;
                needs_refresh = true;
            }
        }
    }
    if needs_refresh && let Some(oid) = sample_oid {
        ODB_DIRTY_PROBE.with(|cell| {
            let mut probes = cell.borrow_mut();
            if let Some(entry) = probes.iter_mut().find(|(p, _)| p == target) {
                entry.1 = oid;
            } else {
                probes.push((target.to_path_buf(), oid));
            }
        });
    }
}

fn take_odb_dirty_probe(root: &Path) -> Option<gix::ObjectId> {
    ODB_DIRTY_PROBE.with(|cell| {
        let mut probes = cell.borrow_mut();
        let pos = probes.iter().position(|(p, _)| p == root)?;
        Some(probes.remove(pos).1)
    })
}

fn is_odb_dirty(root: &Path) -> bool {
    let scoped = REPO_SCOPE.with(|cell| {
        cell.borrow()
            .iter()
            .find(|e| e.root == root)
            .is_some_and(|e| e.odb_dirty)
    });
    if scoped {
        return true;
    }
    let tls_dirty = ISOLATED_REPO_CACHE.with(|cell| {
        cell.borrow()
            .iter()
            .rev()
            .find(|e| e.root == root)
            .is_some_and(|e| e.odb_dirty)
    });
    if tls_dirty {
        return true;
    }
    LIVE_SHARED_REPOS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .rev()
        .find(|e| e.root == root)
        .is_some_and(|e| e.odb_dirty)
}

fn clear_odb_dirty(root: &Path) {
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        if let Some(entry) = scopes.iter_mut().find(|e| e.root == root) {
            entry.odb_dirty = false;
        }
    });
    ISOLATED_REPO_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        for entry in cache.iter_mut().filter(|e| e.root == root) {
            entry.odb_dirty = false;
        }
    });
    {
        let mut shared = LIVE_SHARED_REPOS.lock().unwrap_or_else(|e| e.into_inner());
        for entry in shared.iter_mut().filter(|e| e.root == root) {
            entry.odb_dirty = false;
        }
    }
    let _ = take_odb_dirty_probe(root);
}

fn refresh_odb_in_place(root: &Path, repo: &gix::Repository, probe: &gix::hash::oid) {
    let known_probe = take_odb_dirty_probe(root);
    let h = repo.objects.clone();
    if probe.is_null() {
        if let Some(kp) = known_probe.as_deref() {
            if h.try_header(kp).ok().flatten().is_some() {
                let _ = h.try_header(probe);
            }
        } else {
            let _ = h.try_header(probe);
        }
    } else {
        let _ = h.try_header(probe);
    }
    clear_odb_dirty(root);
}

fn refresh_odb_arc_in_place(root: &Path, odb: &gix::OdbHandleArc, probe: &gix::hash::oid) {
    let known_probe = take_odb_dirty_probe(root);
    let h = odb.store().to_handle_arc();
    if probe.is_null() {
        if let Some(kp) = known_probe.as_deref() {
            if h.try_header(kp).ok().flatten().is_some() {
                let _ = h.try_header(probe);
            }
        } else {
            let _ = h.try_header(probe);
        }
    } else {
        let _ = h.try_header(probe);
    }
    clear_odb_dirty(root);
}

fn refresh_odb_local_in_place(root: &Path, odb: &gix::OdbHandle, probe: &gix::hash::oid) {
    let known_probe = take_odb_dirty_probe(root);
    let h = odb.store().to_handle();
    if probe.is_null() {
        if let Some(kp) = known_probe.as_deref() {
            if h.try_header(kp).ok().flatten().is_some() {
                let _ = h.try_header(probe);
            }
        } else {
            let _ = h.try_header(probe);
        }
    } else {
        let _ = h.try_header(probe);
    }
    clear_odb_dirty(root);
}

/// Local ODB handle with `refresh_never()` that performs at most one in-place
/// `gix_odb::Store` disk consolidation on first miss when `vci-git` itself
/// appended a new packfile earlier in the same session. Objects already present
/// in previously loaded `.idx` slots hit without scanning `objects/pack`.
struct LazyLocalOdb {
    root: std::path::PathBuf,
    store: std::sync::Arc<gix::odb::Store>,
    odb: std::cell::RefCell<gix::OdbHandleArc>,
    dirty: std::cell::Cell<bool>,
}

impl LazyLocalOdb {
    fn store_ref(&self) -> &gix::odb::Store {
        &self.store
    }

    fn known_packs_if_loaded(&self) -> Option<usize> {
        let m = self.store_ref().metrics();
        (m.num_refreshes > 0).then_some(m.known_packs)
    }

    fn refresh_once(&self, probe: &gix::hash::oid) {
        self.dirty.set(false);
        let cur = self.odb.borrow().clone();
        refresh_odb_arc_in_place(&self.root, &cur, probe);
        let fresh = odb_arc_from_store(std::sync::Arc::clone(&self.store));
        *self.odb.borrow_mut() = fresh;
    }
}

impl gix::objs::FindHeader for LazyLocalOdb {
    fn try_header(
        &self,
        id: &gix::hash::oid,
    ) -> Result<Option<gix::objs::Header>, gix::objs::find::Error> {
        let first = self.odb.borrow().try_header(id)?;
        match first {
            Some(h) => Ok(Some(h)),
            None if self.dirty.get() => {
                self.refresh_once(id);
                self.odb.borrow().try_header(id)
            }
            None => Ok(None),
        }
    }
}

impl gix::objs::Find for LazyLocalOdb {
    fn try_find<'a>(
        &self,
        id: &gix::hash::oid,
        buffer: &'a mut Vec<u8>,
    ) -> Result<Option<gix::objs::Data<'a>>, gix::objs::find::Error> {
        let lookup = |buf: &mut Vec<u8>| -> Result<
            Option<(Kind, gix::hash::Kind, usize, usize)>,
            gix::objs::find::Error,
        > {
            let found = {
                let odb = self.odb.borrow();
                odb.try_find(id, buf)?.map(|d| {
                    (
                        d.kind,
                        d.object_hash,
                        d.data.as_ptr() as usize,
                        d.data.len(),
                    )
                })
            };
            match found {
                Some((kind, object_hash, ptr, len)) => {
                    let base = buf.as_ptr() as usize;
                    let start = ptr.saturating_sub(base);
                    debug_assert!(start + len <= buf.len());
                    Ok(Some((kind, object_hash, start, len)))
                }
                None => Ok(None),
            }
        };
        if let Some((kind, object_hash, start, len)) = lookup(buffer)? {
            return Ok(Some(gix::objs::Data {
                kind,
                object_hash,
                data: &buffer[start..start + len],
            }));
        }
        if self.dirty.get() {
            self.refresh_once(id);
            if let Some((kind, object_hash, start, len)) = lookup(buffer)? {
                return Ok(Some(gix::objs::Data {
                    kind,
                    object_hash,
                    data: &buffer[start..start + len],
                }));
            }
        }
        Ok(None)
    }
}

fn open_lazy_local_odb(root: &Path) -> Option<LazyLocalOdb> {
    let dirty = is_odb_dirty(root);
    let mut odb = open_isolated_odb_inner(root, false)?;
    odb.refresh_never();
    let store = odb.store();
    Some(LazyLocalOdb {
        root: root.to_path_buf(),
        store,
        odb: std::cell::RefCell::new(odb),
        dirty: std::cell::Cell::new(dirty),
    })
}

type SharedRawObjCache =
    std::sync::Arc<std::sync::Mutex<BoundedLru<gix::ObjectId, (Kind, std::sync::Arc<[u8]>)>>>;

fn parse_owned_tree_entries(data: &[u8]) -> Option<std::sync::Arc<Vec<OwnedEntry>>> {
    let tree = gix::objs::TreeRef::from_bytes(data, gix::hash::Kind::Sha1).ok()?;
    Some(std::sync::Arc::new(
        tree.entries
            .into_iter()
            .map(|e| OwnedEntry {
                mode: e.mode,
                filename: e.filename.to_vec(),
                oid: e.oid.to_owned(),
            })
            .collect(),
    ))
}

trait TreeReader: gix::objs::Find + gix::objs::FindHeader {
    fn read_tree_entries_cached(
        &self,
        tree_id: gix::ObjectId,
    ) -> Option<std::sync::Arc<Vec<OwnedEntry>>>;
}

impl TreeReader for LazyLocalOdb {
    fn read_tree_entries_cached(
        &self,
        tree_id: gix::ObjectId,
    ) -> Option<std::sync::Arc<Vec<OwnedEntry>>> {
        let common_dir = self.store_ref().path().parent();
        let can_cache = common_dir.is_some_and(odb_known_without_alternates);
        if can_cache
            && let Some(cd) = common_dir
            && let Some(cached) = odb_cache_get_tree(cd, tree_id)
        {
            return Some(cached);
        }
        let mut buf = Vec::new();
        let data = match gix::objs::Find::try_find(self, &tree_id, &mut buf) {
            Ok(Some(d)) if d.kind == Kind::Tree => d,
            _ => return None,
        };
        let raw_len = data.data.len();
        let entries = parse_owned_tree_entries(data.data)?;
        if can_cache
            && raw_len <= ODB_OBJ_CACHE_MAX_TREE_BYTES
            && let Some(cd) = common_dir
        {
            odb_cache_put_tree(cd, tree_id, std::sync::Arc::clone(&entries));
        }
        Some(entries)
    }
}

impl TreeReader for gix::OdbHandleArc {
    fn read_tree_entries_cached(
        &self,
        tree_id: gix::ObjectId,
    ) -> Option<std::sync::Arc<Vec<OwnedEntry>>> {
        let mut buf = Vec::new();
        let data = match gix::objs::Find::try_find(self, &tree_id, &mut buf) {
            Ok(Some(d)) if d.kind == Kind::Tree => d,
            _ => return None,
        };
        parse_owned_tree_entries(data.data)
    }
}

impl TreeReader for gix::OdbHandle {
    fn read_tree_entries_cached(
        &self,
        tree_id: gix::ObjectId,
    ) -> Option<std::sync::Arc<Vec<OwnedEntry>>> {
        let mut buf = Vec::new();
        let data = match gix::objs::Find::try_find(self, &tree_id, &mut buf) {
            Ok(Some(d)) if d.kind == Kind::Tree => d,
            _ => return None,
        };
        parse_owned_tree_entries(data.data)
    }
}

/// Lightweight local ODB reader backed directly by `PACK_CACHE` + loose objects
/// (no `gix::odb::Store`, no `canonicalize`, no `openat("objects/info/alternates")`,
/// and no duplicate pack `.idx`/`.pack` mmaps) for standard SHA-1 repos without
/// `objects/info/alternates`. Performs at most one `open_cached_packs` refresh
/// on first miss so newly appended packs are picked up cleanly.
/// Bounded per-reader delta-base cache for packfile `OFS_DELTA` / `REF_DELTA`
/// resolution so walking packed tree/commit delta chains never re-inflates the
/// same base object repeatedly.
struct PackDeltaCache {
    entries: HashMap<(usize, u64), (Kind, Vec<u8>)>,
    bytes: usize,
}

impl PackDeltaCache {
    const MAX_ENTRIES: usize = 128;
    const MAX_BYTES: usize = 2 * 1024 * 1024;
    const MAX_ENTRY_BYTES: usize = 64 * 1024;

    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            bytes: 0,
        }
    }

    fn get(&self, key: &(usize, u64)) -> Option<&(Kind, Vec<u8>)> {
        self.entries.get(key)
    }

    fn insert(&mut self, key: (usize, u64), kind: Kind, data: &[u8]) {
        if data.len() > Self::MAX_ENTRY_BYTES || self.entries.contains_key(&key) {
            return;
        }
        if self.entries.len() >= Self::MAX_ENTRIES || self.bytes + data.len() > Self::MAX_BYTES {
            self.entries.clear();
            self.bytes = 0;
        }
        self.bytes += data.len();
        self.entries.insert(key, (kind, data.to_vec()));
    }
}

struct DirectPackOdb {
    common_dir: std::path::PathBuf,
    objects_dir: std::path::PathBuf,
    packs: std::cell::RefCell<Option<std::sync::Arc<CachedPacks>>>,
    packs_refreshed: std::cell::Cell<bool>,
    packs_known: std::cell::Cell<bool>,
    inflate: std::cell::RefCell<gix::zlib::Decompress>,
    delta_cache: std::cell::RefCell<PackDeltaCache>,
    raw_cache: SharedRawObjCache,
    tree_cache: std::cell::RefCell<BoundedLru<gix::ObjectId, std::sync::Arc<Vec<OwnedEntry>>>>,
}

impl DirectPackOdb {
    fn open(root: &Path) -> Option<Self> {
        if has_scrubbed_git_env() {
            return None;
        }
        let common_dir = lookup_known_common_dir_for_root(root)
            .map(|(c, _)| c)
            .or_else(|| resolve_common_dir_fast(root))?;
        if !common_dir_is_sha1(&common_dir)
            || alternates_stamp_for_common_dir(&common_dir).is_some()
        {
            return None;
        }
        let objects_dir = common_dir.join("objects");
        let from_scope = REPO_SCOPE.with(|cell| {
            cell.borrow().iter().find_map(|e| {
                e.packs
                    .as_ref()
                    .filter(|(dir, _)| dir == &objects_dir)
                    .map(|(_, p)| p.clone())
            })
        });
        let (packs, refreshed, packs_known) = match from_scope {
            Some(scoped) => (scoped, false, true),
            None => (open_cached_packs(&objects_dir), false, true),
        };
        Some(Self {
            common_dir,
            objects_dir,
            packs: std::cell::RefCell::new(packs),
            packs_refreshed: std::cell::Cell::new(refreshed),
            packs_known: std::cell::Cell::new(packs_known),
            inflate: std::cell::RefCell::new(gix::zlib::Decompress::new()),
            delta_cache: std::cell::RefCell::new(PackDeltaCache::new()),
            raw_cache: std::sync::Arc::new(std::sync::Mutex::new(BoundedLru::new(
                SCOPED_OBJECTS_MAX_ENTRIES,
                SCOPED_OBJECTS_MAX_BYTES,
            ))),
            tree_cache: std::cell::RefCell::new(BoundedLru::new(
                ODB_OBJ_CACHE_MAX_TREES,
                usize::MAX,
            )),
        })
    }

    fn objects_dir(&self) -> &Path {
        &self.objects_dir
    }

    fn known_packs_count(&self) -> Option<usize> {
        if !self.packs_known.get() && !self.packs_refreshed.get() {
            return None;
        }
        Some(self.packs.borrow().as_ref().map_or(0, |p| p.packs.len()))
    }

    fn to_sync(&self) -> DirectPackOdbSync {
        DirectPackOdbSync {
            common_dir: self.common_dir.clone(),
            objects_dir: self.objects_dir.clone(),
            packs: self.packs.borrow().clone(),
            inflate: std::cell::RefCell::new(gix::zlib::Decompress::new()),
            delta_cache: std::cell::RefCell::new(PackDeltaCache::new()),
            raw_cache: std::sync::Arc::clone(&self.raw_cache),
        }
    }

    fn refresh_packs_once(&self) -> bool {
        if self.packs_refreshed.get() {
            return false;
        }
        self.packs_refreshed.set(true);
        self.packs_known.set(true);
        let prev = self.packs.borrow().clone();
        *self.packs.borrow_mut() = refresh_cached_packs(&self.objects_dir, prev.as_ref());
        let mut dc = self.delta_cache.borrow_mut();
        dc.entries.clear();
        dc.bytes = 0;
        true
    }

    fn cache_object(&self, oid: gix::ObjectId, kind: Kind, data: &[u8]) {
        if !matches!(kind, Kind::Commit | Kind::Tree | Kind::Blob)
            || data.len() > SCOPED_OBJECT_MAX_SINGLE_BYTES
        {
            return;
        }
        scoped_object_put(&self.common_dir, oid, kind, data);
        let arc: std::sync::Arc<[u8]> = std::sync::Arc::from(data);
        odb_cache_put_raw_object(&self.common_dir, oid, kind, std::sync::Arc::clone(&arc));
        let mut cache = self.raw_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.insert(oid, (kind, arc), data.len());
    }
}

impl TreeReader for DirectPackOdb {
    fn read_tree_entries_cached(
        &self,
        tree_id: gix::ObjectId,
    ) -> Option<std::sync::Arc<Vec<OwnedEntry>>> {
        if let Some(cached) = self.tree_cache.borrow_mut().get_mut(&tree_id) {
            return Some(std::sync::Arc::clone(cached));
        }
        if let Some(cached) = odb_cache_get_tree(&self.common_dir, tree_id) {
            self.tree_cache
                .borrow_mut()
                .insert(tree_id, std::sync::Arc::clone(&cached), 0);
            return Some(cached);
        }
        let mut buf = Vec::new();
        let data = match gix::objs::Find::try_find(self, &tree_id, &mut buf) {
            Ok(Some(d)) if d.kind == Kind::Tree => d,
            _ => return None,
        };
        let raw_len = data.data.len();
        let entries = parse_owned_tree_entries(data.data)?;
        if raw_len <= ODB_OBJ_CACHE_MAX_TREE_BYTES {
            odb_cache_put_tree(&self.common_dir, tree_id, std::sync::Arc::clone(&entries));
        }
        self.tree_cache
            .borrow_mut()
            .insert(tree_id, std::sync::Arc::clone(&entries), 0);
        Some(entries)
    }
}

impl gix::objs::FindHeader for DirectPackOdb {
    fn try_header(
        &self,
        id: &gix::hash::oid,
    ) -> Result<Option<gix::objs::Header>, gix::objs::find::Error> {
        let oid = id.to_owned();
        if let Some((kind, size)) = self
            .raw_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&oid)
            .filter(|(k, _)| *k != Kind::Blob)
            .map(|(k, b)| (*k, b.len() as u64))
        {
            return Ok(Some(gix::objs::Header { kind, size }));
        }
        if let Some((kind, bytes)) = scoped_object_get(&self.common_dir, &oid)
            && kind != Kind::Blob
        {
            return Ok(Some(gix::objs::Header {
                kind,
                size: bytes.len() as u64,
            }));
        }
        if odb_cache_get_commit_tree(&self.common_dir, oid).is_some() {
            return Ok(Some(gix::objs::Header {
                kind: Kind::Commit,
                size: 0,
            }));
        }
        if self.tree_cache.borrow_mut().get_mut(&oid).is_some()
            || odb_cache_get_tree(&self.common_dir, oid).is_some()
        {
            return Ok(Some(gix::objs::Header {
                kind: Kind::Tree,
                size: 0,
            }));
        }
        if let Some((kind, raw)) = odb_cache_get_raw_object(&self.common_dir, oid)
            && kind != Kind::Blob
        {
            return Ok(Some(gix::objs::Header {
                kind,
                size: raw.len() as u64,
            }));
        }
        if let Some(packs) = self.packs.borrow().as_deref()
            && let Some((slot_i, offset)) = packs.lookup(oid)
            && let Some(kind) = packs.object_kind_at(slot_i, offset, 0)
        {
            return Ok(Some(gix::objs::Header { kind, size: 0 }));
        }
        if !scoped_is_missing_loose(&self.common_dir, oid) {
            if let Some(kind) = read_loose_object_kind(&self.objects_dir, oid) {
                return Ok(Some(gix::objs::Header { kind, size: 0 }));
            }
            scoped_mark_missing_loose(&self.common_dir, oid);
        }
        if self.refresh_packs_once()
            && let Some(packs) = self.packs.borrow().as_deref()
            && let Some((slot_i, offset)) = packs.lookup(oid)
            && let Some(kind) = packs.object_kind_at(slot_i, offset, 0)
        {
            return Ok(Some(gix::objs::Header { kind, size: 0 }));
        }
        Ok(None)
    }
}

impl gix::objs::Find for DirectPackOdb {
    fn try_find<'a>(
        &self,
        id: &gix::hash::oid,
        buffer: &'a mut Vec<u8>,
    ) -> Result<Option<gix::objs::Data<'a>>, gix::objs::find::Error> {
        let oid = id.to_owned();
        // Fast pack-first path: an in-memory `.idx` binary search + cached
        // delta-base inflate avoids 2 mutex locks and 3 heap allocations per
        // packed tree during full-tree scans (`missing_trees`, `ls_tree`).
        {
            let packs = self.packs.borrow();
            if let Some(p) = packs.as_deref()
                && let Some((slot_i, offset)) = p.lookup(oid)
            {
                let mut inflate = self.inflate.borrow_mut();
                let mut delta_cache = self.delta_cache.borrow_mut();
                if let Some((kind, data)) =
                    p.read_object_full_at_cached(slot_i, offset, 0, &mut inflate, &mut delta_cache)
                {
                    drop(delta_cache);
                    drop(inflate);
                    drop(packs);
                    if kind == Kind::Commit
                        && let Ok(c) =
                            gix::objs::CommitRef::from_bytes(&data, gix::hash::Kind::Sha1)
                    {
                        let parents: Vec<gix::ObjectId> = c.parents().collect();
                        odb_cache_put_commit_parents(
                            &self.common_dir,
                            oid,
                            Some(c.tree()),
                            &parents,
                        );
                    }
                    *buffer = data;
                    return Ok(Some(gix::objs::Data {
                        kind,
                        object_hash: gix::hash::Kind::Sha1,
                        data: buffer.as_slice(),
                    }));
                }
            }
        }
        if let Some((kind, bytes)) = self
            .raw_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&oid)
            .map(|(k, b)| (*k, std::sync::Arc::clone(b)))
        {
            buffer.clear();
            buffer.extend_from_slice(bytes.as_ref());
            return Ok(Some(gix::objs::Data {
                kind,
                object_hash: gix::hash::Kind::Sha1,
                data: buffer.as_slice(),
            }));
        }
        if let Some((kind, bytes)) = scoped_object_get(&self.common_dir, &oid) {
            buffer.clear();
            buffer.extend_from_slice(bytes.as_ref());
            return Ok(Some(gix::objs::Data {
                kind,
                object_hash: gix::hash::Kind::Sha1,
                data: buffer.as_slice(),
            }));
        }
        if let Some((kind, raw)) = odb_cache_get_raw_object(&self.common_dir, oid) {
            buffer.clear();
            buffer.extend_from_slice(raw.as_ref());
            self.raw_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(oid, (kind, std::sync::Arc::clone(&raw)), raw.len());
            return Ok(Some(gix::objs::Data {
                kind,
                object_hash: gix::hash::Kind::Sha1,
                data: buffer.as_slice(),
            }));
        }
        let mut inflate = self.inflate.borrow_mut();
        if !scoped_is_missing_loose(&self.common_dir, oid) {
            if let Some((kind, data)) = read_loose_object_full(&self.objects_dir, oid, &mut inflate)
            {
                drop(inflate);
                self.cache_object(oid, kind, &data);
                *buffer = data;
                return Ok(Some(gix::objs::Data {
                    kind,
                    object_hash: gix::hash::Kind::Sha1,
                    data: buffer.as_slice(),
                }));
            }
            scoped_mark_missing_loose(&self.common_dir, oid);
        }
        if !self.packs_refreshed.get() {
            self.packs_refreshed.set(true);
            self.packs_known.set(true);
            let mut packs = self.packs.borrow_mut();
            let refreshed_packs = refresh_cached_packs(&self.objects_dir, packs.as_ref());
            let packs_changed = match (packs.as_ref(), refreshed_packs.as_ref()) {
                (Some(a), Some(b)) => !std::sync::Arc::ptr_eq(a, b),
                (None, Some(_)) => true,
                _ => false,
            };
            *packs = refreshed_packs;
            if packs_changed {
                let mut delta_cache = self.delta_cache.borrow_mut();
                delta_cache.entries.clear();
                delta_cache.bytes = 0;
                if let Some(p) = packs.as_deref()
                    && let Some((slot_i, offset)) = p.lookup(oid)
                    && let Some((kind, data)) = p.read_object_full_at_cached(
                        slot_i,
                        offset,
                        0,
                        &mut inflate,
                        &mut delta_cache,
                    )
                {
                    drop(delta_cache);
                    drop(packs);
                    drop(inflate);
                    if kind == Kind::Commit
                        && let Ok(c) =
                            gix::objs::CommitRef::from_bytes(&data, gix::hash::Kind::Sha1)
                    {
                        let parents: Vec<gix::ObjectId> = c.parents().collect();
                        odb_cache_put_commit_parents(
                            &self.common_dir,
                            oid,
                            Some(c.tree()),
                            &parents,
                        );
                    }
                    *buffer = data;
                    return Ok(Some(gix::objs::Data {
                        kind,
                        object_hash: gix::hash::Kind::Sha1,
                        data: buffer.as_slice(),
                    }));
                }
            }
        }
        Ok(None)
    }
}

/// `Clone + Send` snapshot of [`DirectPackOdb`] for parallel tree workers in
/// `apply_sorted_ops_to_tree`. Each clone keeps its own reusable zlib
/// decompressor while sharing the already-mmapped `Arc<CachedPacks>` and the
/// bounded LRU `raw_cache` so repeated loose/packed tree lookups never re-open
/// the same loose object file across sibling subtrees or parallel workers.
struct DirectPackOdbSync {
    common_dir: std::path::PathBuf,
    objects_dir: std::path::PathBuf,
    packs: Option<std::sync::Arc<CachedPacks>>,
    inflate: std::cell::RefCell<gix::zlib::Decompress>,
    delta_cache: std::cell::RefCell<PackDeltaCache>,
    raw_cache: SharedRawObjCache,
}

impl Clone for DirectPackOdbSync {
    fn clone(&self) -> Self {
        Self {
            common_dir: self.common_dir.clone(),
            objects_dir: self.objects_dir.clone(),
            packs: self.packs.clone(),
            inflate: std::cell::RefCell::new(gix::zlib::Decompress::new()),
            delta_cache: std::cell::RefCell::new(PackDeltaCache::new()),
            raw_cache: std::sync::Arc::clone(&self.raw_cache),
        }
    }
}

impl gix::objs::Find for DirectPackOdbSync {
    fn try_find<'a>(
        &self,
        id: &gix::hash::oid,
        buffer: &'a mut Vec<u8>,
    ) -> Result<Option<gix::objs::Data<'a>>, gix::objs::find::Error> {
        let oid = id.to_owned();
        if let Some(p) = self.packs.as_deref()
            && let Some((slot_i, offset)) = p.lookup(oid)
        {
            let mut inflate = self.inflate.borrow_mut();
            let mut delta_cache = self.delta_cache.borrow_mut();
            if let Some((kind, data)) =
                p.read_object_full_at_cached(slot_i, offset, 0, &mut inflate, &mut delta_cache)
            {
                *buffer = data;
                return Ok(Some(gix::objs::Data {
                    kind,
                    object_hash: gix::hash::Kind::Sha1,
                    data: buffer.as_slice(),
                }));
            }
        }
        if let Some((kind, bytes)) = self
            .raw_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&oid)
            .map(|(k, b)| (*k, std::sync::Arc::clone(b)))
        {
            buffer.clear();
            buffer.extend_from_slice(bytes.as_ref());
            return Ok(Some(gix::objs::Data {
                kind,
                object_hash: gix::hash::Kind::Sha1,
                data: buffer.as_slice(),
            }));
        }
        if let Some((kind, bytes)) = scoped_object_get(&self.common_dir, &oid) {
            buffer.clear();
            buffer.extend_from_slice(bytes.as_ref());
            return Ok(Some(gix::objs::Data {
                kind,
                object_hash: gix::hash::Kind::Sha1,
                data: buffer.as_slice(),
            }));
        }
        if let Some((kind, raw)) = odb_cache_get_raw_object(&self.common_dir, oid) {
            buffer.clear();
            buffer.extend_from_slice(raw.as_ref());
            self.raw_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(oid, (kind, std::sync::Arc::clone(&raw)), raw.len());
            return Ok(Some(gix::objs::Data {
                kind,
                object_hash: gix::hash::Kind::Sha1,
                data: buffer.as_slice(),
            }));
        }
        let mut inflate = self.inflate.borrow_mut();
        if !scoped_is_missing_loose(&self.common_dir, oid) {
            if let Some((kind, data)) = read_loose_object_full(&self.objects_dir, oid, &mut inflate)
            {
                if matches!(kind, Kind::Commit | Kind::Tree | Kind::Blob)
                    && data.len() <= SCOPED_OBJECT_MAX_SINGLE_BYTES
                {
                    scoped_object_put(&self.common_dir, oid, kind, &data);
                    let arc: std::sync::Arc<[u8]> = std::sync::Arc::from(data.as_slice());
                    odb_cache_put_raw_object(
                        &self.common_dir,
                        oid,
                        kind,
                        std::sync::Arc::clone(&arc),
                    );
                    self.raw_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(oid, (kind, arc), data.len());
                }
                *buffer = data;
                return Ok(Some(gix::objs::Data {
                    kind,
                    object_hash: gix::hash::Kind::Sha1,
                    data: buffer.as_slice(),
                }));
            }
            scoped_mark_missing_loose(&self.common_dir, oid);
        }
        Ok(None)
    }
}

/// Prefer [`DirectPackOdb`] (zero `gix-odb` handle open, `PACK_CACHE` +
/// `RecentWrittenCache` + `REPO_SCOPE.scoped_objects` + loose reads without
/// `mmap`/`munmap`) and fall back to [`LazyLocalOdb`] on repos with
/// `objects/info/alternates`, SHA-256, or scrubbed `GIT_*` env.
enum FastLocalOdb {
    Direct(DirectPackOdb),
    Lazy(LazyLocalOdb),
}

impl TreeReader for FastLocalOdb {
    fn read_tree_entries_cached(
        &self,
        tree_id: gix::ObjectId,
    ) -> Option<std::sync::Arc<Vec<OwnedEntry>>> {
        match self {
            Self::Direct(d) => d.read_tree_entries_cached(tree_id),
            Self::Lazy(l) => l.read_tree_entries_cached(tree_id),
        }
    }
}

impl FastLocalOdb {
    fn open(root: &Path) -> Option<Self> {
        if let Some(direct) = DirectPackOdb::open(root) {
            return Some(Self::Direct(direct));
        }
        open_lazy_local_odb(root).map(Self::Lazy)
    }

    fn objects_dir(&self) -> &Path {
        match self {
            Self::Direct(d) => d.objects_dir(),
            Self::Lazy(l) => l.store_ref().path(),
        }
    }

    fn known_packs_count(&self) -> Option<usize> {
        match self {
            Self::Direct(d) => d.known_packs_count(),
            Self::Lazy(l) => l.known_packs_if_loaded(),
        }
    }
}

impl gix::objs::FindHeader for FastLocalOdb {
    fn try_header(
        &self,
        id: &gix::hash::oid,
    ) -> Result<Option<gix::objs::Header>, gix::objs::find::Error> {
        match self {
            Self::Direct(d) => d.try_header(id),
            Self::Lazy(l) => l.try_header(id),
        }
    }
}

impl gix::objs::Find for FastLocalOdb {
    fn try_find<'a>(
        &self,
        id: &gix::hash::oid,
        buffer: &'a mut Vec<u8>,
    ) -> Result<Option<gix::objs::Data<'a>>, gix::objs::find::Error> {
        match self {
            Self::Direct(d) => d.try_find(id, buffer),
            Self::Lazy(l) => l.try_find(id, buffer),
        }
    }
}

/// Evict any cached config-bearing `gix` repository handle for `root` after a
/// `.git/config` mutation.
pub(crate) fn refresh_config_scope(root: &Utf8Path) {
    let target = root.as_std_path();
    let mut common_dir: Option<std::path::PathBuf> = None;
    REPO_SCOPE.with(|cell| {
        let mut scopes = cell.borrow_mut();
        if let Some(entry) = scopes.iter_mut().find(|e| e.root == target) {
            entry.config_repo = None;
            entry.fast_config = None;
            entry.local_config = None;
            entry.extra_local_configs.clear();
            entry.extra_fast_configs.clear();
            entry.inspected_local_remotes.clear();
            entry.config_stamp = None;
            common_dir = entry.common_dir.clone();
        }
    });
    ISOLATED_REPO_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        for entry in cache.iter_mut().filter(|e| e.root == target) {
            entry.config_repo = None;
            if common_dir.is_none() {
                common_dir = Some(entry.common_dir.clone());
            }
        }
    });
    if common_dir.is_none() {
        common_dir = lookup_known_common_dir_for_root(target).map(|(c, _)| c);
    }
    if let Some(cd) = common_dir {
        let mut cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        for entry in cache.iter_mut().filter(|e| e.dir == cd) {
            entry.local_config = None;
        }
        FAST_CONFIG_CACHE.with(|cell| {
            cell.borrow_mut().retain(|e| e.common_dir != cd);
        });
    }
    crate::meta::clear_config_stamp_cache();
}

pub(crate) fn open_isolated_local_odb(root: &Path) -> Option<gix::OdbHandle> {
    if has_scrubbed_git_env() {
        return None;
    }
    let dirty = is_odb_dirty(root);
    let from_tls = ISOLATED_REPO_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let entry = cache.iter_mut().rev().find(|e| e.root == root)?;
        let cur_pack = if dirty {
            file_stamp(&entry.pack_dir)
        } else {
            scoped_pack_dir_stamp_or_stat(&entry.common_dir, &entry.pack_dir)
        };
        let cur_alt = alternates_stamp_for_common_dir(&entry.common_dir);
        if cur_pack != entry.pack_stamp || cur_alt != entry.odb_alternates_stamp {
            if cur_alt != entry.odb_alternates_stamp {
                odb_cache_clear_common_dir(&entry.common_dir);
            }
            entry.repo = None;
            entry.odb = None;
            entry.local_odb = None;
            entry.odb_alternates_stamp = None;
            entry.odb_dirty = false;
            entry.pack_stamp = cur_pack;
            return None;
        }
        entry.local_odb.clone()
    });
    if let Some(mut odb) = from_tls {
        if dirty {
            refresh_odb_local_in_place(root, &odb, &gix::ObjectId::null(gix::hash::Kind::Sha1));
            odb = gix::odb::Handle::from(odb.store().to_handle()).into();
            odb.refresh_never();
        }
        return Some(odb);
    }
    if let Some((common_dir, pack_dir)) = lookup_known_common_dir_for_root(root) {
        let cur_pack = if dirty {
            file_stamp(&pack_dir)
        } else {
            scoped_pack_dir_stamp_or_stat(&common_dir, &pack_dir)
        };
        let cur_alt = alternates_stamp_for_common_dir(&common_dir);
        let odb = open_odb_local_at_common_dir(&common_dir)?;
        ISOLATED_REPO_CACHE.with(|cell| {
            let mut cache = cell.borrow_mut();
            if let Some(entry) = cache.iter_mut().rev().find(|e| e.root == root) {
                entry.pack_stamp = cur_pack;
                entry.odb_alternates_stamp = cur_alt;
                entry.local_odb = Some(odb.clone());
            }
        });
        return Some(odb);
    }
    let repo = open_isolated(root)?;
    if dirty {
        refresh_odb_in_place(root, &repo, &gix::ObjectId::null(gix::hash::Kind::Sha1));
    }
    let mut odb = repo.objects.clone();
    odb.refresh_never();
    Some(odb)
}

/// Insert an already-opened `gix::Repository` into the current thread's cache
/// and the process-wide live repo cache for `cache_id` (populated by
/// `Repo::discover`). When `has_full_config` is true, the same handle also
/// seeds `config_repo` so `open_with_config` needs zero additional `.git/config`
/// opens.
#[allow(clippy::too_many_arguments)]
pub(crate) fn cache_isolated_repo(
    cache_id: u64,
    root: &Utf8Path,
    git_dir: &Utf8Path,
    common_dir: &Utf8Path,
    bare: bool,
    repo: Option<gix::Repository>,
    has_full_config: bool,
    precomputed_pack_stamp: Option<Option<FileStamp>>,
) {
    let git_dir_buf = git_dir.as_std_path().to_path_buf();
    let common_dir_buf = common_dir.as_std_path().to_path_buf();
    let pack_dir = common_dir_buf.join("objects").join("pack");
    let pack_stamp = precomputed_pack_stamp.unwrap_or_else(|| {
        repo.as_ref()?;
        scoped_pack_dir_stamp_or_stat(&common_dir_buf, &pack_dir)
    });
    let config_path = common_dir_buf.join("config");
    let config_repo = if has_full_config && let Some(r) = repo.as_ref() {
        Some(build_cached_config_repo(r.clone(), config_env_key()))
    } else {
        None
    };
    let root_buf = root.as_std_path().to_path_buf();
    let inherited_odb_dirty = ISOLATED_REPO_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let inherited = cache
            .iter()
            .rev()
            .find(|e| e.root == root_buf)
            .is_some_and(|e| e.odb_dirty);
        if let Some(pos) = cache.iter().position(|e| e.cache_id == cache_id) {
            cache.remove(pos);
        } else if cache.len() >= THREAD_REPO_CACHE_MAX {
            cache.remove(0);
        }
        cache.push(IsolatedCacheEntry {
            cache_id,
            root: root_buf.clone(),
            git_dir: git_dir_buf.clone(),
            common_dir: common_dir_buf.clone(),
            bare,
            pack_dir: pack_dir.clone(),
            pack_stamp,
            config_path,
            repo,
            odb: None,
            local_odb: None,
            odb_alternates_stamp: None,
            odb_dirty: inherited,
            config_repo,
        });
        inherited
    });
    let mut shared = LIVE_SHARED_REPOS.lock().unwrap_or_else(|e| e.into_inner());
    let (inherited_odb, inherited_odb_pack_stamp, inherited_odb_alt_stamp, inherited_shared_dirty) =
        shared
            .iter()
            .rev()
            .find(|e| e.common_dir == common_dir_buf && e.odb.is_some())
            .map(|e| {
                (
                    e.odb.clone(),
                    e.odb_pack_stamp,
                    e.odb_alternates_stamp,
                    e.odb_dirty,
                )
            })
            .unwrap_or((None, None, None, false));
    if let Some(pos) = shared.iter().position(|e| e.cache_id == cache_id) {
        shared.remove(pos);
    } else if shared.len() >= 32 {
        shared.remove(0);
    }
    shared.push(SharedRepoEntry {
        cache_id,
        root: root_buf,
        git_dir: git_dir_buf,
        common_dir: common_dir_buf,
        bare,
        pack_dir,
        pack_stamp,
        odb: inherited_odb,
        odb_pack_stamp: inherited_odb_pack_stamp,
        odb_alternates_stamp: inherited_odb_alt_stamp,
        odb_dirty: inherited_odb_dirty || inherited_shared_dirty,
    });
}

/// Evict `cache_id` from the current thread's cache and the process-wide live
/// cache (called when the last clone of a `Repo` is dropped). Returns
/// `(clear_thread_sqlite, clear_global_sqlite)`:
/// - `clear_thread_sqlite` is `true` when no other cached `Repo` handle or
///   active `REPO_SCOPE` for `root` remains on this thread.
/// - `clear_global_sqlite` is `true` when no live `Repo` handle for `root`
///   remains on ANY thread in the process, signaling that process-wide RO
///   SQLite handles for `root` should also be closed so no fd outlives the
///   last repository handle.
pub(crate) fn evict_isolated_repo(cache_id: u64, root: &Utf8Path) -> (bool, bool) {
    let target = root.as_std_path();
    let mut evicted_common_dir: Option<std::path::PathBuf> = None;
    let remaining_in_shared = {
        let mut shared = LIVE_SHARED_REPOS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = shared.iter().position(|e| e.cache_id == cache_id) {
            evicted_common_dir = Some(shared.remove(pos).common_dir);
        }
        shared.iter().any(|e| e.root == target)
    };
    let remaining_in_cache = ISOLATED_REPO_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some(pos) = cache.iter().position(|e| e.cache_id == cache_id) {
            let removed = cache.remove(pos);
            if evicted_common_dir.is_none() {
                evicted_common_dir = Some(removed.common_dir);
            }
        }
        cache.iter().any(|e| e.root == target)
    });
    let active_scope = REPO_SCOPE.with(|cell| cell.borrow().iter().any(|e| e.root == target));
    let clear_global = !remaining_in_shared && !remaining_in_cache && !active_scope;
    if clear_global && let Some(cd) = evicted_common_dir.as_deref() {
        clear_odb_and_packed_caches_for_common_dir(cd);
    }
    if remaining_in_cache {
        return (false, clear_global);
    }
    if !active_scope {
        let _ = take_odb_dirty_probe(target);
        (true, clear_global)
    } else {
        (false, clear_global)
    }
}

/// Return a thread-local `gix::Repository` for `(cache_id, root)`, reusing the
/// thread's cached `gix::Repository` or the process-wide live
/// `ThreadSafeRepository` when available.
pub(crate) fn get_or_open_isolated(cache_id: u64, root: &Path) -> Option<gix::Repository> {
    if has_scrubbed_git_env() {
        return None;
    }
    let from_scope = REPO_SCOPE.with(|cell| {
        cell.borrow()
            .iter()
            .find(|e| e.root == root)
            .and_then(|e| e.repo.clone())
    });
    if let Some(repo) = from_scope {
        return Some(repo);
    }
    let cached = ISOLATED_REPO_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let pos = cache.iter().position(|e| e.cache_id == cache_id)?;
        let last = cache.len() - 1;
        if pos != last {
            let entry = cache.remove(pos);
            cache.push(entry);
        }
        let entry = cache.last_mut()?;
        let repo = entry.repo.as_ref()?;
        let cur_pack = if entry.odb_dirty {
            file_stamp(&entry.pack_dir)
        } else {
            scoped_pack_dir_stamp_or_stat(&entry.common_dir, &entry.pack_dir)
        };
        let cur_alt = alternates_stamp_for_common_dir(&entry.common_dir);
        if cur_pack == entry.pack_stamp && cur_alt == entry.odb_alternates_stamp {
            Some(repo.clone())
        } else {
            if cur_alt != entry.odb_alternates_stamp {
                odb_cache_clear_common_dir(&entry.common_dir);
            }
            entry.repo = None;
            entry.odb = None;
            entry.local_odb = None;
            entry.odb_alternates_stamp = None;
            entry.odb_dirty = false;
            entry.pack_stamp = None;
            None
        }
    });
    if let Some(repo) = cached {
        return Some(repo);
    }
    let opened = open_isolated(root)?;
    let (reused_pack, reused_alt, existing_dirs) = ISOLATED_REPO_CACHE.with(|cell| {
        let cache = cell.borrow();
        let pack_alt = cache
            .iter()
            .rev()
            .find(|e| e.root == root && e.repo.is_some())
            .map(|e| (e.pack_stamp, e.odb_alternates_stamp))
            .unwrap_or((None, None));
        let dirs = cache
            .iter()
            .find(|e| e.cache_id == cache_id)
            .map(|e| (e.git_dir.clone(), e.common_dir.clone()));
        (pack_alt.0, pack_alt.1, dirs)
    });
    let (git_dir, common_dir) = match existing_dirs {
        Some(dirs) => dirs,
        None => (
            std::fs::canonicalize(opened.git_dir())
                .unwrap_or_else(|_| opened.git_dir().to_path_buf()),
            std::fs::canonicalize(opened.common_dir())
                .unwrap_or_else(|_| opened.common_dir().to_path_buf()),
        ),
    };
    let bare = opened.is_bare();
    let pack_dir = common_dir.join("objects").join("pack");
    let pack_stamp = reused_pack.or_else(|| scoped_pack_dir_stamp_or_stat(&common_dir, &pack_dir));
    let alt_stamp = if reused_pack.is_some() {
        reused_alt
    } else {
        alternates_stamp_for_common_dir(&common_dir)
    };
    let config_path = common_dir.join("config");
    ISOLATED_REPO_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some(entry) = cache.iter_mut().find(|e| e.cache_id == cache_id) {
            entry.git_dir = git_dir;
            entry.common_dir = common_dir;
            entry.bare = bare;
            entry.pack_dir = pack_dir;
            entry.pack_stamp = pack_stamp;
            entry.config_path = config_path;
            entry.repo = Some(opened.clone());
            entry.odb = None;
            entry.local_odb = None;
            entry.odb_alternates_stamp = alt_stamp;
            entry.odb_dirty = false;
        } else {
            if cache.len() >= THREAD_REPO_CACHE_MAX {
                cache.remove(0);
            }
            cache.push(IsolatedCacheEntry {
                cache_id,
                root: root.to_path_buf(),
                git_dir,
                common_dir,
                bare,
                pack_dir,
                pack_stamp,
                config_path,
                repo: Some(opened.clone()),
                odb: None,
                local_odb: None,
                odb_alternates_stamp: alt_stamp,
                odb_dirty: false,
                config_repo: None,
            });
        }
    });
    Some(opened)
}

/// Parsed commit metadata read directly from the object database.
#[derive(Debug, Clone)]
pub(crate) struct CommitInfo {
    pub tree: String,
    pub parents: Vec<String>,
    pub message: String,
    pub committer_time: i64,
}

/// Reusable in-process blob and tree reader for `meta::Reader` (`Send` via `OdbHandleArc`).
///
/// Serves local packfile and loose-object hits directly through the shared
/// [`PACK_CACHE`] without opening a duplicate `gix::odb::Store` (avoiding a
/// second `.idx` mmap and `objects/info/alternates` / `.git/config` probes on
/// `vci plan`), and lazily opens an isolated `gix::OdbHandleArc` on any miss
/// (e.g. objects in `objects/info/alternates`, >32 packs, or newly added packs).
pub(crate) struct BlobReader {
    root: Utf8PathBuf,
    objects_dir: Option<std::path::PathBuf>,
    packs: Option<std::sync::Arc<CachedPacks>>,
    packs_fresh: bool,
    odb: Option<gix::OdbHandleArc>,
    inflate: gix::zlib::Decompress,
    buf: Vec<u8>,
    tree_cache: HashMap<gix::ObjectId, Vec<u8>>,
}

impl BlobReader {
    pub(crate) fn open(root: &Utf8Path) -> Option<Self> {
        if has_scrubbed_git_env() {
            return None;
        }
        if let Some(common_dir) = resolve_common_dir_fast(root.as_std_path())
            && common_dir_is_sha1(&common_dir)
        {
            let objects_dir = common_dir.join("objects");
            let (packs, packs_fresh) = match peek_cached_packs(&objects_dir) {
                Some(p) => (Some(p), false),
                None => (open_cached_packs(&objects_dir), true),
            };
            return Some(Self {
                root: root.to_owned(),
                objects_dir: Some(objects_dir),
                packs,
                packs_fresh,
                odb: None,
                inflate: gix::zlib::Decompress::new(),
                buf: Vec::new(),
                tree_cache: HashMap::new(),
            });
        }
        let odb = open_isolated_odb(root.as_std_path())?;
        Some(Self {
            root: root.to_owned(),
            objects_dir: None,
            packs: None,
            packs_fresh: true,
            odb: Some(odb),
            inflate: gix::zlib::Decompress::new(),
            buf: Vec::new(),
            tree_cache: HashMap::new(),
        })
    }

    fn ensure_odb(&mut self) -> Option<&gix::OdbHandleArc> {
        if self.odb.is_none() {
            self.odb = Some(open_isolated_odb(self.root.as_std_path())?);
        }
        self.odb.as_ref()
    }

    fn refresh_packs_if_needed(&mut self) -> bool {
        if self.packs_fresh {
            return false;
        }
        self.packs_fresh = true;
        if let Some(objects_dir) = self.objects_dir.as_deref() {
            let prev = self.packs.take();
            self.packs = refresh_cached_packs(objects_dir, prev.as_ref());
            return true;
        }
        false
    }

    fn read_local_direct(&mut self, id: gix::ObjectId) -> Option<(Kind, Vec<u8>)> {
        let objects_dir = self.objects_dir.as_deref()?;
        if let Some(hit) =
            read_object_direct(objects_dir, self.packs.as_deref(), id, &mut self.inflate)
        {
            return Some(hit);
        }
        if self.refresh_packs_if_needed() {
            let objects_dir = self.objects_dir.as_deref()?;
            return read_object_direct(objects_dir, self.packs.as_deref(), id, &mut self.inflate);
        }
        None
    }

    /// Whether `oid_hex` exists locally as a blob, without ever lazy fetching.
    pub(crate) fn has_blob(&mut self, oid_hex: &str) -> Option<bool> {
        let id = gix::ObjectId::from_hex(oid_hex.as_bytes()).ok()?;
        for attempt in 0..2 {
            if let Some(objects_dir) = self.objects_dir.as_deref() {
                if let Some(packs) = self.packs.as_deref()
                    && let Some((slot_i, offset)) = packs.lookup(id)
                    && let Some(pack) = packs.packs[slot_i].pack()
                    && let Ok(entry) = pack.entry(offset)
                {
                    match entry.header {
                        gix::odb::pack::data::entry::Header::Blob => return Some(true),
                        gix::odb::pack::data::entry::Header::Commit
                        | gix::odb::pack::data::entry::Header::Tree
                        | gix::odb::pack::data::entry::Header::Tag => return Some(false),
                        gix::odb::pack::data::entry::Header::OfsDelta { .. }
                        | gix::odb::pack::data::entry::Header::RefDelta { .. } => {
                            if let Some((kind, _)) =
                                packs.read_object_full_at(slot_i, offset, 0, &mut self.inflate)
                            {
                                return Some(kind == Kind::Blob);
                            }
                        }
                    }
                }
                if attempt == 0
                    && let Some(kind) = read_loose_object_kind(objects_dir, id)
                {
                    return Some(kind == Kind::Blob);
                }
            }
            if !self.refresh_packs_if_needed() {
                break;
            }
        }
        let odb = self.ensure_odb()?;
        match odb.try_header(&id) {
            Ok(Some(h)) => Some(h.kind == Kind::Blob),
            Ok(None) => Some(false),
            Err(_) => None,
        }
    }

    /// Read a blob by hex OID without ever triggering a lazy fetch.
    ///
    /// Returns `Some(Ok(bytes))` if present as a blob, `Some(Err(msg))` if
    /// present as a non-blob or definitely absent, or `None` on ODB error.
    pub(crate) fn blob(&mut self, oid_hex: &str) -> Option<Result<Vec<u8>, String>> {
        let id = gix::ObjectId::from_hex(oid_hex.as_bytes()).ok()?;
        if let Some((kind, data)) = self.read_local_direct(id) {
            return if kind == Kind::Blob {
                Some(Ok(data))
            } else {
                Some(Err(format!("{oid_hex} is a {kind} (expected blob)")))
            };
        }
        self.buf.clear();
        if self.odb.is_none() {
            self.odb = Some(open_isolated_odb(self.root.as_std_path())?);
        }
        let odb = self.odb.as_ref()?;
        match odb.try_find(&id, &mut self.buf) {
            Ok(Some(data)) if data.kind == Kind::Blob => Some(Ok(data.data.to_vec())),
            Ok(Some(data)) => Some(Err(format!("{oid_hex} is a {} (expected blob)", data.kind))),
            Ok(None) => Some(Err(format!(
                "blob {oid_hex} is missing from the object database"
            ))),
            Err(_) => None,
        }
    }

    /// Read every blob in `oids` that is present locally using this already-open ODB.
    pub(crate) fn read_blobs(
        &mut self,
        oids: &BTreeSet<String>,
    ) -> Option<BTreeMap<String, Vec<u8>>> {
        let mut out = BTreeMap::new();
        for o in oids {
            let Ok(id) = gix::ObjectId::from_hex(o.as_bytes()) else {
                continue;
            };
            if let Some((kind, data)) = self.read_local_direct(id) {
                if kind == Kind::Blob {
                    out.insert(o.clone(), data);
                }
                continue;
            }
            self.buf.clear();
            if self.odb.is_none() {
                self.odb = Some(open_isolated_odb(self.root.as_std_path())?);
            }
            let odb = self.odb.as_ref()?;
            match odb.try_find(&id, &mut self.buf) {
                Ok(Some(data)) if data.kind == Kind::Blob => {
                    out.insert(o.clone(), data.data.to_vec());
                }
                Ok(Some(_)) | Ok(None) => {}
                Err(_) => return None,
            }
        }
        Some(out)
    }

    /// Resolve `commit_oid`'s root tree object id without lazy fetching.
    pub(crate) fn commit_tree_id(&mut self, commit_oid: &str) -> Option<gix::ObjectId> {
        let id = gix::ObjectId::from_hex(commit_oid.as_bytes()).ok()?;
        if let Some((kind, data)) = self.read_local_direct(id) {
            return (kind == Kind::Commit)
                .then(|| {
                    gix::objs::CommitRef::from_bytes(&data, gix::hash::Kind::Sha1)
                        .ok()
                        .map(|c| c.tree())
                })
                .flatten();
        }
        self.buf.clear();
        if self.odb.is_none() {
            self.odb = Some(open_isolated_odb(self.root.as_std_path())?);
        }
        let odb = self.odb.as_ref()?;
        match odb.try_find(&id, &mut self.buf) {
            Ok(Some(data)) if data.kind == Kind::Commit => {
                gix::objs::CommitRef::from_bytes(data.data, gix::hash::Kind::Sha1)
                    .ok()
                    .map(|c| c.tree())
            }
            _ => None,
        }
    }

    /// Look up `path` (slash-separated) under `root_tree`, caching intermediate
    /// tree objects so lookups sharing prefixes read each subtree once.
    ///
    /// Returns `Some(Some(hex_oid))` if found as a blob, `Some(None)` if the
    /// path is definitely absent or not a blob, or `None` if an intermediate
    /// tree is missing or unreadable.
    pub(crate) fn lookup_blob_in_tree(
        &mut self,
        root_tree: gix::ObjectId,
        path: &str,
    ) -> Option<Option<String>> {
        let mut parts = path.split('/').peekable();
        let mut cur = root_tree;
        while let Some(part) = parts.next() {
            if part.is_empty() {
                return Some(None);
            }
            if !self.tree_cache.contains_key(&cur) {
                if let Some((kind, data)) = self.read_local_direct(cur) {
                    if kind != Kind::Tree {
                        return None;
                    }
                    self.tree_cache.insert(cur, data);
                } else {
                    self.buf.clear();
                    if self.odb.is_none() {
                        self.odb = Some(open_isolated_odb(self.root.as_std_path())?);
                    }
                    let odb = self.odb.as_ref()?;
                    match odb.try_find(&cur, &mut self.buf) {
                        Ok(Some(data)) if data.kind == Kind::Tree => {
                            self.tree_cache.insert(cur, data.data.to_vec());
                        }
                        _ => return None,
                    }
                }
            }
            let raw = self.tree_cache.get(&cur)?;
            let tree = gix::objs::TreeRef::from_bytes(raw, gix::hash::Kind::Sha1).ok()?;
            let mut found = None;
            for entry in tree.entries {
                if entry.filename.as_bytes() == part.as_bytes() {
                    found = Some((entry.mode, entry.oid.to_owned()));
                    break;
                }
            }
            let Some((mode, oid)) = found else {
                return Some(None);
            };
            if parts.peek().is_some() {
                if !mode.is_tree() {
                    return Some(None);
                }
                cur = oid;
            } else if !mode.is_tree() && !mode.is_commit() {
                return Some(Some(oid.to_hex().to_string()));
            } else {
                return Some(None);
            }
        }
        Some(None)
    }
}

pub(crate) fn has_scrubbed_git_env() -> bool {
    SCRUBBED_GIT_ENV
        .iter()
        .any(|k| std::env::var_os(k).is_some())
}

fn open_isolated(root: &Path) -> Option<gix::Repository> {
    if has_scrubbed_git_env() {
        return None;
    }
    let mut in_scope = false;
    let cached = REPO_SCOPE.with(|cell| {
        let scopes = cell.borrow();
        if let Some(entry) = scopes.iter().find(|e| e.root == root) {
            in_scope = true;
            entry.repo.clone()
        } else {
            None
        }
    });
    if let Some(repo) = cached {
        return Some(repo);
    }
    let from_repo_cache = ISOLATED_REPO_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let entry = cache.iter_mut().rev().find(|e| e.root == root)?;
        let repo = entry.repo.as_ref()?;
        let cur_pack = if entry.odb_dirty {
            file_stamp(&entry.pack_dir)
        } else {
            scoped_pack_dir_stamp_or_stat(&entry.common_dir, &entry.pack_dir)
        };
        let cur_alt = alternates_stamp_for_common_dir(&entry.common_dir);
        if cur_pack == entry.pack_stamp && cur_alt == entry.odb_alternates_stamp {
            Some((repo.clone(), entry.odb_dirty))
        } else {
            let stale_common = entry.common_dir.clone();
            odb_cache_clear_common_dir(&stale_common);
            invalidate_git_dir_info(&stale_common);
            if in_scope {
                REPO_SCOPE.with(|scope_cell| {
                    let mut scopes = scope_cell.borrow_mut();
                    for s in scopes.iter_mut().filter(|s| {
                        s.root == root || s.common_dir.as_deref() == Some(&stale_common)
                    }) {
                        s.head = None;
                        s.loose_refs.clear();
                        s.ref_dirs.clear();
                        s.resolved_simple_refs.clear();
                        s.packed_refs = None;
                        s.has_loose_replace = None;
                        s.objects_fanout_mask = None;
                        s.missing_loose.clear();
                        s.scoped_objects.clear();
                    }
                });
            }
            entry.repo = None;
            entry.odb = None;
            entry.local_odb = None;
            entry.odb_alternates_stamp = None;
            entry.odb_dirty = false;
            entry.pack_stamp = None;
            None
        }
    });
    if let Some((repo, dirty)) = from_repo_cache {
        if in_scope {
            REPO_SCOPE.with(|cell| {
                let mut scopes = cell.borrow_mut();
                if let Some(entry) = scopes.iter_mut().find(|e| e.root == root) {
                    entry.repo = Some(repo.clone());
                    entry.odb_dirty |= dirty;
                }
            });
        }
        return Some(repo);
    }
    let repo = gix::open_opts(root, isolated_open_options()).ok()?;
    if repo.object_hash() != gix::hash::Kind::Sha1 {
        return None;
    }
    if in_scope {
        let mut was_dirty = false;
        REPO_SCOPE.with(|cell| {
            let mut scopes = cell.borrow_mut();
            if let Some(entry) = scopes.iter_mut().find(|e| e.root == root) {
                was_dirty = entry.odb_dirty;
                entry.repo = Some(repo.clone());
                entry.odb = None;
                entry.odb_dirty = false;
                if was_dirty {
                    entry.head = None;
                    entry.loose_refs.clear();
                    entry.ref_dirs.clear();
                    entry.resolved_simple_refs.clear();
                    entry.packed_refs = None;
                    entry.has_loose_replace = None;
                    entry.objects_fanout_mask = None;
                    entry.missing_loose.clear();
                    entry.scoped_objects.clear();
                }
            }
        });
        if was_dirty {
            odb_cache_clear_common_dir(repo.common_dir());
            invalidate_git_dir_info(repo.common_dir());
        }
    }
    let opened_pack_dir = repo.common_dir().join("objects").join("pack");
    let opened_pack_stamp = scoped_pack_dir_stamp_or_stat(repo.common_dir(), &opened_pack_dir);
    let opened_alt_stamp = alternates_stamp_for_common_dir(repo.common_dir());
    let shared_meta = {
        let shared = LIVE_SHARED_REPOS.lock().unwrap_or_else(|e| e.into_inner());
        shared.iter().rev().find(|e| e.root == root).map(|e| {
            (
                e.cache_id,
                e.git_dir.clone(),
                e.common_dir.clone(),
                e.bare,
                e.pack_dir.clone(),
            )
        })
    };
    ISOLATED_REPO_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some(entry) = cache.iter_mut().rev().find(|e| e.root == root) {
            entry.pack_stamp = opened_pack_stamp;
            entry.pack_dir = opened_pack_dir;
            entry.repo = Some(repo.clone());
            entry.odb = None;
            entry.local_odb = None;
            entry.odb_alternates_stamp = opened_alt_stamp;
            entry.odb_dirty = false;
        } else if let Some((cache_id, git_dir, common_dir, bare, pack_dir)) = shared_meta {
            if cache.len() >= THREAD_REPO_CACHE_MAX {
                cache.remove(0);
            }
            let config_path = common_dir.join("config");
            cache.push(IsolatedCacheEntry {
                cache_id,
                root: root.to_path_buf(),
                git_dir,
                common_dir,
                bare,
                pack_dir,
                pack_stamp: opened_pack_stamp,
                config_path,
                repo: Some(repo.clone()),
                odb: None,
                local_odb: None,
                odb_alternates_stamp: opened_alt_stamp,
                odb_dirty: false,
                config_repo: None,
            });
        }
    });
    Some(repo)
}

#[allow(dead_code)]
pub(crate) fn open_isolated_sync(root: &Path) -> Option<gix::ThreadSafeRepository> {
    open_isolated(root).map(gix::Repository::into_sync)
}

fn lookup_known_git_and_common_dir_for_root(
    root: &Path,
) -> Option<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)> {
    let from_scope = REPO_SCOPE.with(|cell| {
        cell.borrow()
            .iter()
            .rev()
            .find(|e| e.root == root)
            .and_then(|e| {
                let g = e.git_dir.as_ref()?;
                let c = e.common_dir.as_ref()?;
                Some((g.clone(), c.clone(), c.join("objects").join("pack")))
            })
    });
    if from_scope.is_some() {
        return from_scope;
    }
    let from_tls = ISOLATED_REPO_CACHE.with(|cell| {
        cell.borrow()
            .iter()
            .rev()
            .find(|e| e.root == root)
            .map(|e| (e.git_dir.clone(), e.common_dir.clone(), e.pack_dir.clone()))
    });
    if from_tls.is_some() {
        return from_tls;
    }
    LIVE_SHARED_REPOS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .rev()
        .find(|e| e.root == root)
        .map(|e| (e.git_dir.clone(), e.common_dir.clone(), e.pack_dir.clone()))
}

fn lookup_known_common_dir_for_root(
    root: &Path,
) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    lookup_known_git_and_common_dir_for_root(root).map(|(_, c, p)| (c, p))
}

fn open_isolated_odb_inner(root: &Path, refresh_if_dirty: bool) -> Option<gix::OdbHandleArc> {
    if has_scrubbed_git_env() {
        return None;
    }
    let mut in_scope = false;
    let cached = REPO_SCOPE.with(|cell| {
        let scopes = cell.borrow();
        if let Some(entry) = scopes.iter().find(|e| e.root == root) {
            in_scope = true;
            if refresh_if_dirty && entry.odb_dirty {
                None
            } else {
                entry.odb.clone()
            }
        } else {
            None
        }
    });
    if let Some(odb) = cached {
        return Some(odb);
    }
    let mut precomputed_stamps: Option<(std::path::PathBuf, Option<FileStamp>, Option<FileStamp>)> =
        None;
    let from_repo_cache = ISOLATED_REPO_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let entry = cache.iter_mut().rev().find(|e| e.root == root)?;
        let cur_pack = if refresh_if_dirty && entry.odb_dirty {
            file_stamp(&entry.pack_dir)
        } else {
            scoped_pack_dir_stamp_or_stat(&entry.common_dir, &entry.pack_dir)
        };
        let cur_alt = alternates_stamp_for_common_dir(&entry.common_dir);
        precomputed_stamps = Some((entry.common_dir.clone(), cur_pack, cur_alt));
        if cur_pack != entry.pack_stamp || cur_alt != entry.odb_alternates_stamp {
            if cur_alt != entry.odb_alternates_stamp {
                odb_cache_clear_common_dir(&entry.common_dir);
            }
            entry.repo = None;
            entry.odb = None;
            entry.local_odb = None;
            entry.odb_alternates_stamp = None;
            entry.odb_dirty = false;
            entry.pack_stamp = cur_pack;
            return None;
        }
        let odb = entry.odb.as_ref()?.clone();
        let dirty = entry.odb_dirty;
        Some((odb, dirty))
    });
    if let Some((mut odb, dirty)) = from_repo_cache {
        if dirty && refresh_if_dirty {
            refresh_odb_arc_in_place(root, &odb, &gix::ObjectId::null(gix::hash::Kind::Sha1));
            odb = odb_arc_from_store(odb.store());
        }
        if in_scope {
            REPO_SCOPE.with(|cell| {
                let mut scopes = cell.borrow_mut();
                if let Some(entry) = scopes.iter_mut().find(|e| e.root == root) {
                    entry.odb = Some(odb.clone());
                }
            });
        }
        return Some(odb);
    }

    let shared_lookup = if let Some((common_dir, cur_pack, cur_alt)) = precomputed_stamps {
        Some((common_dir, cur_pack, cur_alt))
    } else {
        lookup_known_common_dir_for_root(root).map(|(common_dir, pack_dir)| {
            let cur_pack = scoped_pack_dir_stamp_or_stat(&common_dir, &pack_dir);
            let cur_alt = alternates_stamp_for_common_dir(&common_dir);
            (common_dir, cur_pack, cur_alt)
        })
    };
    if let Some((common_dir, cur_pack, cur_alt)) = shared_lookup {
        let from_shared = {
            let mut shared = LIVE_SHARED_REPOS.lock().unwrap_or_else(|e| e.into_inner());
            let mut hit = None;
            for entry in shared.iter_mut().rev() {
                if entry.common_dir != common_dir {
                    continue;
                }
                if entry.odb.is_some()
                    && entry.odb_pack_stamp == cur_pack
                    && entry.odb_alternates_stamp == cur_alt
                {
                    hit = entry.odb.clone().map(|o| (o, entry.odb_dirty));
                    break;
                }
                if entry.odb_pack_stamp != cur_pack || entry.odb_alternates_stamp != cur_alt {
                    entry.odb = None;
                    entry.odb_pack_stamp = cur_pack;
                    entry.odb_alternates_stamp = cur_alt;
                    entry.odb_dirty = false;
                }
            }
            hit
        };
        let (mut odb, still_dirty) = if let Some((mut existing, dirty)) = from_shared {
            if dirty && refresh_if_dirty {
                refresh_odb_arc_in_place(
                    root,
                    &existing,
                    &gix::ObjectId::null(gix::hash::Kind::Sha1),
                );
                existing = odb_arc_from_store(existing.store());
                (existing, false)
            } else {
                (existing, dirty)
            }
        } else {
            let opened = open_odb_arc_at_common_dir(&common_dir)?;
            let mut shared = LIVE_SHARED_REPOS.lock().unwrap_or_else(|e| e.into_inner());
            for entry in shared.iter_mut().filter(|e| e.common_dir == common_dir) {
                entry.pack_stamp = cur_pack;
                entry.odb = Some(opened.clone());
                entry.odb_pack_stamp = cur_pack;
                entry.odb_alternates_stamp = cur_alt;
                entry.odb_dirty = false;
            }
            (opened, false)
        };
        odb.refresh_never();
        if in_scope {
            REPO_SCOPE.with(|cell| {
                let mut scopes = cell.borrow_mut();
                if let Some(entry) = scopes.iter_mut().find(|e| e.root == root) {
                    if !still_dirty && entry.odb_dirty {
                        entry.repo = None;
                    }
                    entry.odb = Some(odb.clone());
                    entry.odb_dirty = still_dirty;
                }
            });
        }
        ISOLATED_REPO_CACHE.with(|cell| {
            let mut cache = cell.borrow_mut();
            if let Some(entry) = cache.iter_mut().rev().find(|e| e.root == root) {
                if !still_dirty && entry.odb_dirty {
                    entry.repo = None;
                    entry.local_odb = None;
                }
                entry.pack_stamp = cur_pack;
                entry.odb_alternates_stamp = cur_alt;
                entry.odb = Some(odb.clone());
                entry.odb_dirty = still_dirty;
            }
        });
        return Some(odb);
    }

    let repo = open_isolated(root)?;
    if refresh_if_dirty && is_odb_dirty(root) {
        refresh_odb_in_place(root, &repo, &gix::ObjectId::null(gix::hash::Kind::Sha1));
    }
    let common_dir = repo.common_dir().to_path_buf();
    let mut odb = repo.objects.into_arc().ok()?;
    odb.refresh_never();
    if in_scope {
        REPO_SCOPE.with(|cell| {
            let mut scopes = cell.borrow_mut();
            if let Some(entry) = scopes.iter_mut().find(|e| e.root == root) {
                entry.odb = Some(odb.clone());
            }
        });
    }
    let alt_stamp = alternates_stamp_for_common_dir(&common_dir);
    ISOLATED_REPO_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some(entry) = cache.iter_mut().rev().find(|e| e.root == root) {
            entry.odb = Some(odb.clone());
            entry.odb_alternates_stamp = alt_stamp;
        }
    });
    Some(odb)
}

pub(crate) fn open_isolated_odb(root: &Path) -> Option<gix::OdbHandleArc> {
    open_isolated_odb_inner(root, true)
}

/// Sizes of every OID in `oids` that exists locally as a blob, using
/// `PACK_CACHE` + loose header reads without ever lazy fetching or opening a
/// full `gix::odb::Store`, falling back to `open_lazy_local_odb` when
/// `objects/info/alternates` is present or an external delta base is needed.
pub(crate) fn present_blob_sizes(
    root: &Utf8Path,
    oids: &BTreeSet<String>,
) -> Option<BTreeMap<String, u64>> {
    if oids.is_empty() {
        return Some(BTreeMap::new());
    }
    if !has_scrubbed_git_env()
        && let Some(common_dir) = lookup_known_common_dir_for_root(root.as_std_path())
            .map(|(c, _)| c)
            .or_else(|| resolve_common_dir_fast(root.as_std_path()))
        && common_dir_is_sha1(&common_dir)
    {
        let objects_dir = common_dir.join("objects");
        let packs = open_cached_packs(&objects_dir);
        let mut out = BTreeMap::new();
        let mut misses: Vec<(&String, gix::ObjectId)> = Vec::new();
        let mut fallback: Vec<(&String, gix::ObjectId)> = Vec::new();
        let mut inflate: Option<gix::zlib::Decompress> = None;
        for o in oids {
            let id = gix::ObjectId::from_hex(o.as_bytes()).ok()?;
            if let Some(p) = packs.as_deref()
                && let Some((slot_i, offset)) = p.lookup(id)
            {
                let inf = inflate.get_or_insert_with(gix::zlib::Decompress::new);
                match p.object_header_at(slot_i, offset, 0, inf) {
                    Some((Kind::Blob, size)) => {
                        out.insert(o.clone(), size);
                    }
                    Some(_) => {}
                    None => fallback.push((o, id)),
                }
                continue;
            }
            if scoped_is_missing_loose(&common_dir, id) {
                misses.push((o, id));
                continue;
            }
            match read_loose_object_header(&objects_dir, id) {
                LooseHeader::Found(Kind::Blob, size) => {
                    out.insert(o.clone(), size);
                }
                LooseHeader::Found(_, _) => {}
                LooseHeader::NotFound => {
                    scoped_mark_missing_loose(&common_dir, id);
                    misses.push((o, id));
                }
                LooseHeader::Invalid => fallback.push((o, id)),
            }
        }
        if !misses.is_empty() {
            let refreshed = refresh_cached_packs(&objects_dir, packs.as_ref());
            let packs_changed = match (packs.as_ref(), refreshed.as_ref()) {
                (Some(a), Some(b)) => !std::sync::Arc::ptr_eq(a, b),
                (None, Some(_)) => true,
                _ => false,
            };
            if packs_changed && let Some(p) = refreshed.as_deref() {
                let mut still_missing = Vec::new();
                for (o, id) in misses {
                    if let Some((slot_i, offset)) = p.lookup(id) {
                        let inf = inflate.get_or_insert_with(gix::zlib::Decompress::new);
                        match p.object_header_at(slot_i, offset, 0, inf) {
                            Some((Kind::Blob, size)) => {
                                out.insert(o.clone(), size);
                            }
                            Some(_) => {}
                            None => fallback.push((o, id)),
                        }
                    } else {
                        still_missing.push((o, id));
                    }
                }
                misses = still_missing;
            }
        }
        if fallback.is_empty()
            && (misses.is_empty() || alternates_stamp_for_common_dir(&common_dir).is_none())
        {
            return Some(out);
        }
        let odb = open_lazy_local_odb(root.as_std_path())?;
        for (o, id) in fallback.into_iter().chain(misses) {
            match odb.try_header(&id) {
                Ok(Some(h)) => {
                    if h.kind == Kind::Blob {
                        out.insert(o.clone(), h.size);
                    }
                }
                Ok(None) => {}
                Err(_) => return None,
            }
        }
        return Some(out);
    }
    let odb = open_lazy_local_odb(root.as_std_path())?;
    let mut out = BTreeMap::new();
    for o in oids {
        let id = gix::ObjectId::from_hex(o.as_bytes()).ok()?;
        match odb.try_header(&id) {
            Ok(Some(h)) => {
                if h.kind == Kind::Blob {
                    out.insert(o.clone(), h.size);
                }
            }
            Ok(None) => {}
            Err(_) => return None,
        }
    }
    Some(out)
}

fn open_with_config(root: &Path) -> Option<gix::Repository> {
    if has_scrubbed_git_env() || std::env::var_os("GIT_CONFIG_PARAMETERS").is_some() {
        return None;
    }
    let env_key = config_env_key();
    let mut in_scope = false;
    let cached = REPO_SCOPE.with(|cell| {
        let scopes = cell.borrow();
        if let Some(entry) = scopes.iter().find(|e| e.root == root) {
            in_scope = true;
            entry.config_repo.clone()
        } else {
            None
        }
    });
    if let Some(repo) = cached {
        return Some(repo);
    }
    let from_repo_cache = ISOLATED_REPO_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let entry = cache.iter_mut().rev().find(|e| e.root == root)?;
        let cached = entry.config_repo.as_ref()?;
        if cached_config_valid(&entry.config_path, cached, &env_key) {
            Some(cached.repo.clone())
        } else {
            entry.config_repo = None;
            None
        }
    });
    if let Some(repo) = from_repo_cache {
        if in_scope {
            REPO_SCOPE.with(|cell| {
                let mut scopes = cell.borrow_mut();
                if let Some(entry) = scopes.iter_mut().find(|e| e.root == root) {
                    entry.config_repo = Some(repo.clone());
                }
            });
        }
        return Some(repo);
    }
    let opts = gix::open::Options::default()
        .strict_config(true)
        .object_store_slots(gix::odb::store::init::Slots::Given(1));
    let repo = gix::open_opts(root, opts).ok()?;
    if repo.object_hash() != gix::hash::Kind::Sha1 {
        return None;
    }
    if in_scope {
        REPO_SCOPE.with(|cell| {
            let mut scopes = cell.borrow_mut();
            if let Some(entry) = scopes.iter_mut().find(|e| e.root == root) {
                entry.config_repo = Some(repo.clone());
            }
        });
    }
    ISOLATED_REPO_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some(entry) = cache.iter_mut().rev().find(|e| e.root == root) {
            entry.config_repo = Some(build_cached_config_repo(repo.clone(), env_key));
        }
    });
    Some(repo)
}

fn normalize_abs_utf8(path: &Path) -> Option<Utf8PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let norm = gix::path::normalize(abs.into(), std::env::current_dir().ok()?.as_path())?;
    Utf8PathBuf::from_path_buf(norm.into_owned()).ok()
}

pub(crate) fn git_dirs_in_repo(repo: &gix::Repository) -> Option<(Utf8PathBuf, Utf8PathBuf)> {
    let git_dir = normalize_abs_utf8(repo.git_dir())?;
    let common_dir = normalize_abs_utf8(repo.common_dir())?;
    Some((git_dir, common_dir))
}

/// Resolve `(git_dir, common_dir)` for `root`, handling linked worktrees and
/// `commondir`.
pub(crate) fn git_dirs(root: &Utf8Path) -> Option<(Utf8PathBuf, Utf8PathBuf)> {
    let repo = open_isolated(root.as_std_path())?;
    git_dirs_in_repo(&repo)
}

/// Absolute path to `objects/pack` for `root` (respecting worktrees and
/// `commondir`).
pub(crate) fn pack_dir(root: &Utf8Path) -> Option<Utf8PathBuf> {
    if !has_scrubbed_git_env()
        && let Some(common_dir) = lookup_known_common_dir_for_root(root.as_std_path())
            .map(|(c, _)| c)
            .or_else(|| resolve_common_dir_fast(root.as_std_path()))
    {
        return normalize_abs_utf8(&common_dir.join("objects").join("pack"));
    }
    let repo = open_isolated(root.as_std_path())?;
    normalize_abs_utf8(&repo.objects.store_ref().path().join("pack"))
}

pub(crate) fn objects_info_dir_in_repo(repo: &gix::Repository) -> Option<Utf8PathBuf> {
    normalize_abs_utf8(&repo.objects.store_ref().path().join("info"))
}

/// Absolute path to `objects/info` for `root` (respecting worktrees and
/// `commondir`).
#[allow(dead_code)]
pub(crate) fn objects_info_dir(root: &Utf8Path) -> Option<Utf8PathBuf> {
    let repo = open_isolated(root.as_std_path())?;
    objects_info_dir_in_repo(&repo)
}

/// Discover the git repository containing `dir` in-process.
///
/// Mirrors `Repo::discover_once`: returns `None` outside a repo, inside `.git`
/// of a non-bare repo, on SHA-256/reftable repos, or when scrubbed `GIT_*` env
/// variables are set so the caller falls back to `git rev-parse`.
pub(crate) fn discover(dir: &Utf8Path) -> Option<DiscoveredRepo> {
    if has_scrubbed_git_env() {
        return None;
    }
    let env_key = config_env_key();
    let allow_full_config = std::env::var_os("GIT_CONFIG_PARAMETERS").is_none();
    let dir_path = dir.as_std_path();

    // Zero-canonicalize fast path: when `dir` already matches an open repo's
    // canonical root in `REPO_SCOPE` or `ISOLATED_REPO_CACHE`, avoid the
    // ancestor `readlink` walk in `std::fs::canonicalize` and probe `.git` at
    // most once (even when `entry.repo` is `None`).
    let no_nested_git = |base: &Path, sub: &Path| -> bool {
        if sub == base {
            return true;
        }
        let mut cur = sub;
        while cur != base {
            if cur.join(".git").exists() {
                return false;
            }
            let Some(parent) = cur.parent() else {
                return false;
            };
            cur = parent;
        }
        true
    };
    let lookup_tls = |target: &Path, allow_sub: bool| {
        ISOLATED_REPO_CACHE.with(|cell| {
            let mut cache = cell.borrow_mut();
            let entry = cache.iter_mut().rev().find(|e| {
                e.root == target
                    || (allow_sub
                        && !e.bare
                        && target.starts_with(&e.root)
                        && !target.starts_with(&e.git_dir)
                        && no_nested_git(&e.root, target))
            })?;
            let in_active_scope = scoped_pack_dir_stamp_for_common_dir(&entry.common_dir);
            if in_active_scope.is_none() && !entry.git_dir.exists() {
                return None;
            }
            let need_pack_check =
                entry.repo.is_some() || (allow_full_config && entry.config_repo.is_some());
            let pack_stamp = if need_pack_check {
                let cur = in_active_scope.unwrap_or_else(|| file_stamp(&entry.pack_dir));
                if cur != entry.pack_stamp {
                    entry.repo = None;
                    entry.odb = None;
                    entry.local_odb = None;
                    entry.odb_alternates_stamp = None;
                    entry.odb_dirty = false;
                    entry.pack_stamp = None;
                    return None;
                }
                Some(cur)
            } else {
                None
            };
            if allow_full_config
                && let Some(cached_cfg) = entry.config_repo.as_ref()
                && cached_config_valid(&entry.config_path, cached_cfg, &env_key)
            {
                return Some((
                    Some(cached_cfg.repo.clone()),
                    true,
                    entry.root.clone(),
                    entry.git_dir.clone(),
                    entry.common_dir.clone(),
                    entry.bare,
                    pack_stamp,
                ));
            }
            Some((
                entry.repo.clone(),
                false,
                entry.root.clone(),
                entry.git_dir.clone(),
                entry.common_dir.clone(),
                entry.bare,
                pack_stamp,
            ))
        })
    };
    let build_discovered = |target: &Path,
                            repo: Option<gix::Repository>,
                            has_full_config: bool,
                            root_p: std::path::PathBuf,
                            git_dir_p: std::path::PathBuf,
                            common_dir_p: std::path::PathBuf,
                            bare: bool,
                            pack_stamp: Option<Option<FileStamp>>| {
        if !bare && target.starts_with(&git_dir_p) {
            return None;
        }
        let root = Utf8PathBuf::from_path_buf(root_p).ok()?;
        let git_dir = Utf8PathBuf::from_path_buf(git_dir_p).ok()?;
        let common_dir = Utf8PathBuf::from_path_buf(common_dir_p).ok()?;
        let linked_common = (git_dir != common_dir).then_some(common_dir);
        Some(DiscoveredRepo {
            root,
            git_dir,
            linked_common,
            bare,
            gix_repo: repo,
            has_full_config,
            pack_stamp,
        })
    };
    if let Some((repo, has_full_config, root_p, git_dir_p, common_dir_p, bare, pack_stamp)) =
        lookup_tls(dir_path, false)
    {
        return build_discovered(
            dir_path,
            repo,
            has_full_config,
            root_p,
            git_dir_p,
            common_dir_p,
            bare,
            pack_stamp,
        );
    }

    let canon_dir = std::fs::canonicalize(dir_path).ok()?;
    if canon_dir != dir_path
        && let Some((repo, has_full_config, root_p, git_dir_p, common_dir_p, bare, pack_stamp)) =
            lookup_tls(&canon_dir, true)
    {
        return build_discovered(
            &canon_dir,
            repo,
            has_full_config,
            root_p,
            git_dir_p,
            common_dir_p,
            bare,
            pack_stamp,
        );
    } else if canon_dir == dir_path
        && let Some((repo, has_full_config, root_p, git_dir_p, common_dir_p, bare, pack_stamp)) =
            lookup_tls(&canon_dir, true)
    {
        return build_discovered(
            &canon_dir,
            repo,
            has_full_config,
            root_p,
            git_dir_p,
            common_dir_p,
            bare,
            pack_stamp,
        );
    }
    let shared_hit = {
        let mut shared = LIVE_SHARED_REPOS.lock().unwrap_or_else(|e| e.into_inner());
        let pos = shared.iter().rposition(|e| {
            e.root == canon_dir
                || (!e.bare
                    && canon_dir.starts_with(&e.root)
                    && !canon_dir.starts_with(&e.git_dir)
                    && no_nested_git(&e.root, &canon_dir))
        });
        if let Some(pos) = pos {
            let entry = &shared[pos];
            if !entry.git_dir.exists() {
                shared.remove(pos);
                None
            } else {
                Some((
                    entry.root.clone(),
                    entry.git_dir.clone(),
                    entry.common_dir.clone(),
                    entry.bare,
                ))
            }
        } else {
            None
        }
    };
    if let Some((root_p, git_dir_p, common_dir_p, bare)) = shared_hit {
        if !bare && canon_dir.starts_with(&git_dir_p) {
            return None;
        }
        // Defer `gix::open_opts` on worker threads: direct ref/ODB/packed-refs
        // caches serve `head_commit`, `head_tree`, `current_branch`, `tree_of`,
        // and `repo_id` without opening a per-thread `gix::Repository` (each
        // `gix::open_opts` unconditionally reads `HEAD`, `commondir`, `.git/config`,
        // and `packed-refs`).
        let root = Utf8PathBuf::from_path_buf(root_p).ok()?;
        let git_dir = Utf8PathBuf::from_path_buf(git_dir_p).ok()?;
        let common_dir = Utf8PathBuf::from_path_buf(common_dir_p).ok()?;
        let linked_common = (git_dir != common_dir).then_some(common_dir);
        return Some(DiscoveredRepo {
            root,
            git_dir,
            linked_common,
            bare,
            gix_repo: None,
            has_full_config: false,
            pack_stamp: None,
        });
    }

    // Direct worktree ancestor fast path: walk up from `canon_dir` looking for
    // a plain `.git` directory (not a linked-worktree `.git` file or symlink)
    // without `commondir`. When found, open it directly via `gix::open_opts`
    // without paying `gix::discover::upwards`'s redundant pre-scan of
    // `.git/commondir`, `.git/HEAD`, `.git/objects`, and `.git/refs`.
    let mut direct_root: Option<(std::path::PathBuf, std::path::PathBuf)> = None;
    {
        let mut cur = canon_dir.as_path();
        loop {
            let dot_git = cur.join(".git");
            match std::fs::symlink_metadata(&dot_git) {
                Ok(m) if m.is_dir() => {
                    if !has_commondir_with_meta(&dot_git, &m) {
                        direct_root = Some((cur.to_path_buf(), dot_git));
                    }
                    break;
                }
                Ok(_) => break,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let Some(parent) = cur.parent() else {
                        break;
                    };
                    cur = parent;
                }
                Err(_) => break,
            }
        }
    }
    if let Some((wt_root, dot_git)) = direct_root
        && !canon_dir.starts_with(&dot_git)
    {
        // Fast zero-`gix::open_opts` discovery for standard non-bare SHA-1
        // worktrees: verify HEAD/objects/refs exist and `.git/config` declares
        // no bare/extensions/objectformat/worktree/reftable overrides. Any
        // unusual config falls through to `gix::open_opts`.
        if dot_git.join("HEAD").is_file()
            && dot_git.join("objects").is_dir()
            && dot_git.join("refs").is_dir()
            && let Some((_, cfg_bytes)) = read_local_config_bytes_cached(&dot_git)
            && let Ok(cfg_str) = std::str::from_utf8(cfg_bytes.as_slice())
        {
            let mut plain = true;
            for line in cfg_str.lines() {
                let l = line.trim();
                if l.is_empty() || l.starts_with('#') || l.starts_with(';') || l.starts_with('[') {
                    continue;
                }
                if let Some((k, v)) = l.split_once('=') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.trim().to_ascii_lowercase();
                    match key.as_str() {
                        "bare" if val != "false" => {
                            plain = false;
                            break;
                        }
                        "objectformat" if val != "sha1" => {
                            plain = false;
                            break;
                        }
                        "worktree" | "worktreeconfig" | "refstorage" => {
                            plain = false;
                            break;
                        }
                        _ => {}
                    }
                }
            }
            if plain
                && let (Ok(git_dir), Ok(root)) = (
                    Utf8PathBuf::from_path_buf(dot_git.clone()),
                    Utf8PathBuf::from_path_buf(wt_root.clone()),
                )
            {
                return Some(DiscoveredRepo {
                    root,
                    git_dir,
                    linked_common: None,
                    bare: false,
                    gix_repo: None,
                    has_full_config: false,
                    pack_stamp: None,
                });
            }
        }
        let opened = if allow_full_config {
            match gix::open_opts(&wt_root, full_config_open_options()) {
                Ok(r) => Some((r, true)),
                Err(_) => gix::open_opts(&wt_root, isolated_open_options())
                    .ok()
                    .map(|r| (r, false)),
            }
        } else {
            gix::open_opts(&wt_root, isolated_open_options())
                .ok()
                .map(|r| (r, false))
        };
        if let Some((repo, has_full_config)) = opened
            && !repo.is_bare()
            && repo.object_hash() == gix::hash::Kind::Sha1
        {
            let git_dir = Utf8PathBuf::from_path_buf(dot_git).ok()?;
            let root = Utf8PathBuf::from_path_buf(wt_root).ok()?;
            return Some(DiscoveredRepo {
                root,
                git_dir,
                linked_common: None,
                bare: false,
                gix_repo: Some(repo),
                has_full_config,
                pack_stamp: None,
            });
        }
    }

    let (git_path, _trust) = gix::discover::upwards(&canon_dir).ok()?;
    let inside_git_dir = matches!(git_path, gix::discover::repository::Path::Repository(_));
    let git_dir_cand = std::fs::canonicalize(git_path.as_ref()).ok();
    let cached_git_dir = git_dir_cand.as_deref().and_then(|gd| {
        ISOLATED_REPO_CACHE.with(|cell| {
            let mut cache = cell.borrow_mut();
            let entry = cache.iter_mut().rev().find(|e| e.git_dir == gd)?;
            let repo = entry.repo.as_ref()?;
            let cur_pack = if entry.odb_dirty {
                file_stamp(&entry.pack_dir)
            } else {
                scoped_pack_dir_stamp_or_stat(&entry.common_dir, &entry.pack_dir)
            };
            if cur_pack != entry.pack_stamp {
                entry.repo = None;
                entry.odb = None;
                entry.local_odb = None;
                entry.odb_alternates_stamp = None;
                entry.odb_dirty = false;
                entry.pack_stamp = None;
                return None;
            }
            let has_full_config = allow_full_config
                && entry
                    .config_repo
                    .as_ref()
                    .is_some_and(|c| cached_config_valid(&entry.config_path, c, &env_key));
            Some((repo.clone(), has_full_config))
        })
    });
    let (repo, has_full_config) = if let Some(hit) = cached_git_dir {
        hit
    } else if allow_full_config {
        match gix::open_opts(git_path.as_ref(), full_config_open_options()) {
            Ok(r) => (r, true),
            Err(_) => (
                gix::open_opts(git_path.as_ref(), isolated_open_options()).ok()?,
                false,
            ),
        }
    } else {
        (
            gix::open_opts(git_path.as_ref(), isolated_open_options()).ok()?,
            false,
        )
    };
    if repo.object_hash() != gix::hash::Kind::Sha1 {
        return None;
    }
    let bare = repo.is_bare();
    let raw_git_dir = repo.git_dir();
    let git_dir_path = std::fs::canonicalize(raw_git_dir).ok()?;
    if !bare && (inside_git_dir || canon_dir.starts_with(&git_dir_path)) {
        return None;
    }
    let raw_common_dir = repo.common_dir();
    let common_dir_path = if raw_common_dir == raw_git_dir {
        git_dir_path.clone()
    } else {
        std::fs::canonicalize(raw_common_dir).ok()?
    };
    let git_dir = Utf8PathBuf::from_path_buf(git_dir_path).ok()?;
    let common_dir = Utf8PathBuf::from_path_buf(common_dir_path).ok()?;
    let root = if bare {
        git_dir.clone()
    } else {
        let wt = repo.workdir()?;
        let wt_path = if wt == canon_dir || wt == dir_path {
            canon_dir.clone()
        } else {
            std::fs::canonicalize(wt).ok()?
        };
        Utf8PathBuf::from_path_buf(wt_path).ok()?
    };
    let linked_common = (git_dir != common_dir).then_some(common_dir);
    Some(DiscoveredRepo {
        root,
        git_dir,
        linked_common,
        bare,
        gix_repo: Some(repo),
        has_full_config,
        pack_stamp: None,
    })
}

/// Whether `root` is a bare repository (`git rev-parse --is-bare-repository`).
#[allow(dead_code)]
pub(crate) fn is_bare(root: &Utf8Path) -> Option<bool> {
    let repo = open_isolated(root.as_std_path())?;
    Some(repo.is_bare())
}

/// Whether `root` is a shallow clone (`git rev-parse --is-shallow-repository`).
#[allow(dead_code)]
pub(crate) fn is_shallow(root: &Utf8Path) -> Option<bool> {
    let repo = open_isolated(root.as_std_path())?;
    Some(repo.is_shallow())
}

enum LooseHeader {
    Found(Kind, u64),
    NotFound,
    Invalid,
}

fn read_loose_object_header(objects_dir: &Path, id: gix::ObjectId) -> LooseHeader {
    use std::io::Read as _;
    let hex = id.to_hex().to_string();
    let path = objects_dir.join(&hex[..2]).join(&hex[2..]);
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return LooseHeader::NotFound,
        Err(_) => return LooseHeader::Invalid,
    };
    let mut compressed = [0u8; 512];
    let Ok(n) = f.read(&mut compressed) else {
        return LooseHeader::Invalid;
    };
    if n == 0 {
        return LooseHeader::Invalid;
    }
    let mut out = [0u8; 64];
    let mut inflate = gix::zlib::Decompress::new();
    if inflate
        .decompress(&compressed[..n], &mut out, gix::zlib::FlushDecompress::None)
        .is_err()
    {
        return LooseHeader::Invalid;
    }
    let filled = inflate.total_out() as usize;
    let Some(nul) = out[..filled].iter().position(|&b| b == 0) else {
        return LooseHeader::Invalid;
    };
    let header = &out[..nul];
    let (kind, size_bytes) = if let Some(rest) = header.strip_prefix(b"commit ") {
        (Kind::Commit, rest)
    } else if let Some(rest) = header.strip_prefix(b"tree ") {
        (Kind::Tree, rest)
    } else if let Some(rest) = header.strip_prefix(b"blob ") {
        (Kind::Blob, rest)
    } else if let Some(rest) = header.strip_prefix(b"tag ") {
        (Kind::Tag, rest)
    } else {
        return LooseHeader::Invalid;
    };
    let Ok(size_str) = std::str::from_utf8(size_bytes) else {
        return LooseHeader::Invalid;
    };
    let Ok(size) = size_str.parse::<u64>() else {
        return LooseHeader::Invalid;
    };
    LooseHeader::Found(kind, size)
}

fn read_loose_object_kind(objects_dir: &Path, id: gix::ObjectId) -> Option<Kind> {
    match read_loose_object_header(objects_dir, id) {
        LooseHeader::Found(kind, _) => Some(kind),
        LooseHeader::NotFound | LooseHeader::Invalid => None,
    }
}

/// Direct path-based check for whether `oid_hex` exists locally as a commit
/// object using `ODB_OBJ_CACHE`, `PACK_CACHE`, and loose objects without
/// opening a full `gix::Repository`. Returns `None` on misses/alternates/deltas
/// that cannot be resolved directly so callers fall back to `gix_repo()`.
pub(crate) fn has_commit_object_direct(common_dir: &Path, oid_hex: &str) -> Option<bool> {
    if has_scrubbed_git_env() {
        return None;
    }
    let id = gix::ObjectId::from_hex(oid_hex.as_bytes()).ok()?;
    if odb_cache_get_commit_tree(common_dir, id).is_some() {
        return Some(true);
    }
    let objects_dir = common_dir.join("objects");
    let check_pack = |packs: &CachedPacks| -> Option<Option<bool>> {
        let (slot_i, offset) = packs.lookup(id)?;
        let pack = packs.packs[slot_i].pack()?;
        let entry = pack.entry(offset).ok()?;
        Some(match entry.header {
            gix::odb::pack::data::entry::Header::Commit => Some(true),
            gix::odb::pack::data::entry::Header::Tree
            | gix::odb::pack::data::entry::Header::Blob
            | gix::odb::pack::data::entry::Header::Tag => Some(false),
            gix::odb::pack::data::entry::Header::OfsDelta { .. }
            | gix::odb::pack::data::entry::Header::RefDelta { .. } => {
                let mut inflate = gix::zlib::Decompress::new();
                if packs
                    .read_commit_full_at(slot_i, offset, 0, &mut inflate)
                    .is_some()
                {
                    Some(true)
                } else {
                    None
                }
            }
        })
    };
    let mut checked_fresh = false;
    let mut prev_packs = None;
    if let Some(peeked) = peek_cached_packs(&objects_dir) {
        if let Some(res) = check_pack(&peeked) {
            return res;
        }
        prev_packs = Some(peeked);
    } else {
        checked_fresh = true;
        if let Some(packs) = open_cached_packs(&objects_dir)
            && let Some(res) = check_pack(&packs)
        {
            return res;
        }
    }
    if let Some((kind, _)) = scoped_object_get(common_dir, &id) {
        return Some(kind == Kind::Commit);
    }
    if let Some((kind, _)) = odb_cache_get_raw_object(common_dir, id) {
        return Some(kind == Kind::Commit);
    }
    if let Some(kind) = read_loose_object_kind(&objects_dir, id) {
        return Some(kind == Kind::Commit);
    }
    if !checked_fresh
        && let Some(packs) = refresh_cached_packs(&objects_dir, prev_packs.as_ref())
        && let Some(res) = check_pack(&packs)
    {
        return res;
    }
    None
}

/// Whether the local object database contains `oid_hex` as a commit object,
/// without ever triggering a lazy fetch (matching `git rev-list --no-walk
/// --missing=print <oid>` checked for `<oid>`).
pub(crate) fn has_commit_object_in_repo(repo: &gix::Repository, oid_hex: &str) -> Option<bool> {
    let id = gix::ObjectId::from_hex(oid_hex.as_bytes()).ok()?;
    match repo.objects.try_header(&id) {
        Ok(Some(h)) => Some(h.kind == Kind::Commit),
        Ok(None) => Some(false),
        Err(_) => None,
    }
}

/// Whether the local object database contains `oid_hex` as a commit object,
/// without ever triggering a lazy fetch (matching `git rev-list --no-walk
/// --missing=print <oid>` checked for `<oid>`).
#[allow(dead_code)]
pub(crate) fn has_commit_object(root: &Utf8Path, oid_hex: &str) -> Option<bool> {
    let repo = open_isolated(root.as_std_path())?;
    has_commit_object_in_repo(&repo, oid_hex)
}

/// `git config --get <key>` using full Git config precedence (system, XDG,
/// global, repo local, worktree, `include`/`includeIf`, `GIT_CONFIG_*`).
///
/// Returns `Some(Some(val))` if present, `Some(None)` if definitely unset, or
/// `None` if `gix` could not read the config safely (caller falls back to
/// `git config`).
fn config_bytes_need_full_gix(bytes: &[u8]) -> bool {
    // Reject `[include]` / `[includeIf ...]` and `worktreeConfig` so the full
    // `gix` config loader handles conditional includes and worktree overrides.
    for line in bytes.split(|&b| b == b'\n') {
        let trimmed = line
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .map_or(&[][..], |i| &line[i..]);
        if trimmed.is_empty() || trimmed[0] == b'#' || trimmed[0] == b';' {
            continue;
        }
        if trimmed[0] == b'[' {
            let lower: Vec<u8> = trimmed
                .iter()
                .take(12)
                .map(|b| b.to_ascii_lowercase())
                .collect();
            if lower.starts_with(b"[include]")
                || lower.starts_with(b"[include ")
                || lower.starts_with(b"[include\t")
                || lower.starts_with(b"[includeif ")
                || lower.starts_with(b"[includeif\t")
                || lower.starts_with(b"[includeif\"")
            {
                return true;
            }
        } else {
            let lower: Vec<u8> = trimmed
                .iter()
                .take(24)
                .map(|b| b.to_ascii_lowercase())
                .collect();
            if lower.starts_with(b"worktreeconfig")
                || lower.starts_with(b"objectformat")
                || lower.starts_with(b"refstorage")
            {
                return true;
            }
        }
    }
    false
}

fn env_is_truthy(name: &str) -> bool {
    let Some(val) = std::env::var_os(name) else {
        return false;
    };
    let s = val.to_string_lossy();
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn resolve_git_dirs_fast(root: &Path) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    let from_scope = REPO_SCOPE.with(|cell| {
        cell.borrow()
            .iter()
            .rev()
            .find(|e| e.root == root)
            .and_then(|e| Some((e.git_dir.clone()?, e.common_dir.clone()?)))
    });
    if from_scope.is_some() {
        return from_scope;
    }
    let from_tls = ISOLATED_REPO_CACHE.with(|cell| {
        cell.borrow()
            .iter()
            .rev()
            .find(|e| e.root == root)
            .map(|e| (e.git_dir.clone(), e.common_dir.clone()))
    });
    if from_tls.is_some() {
        return from_tls;
    }
    if let Ok(shared) = LIVE_SHARED_REPOS.lock()
        && let Some(e) = shared.iter().rev().find(|e| e.root == root)
    {
        return Some((e.git_dir.clone(), e.common_dir.clone()));
    }
    let dot_git = root.join(".git");
    if let Ok(meta) = std::fs::metadata(&dot_git)
        && meta.is_dir()
        && !has_commondir_with_meta(&dot_git, &meta)
    {
        return Some((dot_git.clone(), dot_git));
    }
    None
}

fn resolve_common_dir_fast(root: &Path) -> Option<std::path::PathBuf> {
    resolve_git_dirs_fast(root).map(|(_, common)| common)
}

/// Format `GIT_CONFIG_COUNT` + `GIT_CONFIG_KEY_i` / `GIT_CONFIG_VALUE_i` env
/// overrides into a Git config buffer appended after local `.git/config`.
/// Returns `None` on malformed keys/counts or any `include`/`includeIf` key so
/// callers fall back to `open_with_config`.
fn parse_git_config_env_overrides() -> Option<Option<Vec<u8>>> {
    parse_git_config_env_overrides_from(|k| std::env::var_os(k))
}

fn parse_git_config_env_overrides_from(
    get: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Option<Option<Vec<u8>>> {
    let Some(raw_count) = get("GIT_CONFIG_COUNT") else {
        return Some(None);
    };
    let count: usize = raw_count.to_str()?.parse().ok()?;
    if count == 0 {
        return Some(None);
    }
    if count > 256 {
        return None;
    }
    let mut buf = Vec::with_capacity(count * 48);
    for i in 0..count {
        let key_os = get(&format!("GIT_CONFIG_KEY_{i}"))?;
        let val_os = get(&format!("GIT_CONFIG_VALUE_{i}"))?;
        let key = key_os.to_str()?;
        let val = val_os.to_str()?;
        let first_dot = key.find('.')?;
        let last_dot = key.rfind('.')?;
        let section = &key[..first_dot];
        let var = &key[last_dot + 1..];
        let subsection = (first_dot != last_dot).then(|| &key[first_dot + 1..last_dot]);
        if section.is_empty()
            || !section
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || section.eq_ignore_ascii_case("include")
            || section.eq_ignore_ascii_case("includeif")
        {
            return None;
        }
        if var.is_empty()
            || !var.as_bytes()[0].is_ascii_alphabetic()
            || !var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        if subsection.is_some_and(|s| s.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0)))
            || val.bytes().any(|b| b == 0)
        {
            return None;
        }
        buf.push(b'[');
        buf.extend_from_slice(section.as_bytes());
        if let Some(sub) = subsection {
            buf.extend_from_slice(b" \"");
            for &b in sub.as_bytes() {
                if b == b'\\' || b == b'"' {
                    buf.push(b'\\');
                }
                buf.push(b);
            }
            buf.push(b'"');
        }
        buf.extend_from_slice(b"]\n\t");
        buf.extend_from_slice(var.as_bytes());
        buf.extend_from_slice(b" = \"");
        for &b in val.as_bytes() {
            match b {
                b'\\' => buf.extend_from_slice(b"\\\\"),
                b'"' => buf.extend_from_slice(b"\\\""),
                b'\n' => buf.extend_from_slice(b"\\n"),
                b'\t' => buf.extend_from_slice(b"\\t"),
                b'\r' => return None,
                _ => buf.push(b),
            }
        }
        buf.extend_from_slice(b"\"\n");
    }
    Some(Some(buf))
}

/// Fast path for reading git config without opening a full `gix::Repository`
/// (avoids `HEAD`, `commondir`, and `packed-refs` I/O). Falls back to
/// `open_with_config` whenever config env overrides, includes, or
/// `extensions.worktreeConfig` are present.
fn load_config_fast_for_common_dir(common_dir: &Path) -> Option<std::rc::Rc<gix::config::File>> {
    if has_scrubbed_git_env()
        || std::env::var_os("GIT_CONFIG").is_some()
        || std::env::var_os("GIT_CONFIG_PARAMETERS").is_some()
    {
        return None;
    }
    let env_key = config_env_key();
    let scoped_hit = REPO_SCOPE.with(|cell| {
        let scopes = cell.borrow();
        if let Some(entry) = scopes
            .iter()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(common_dir))
            && let Some((cached_env, cached_cfg)) = entry.fast_config.as_ref()
            && *cached_env == env_key
        {
            return Some(cached_cfg.clone());
        }
        scopes.iter().rev().find_map(|e| {
            e.extra_fast_configs
                .iter()
                .rev()
                .find(|(d, k, _)| d == common_dir && *k == env_key)
                .map(|(_, _, cfg)| cfg.clone())
        })
    });
    if let Some(parsed) = scoped_hit {
        return parsed;
    }
    let hit = FAST_CONFIG_CACHE.with(|cell| {
        let cache = cell.borrow();
        let cached = cache.iter().rev().find(|e| e.common_dir == common_dir)?;
        if cached.env == env_key && cached.stamps.iter().all(|(p, s)| file_stamp(p) == *s) {
            Some(cached.parsed.clone())
        } else {
            None
        }
    });
    if let Some(parsed) = hit {
        REPO_SCOPE.with(|cell| {
            if let Ok(mut scopes) = cell.try_borrow_mut() {
                let mut matched_primary = false;
                for entry in scopes
                    .iter_mut()
                    .filter(|e| e.common_dir.as_deref() == Some(common_dir))
                {
                    entry.fast_config = Some((env_key.clone(), parsed.clone()));
                    matched_primary = true;
                }
                if !matched_primary && let Some(entry) = scopes.last_mut() {
                    if let Some(slot) = entry
                        .extra_fast_configs
                        .iter_mut()
                        .find(|(d, _, _)| d == common_dir)
                    {
                        slot.1 = env_key;
                        slot.2 = parsed.clone();
                    } else {
                        if entry.extra_fast_configs.len() >= 8 {
                            entry.extra_fast_configs.remove(0);
                        }
                        entry.extra_fast_configs.push((
                            common_dir.to_path_buf(),
                            env_key,
                            parsed.clone(),
                        ));
                    }
                }
            }
        });
        return parsed;
    }

    let env_overrides = parse_git_config_env_overrides()?;
    let local_path = common_dir.join("config");
    let (local_stamp, local_bytes) = read_local_config_bytes_cached(common_dir)?;
    let mut stamps: Vec<(std::path::PathBuf, Option<FileStamp>)> = Vec::with_capacity(4);
    stamps.push((local_path, Some(local_stamp)));

    let mut extra_paths: Vec<std::path::PathBuf> = Vec::with_capacity(3);
    if !env_is_truthy("GIT_CONFIG_NOSYSTEM") {
        let sys_path = std::env::var_os("GIT_CONFIG_SYSTEM")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("/etc/gitconfig"));
        extra_paths.push(sys_path);
    }
    if let Some(global) = std::env::var_os("GIT_CONFIG_GLOBAL") {
        if !global.is_empty() && global != "/dev/null" {
            extra_paths.push(std::path::PathBuf::from(global));
        }
    } else {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            extra_paths.push(std::path::PathBuf::from(xdg).join("git/config"));
        } else if let Some(home) = std::env::var_os("HOME") {
            extra_paths.push(std::path::PathBuf::from(home).join(".config/git/config"));
        }
        if let Some(home) = std::env::var_os("HOME") {
            extra_paths.push(std::path::PathBuf::from(home).join(".gitconfig"));
        }
    }

    let mut extra_buffers: Vec<Vec<u8>> = Vec::with_capacity(extra_paths.len());
    let mut needs_full = config_bytes_need_full_gix(local_bytes.as_slice());
    for p in extra_paths {
        let st = file_stamp(&p);
        if !needs_full
            && st.is_some_and(|s| s.len > 0)
            && let Ok(bytes) = std::fs::read(&p)
            && !bytes.is_empty()
        {
            if config_bytes_need_full_gix(&bytes) {
                needs_full = true;
            } else {
                extra_buffers.push(bytes);
            }
        }
        stamps.push((p, st));
    }

    let parsed = if needs_full {
        None
    } else {
        (|| -> Option<std::rc::Rc<gix::config::File>> {
            let mut merged = gix::config::File::new(gix::config::file::Metadata::api());
            for bytes in &extra_buffers {
                let parsed = gix::config::File::from_bytes_no_includes(
                    bytes,
                    gix::config::file::Metadata::api(),
                    gix::config::file::init::Options::default(),
                )
                .ok()?;
                merged.append(parsed).ok()?;
            }
            let local_parsed = gix::config::File::from_bytes_no_includes(
                local_bytes.as_slice(),
                gix::config::file::Metadata::api(),
                gix::config::file::init::Options::default(),
            )
            .ok()?;
            merged.append(local_parsed).ok()?;
            if let Some(overrides) = &env_overrides {
                let ov_parsed = gix::config::File::from_bytes_no_includes(
                    overrides,
                    gix::config::file::Metadata::api(),
                    gix::config::file::init::Options::default(),
                )
                .ok()?;
                merged.append(ov_parsed).ok()?;
            }
            Some(std::rc::Rc::new(merged))
        })()
    };

    FAST_CONFIG_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some(pos) = cache.iter().position(|e| e.common_dir == common_dir) {
            cache.remove(pos);
        } else if cache.len() >= ODB_OBJ_CACHE_MAX_REPOS {
            cache.remove(0);
        }
        cache.push(CachedFastConfig {
            common_dir: common_dir.to_path_buf(),
            env: env_key.clone(),
            stamps,
            parsed: parsed.clone(),
        });
    });
    REPO_SCOPE.with(|cell| {
        if let Ok(mut scopes) = cell.try_borrow_mut() {
            let mut matched_primary = false;
            for entry in scopes
                .iter_mut()
                .filter(|e| e.common_dir.as_deref() == Some(common_dir))
            {
                entry.fast_config = Some((env_key.clone(), parsed.clone()));
                matched_primary = true;
            }
            if !matched_primary && let Some(entry) = scopes.last_mut() {
                if let Some(slot) = entry
                    .extra_fast_configs
                    .iter_mut()
                    .find(|(d, _, _)| d == common_dir)
                {
                    slot.1 = env_key;
                    slot.2 = parsed.clone();
                } else {
                    if entry.extra_fast_configs.len() >= 8 {
                        entry.extra_fast_configs.remove(0);
                    }
                    entry.extra_fast_configs.push((
                        common_dir.to_path_buf(),
                        env_key,
                        parsed.clone(),
                    ));
                }
            }
        }
    });
    parsed
}

fn load_config_fast(root: &Path) -> Option<std::rc::Rc<gix::config::File>> {
    if has_scrubbed_git_env()
        || std::env::var_os("GIT_CONFIG").is_some()
        || std::env::var_os("GIT_CONFIG_PARAMETERS").is_some()
    {
        return None;
    }
    let env_key = config_env_key();
    let mut in_scope = false;
    let scoped_hit = REPO_SCOPE.with(|cell| {
        let scopes = cell.borrow();
        let entry = scopes.iter().find(|e| e.root == root)?;
        in_scope = true;
        if let Some((cached_env, cached_cfg)) = entry.fast_config.as_ref()
            && *cached_env == env_key
        {
            return Some(cached_cfg.clone());
        }
        None
    });
    if let Some(parsed) = scoped_hit {
        return parsed;
    }
    let common_dir = resolve_common_dir_fast(root)?;
    let parsed = load_config_fast_for_common_dir(&common_dir);
    if in_scope {
        REPO_SCOPE.with(|cell| {
            let mut scopes = cell.borrow_mut();
            if let Some(entry) = scopes.iter_mut().find(|e| e.root == root) {
                if entry.common_dir.is_none() {
                    entry.common_dir = Some(common_dir);
                }
                entry.fast_config = Some((env_key, parsed.clone()));
            }
        });
    }
    parsed
}

/// Read a single key from local `<common_dir>/config` only (matching
/// `isolated_open_options()`), avoiding `gix::open_opts` (`HEAD`, `commondir`,
/// `packed-refs`, `objects/pack`). Returns `None` when config includes or
/// scrubbed git env vars are present so callers fall back to `gix_repo()`.
pub(crate) fn local_config_get(root: &Utf8Path, key: &str) -> Option<Option<String>> {
    if has_scrubbed_git_env() {
        return None;
    }
    let common_dir = resolve_common_dir_fast(root.as_std_path())?;
    let (_, local_bytes) = read_local_config_bytes_cached(&common_dir)?;
    if config_bytes_need_full_gix(local_bytes.as_slice()) {
        return None;
    }
    let parsed = gix::config::File::from_bytes_no_includes(
        local_bytes.as_slice(),
        gix::config::file::Metadata::api(),
        gix::config::file::init::Options::default(),
    )
    .ok()?;
    Some(
        parsed
            .string(key)
            .map(|v| String::from_utf8_lossy(v.as_ref()).into_owned()),
    )
}

pub(crate) fn config_get(root: &Utf8Path, key: &str) -> Option<Option<String>> {
    // Reject malformed keys so `git config` surfaces its exact error.
    let (section, rest) = key.split_once('.')?;
    if section.is_empty()
        || !section
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    let var = rest.rsplit_once('.').map_or(rest, |(_, v)| v);
    if var.is_empty()
        || !var.as_bytes()[0].is_ascii_alphabetic()
        || !var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    if let Some(cfg) = load_config_fast(root.as_std_path()) {
        return match cfg.string(key) {
            Some(v) => Some(Some(String::from_utf8_lossy(v.as_ref()).trim().to_owned())),
            None => Some(None),
        };
    }
    let repo = open_with_config(root.as_std_path())?;
    let snap = repo.config_snapshot();
    match snap.string(key) {
        Some(v) => Some(Some(String::from_utf8_lossy(v.as_ref()).trim().to_owned())),
        None => Some(None),
    }
}

/// Equivalent of `git config -z --get-regexp '^remote\..*\.(url|meta|metaside)$'`.
pub(crate) fn remotes_config(root: &Utf8Path) -> Option<Vec<(String, String, bool, bool)>> {
    let extract = |plumbing: &gix::config::File| -> Vec<(String, String, bool, bool)> {
        let mut map: BTreeMap<String, (String, bool, bool)> = BTreeMap::new();
        let Some(sections) = plumbing.sections_by_name("remote") else {
            return Vec::new();
        };
        let is_truthy = |v: &str| matches!(v.trim(), "true" | "yes" | "on" | "1" | "");
        for section in sections {
            let Some(sub) = section.header().subsection_name() else {
                continue;
            };
            let name = String::from_utf8_lossy(sub.as_ref()).into_owned();
            if let Some(v) = section.body().values("url").last() {
                map.entry(name.clone()).or_default().0 =
                    String::from_utf8_lossy(v.as_ref()).into_owned();
            }
            if let Some(v) = section.body().values("meta").last() {
                let val = String::from_utf8_lossy(v.as_ref());
                map.entry(name.clone()).or_default().1 = is_truthy(&val);
            }
            if let Some(v) = section.body().values("metaside").last() {
                let val = String::from_utf8_lossy(v.as_ref());
                map.entry(name.clone()).or_default().2 = is_truthy(&val);
            }
        }
        map.into_iter().map(|(n, (u, m, s))| (n, u, m, s)).collect()
    };
    if let Some(cfg) = load_config_fast(root.as_std_path()) {
        return Some(extract(&cfg));
    }
    let repo = open_with_config(root.as_std_path())?;
    let snap = repo.config_snapshot();
    Some(extract(snap.plumbing()))
}

/// Whether `extensions.objectformat` is SHA-1 (returns `Some("sha1")` when
/// confirmed, `None` for SHA-256 or unreadable repo so `git` handles it).
pub(crate) fn sha1_object_format(root: &Utf8Path) -> Option<&'static str> {
    if !has_scrubbed_git_env()
        && let Some((common_dir, _)) = lookup_known_common_dir_for_root(root.as_std_path())
    {
        return common_dir_is_sha1(&common_dir).then_some("sha1");
    }
    let _repo = open_isolated(root.as_std_path())?;
    Some("sha1")
}

/// Check if any `url.<base>.insteadOf` rule in config matches `url`.
pub(crate) fn has_url_instead_of(root: &Utf8Path, url: &str) -> Option<bool> {
    let check = |plumbing: &gix::config::File| -> bool {
        let Some(sections) = plumbing.sections_by_name("url") else {
            return false;
        };
        for section in sections {
            for v in section.body().values("insteadof") {
                let prefix = String::from_utf8_lossy(v.as_ref());
                if !prefix.is_empty() && url.starts_with(prefix.as_ref()) {
                    return true;
                }
            }
        }
        false
    };
    if let Some(cfg) = load_config_fast(root.as_std_path()) {
        return Some(check(&cfg));
    }
    let repo = open_with_config(root.as_std_path())?;
    let snap = repo.config_snapshot();
    Some(check(snap.plumbing()))
}

/// Apply git's longest-prefix `url.<base>.insteadOf` rewrite to `url` if any
/// matches; returns the rewritten URL (or the original URL unchanged).
pub(crate) fn rewrite_url_instead_of(root: &Utf8Path, url: &str) -> Option<String> {
    let rewrite = |plumbing: &gix::config::File| -> String {
        let Some(sections) = plumbing.sections_by_name("url") else {
            return url.to_owned();
        };
        let mut best: Option<(usize, String)> = None;
        for section in sections {
            let Some(sub) = section.header().subsection_name() else {
                continue;
            };
            let base = String::from_utf8_lossy(sub.as_ref());
            for v in section.body().values("insteadof") {
                let prefix = String::from_utf8_lossy(v.as_ref());
                if !prefix.is_empty() && url.starts_with(prefix.as_ref()) {
                    let len = prefix.len();
                    if best.as_ref().is_none_or(|(b, _)| len > *b) {
                        best = Some((len, format!("{base}{}", &url[len..])));
                    }
                }
            }
        }
        best.map_or_else(|| url.to_owned(), |(_, u)| u)
    };
    if let Some(cfg) = load_config_fast(root.as_std_path()) {
        return Some(rewrite(&cfg));
    }
    let repo = open_with_config(root.as_std_path())?;
    let snap = repo.config_snapshot();
    Some(rewrite(snap.plumbing()))
}

/// Whether `http.*` config specifies custom proxy, CA, SSL verify disable, or
/// extra headers that our lightweight `h2` client does not implement.
pub(crate) fn has_custom_http_config(root: &Utf8Path) -> Option<bool> {
    let check = |plumbing: &gix::config::File| -> bool {
        let Some(sections) = plumbing.sections_by_name("http") else {
            return false;
        };
        for section in sections {
            for key in ["proxy", "extraheader", "sslcainfo", "sslcapath"] {
                if section
                    .body()
                    .values(key)
                    .iter()
                    .any(|v| !String::from_utf8_lossy(v.as_ref()).trim().is_empty())
                {
                    return true;
                }
            }
            if let Some(v) = section.body().values("sslverify").last()
                && matches!(
                    String::from_utf8_lossy(v.as_ref())
                        .trim()
                        .to_ascii_lowercase()
                        .as_str(),
                    "false" | "no" | "off" | "0"
                )
            {
                return true;
            }
        }
        false
    };
    if let Some(cfg) = load_config_fast(root.as_std_path()) {
        return Some(check(&cfg));
    }
    let repo = open_with_config(root.as_std_path())?;
    let snap = repo.config_snapshot();
    Some(check(snap.plumbing()))
}

/// Follow a `gix::Reference` (resolving symbolic refs without peeling tags) to
/// its target `ObjectId`. Returns `Ok(None)` for dangling symrefs.
fn resolve_ref_target<'a>(
    repo: &'a gix::Repository,
    mut r: gix::Reference<'a>,
) -> Result<Option<gix::ObjectId>, ()> {
    let mut can_direct: Option<bool> = None;
    for _ in 0..16 {
        match r.target() {
            gix::refs::TargetRef::Object(id) => return Ok(Some(id.to_owned())),
            gix::refs::TargetRef::Symbolic(sym) => {
                let next_name = sym.as_bstr().to_str().map_err(|_| ())?.to_owned();
                let direct = *can_direct.get_or_insert_with(|| {
                    !has_scrubbed_git_env() && !has_reftable_cached(repo.common_dir())
                });
                if direct
                    && is_direct_full_refname(repo.git_dir(), repo.common_dir(), &next_name)
                    && let Some(resolved) =
                        resolve_simple_ref_direct(repo.git_dir(), repo.common_dir(), &next_name)
                {
                    return Ok(resolved.ok());
                }
                match repo.try_find_reference(&next_name) {
                    Ok(Some(next)) => r = next,
                    Ok(None) => return Ok(None),
                    Err(_) => return Err(()),
                }
            }
        }
    }
    Err(())
}

/// Resolve `refname` to its target `ObjectId` via the validated direct ref
/// cache whenever possible, falling back to `repo.try_find_reference` for
/// reftables, worktree-local refs, symrefs, or malformed loose files.
fn find_ref_target_cached(
    repo: &gix::Repository,
    refname: &str,
    packed: &mut Option<std::sync::Arc<ParsedPackedRefs>>,
) -> Result<Option<gix::ObjectId>, ()> {
    if !has_scrubbed_git_env()
        && !has_reftable_cached(repo.common_dir())
        && is_direct_full_refname(repo.git_dir(), repo.common_dir(), refname)
        && let Some(resolved) =
            resolve_full_ref_direct_with_packed(repo.git_dir(), repo.common_dir(), refname, packed)
    {
        return Ok(resolved.ok());
    }
    match repo.try_find_reference(refname) {
        Ok(Some(r)) => resolve_ref_target(repo, r),
        Ok(None) => Ok(None),
        Err(_) => Err(()),
    }
}

/// Peel `id` (following annotated tags if any) to a commit OID verified to
/// exist in `odb` (with `refresh_never`).
fn peel_to_commit_in_odb<O: gix::objs::Find + gix::objs::FindHeader>(
    odb: &O,
    mut id: gix::ObjectId,
    buf: &mut Vec<u8>,
) -> Option<Option<gix::ObjectId>> {
    for _ in 0..16 {
        let hdr = match odb.try_header(&id) {
            Ok(Some(h)) => h,
            Ok(None) => return Some(None),
            Err(_) => return None,
        };
        match hdr.kind {
            Kind::Commit => return Some(Some(id)),
            Kind::Tag => {
                buf.clear();
                let data = match odb.try_find(&id, buf) {
                    Ok(Some(d)) => d,
                    Ok(None) => return Some(None),
                    Err(_) => return None,
                };
                let tag = gix::objs::TagRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
                id = tag.target();
            }
            Kind::Tree | Kind::Blob => return Some(None),
        }
    }
    Some(None)
}

fn is_direct_full_refname(git_dir: &Path, common_dir: &Path, refname: &str) -> bool {
    refname.starts_with("refs/")
        && (git_dir == common_dir
            || (!refname.starts_with("refs/bisect/")
                && !refname.starts_with("refs/worktree/")
                && !refname.starts_with("refs/rewritten/")))
}

/// Equivalent of `git rev-parse --verify --quiet <refname>^{commit}`.
pub(crate) fn read_ref_commit(root: &Utf8Path, refname: &str) -> Option<Option<String>> {
    if !has_scrubbed_git_env()
        && let Some((git_dir, common_dir)) =
            lookup_known_git_and_common_dir_for_root(root.as_std_path())
                .map(|(g, c, _)| (g, c))
                .or_else(|| resolve_git_dirs_fast(root.as_std_path()))
        && is_direct_full_refname(&git_dir, &common_dir, refname)
        && let Some(resolved) = resolve_simple_ref_direct(&git_dir, &common_dir, refname)
    {
        let Ok(target) = resolved else {
            return Some(None);
        };
        if read_commit_tree_direct(&common_dir, target).is_some() {
            return Some(Some(target.to_hex().to_string()));
        }
        let odb = FastLocalOdb::open(root.as_std_path())?;
        let mut buf = Vec::new();
        return match peel_to_commit_in_odb(&odb, target, &mut buf)? {
            Some(commit_id) => Some(Some(commit_id.to_hex().to_string())),
            None => Some(None),
        };
    }
    let repo = open_isolated(root.as_std_path())?;
    let odb = open_lazy_local_odb(root.as_std_path())?;
    let mut packed: Option<std::sync::Arc<ParsedPackedRefs>> = None;
    let Some(target) = find_ref_target_cached(&repo, refname, &mut packed).ok()? else {
        return Some(None);
    };
    let mut buf = Vec::new();
    match peel_to_commit_in_odb(&odb, target, &mut buf)? {
        Some(commit_id) => Some(Some(commit_id.to_hex().to_string())),
        None => Some(None),
    }
}

/// Resolve multiple refs to commit OIDs in a single isolated `gix` open.
pub(crate) fn read_refs_commits(root: &Utf8Path, refnames: &[&str]) -> Option<Vec<Option<String>>> {
    if !has_scrubbed_git_env()
        && let Some((git_dir, common_dir)) =
            lookup_known_git_and_common_dir_for_root(root.as_std_path())
                .map(|(g, c, _)| (g, c))
                .or_else(|| resolve_git_dirs_fast(root.as_std_path()))
        && refnames
            .iter()
            .all(|r| is_direct_full_refname(&git_dir, &common_dir, r))
        && !has_reftable_cached(&common_dir)
    {
        let mut packed: Option<std::sync::Arc<ParsedPackedRefs>> = None;
        let mut targets = Vec::with_capacity(refnames.len());
        let mut all_direct = true;
        for &refname in refnames {
            match resolve_full_ref_direct_with_packed(&git_dir, &common_dir, refname, &mut packed) {
                Some(Ok(id)) => targets.push(Some(id)),
                Some(Err(())) => targets.push(None),
                None => {
                    all_direct = false;
                    break;
                }
            }
        }
        if all_direct {
            let mut odb: Option<FastLocalOdb> = None;
            let mut buf = Vec::new();
            let mut out = Vec::with_capacity(targets.len());
            for target in targets {
                let Some(id) = target else {
                    out.push(None);
                    continue;
                };
                if read_commit_tree_direct(&common_dir, id).is_some() {
                    out.push(Some(id.to_hex().to_string()));
                    continue;
                }
                if odb.is_none() {
                    odb = Some(FastLocalOdb::open(root.as_std_path())?);
                }
                match peel_to_commit_in_odb(odb.as_ref().expect("just initialized"), id, &mut buf)?
                {
                    Some(commit_id) => out.push(Some(commit_id.to_hex().to_string())),
                    None => out.push(None),
                }
            }
            return Some(out);
        }
    }
    let repo = open_isolated(root.as_std_path())?;
    let odb = open_lazy_local_odb(root.as_std_path())?;
    let mut buf = Vec::new();
    let mut packed: Option<std::sync::Arc<ParsedPackedRefs>> = None;
    let mut out = Vec::with_capacity(refnames.len());
    for &refname in refnames {
        let Some(target) = find_ref_target_cached(&repo, refname, &mut packed).ok()? else {
            out.push(None);
            continue;
        };
        match peel_to_commit_in_odb(&odb, target, &mut buf)? {
            Some(commit_id) => out.push(Some(commit_id.to_hex().to_string())),
            None => out.push(None),
        }
    }
    Some(out)
}

/// Inspect `refnames` in one pass and return `(refname, named_oid)` for every
/// ref that exists and points to an OID that is missing or not peelable to a
/// commit (matching `AttestStore::drop_unreadable_refs`).
pub(crate) fn unreadable_refs(root: &Utf8Path, refnames: &[&str]) -> Option<Vec<(String, String)>> {
    if !has_scrubbed_git_env()
        && let Some((git_dir, common_dir)) =
            lookup_known_git_and_common_dir_for_root(root.as_std_path())
                .map(|(g, c, _)| (g, c))
                .or_else(|| resolve_git_dirs_fast(root.as_std_path()))
        && refnames
            .iter()
            .all(|r| is_direct_full_refname(&git_dir, &common_dir, r))
        && !has_reftable_cached(&common_dir)
    {
        let mut packed: Option<std::sync::Arc<ParsedPackedRefs>> = None;
        let mut targets = Vec::with_capacity(refnames.len());
        let mut all_direct = true;
        for &refname in refnames {
            match resolve_full_ref_direct_with_packed(&git_dir, &common_dir, refname, &mut packed) {
                Some(Ok(id)) => targets.push((refname, id)),
                Some(Err(())) => {}
                None => {
                    all_direct = false;
                    break;
                }
            }
        }
        if all_direct {
            if targets.is_empty() {
                return Some(Vec::new());
            }
            let mut odb: Option<FastLocalOdb> = None;
            let mut buf = Vec::new();
            let mut bad = Vec::new();
            for (refname, target) in targets {
                if read_commit_tree_direct(&common_dir, target).is_some() {
                    continue;
                }
                if odb.is_none() {
                    odb = Some(FastLocalOdb::open(root.as_std_path())?);
                }
                if peel_to_commit_in_odb(odb.as_ref().expect("just initialized"), target, &mut buf)?
                    .is_none()
                {
                    bad.push((refname.to_owned(), target.to_hex().to_string()));
                }
            }
            return Some(bad);
        }
    }
    let repo = open_isolated(root.as_std_path())?;
    let odb = open_lazy_local_odb(root.as_std_path())?;
    let mut buf = Vec::new();
    let mut packed: Option<std::sync::Arc<ParsedPackedRefs>> = None;
    let mut bad = Vec::new();
    for &refname in refnames {
        let Some(target) = find_ref_target_cached(&repo, refname, &mut packed).ok()? else {
            continue;
        };
        if peel_to_commit_in_odb(&odb, target, &mut buf)?.is_none() {
            bad.push((refname.to_owned(), target.to_hex().to_string()));
        }
    }
    Some(bad)
}

fn refs_under_direct(common_dir: &Path, prefix: &str) -> Option<BTreeMap<String, String>> {
    if !prefix.starts_with("refs/") || prefix.contains("..") || prefix.contains('\\') {
        return None;
    }
    if has_reftable_cached(common_dir) {
        return None;
    }
    let trimmed = prefix.trim_end_matches('/');
    let dir_prefix = format!("{trimmed}/");
    let packed = read_packed_refs_cached(common_dir)?;
    let mut out = BTreeMap::new();
    for (name, id) in &packed.refs {
        if (!prefix.ends_with('/') && name == trimmed) || name.starts_with(&dir_prefix) {
            out.insert(name.clone(), id.to_hex().to_string());
        }
    }
    let base_path = common_dir.join(trimmed);
    match std::fs::symlink_metadata(&base_path) {
        Ok(meta) if meta.is_file() => {
            if !prefix.ends_with('/') {
                let raw = read_small_ref_file(&base_path).ok()?;
                let t = raw.trim_end_matches(['\r', '\n']);
                if t.len() != 40 || gix::ObjectId::from_hex(t.as_bytes()).is_err() {
                    return None;
                }
                out.insert(trimmed.to_owned(), t.to_ascii_lowercase());
            }
            return Some(out);
        }
        Ok(meta) if meta.is_dir() => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(out),
        _ => return None,
    }
    let mut stack = vec![(base_path, trimmed.to_owned())];
    while let Some((dir, rel)) = stack.pop() {
        let rd = std::fs::read_dir(&dir).ok()?;
        for entry in rd {
            let entry = entry.ok()?;
            let name_os = entry.file_name();
            let name = name_os.to_str()?;
            if name.ends_with(".lock") {
                continue;
            }
            let child_path = entry.path();
            let ft = entry.file_type().ok()?;
            let child_rel = format!("{rel}/{name}");
            if ft.is_dir() {
                stack.push((child_path, child_rel));
            } else if ft.is_file() {
                let raw = read_small_ref_file(&child_path).ok()?;
                let t = raw.trim_end_matches(['\r', '\n']);
                if t.len() != 40 || gix::ObjectId::from_hex(t.as_bytes()).is_err() {
                    return None;
                }
                out.insert(child_rel, t.to_ascii_lowercase());
            } else {
                return None;
            }
        }
    }
    Some(out)
}

/// Equivalent of `git for-each-ref --format=%(objectname) %(refname) <prefix>`.
///
/// Matches git's prefix boundary rule: `<prefix>` without trailing `/` matches
/// `<prefix>` itself or `<prefix>/...`; with trailing `/` matches `<prefix>...`.
pub(crate) fn refs_under(root: &Utf8Path, prefix: &str) -> Option<BTreeMap<String, String>> {
    if !has_scrubbed_git_env()
        && let Some((_, common_dir, _)) =
            lookup_known_git_and_common_dir_for_root(root.as_std_path())
        && let Some(direct) = refs_under_direct(&common_dir, prefix)
    {
        return Some(direct);
    }
    let repo = open_isolated(root.as_std_path())?;
    let platform = repo.references().ok()?;
    let trimmed = prefix.trim_end_matches('/');
    let dir_prefix = format!("{trimmed}/");
    let mut out = BTreeMap::new();

    // Exact ref match when prefix has no trailing slash (matches git for-each-ref).
    if !prefix.ends_with('/')
        && let Ok(Some(r)) = repo.try_find_reference(trimmed)
        && let Some(id) = resolve_ref_target(&repo, r).ok()?
    {
        out.insert(trimmed.to_owned(), id.to_hex().to_string());
    }

    let iter = platform.prefixed(dir_prefix.as_str()).ok()?;
    for item in iter {
        let r = item.ok()?;
        let name = r.name().as_bstr().to_str().ok()?.to_owned();
        if !name.starts_with(&dir_prefix) {
            continue;
        }
        if let Some(id) = resolve_ref_target(&repo, r).ok()? {
            out.insert(name, id.to_hex().to_string());
        }
    }
    Some(out)
}

/// Read commit header/message/committer timestamp directly from ODB without
/// lazy fetching.
pub(crate) fn commit_info(root: &Utf8Path, oid_hex: &str) -> Option<Option<CommitInfo>> {
    let id = gix::ObjectId::from_hex(oid_hex.as_bytes()).ok()?;
    if !has_scrubbed_git_env()
        && let Some(common_dir) = lookup_known_common_dir_for_root(root.as_std_path())
            .map(|(c, _)| c)
            .or_else(|| resolve_common_dir_fast(root.as_std_path()))
    {
        let objects_dir = common_dir.join("objects");
        let (mut packs, mut packs_checked_fresh) = match peek_cached_packs(&objects_dir) {
            Some(p) => (Some(p), false),
            None => (open_cached_packs(&objects_dir), true),
        };
        let mut inflate = gix::zlib::Decompress::new();
        if let Some((kind, data)) = read_object_direct_refreshing(
            &objects_dir,
            &mut packs,
            &mut packs_checked_fresh,
            id,
            &mut inflate,
        ) {
            if kind != Kind::Commit {
                return Some(None);
            }
            let commit = gix::objs::CommitRef::from_bytes(&data, gix::hash::Kind::Sha1).ok()?;
            let tree = commit.tree().to_hex().to_string();
            let parents = commit.parents().map(|p| p.to_hex().to_string()).collect();
            let message = String::from_utf8_lossy(commit.message.as_ref()).into_owned();
            let committer_time = commit.committer().ok()?.seconds();
            return Some(Some(CommitInfo {
                tree,
                parents,
                message,
                committer_time,
            }));
        }
    }
    let odb = FastLocalOdb::open(root.as_std_path())?;
    let mut buf = Vec::new();
    let data = match odb.try_find(&id, &mut buf) {
        Ok(Some(d)) if d.kind == Kind::Commit => d,
        Ok(Some(_)) | Ok(None) => return Some(None),
        Err(_) => return None,
    };
    let commit = gix::objs::CommitRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
    let tree = commit.tree().to_hex().to_string();
    let parents = commit.parents().map(|p| p.to_hex().to_string()).collect();
    let message = String::from_utf8_lossy(commit.message.as_ref()).into_owned();
    let committer_time = commit.committer().ok()?.seconds();
    Some(Some(CommitInfo {
        tree,
        parents,
        message,
        committer_time,
    }))
}

/// Read `<commit>^{tree}` directly from ODB without lazy fetching.
pub(crate) fn commit_tree(root: &Utf8Path, oid_hex: &str) -> Option<Option<String>> {
    commit_info(root, oid_hex).map(|opt| opt.map(|c| c.tree))
}

/// Check which of `oids` are present in the local object database (any object
/// kind), without ever lazy fetching. Respects `VCI_PRESENT_WITH_GIT`.
pub(crate) fn present_objects<'a>(
    root: &Utf8Path,
    oids: impl IntoIterator<Item = &'a str>,
) -> Option<BTreeSet<String>> {
    if std::env::var_os("VCI_PRESENT_WITH_GIT").is_some() {
        return None;
    }
    let mut out = BTreeSet::new();
    let mut misses: Vec<(&'a str, gix::ObjectId)> = Vec::new();
    if !has_scrubbed_git_env()
        && let Some(common_dir) = lookup_known_common_dir_for_root(root.as_std_path())
            .map(|(c, _)| c)
            .or_else(|| resolve_common_dir_fast(root.as_std_path()))
        && common_dir_is_sha1(&common_dir)
    {
        let objects_dir = common_dir.join("objects");
        let packs = open_cached_packs(&objects_dir);
        for o in oids {
            let Ok(id) = gix::ObjectId::from_hex(o.as_bytes()) else {
                continue;
            };
            if packs.as_deref().is_some_and(|p| p.lookup(id).is_some()) {
                out.insert(o.to_owned());
                continue;
            }
            if scoped_is_missing_loose(&common_dir, id) {
                misses.push((o, id));
                continue;
            }
            match read_loose_object_header(&objects_dir, id) {
                LooseHeader::Found(_, _) => {
                    out.insert(o.to_owned());
                }
                LooseHeader::NotFound => {
                    scoped_mark_missing_loose(&common_dir, id);
                    misses.push((o, id));
                }
                LooseHeader::Invalid => {
                    misses.push((o, id));
                }
            }
        }
        if !misses.is_empty() {
            let refreshed = refresh_cached_packs(&objects_dir, packs.as_ref());
            let packs_changed = match (packs.as_ref(), refreshed.as_ref()) {
                (Some(a), Some(b)) => !std::sync::Arc::ptr_eq(a, b),
                (None, Some(_)) => true,
                _ => false,
            };
            if packs_changed && let Some(p) = refreshed.as_deref() {
                let mut still_missing = Vec::new();
                for (o, id) in misses {
                    if p.lookup(id).is_some() {
                        out.insert(o.to_owned());
                    } else {
                        still_missing.push((o, id));
                    }
                }
                misses = still_missing;
            }
        }
        if misses.is_empty() || alternates_stamp_for_common_dir(&common_dir).is_none() {
            return Some(out);
        }
        let odb = open_lazy_local_odb(root.as_std_path())?;
        for (o, id) in misses {
            match odb.try_header(&id) {
                Ok(Some(_)) => {
                    out.insert(o.to_owned());
                }
                Ok(None) => {}
                Err(_) => return None,
            }
        }
        return Some(out);
    }
    let odb = open_lazy_local_odb(root.as_std_path())?;
    for o in oids {
        let Ok(id) = gix::ObjectId::from_hex(o.as_bytes()) else {
            continue;
        };
        match odb.try_header(&id) {
            Ok(Some(_)) => {
                out.insert(o.to_owned());
            }
            Ok(None) => {}
            Err(_) => return None,
        }
    }
    Some(out)
}

/// Read the contents of every requested blob OID that is present in the local
/// object database, without ever lazy fetching.
pub(crate) fn read_blobs(
    root: &Utf8Path,
    oids: &BTreeSet<String>,
) -> Option<BTreeMap<String, Vec<u8>>> {
    if oids.is_empty() {
        return Some(BTreeMap::new());
    }
    if !has_scrubbed_git_env()
        && let Some(common_dir) = resolve_common_dir_fast(root.as_std_path())
        && common_dir_is_sha1(&common_dir)
    {
        let objects_dir = common_dir.join("objects");
        let (mut packs, mut packs_fresh) = match peek_cached_packs(&objects_dir) {
            Some(p) => (Some(p), false),
            None => (open_cached_packs(&objects_dir), true),
        };
        let mut inflate = gix::zlib::Decompress::new();
        let mut out = BTreeMap::new();
        let mut misses: Vec<(&String, gix::ObjectId)> = Vec::new();
        for o in oids {
            let Ok(id) = gix::ObjectId::from_hex(o.as_bytes()) else {
                continue;
            };
            match read_object_direct_refreshing(
                &objects_dir,
                &mut packs,
                &mut packs_fresh,
                id,
                &mut inflate,
            ) {
                Some((Kind::Blob, data)) => {
                    out.insert(o.clone(), data);
                }
                Some(_) => {}
                None => misses.push((o, id)),
            }
        }
        if misses.is_empty() || alternates_stamp_for_common_dir(&common_dir).is_none() {
            return Some(out);
        }
        let odb = open_lazy_local_odb(root.as_std_path())?;
        let mut buf = Vec::new();
        for (o, id) in misses {
            buf.clear();
            match odb.try_find(&id, &mut buf) {
                Ok(Some(data)) if data.kind == Kind::Blob => {
                    out.insert(o.clone(), data.data.to_vec());
                }
                Ok(Some(_)) | Ok(None) => {}
                Err(_) => return None,
            }
        }
        return Some(out);
    }
    let odb = open_lazy_local_odb(root.as_std_path())?;
    let mut buf = Vec::new();
    let mut out = BTreeMap::new();
    for o in oids {
        let Ok(id) = gix::ObjectId::from_hex(o.as_bytes()) else {
            continue;
        };
        buf.clear();
        match odb.try_find(&id, &mut buf) {
            Ok(Some(data)) if data.kind == Kind::Blob => {
                out.insert(o.clone(), data.data.to_vec());
            }
            Ok(Some(_)) | Ok(None) => {}
            Err(_) => return None,
        }
    }
    Some(out)
}

/// Read and parse every requested blob OID present in the local ODB in a single
/// pass without ever lazy fetching or copying blob bytes into an intermediate
/// `BTreeMap`.
///
/// Returns `Some((parsed, missing))` where `missing` lists requested OIDs not
/// present as blobs in the local ODB (valid hex only, mirroring [`read_blobs`]).
/// Uses up to 4 worker threads over a shared `OdbHandleArc` when `oids.len() >= 64`.
pub(crate) fn read_blobs_parallel_map<T: Send>(
    root: &Utf8Path,
    oids: &[&str],
    map: &(impl Fn(&[u8]) -> Option<T> + Sync),
) -> Option<(HashMap<String, T>, Vec<String>)> {
    if oids.is_empty() {
        return Some((HashMap::new(), Vec::new()));
    }
    if oids.len() < 1500 {
        if !has_scrubbed_git_env()
            && let Some(common_dir) = resolve_common_dir_fast(root.as_std_path())
            && common_dir_is_sha1(&common_dir)
        {
            let objects_dir = common_dir.join("objects");
            let (mut packs, mut packs_fresh) = match peek_cached_packs(&objects_dir) {
                Some(p) => (Some(p), false),
                None => (open_cached_packs(&objects_dir), true),
            };
            let mut inflate = gix::zlib::Decompress::new();
            let mut out = HashMap::with_capacity(oids.len());
            let mut misses: Vec<(&str, gix::ObjectId)> = Vec::new();
            let mut missing = Vec::new();
            for &hex in oids {
                let id = gix::ObjectId::from_hex(hex.as_bytes()).ok()?;
                match read_object_direct_refreshing(
                    &objects_dir,
                    &mut packs,
                    &mut packs_fresh,
                    id,
                    &mut inflate,
                ) {
                    Some((Kind::Blob, data)) => {
                        if let Some(v) = map(&data) {
                            out.insert(hex.to_owned(), v);
                        }
                    }
                    Some(_) => missing.push(hex.to_owned()),
                    None => misses.push((hex, id)),
                }
            }
            if misses.is_empty() {
                return Some((out, missing));
            }
            if alternates_stamp_for_common_dir(&common_dir).is_none() {
                missing.extend(misses.into_iter().map(|(hex, _)| hex.to_owned()));
                return Some((out, missing));
            }
            let odb = open_lazy_local_odb(root.as_std_path())?;
            let mut buf = Vec::with_capacity(512);
            for (hex, id) in misses {
                buf.clear();
                match odb.try_find(&id, &mut buf) {
                    Ok(Some(d)) if d.kind == Kind::Blob => {
                        if let Some(v) = map(d.data) {
                            out.insert(hex.to_owned(), v);
                        }
                    }
                    Ok(Some(_)) | Ok(None) => missing.push(hex.to_owned()),
                    Err(_) => return None,
                }
            }
            return Some((out, missing));
        }
        let odb = open_lazy_local_odb(root.as_std_path())?;
        return read_blobs_map_single_thread(&odb, oids, map);
    }
    let base_odb = open_isolated_odb(root.as_std_path())?;
    read_blobs_map_with_odb(&base_odb, oids, map)
}

fn read_blobs_map_single_thread<O, T>(
    odb: &O,
    oids: &[&str],
    map: &(impl Fn(&[u8]) -> Option<T> + Sync),
) -> Option<(HashMap<String, T>, Vec<String>)>
where
    O: gix::objs::Find,
{
    let mut buf = Vec::with_capacity(512);
    let mut out = HashMap::with_capacity(oids.len());
    let mut missing = Vec::new();
    for &hex in oids {
        let id = gix::ObjectId::from_hex(hex.as_bytes()).ok()?;
        buf.clear();
        match odb.try_find(&id, &mut buf) {
            Ok(Some(d)) if d.kind == Kind::Blob => {
                if let Some(v) = map(d.data) {
                    out.insert(hex.to_owned(), v);
                }
            }
            Ok(Some(_)) | Ok(None) => missing.push(hex.to_owned()),
            Err(_) => return None,
        }
    }
    Some((out, missing))
}

/// Like [`read_blobs_parallel_map`], reusing an already-opened `OdbHandleArc`
/// (avoiding per-thread repository opens and pack `.idx` reloads). Fans out
/// across up to 4 worker threads only when `oids.len() >= 1500`; smaller
/// batches of tiny blobs (such as 549 ~70-byte tombstones) read sequentially
/// with a single reused scratch buffer faster than spawning worker threads.
pub(crate) fn read_blobs_map_with_odb<T: Send>(
    base_odb: &gix::OdbHandleArc,
    oids: &[&str],
    map: &(impl Fn(&[u8]) -> Option<T> + Sync),
) -> Option<(HashMap<String, T>, Vec<String>)> {
    if oids.is_empty() {
        return Some((HashMap::new(), Vec::new()));
    }
    let workers = if oids.len() >= 1500 {
        available_parallelism_cached().clamp(1, 4)
    } else {
        1
    };

    if workers <= 1 {
        let mut odb = base_odb.clone();
        odb.refresh_never();
        let mut buf = Vec::with_capacity(512);
        let mut parsed = HashMap::with_capacity(oids.len());
        let mut missing = Vec::new();
        for &o in oids {
            let Ok(id) = gix::ObjectId::from_hex(o.as_bytes()) else {
                missing.push(o.to_owned());
                continue;
            };
            buf.clear();
            match odb.try_find(&id, &mut buf) {
                Ok(Some(data)) if data.kind == Kind::Blob => {
                    if let Some(v) = map(data.data) {
                        parsed.insert(o.to_owned(), v);
                    }
                }
                Ok(Some(_)) | Ok(None) => {
                    missing.push(o.to_owned());
                }
                Err(_) => return None,
            }
        }
        return Some((parsed, missing));
    }

    type ChunkOut<T> = (Vec<(String, T)>, Vec<String>);
    let chunk_size = oids.len().div_ceil(workers);
    let results: Vec<Option<ChunkOut<T>>> = std::thread::scope(|s| {
        let handles: Vec<_> = oids
            .chunks(chunk_size)
            .map(|chunk| {
                let mut odb = base_odb.clone();
                odb.refresh_never();
                s.spawn(move || {
                    let mut buf = Vec::with_capacity(512);
                    let mut local_parsed = Vec::with_capacity(chunk.len());
                    let mut local_missing = Vec::new();
                    for &o in chunk {
                        let Ok(id) = gix::ObjectId::from_hex(o.as_bytes()) else {
                            local_missing.push(o.to_owned());
                            continue;
                        };
                        buf.clear();
                        match odb.try_find(&id, &mut buf) {
                            Ok(Some(data)) if data.kind == Kind::Blob => {
                                if let Some(v) = map(data.data) {
                                    local_parsed.push((o.to_owned(), v));
                                }
                            }
                            Ok(Some(_)) | Ok(None) => {
                                local_missing.push(o.to_owned());
                            }
                            Err(_) => return None,
                        }
                    }
                    Some((local_parsed, local_missing))
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().ok().flatten())
            .collect()
    });

    let mut parsed = HashMap::with_capacity(oids.len());
    let mut missing = Vec::new();
    for res in results {
        let (lp, lm) = res?;
        parsed.extend(lp);
        missing.extend(lm);
    }
    Some((parsed, missing))
}

pub(crate) struct PresentAndSmall {
    pub(crate) sizes: BTreeMap<String, u64>,
    pub(crate) small: BTreeMap<String, Vec<u8>>,
}

/// Read the size of every locally-present blob in `oids`, and simultaneously
/// read the bytes of those whose size is `<= inline_max`, in a single isolated
/// `gix` open (without ever lazy fetching).
pub(crate) fn present_sizes_and_read_small(
    root: &Utf8Path,
    oids: &BTreeSet<String>,
    inline_max: usize,
) -> Option<PresentAndSmall> {
    if oids.is_empty() {
        return Some(PresentAndSmall {
            sizes: BTreeMap::new(),
            small: BTreeMap::new(),
        });
    }
    if !has_scrubbed_git_env()
        && let Some(common_dir) = resolve_common_dir_fast(root.as_std_path())
        && common_dir_is_sha1(&common_dir)
    {
        let objects_dir = common_dir.join("objects");
        let (mut packs, mut packs_fresh) = (open_cached_packs(&objects_dir), false);
        let mut inflate = gix::zlib::Decompress::new();
        let mut sizes = BTreeMap::new();
        let mut small = BTreeMap::new();
        let mut misses: Vec<(&String, gix::ObjectId)> = Vec::new();
        for o in oids {
            let id = gix::ObjectId::from_hex(o.as_bytes()).ok()?;
            // Fast path: non-delta pack entry tells us kind and exact uncompressed
            // size from its header without inflating oversized blobs.
            let mut handled = false;
            if let Some(p) = packs.as_deref()
                && let Some((slot_i, offset)) = p.lookup(id)
                && let Some(pack) = p.packs[slot_i].pack()
                && let Ok(entry) = pack.entry(offset)
            {
                match entry.header {
                    gix::odb::pack::data::entry::Header::Blob => {
                        let sz = entry.decompressed_size;
                        sizes.insert(o.clone(), sz);
                        if usize::try_from(sz).is_ok_and(|n| n <= inline_max)
                            && let Some((Kind::Blob, data)) =
                                p.read_object_full_at(slot_i, offset, 0, &mut inflate)
                        {
                            small.insert(o.clone(), data);
                        }
                        handled = true;
                    }
                    gix::odb::pack::data::entry::Header::Commit
                    | gix::odb::pack::data::entry::Header::Tree
                    | gix::odb::pack::data::entry::Header::Tag => {
                        handled = true;
                    }
                    gix::odb::pack::data::entry::Header::OfsDelta { .. }
                    | gix::odb::pack::data::entry::Header::RefDelta { .. } => {
                        if let Some((kind, data)) =
                            p.read_object_full_at(slot_i, offset, 0, &mut inflate)
                        {
                            if kind == Kind::Blob {
                                sizes.insert(o.clone(), data.len() as u64);
                                if data.len() <= inline_max {
                                    small.insert(o.clone(), data);
                                }
                            }
                            handled = true;
                        }
                    }
                }
            }
            if handled {
                continue;
            }
            match read_object_direct_refreshing(
                &objects_dir,
                &mut packs,
                &mut packs_fresh,
                id,
                &mut inflate,
            ) {
                Some((Kind::Blob, data)) => {
                    sizes.insert(o.clone(), data.len() as u64);
                    if data.len() <= inline_max {
                        small.insert(o.clone(), data);
                    }
                }
                Some(_) => {}
                None => misses.push((o, id)),
            }
        }
        if misses.is_empty() || alternates_stamp_for_common_dir(&common_dir).is_none() {
            return Some(PresentAndSmall { sizes, small });
        }
        let odb = open_lazy_local_odb(root.as_std_path())?;
        let mut buf = Vec::new();
        for (o, id) in misses {
            match odb.try_header(&id) {
                Ok(Some(h)) if h.kind == Kind::Blob => {
                    sizes.insert(o.clone(), h.size);
                    if usize::try_from(h.size).is_ok_and(|n| n <= inline_max) {
                        buf.clear();
                        match odb.try_find(&id, &mut buf) {
                            Ok(Some(data)) if data.kind == Kind::Blob => {
                                small.insert(o.clone(), data.data.to_vec());
                            }
                            Ok(_) => {}
                            Err(_) => return None,
                        }
                    }
                }
                Ok(Some(_)) | Ok(None) => {}
                Err(_) => return None,
            }
        }
        return Some(PresentAndSmall { sizes, small });
    }
    let odb = open_lazy_local_odb(root.as_std_path())?;
    let mut sizes = BTreeMap::new();
    let mut small = BTreeMap::new();
    let mut buf = Vec::new();
    for o in oids {
        let id = gix::ObjectId::from_hex(o.as_bytes()).ok()?;
        match odb.try_header(&id) {
            Ok(Some(h)) if h.kind == Kind::Blob => {
                sizes.insert(o.clone(), h.size);
                if usize::try_from(h.size).is_ok_and(|n| n <= inline_max) {
                    buf.clear();
                    match odb.try_find(&id, &mut buf) {
                        Ok(Some(data)) if data.kind == Kind::Blob => {
                            small.insert(o.clone(), data.data.to_vec());
                        }
                        Ok(_) => {}
                        Err(_) => return None,
                    }
                }
            }
            Ok(Some(_)) | Ok(None) => {}
            Err(_) => return None,
        }
    }
    Some(PresentAndSmall { sizes, small })
}

/// All subtrees reachable from `tree_oid` (including `tree_oid` itself) that
/// are missing from the local object database. Blobs are never read.
pub(crate) fn missing_trees(root: &Utf8Path, tree_oid: &str) -> Option<BTreeSet<String>> {
    let root_id = gix::ObjectId::from_hex(tree_oid.as_bytes()).ok()?;
    let odb = FastLocalOdb::open(root.as_std_path())?;
    let mut visited: HashSet<gix::ObjectId> = HashSet::new();
    let mut stack = vec![root_id];
    let mut missing = BTreeSet::new();
    let mut buf = Vec::new();
    while let Some(id) = stack.pop() {
        if !visited.insert(id) {
            continue;
        }
        buf.clear();
        match odb.try_find(&id, &mut buf) {
            Ok(Some(data)) if data.kind == Kind::Tree => {
                let tree = gix::objs::TreeRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
                for entry in tree.entries {
                    if entry.mode.is_tree() {
                        stack.push(entry.oid.to_owned());
                    }
                }
            }
            Ok(Some(_)) => return None,
            Ok(None) => {
                missing.insert(id.to_hex().to_string());
            }
            Err(_) => return None,
        }
    }
    Some(missing)
}

fn format_mode(mode: gix::objs::tree::EntryMode) -> &'static [u8] {
    use gix::objs::tree::EntryKind;
    match mode.kind() {
        EntryKind::Tree => b"040000",
        EntryKind::Blob => b"100644",
        EntryKind::BlobExecutable => b"100755",
        EntryKind::Link => b"120000",
        EntryKind::Commit => b"160000",
    }
}

fn format_kind(mode: gix::objs::tree::EntryMode) -> &'static [u8] {
    use gix::objs::tree::EntryKind;
    match mode.kind() {
        EntryKind::Tree => b"tree",
        EntryKind::Commit => b"commit",
        EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link => b"blob",
    }
}

/// Produce byte-for-byte identical output to `git ls-tree -r -z --full-tree <tree_oid>`.
/// Returns `None` if any reachable subtree is missing or unreadable.
pub(crate) fn ls_tree_recursive(root: &Utf8Path, tree_oid: &str) -> Option<Vec<u8>> {
    let root_id = gix::ObjectId::from_hex(tree_oid.as_bytes()).ok()?;
    let odb = FastLocalOdb::open(root.as_std_path())?;
    let mut out = Vec::new();
    let mut prefix = Vec::new();
    ls_tree_walk(&odb, root_id, &mut prefix, &mut out)?;
    Some(out)
}

/// Resolve `commit_oid`'s tree OID and list its entries recursively in a single
/// isolated `gix` open (avoids opening the repository twice on cold fetches).
pub(crate) fn commit_ls_tree_recursive(
    root: &Utf8Path,
    commit_oid: &str,
) -> Option<(String, Vec<u8>)> {
    let (tree, listing, _) = commit_ls_tree_and_missing_tombstones(root, commit_oid, false)?;
    Some((tree, listing))
}

/// Resolve `commit_oid`'s tree OID, list its entries recursively (`ls-tree -r -z`
/// format), and (when `check_tombstones` is true) collect any missing tombstone
/// blob OIDs (`*/__tombstones/*/__deleted`) in a single isolated `gix` open.
pub(crate) fn commit_ls_tree_and_missing_tombstones(
    root: &Utf8Path,
    commit_oid: &str,
    check_tombstones: bool,
) -> Option<(String, Vec<u8>, Vec<String>)> {
    let cid = gix::ObjectId::from_hex(commit_oid.as_bytes()).ok()?;
    let odb = FastLocalOdb::open(root.as_std_path())?;
    let mut buf = Vec::new();
    let tree_id = match odb.try_find(&cid, &mut buf) {
        Ok(Some(d)) if d.kind == Kind::Commit => {
            gix::objs::CommitRef::from_bytes(d.data, gix::hash::Kind::Sha1)
                .ok()?
                .tree()
        }
        _ => return None,
    };
    let mut out = Vec::new();
    let mut prefix = Vec::new();
    let mut seen_tomb: HashSet<gix::ObjectId> = HashSet::new();
    let mut missing_tomb: Vec<String> = Vec::new();
    ls_tree_walk_with_tombstones(
        &odb,
        tree_id,
        false,
        check_tombstones,
        &mut prefix,
        &mut out,
        &mut seen_tomb,
        &mut missing_tomb,
    )?;
    Some((tree_id.to_hex().to_string(), out, missing_tomb))
}

/// Lightweight fingerprint of `<common_dir>/objects/pack/` (`pack` and `idx`
/// file names, lengths, and nanosecond mtimes) together with the number of
/// `.idx` files observed in that same directory scan. Returns `None` if
/// scrubbed git env vars are set, alternates exist, or the directory cannot be
/// inspected.
pub(crate) fn pack_dir_signature_and_count_for_common_dir(
    common_dir: &Path,
) -> Option<(String, usize)> {
    pack_dir_signature_with_stamps_for_common_dir(common_dir, false)
        .map(|(sig, count, _)| (sig, count))
}

pub(crate) fn pack_dir_signature_and_stamps_for_common_dir(
    common_dir: &Path,
) -> Option<(String, usize, HashMap<std::path::PathBuf, FileStamp>)> {
    pack_dir_signature_with_stamps_for_common_dir(common_dir, true)
}

fn pack_dir_signature_with_stamps_for_common_dir(
    common_dir: &Path,
    collect_stamps: bool,
) -> Option<(String, usize, HashMap<std::path::PathBuf, FileStamp>)> {
    if has_scrubbed_git_env() {
        return None;
    }
    let objects_dir = common_dir.join("objects");
    if has_alternates_cached(common_dir) {
        return None;
    }
    let pack_dir = objects_dir.join("pack");
    let mut live_stamp: Option<Option<FileStamp>> = None;
    if !collect_stamps {
        let has_cached = {
            let cache = PACK_DIR_SIG_CACHE.lock().unwrap_or_else(|e| e.into_inner());
            cache.iter().any(|e| e.common_dir == common_dir)
        };
        if has_cached {
            let st = file_stamp(&pack_dir);
            live_stamp = Some(st);
            if st.is_some_and(stamp_is_settled) {
                let cache = PACK_DIR_SIG_CACHE.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = cache
                    .iter()
                    .rev()
                    .find(|e| e.common_dir == common_dir && e.pack_dir_stamp == st)
                {
                    return Some((entry.sig.clone(), entry.idx_count, HashMap::new()));
                }
            }
        }
    }
    let mut entries: Vec<(String, u64, u128)> = Vec::new();
    let mut stamps = HashMap::new();
    let mut idx_count = 0usize;
    match std::fs::read_dir(&pack_dir) {
        Ok(rd) => {
            for ent in rd {
                let ent = ent.ok()?;
                let name = ent.file_name().into_string().ok()?;
                let is_idx = name.ends_with(".idx");
                if !is_idx && !name.ends_with(".pack") {
                    continue;
                }
                if is_idx {
                    idx_count += 1;
                }
                let meta = ent.metadata().ok()?;
                if collect_stamps {
                    stamps.insert(ent.path(), file_stamp_from_meta(&meta));
                }
                let mtime = meta
                    .modified()
                    .ok()?
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map_or(0, |d| d.as_nanos());
                entries.push((name, meta.len(), mtime));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    entries.sort_unstable();
    let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
    for (name, len, mtime) in &entries {
        hasher.update(name.as_bytes());
        hasher.update(&[0]);
        hasher.update(&len.to_le_bytes());
        hasher.update(&mtime.to_le_bytes());
    }
    let digest = hasher.try_finalize().ok()?;
    let sig = digest.to_hex().to_string();
    let dir_stamp = live_stamp
        .or_else(|| scoped_pack_dir_stamp_for_common_dir(common_dir))
        .flatten();
    if dir_stamp.is_some() {
        let mut cache = PACK_DIR_SIG_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = cache.iter().position(|e| e.common_dir == common_dir) {
            cache.remove(pos);
        } else if cache.len() >= ODB_OBJ_CACHE_MAX_REPOS {
            cache.remove(0);
        }
        cache.push(PackDirSigCacheEntry {
            common_dir: common_dir.to_path_buf(),
            pack_dir_stamp: dir_stamp,
            sig: sig.clone(),
            idx_count,
        });
    }
    Some((sig, idx_count, stamps))
}

/// Lightweight fingerprint of `<common_dir>/objects/pack/` (`pack` and `idx`
/// file names, lengths, and nanosecond mtimes). Returns `None` if scrubbed git
/// env vars are set, alternates exist, or the directory cannot be inspected.
pub(crate) fn pack_dir_signature_for_common_dir(common_dir: &Path) -> Option<String> {
    pack_dir_signature_and_count_for_common_dir(common_dir).map(|(sig, _)| sig)
}

/// Lightweight fingerprint of `.git/objects/pack/` (`pack` and `idx` file names,
/// lengths, and nanosecond mtimes). Returns `None` if the repo uses alternates
/// or cannot be inspected safely, so callers never cache across external ODBs.
#[cfg(test)]
pub(crate) fn pack_dir_signature(root: &Utf8Path) -> Option<String> {
    let repo = open_isolated(root.as_std_path())?;
    pack_dir_signature_for_common_dir(repo.common_dir())
}

/// Verify that every object ID in `oids` is present in the local ODB AND stored
/// inside a packfile under `.git/objects/pack/` (not only as a loose object or
/// via alternates). When this returns `Some(true)`, the objects remain present
/// as long as `pack_dir_signature(root)` does not change.
pub(crate) fn all_objects_in_packs(root: &Utf8Path, oids: &BTreeSet<String>) -> Option<bool> {
    if oids.is_empty() {
        return Some(true);
    }
    let odb = FastLocalOdb::open(root.as_std_path())?;
    let objects_dir = odb.objects_dir();
    let has_alt = objects_dir.parent().map_or_else(
        || objects_dir.join("info").join("alternates").exists(),
        has_alternates_cached,
    );
    if has_alt {
        return Some(false);
    }
    for hex in oids {
        if hex.len() != 40 {
            return Some(false);
        }
        let id = gix::ObjectId::from_hex(hex.as_bytes()).ok()?;
        match odb.try_header(&id) {
            Ok(Some(h)) if h.kind == Kind::Blob => {}
            _ => return Some(false),
        }
        // If a loose file exists for this OID, it might not also be in a pack.
        if objects_dir.join(&hex[..2]).join(&hex[2..]).exists() {
            return Some(false);
        }
    }
    Some(true)
}

fn ls_tree_walk<O: gix::objs::Find + gix::objs::FindHeader>(
    odb: &O,
    tree_id: gix::ObjectId,
    prefix: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Option<()> {
    let mut seen = HashSet::new();
    let mut missing = Vec::new();
    ls_tree_walk_with_tombstones(
        odb,
        tree_id,
        false,
        false,
        prefix,
        out,
        &mut seen,
        &mut missing,
    )
}

#[allow(clippy::too_many_arguments)]
fn ls_tree_walk_with_tombstones<O: gix::objs::Find + gix::objs::FindHeader>(
    odb: &O,
    tree_id: gix::ObjectId,
    under_tombstones: bool,
    check_tombstones: bool,
    prefix: &mut Vec<u8>,
    out: &mut Vec<u8>,
    seen_tomb: &mut HashSet<gix::ObjectId>,
    missing_tomb: &mut Vec<String>,
) -> Option<()> {
    let mut buf = Vec::new();
    let data = match odb.try_find(&tree_id, &mut buf) {
        Ok(Some(d)) if d.kind == Kind::Tree => d,
        _ => return None,
    };
    let tree = gix::objs::TreeRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
    let base_len = prefix.len();
    for entry in tree.entries {
        prefix.truncate(base_len);
        if base_len > 0 {
            prefix.push(b'/');
        }
        prefix.extend_from_slice(entry.filename.as_ref());
        let fname: &[u8] = entry.filename.as_ref();
        if entry.mode.is_tree() {
            let child_under = under_tombstones || (base_len > 0 && fname == b"__tombstones");
            ls_tree_walk_with_tombstones(
                odb,
                entry.oid.to_owned(),
                child_under,
                check_tombstones,
                prefix,
                out,
                seen_tomb,
                missing_tomb,
            )?;
        } else {
            let oid = entry.oid.to_owned();
            if check_tombstones
                && under_tombstones
                && !entry.mode.is_commit()
                && fname == b"__deleted"
                && seen_tomb.insert(oid)
            {
                match odb.try_header(&oid) {
                    Ok(Some(h)) if h.kind == Kind::Blob => {}
                    Ok(Some(_)) | Ok(None) => {
                        missing_tomb.push(oid.to_hex().to_string());
                    }
                    Err(_) => return None,
                }
            }
            out.extend_from_slice(format_mode(entry.mode));
            out.push(b' ');
            out.extend_from_slice(format_kind(entry.mode));
            out.push(b' ');
            out.extend_from_slice(oid.to_hex().to_string().as_bytes());
            out.push(b'\t');
            out.extend_from_slice(prefix);
            out.push(0);
        }
    }
    prefix.truncate(base_len);
    Some(())
}

/// Collect blob OIDs of tombstone entries (`*/__tombstones/*`) in `tree_oid`
/// without allocating a full `ls-tree` buffer.
pub(crate) fn tombstone_blobs_in_tree(root: &Utf8Path, tree_oid: &str) -> Option<BTreeSet<String>> {
    let root_id = gix::ObjectId::from_hex(tree_oid.as_bytes()).ok()?;
    let odb = FastLocalOdb::open(root.as_std_path())?;
    let mut out = BTreeSet::new();
    tombstone_walk(&odb, root_id, false, &mut out)?;
    Some(out)
}

fn tombstone_walk<O: gix::objs::Find + gix::objs::FindHeader>(
    odb: &O,
    tree_id: gix::ObjectId,
    under_tombstones: bool,
    out: &mut BTreeSet<String>,
) -> Option<()> {
    let mut buf = Vec::new();
    let data = match odb.try_find(&tree_id, &mut buf) {
        Ok(Some(d)) if d.kind == Kind::Tree => d,
        _ => return None,
    };
    let tree = gix::objs::TreeRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
    for entry in tree.entries {
        if entry.mode.is_tree() {
            let next_tomb = under_tombstones || entry.filename.as_bytes() == b"__tombstones";
            tombstone_walk(odb, entry.oid.to_owned(), next_tomb, out)?;
        } else if under_tombstones && !entry.mode.is_commit() {
            out.insert(entry.oid.to_hex().to_string());
        }
    }
    Some(())
}

/// Git's `base_name_compare`: tree entries sort as if followed by `/`.
fn cmp_tree_entry(a_name: &[u8], a_is_tree: bool, b_name: &[u8], b_is_tree: bool) -> Ordering {
    let min_len = a_name.len().min(b_name.len());
    match a_name[..min_len].cmp(&b_name[..min_len]) {
        Ordering::Equal => {}
        ord => return ord,
    }
    let a_next = if a_name.len() > min_len {
        a_name[min_len]
    } else if a_is_tree {
        b'/'
    } else {
        0
    };
    let b_next = if b_name.len() > min_len {
        b_name[min_len]
    } else if b_is_tree {
        b'/'
    } else {
        0
    };
    a_next.cmp(&b_next)
}

#[derive(Clone)]
struct OwnedEntry {
    mode: gix::objs::tree::EntryMode,
    filename: Vec<u8>,
    oid: gix::ObjectId,
}

fn read_tree_entries<O: TreeReader>(
    odb: &O,
    tree_id: gix::ObjectId,
) -> Option<std::sync::Arc<Vec<OwnedEntry>>> {
    odb.read_tree_entries_cached(tree_id)
}

fn push_diff_record(
    out: &mut Vec<u8>,
    old_mode: &[u8],
    new_mode: &[u8],
    old_oid: &str,
    new_oid: &str,
    status: u8,
    path: &[u8],
) {
    out.push(b':');
    out.extend_from_slice(old_mode);
    out.push(b' ');
    out.extend_from_slice(new_mode);
    out.push(b' ');
    out.extend_from_slice(old_oid.as_bytes());
    out.push(b' ');
    out.extend_from_slice(new_oid.as_bytes());
    out.push(b' ');
    out.push(status);
    out.push(0);
    out.extend_from_slice(path);
    out.push(0);
}

const WALK_TREE_CACHE_MAX_ENTRIES: usize = 4096;

struct WalkTreeCache {
    trees: BoundedLru<gix::ObjectId, std::sync::Arc<Vec<OwnedEntry>>>,
}

impl Default for WalkTreeCache {
    fn default() -> Self {
        Self {
            trees: BoundedLru::new(WALK_TREE_CACHE_MAX_ENTRIES, usize::MAX),
        }
    }
}

impl WalkTreeCache {
    fn read_entries<O: TreeReader>(
        &mut self,
        odb: &O,
        tree_id: gix::ObjectId,
    ) -> Option<std::sync::Arc<Vec<OwnedEntry>>> {
        if let Some(cached) = self.trees.get_mut(&tree_id) {
            return Some(std::sync::Arc::clone(cached));
        }
        let entries = read_tree_entries(odb, tree_id)?;
        self.trees
            .insert(tree_id, std::sync::Arc::clone(&entries), 0);
        Some(entries)
    }
}

fn emit_all_in_tree<O: TreeReader>(
    odb: &O,
    tree_id: gix::ObjectId,
    added: bool,
    prefix: &mut Vec<u8>,
    out: &mut Vec<u8>,
    cache: &mut WalkTreeCache,
) -> Option<()> {
    let entries = cache.read_entries(odb, tree_id)?;
    let base_len = prefix.len();
    for e in entries.iter() {
        prefix.truncate(base_len);
        if base_len > 0 {
            prefix.push(b'/');
        }
        prefix.extend_from_slice(&e.filename);
        if e.mode.is_tree() {
            emit_all_in_tree(odb, e.oid, added, prefix, out, cache)?;
        } else {
            let mode = format_mode(e.mode);
            let oid = e.oid.to_hex().to_string();
            if added {
                push_diff_record(out, b"000000", mode, ZERO_OID, &oid, b'A', prefix);
            } else {
                push_diff_record(out, mode, b"000000", &oid, ZERO_OID, b'D', prefix);
            }
        }
    }
    prefix.truncate(base_len);
    Some(())
}

fn diff_tree_pair<O: TreeReader>(
    odb: &O,
    old_id: gix::ObjectId,
    new_id: gix::ObjectId,
    prefix: &mut Vec<u8>,
    out: &mut Vec<u8>,
    cache: &mut WalkTreeCache,
) -> Option<()> {
    if old_id == new_id {
        return Some(());
    }
    let old_entries = cache.read_entries(odb, old_id)?;
    let new_entries = cache.read_entries(odb, new_id)?;
    let base_len = prefix.len();
    let (mut i, mut j) = (0, 0);
    while i < old_entries.len() || j < new_entries.len() {
        let ord = match (old_entries.get(i), new_entries.get(j)) {
            (Some(a), Some(b)) => {
                cmp_tree_entry(&a.filename, a.mode.is_tree(), &b.filename, b.mode.is_tree())
            }
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => break,
        };
        prefix.truncate(base_len);
        match ord {
            Ordering::Less => {
                let a = &old_entries[i];
                if base_len > 0 {
                    prefix.push(b'/');
                }
                prefix.extend_from_slice(&a.filename);
                if a.mode.is_tree() {
                    emit_all_in_tree(odb, a.oid, false, prefix, out, cache)?;
                } else {
                    let oid = a.oid.to_hex().to_string();
                    push_diff_record(
                        out,
                        format_mode(a.mode),
                        b"000000",
                        &oid,
                        ZERO_OID,
                        b'D',
                        prefix,
                    );
                }
                i += 1;
            }
            Ordering::Greater => {
                let b = &new_entries[j];
                if base_len > 0 {
                    prefix.push(b'/');
                }
                prefix.extend_from_slice(&b.filename);
                if b.mode.is_tree() {
                    emit_all_in_tree(odb, b.oid, true, prefix, out, cache)?;
                } else {
                    let oid = b.oid.to_hex().to_string();
                    push_diff_record(
                        out,
                        b"000000",
                        format_mode(b.mode),
                        ZERO_OID,
                        &oid,
                        b'A',
                        prefix,
                    );
                }
                j += 1;
            }
            Ordering::Equal => {
                let a = &old_entries[i];
                let b = &new_entries[j];
                if a.mode == b.mode && a.oid == b.oid {
                    i += 1;
                    j += 1;
                    continue;
                }
                if base_len > 0 {
                    prefix.push(b'/');
                }
                prefix.extend_from_slice(&a.filename);
                match (a.mode.is_tree(), b.mode.is_tree()) {
                    (true, true) => {
                        diff_tree_pair(odb, a.oid, b.oid, prefix, out, cache)?;
                    }
                    (true, false) => {
                        emit_all_in_tree(odb, a.oid, false, prefix, out, cache)?;
                        let oid = b.oid.to_hex().to_string();
                        push_diff_record(
                            out,
                            b"000000",
                            format_mode(b.mode),
                            ZERO_OID,
                            &oid,
                            b'A',
                            prefix,
                        );
                    }
                    (false, true) => {
                        let oid = a.oid.to_hex().to_string();
                        push_diff_record(
                            out,
                            format_mode(a.mode),
                            b"000000",
                            &oid,
                            ZERO_OID,
                            b'D',
                            prefix,
                        );
                        emit_all_in_tree(odb, b.oid, true, prefix, out, cache)?;
                    }
                    (false, false) => {
                        let old_oid = a.oid.to_hex().to_string();
                        let new_oid = b.oid.to_hex().to_string();
                        let status = if a.mode.kind() != b.mode.kind()
                            && matches!(
                                (a.mode.kind(), b.mode.kind()),
                                (gix::objs::tree::EntryKind::Link, _)
                                    | (_, gix::objs::tree::EntryKind::Link)
                                    | (gix::objs::tree::EntryKind::Commit, _)
                                    | (_, gix::objs::tree::EntryKind::Commit)
                            ) {
                            b'T'
                        } else {
                            b'M'
                        };
                        push_diff_record(
                            out,
                            format_mode(a.mode),
                            format_mode(b.mode),
                            &old_oid,
                            &new_oid,
                            status,
                            prefix,
                        );
                    }
                }
                i += 1;
                j += 1;
            }
        }
    }
    prefix.truncate(base_len);
    Some(())
}

/// Produce byte-for-byte compatible output to
/// `git diff-tree -r -z --raw --no-renames --no-commit-id <old_tree> <new_tree>`.
///
/// `old_tree: None` diffs from the empty tree without requiring the empty tree
/// object to exist in the ODB. Equal subtrees are skipped in O(1). Returns
/// `None` if any required tree object is missing from the local ODB.
pub(crate) fn diff_trees_raw(
    root: &Utf8Path,
    old_tree: Option<&str>,
    new_tree: &str,
) -> Option<Vec<u8>> {
    let new_id = gix::ObjectId::from_hex(new_tree.as_bytes()).ok()?;
    let old_id = match old_tree {
        Some(t) => Some(gix::ObjectId::from_hex(t.as_bytes()).ok()?),
        None => None,
    };
    let odb = FastLocalOdb::open(root.as_std_path())?;
    let mut out = Vec::new();
    let mut prefix = Vec::new();
    let mut tree_cache = WalkTreeCache::default();
    match old_id {
        None => emit_all_in_tree(&odb, new_id, true, &mut prefix, &mut out, &mut tree_cache)?,
        Some(old) => diff_tree_pair(&odb, old, new_id, &mut prefix, &mut out, &mut tree_cache)?,
    }
    Some(out)
}

/// Resolve a commit-or-tree OID to its tree OID using `odb` (`refresh_never`).
fn resolve_to_tree<O: gix::objs::Find + gix::objs::FindHeader>(
    odb: &O,
    oid_hex: &str,
) -> Option<String> {
    let id = gix::ObjectId::from_hex(oid_hex.as_bytes()).ok()?;
    let mut buf = Vec::new();
    match odb.try_find(&id, &mut buf) {
        Ok(Some(d)) if d.kind == Kind::Tree => Some(oid_hex.to_owned()),
        Ok(Some(d)) if d.kind == Kind::Commit => {
            let commit = gix::objs::CommitRef::from_bytes(d.data, gix::hash::Kind::Sha1).ok()?;
            Some(commit.tree().to_hex().to_string())
        }
        _ => None,
    }
}

/// Diff two commits (or trees) in-process, returning raw `-z` diff-tree bytes.
pub(crate) fn diff_commits_raw(
    root: &Utf8Path,
    old_commit: Option<&str>,
    new_commit: &str,
) -> Option<Vec<u8>> {
    let odb = FastLocalOdb::open(root.as_std_path())?;
    let new_tree = resolve_to_tree(&odb, new_commit)?;
    let old_tree = match old_commit {
        Some(c) => Some(resolve_to_tree(&odb, c)?),
        None => None,
    };
    let new_id = gix::ObjectId::from_hex(new_tree.as_bytes()).ok()?;
    let old_id = match old_tree {
        Some(t) => Some(gix::ObjectId::from_hex(t.as_bytes()).ok()?),
        None => None,
    };
    let mut out = Vec::new();
    let mut prefix = Vec::new();
    let mut tree_cache = WalkTreeCache::default();
    match old_id {
        None => emit_all_in_tree(&odb, new_id, true, &mut prefix, &mut out, &mut tree_cache)?,
        Some(old) => diff_tree_pair(&odb, old, new_id, &mut prefix, &mut out, &mut tree_cache)?,
    }
    Some(out)
}

/// Equivalent of `git merge-base --is-ancestor <a> <b>` on an already-open repo.
pub(crate) fn is_ancestor_in_repo_hex(repo: &gix::Repository, a: &str, b: &str) -> Option<bool> {
    let a_id = gix::ObjectId::from_hex(a.as_bytes()).ok()?;
    let b_id = gix::ObjectId::from_hex(b.as_bytes()).ok()?;
    if has_shallow_or_grafts(repo) || has_replace_refs(repo) {
        return None;
    }
    is_ancestor_in_repo(repo, &repo.objects, a_id, b_id)
}

/// Equivalent of `git merge-base --is-ancestor <a> <b>`.
pub(crate) fn is_ancestor(root: &Utf8Path, a: &str, b: &str) -> Option<bool> {
    if let Some((git_dir, common_dir, _)) =
        lookup_known_git_and_common_dir_for_root(root.as_std_path())
        && alternates_stamp_for_common_dir(&common_dir).is_none()
        && let Some(is_anc) = is_ancestor_direct(&git_dir, &common_dir, a, b)
    {
        return Some(is_anc);
    }
    let repo = open_isolated(root.as_std_path())?;
    is_ancestor_in_repo_hex(&repo, a, b)
}

fn has_shallow_or_grafts(repo: &gix::Repository) -> bool {
    repo.is_shallow() || has_info_grafts_cached(repo.common_dir())
}

fn has_replace_refs(repo: &gix::Repository) -> bool {
    let common_dir = repo.common_dir();
    if has_reftable_cached(common_dir) {
        let Ok(platform) = repo.references() else {
            return true;
        };
        let Ok(mut iter) = platform.prefixed("refs/replace/") else {
            return true;
        };
        return iter.next().is_some();
    }
    if has_loose_replace_refs_cached(common_dir)
        || (repo.git_dir() != common_dir && has_loose_replace_refs_cached(repo.git_dir()))
    {
        return true;
    }
    match read_packed_refs_cached(common_dir) {
        Some(packed) => packed.has_replace,
        None => true,
    }
}

fn is_ancestor_in_repo(
    repo: &gix::Repository,
    odb: &gix::OdbHandle,
    a_id: gix::ObjectId,
    b_id: gix::ObjectId,
) -> Option<bool> {
    // Verify both commits are present locally first so `merge_base` never
    // triggers unexpected errors on missing objects.
    match (odb.try_header(&a_id), odb.try_header(&b_id)) {
        (Ok(Some(ha)), Ok(Some(hb))) if ha.kind == Kind::Commit && hb.kind == Kind::Commit => {}
        _ => return None,
    }
    if a_id == b_id {
        return Some(true);
    }
    // Fast path: walk up to 8 linear single-parent hops from `b` before
    // constructing a merge-base graph (covers normal 1–2 hop incremental
    // metadata commits such as `prune` -> `serialize_checked`).
    let mut buf = Vec::new();
    let mut cur = b_id;
    for _ in 0..8 {
        buf.clear();
        let Ok(Some(data)) = odb.try_find(&cur, &mut buf) else {
            break;
        };
        if data.kind != Kind::Commit {
            break;
        }
        let Ok(c) = gix::objs::CommitRef::from_bytes(data.data, gix::hash::Kind::Sha1) else {
            break;
        };
        let mut parents = c.parents();
        let Some(first) = parents.next() else {
            return Some(false);
        };
        if first == a_id {
            return Some(true);
        }
        if let Some(second) = parents.next() {
            if second == a_id || parents.any(|p| p == a_id) {
                return Some(true);
            }
            break;
        }
        cur = first;
    }
    match repo.merge_base(a_id, b_id) {
        Ok(base) => Some(base.detach() == a_id),
        Err(gix::repository::merge_base::Error::NotFound { .. }) => Some(false),
        Err(_) => None,
    }
}

fn dir_is_non_empty(path: &Path) -> bool {
    match std::fs::read_dir(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Ok(mut it) => it.next().is_some(),
        Err(_) => true,
    }
}

fn direct_dag_safe(git_dir: &Path, common_dir: &Path) -> Option<()> {
    if has_scrubbed_git_env() || has_reftable_or_non_empty_shallow(common_dir)? {
        return None;
    }
    if has_info_grafts_cached(common_dir) {
        return None;
    }
    if has_loose_replace_refs_cached(common_dir)
        || (git_dir != common_dir && has_loose_replace_refs_cached(git_dir))
    {
        return None;
    }
    let packed = read_packed_refs_cached(common_dir)?;
    if packed.has_replace {
        return None;
    }
    Some(())
}

#[allow(clippy::too_many_arguments)]
fn read_commit_parents_cached(
    common_dir: &Path,
    objects_dir: &Path,
    pack_reader: &mut Option<PackCommitHeaderReader>,
    loose_inflate: &mut gix::zlib::Decompress,
    loose_in: &mut Vec<u8>,
    loose_out: &mut Vec<u8>,
    id: gix::ObjectId,
    out: &mut Vec<gix::ObjectId>,
) -> bool {
    out.clear();
    if let Some(parents) = odb_cache_get_commit_parents(common_dir, id) {
        out.extend_from_slice(parents.as_ref());
        return true;
    }
    if let Some((Kind::Commit, raw)) = scoped_object_get(common_dir, &id)
        && let Ok(c) = gix::objs::CommitRef::from_bytes(raw.as_ref(), gix::hash::Kind::Sha1)
    {
        out.extend(c.parents());
        odb_cache_put_commit_parents(common_dir, id, Some(c.tree()), out);
        return true;
    }
    if let Some(r) = pack_reader.as_mut()
        && let Some(tree_opt) = r.read_commit_parents(id, out)
    {
        odb_cache_put_commit_parents(common_dir, id, tree_opt, out);
        return true;
    }
    if let Some(tree_opt) =
        read_loose_commit_parents(objects_dir, id, loose_inflate, loose_in, loose_out, out)
    {
        odb_cache_put_commit_parents(common_dir, id, tree_opt, out);
        return true;
    }
    false
}

/// Direct path-based `git merge-base --is-ancestor <a> <b>` without opening
/// `gix::Repository`: handles both linear ancestry AND bounded diverged DAGs
/// (`<= 256` commits from `b`) via `ODB_OBJ_CACHE` + `REPO_SCOPE` +
/// `PACK_CACHE` + loose commit reads.
fn is_ancestor_direct(git_dir: &Path, common_dir: &Path, a: &str, b: &str) -> Option<bool> {
    const MAX_WALK_COMMITS: usize = 256;
    direct_dag_safe(git_dir, common_dir)?;
    let a_id = gix::ObjectId::from_hex(a.as_bytes()).ok()?;
    let b_id = gix::ObjectId::from_hex(b.as_bytes()).ok()?;
    if a_id == b_id {
        return (has_commit_object_direct(common_dir, a) == Some(true)).then_some(true);
    }
    let objects_dir = common_dir.join("objects");
    let mut pack_reader = PackCommitHeaderReader::open(&objects_dir);
    let mut loose_inflate = gix::zlib::Decompress::new();
    let mut loose_in = Vec::with_capacity(512);
    let mut loose_out = Vec::with_capacity(512);
    let mut a_parents = Vec::with_capacity(4);
    if !read_commit_parents_cached(
        common_dir,
        &objects_dir,
        &mut pack_reader,
        &mut loose_inflate,
        &mut loose_in,
        &mut loose_out,
        a_id,
        &mut a_parents,
    ) {
        return None;
    }
    let mut b_parents = Vec::with_capacity(4);
    if !read_commit_parents_cached(
        common_dir,
        &objects_dir,
        &mut pack_reader,
        &mut loose_inflate,
        &mut loose_in,
        &mut loose_out,
        b_id,
        &mut b_parents,
    ) {
        return None;
    }

    let mut visited: gix::hashtable::HashSet = gix::hashtable::HashSet::default();
    let mut queue = std::collections::VecDeque::new();
    visited.insert(b_id);
    for &p in &b_parents {
        if p == a_id {
            return Some(true);
        }
        if visited.insert(p) {
            queue.push_back(p);
        }
    }
    let mut steps = 0usize;
    let mut parents = Vec::with_capacity(4);
    while let Some(cur) = queue.pop_front() {
        if steps >= MAX_WALK_COMMITS {
            return None;
        }
        steps += 1;
        if !read_commit_parents_cached(
            common_dir,
            &objects_dir,
            &mut pack_reader,
            &mut loose_inflate,
            &mut loose_in,
            &mut loose_out,
            cur,
            &mut parents,
        ) {
            return None;
        }
        for &p in &parents {
            if p == a_id {
                return Some(true);
            }
            if visited.insert(p) {
                queue.push_back(p);
            }
        }
    }
    Some(false)
}

/// Direct path-based `git merge-base <a> <b>` fast path without opening a
/// `gix::Repository`: handles `a == b`, bounded ancestor/descendant checks,
/// and bounded diverged single-LCA DAGs (`<= 256` commits per side) via
/// `ODB_OBJ_CACHE` + `REPO_SCOPE` + `PACK_CACHE` + loose commit reads,
/// falling back to `None` (`gix_repo`) for large histories, criss-cross
/// merges, or shallow/grafted/replace repos.
pub(crate) fn merge_base_direct(
    git_dir: &Path,
    common_dir: &Path,
    a: &str,
    b: &str,
) -> Option<Option<String>> {
    const MAX_WALK_COMMITS: usize = 256;
    direct_dag_safe(git_dir, common_dir)?;
    let a_id = gix::ObjectId::from_hex(a.as_bytes()).ok()?;
    let b_id = gix::ObjectId::from_hex(b.as_bytes()).ok()?;
    if a_id == b_id {
        return (has_commit_object_direct(common_dir, a) == Some(true)).then(|| Some(a.to_owned()));
    }
    let objects_dir = common_dir.join("objects");
    let mut pack_reader = PackCommitHeaderReader::open(&objects_dir);
    let mut loose_inflate = gix::zlib::Decompress::new();
    let mut loose_in = Vec::with_capacity(512);
    let mut loose_out = Vec::with_capacity(512);

    let mut a_parents = Vec::with_capacity(4);
    if !read_commit_parents_cached(
        common_dir,
        &objects_dir,
        &mut pack_reader,
        &mut loose_inflate,
        &mut loose_in,
        &mut loose_out,
        a_id,
        &mut a_parents,
    ) {
        return None;
    }
    let mut b_parents = Vec::with_capacity(4);
    if !read_commit_parents_cached(
        common_dir,
        &objects_dir,
        &mut pack_reader,
        &mut loose_inflate,
        &mut loose_in,
        &mut loose_out,
        b_id,
        &mut b_parents,
    ) {
        return None;
    }

    // Collect full bounded ancestor closure + parent edges for one side.
    // Returns `Some(Ok(()))` if `target` was reached directly, `Some(Err(set))`
    // if the entire ancestor closure finished within `MAX_WALK_COMMITS` without
    // reaching `target`, or `None` if the cap was hit or a commit was missing.
    let mut edges: HashMap<gix::ObjectId, Vec<gix::ObjectId>> = HashMap::new();
    edges.insert(a_id, a_parents.clone());
    edges.insert(b_id, b_parents.clone());

    let mut collect_ancestors = |start: gix::ObjectId,
                                 initial_parents: &[gix::ObjectId],
                                 target: gix::ObjectId,
                                 edges: &mut HashMap<gix::ObjectId, Vec<gix::ObjectId>>|
     -> Option<Result<(), gix::hashtable::HashSet>> {
        let mut visited: gix::hashtable::HashSet = gix::hashtable::HashSet::default();
        let mut queue = std::collections::VecDeque::new();
        visited.insert(start);
        for &p in initial_parents {
            if p == target {
                return Some(Ok(()));
            }
            if visited.insert(p) {
                queue.push_back(p);
            }
        }
        let mut steps = 0usize;
        let mut parents = Vec::with_capacity(4);
        while let Some(cur) = queue.pop_front() {
            if steps >= MAX_WALK_COMMITS {
                return None;
            }
            steps += 1;
            if let Some(cached_p) = edges.get(&cur) {
                for &p in cached_p {
                    if p == target {
                        return Some(Ok(()));
                    }
                    if visited.insert(p) {
                        queue.push_back(p);
                    }
                }
                continue;
            }
            if !read_commit_parents_cached(
                common_dir,
                &objects_dir,
                &mut pack_reader,
                &mut loose_inflate,
                &mut loose_in,
                &mut loose_out,
                cur,
                &mut parents,
            ) {
                return None;
            }
            edges.insert(cur, parents.clone());
            for &p in &parents {
                if p == target {
                    return Some(Ok(()));
                }
                if visited.insert(p) {
                    queue.push_back(p);
                }
            }
        }
        Some(Err(visited))
    };

    let anc_a = match collect_ancestors(a_id, &a_parents, b_id, &mut edges) {
        Some(Ok(())) => return Some(Some(b.to_owned())),
        Some(Err(set)) => Some(set),
        None => None,
    };
    let anc_b = match collect_ancestors(b_id, &b_parents, a_id, &mut edges) {
        Some(Ok(())) => return Some(Some(a.to_owned())),
        Some(Err(set)) => Some(set),
        None => None,
    };

    let (Some(anc_a), Some(anc_b)) = (anc_a, anc_b) else {
        return None;
    };
    let common: Vec<gix::ObjectId> = anc_a
        .iter()
        .copied()
        .filter(|id| anc_b.contains(id))
        .collect();
    if common.is_empty() {
        return Some(None);
    }
    if common.len() == 1 {
        return Some(Some(common[0].to_hex().to_string()));
    }
    // Any common ancestor that is a strict ancestor of another common ancestor
    // is dominated and cannot be a lowest common ancestor (merge base).
    let mut dominated: gix::hashtable::HashSet = gix::hashtable::HashSet::default();
    let mut stack: Vec<gix::ObjectId> = Vec::new();
    for &c in &common {
        if dominated.contains(&c) {
            continue;
        }
        if let Some(ps) = edges.get(&c) {
            stack.extend_from_slice(ps);
        }
        while let Some(cur) = stack.pop() {
            if !dominated.insert(cur) {
                continue;
            }
            if let Some(ps) = edges.get(&cur) {
                stack.extend_from_slice(ps);
            }
        }
    }
    let mut lcas = common.into_iter().filter(|c| !dominated.contains(c));
    let first = lcas.next()?;
    if lcas.next().is_some() {
        // Criss-cross merge with multiple merge-bases: defer tie-breaking to gix/git.
        return None;
    }
    Some(Some(first.to_hex().to_string()))
}

/// Equivalent of `git merge-base <a> <b>` on an already-open repo.
pub(crate) fn merge_base_in_repo(
    repo: &gix::Repository,
    a: &str,
    b: &str,
) -> Option<Option<String>> {
    let a_id = gix::ObjectId::from_hex(a.as_bytes()).ok()?;
    let b_id = gix::ObjectId::from_hex(b.as_bytes()).ok()?;
    if has_shallow_or_grafts(repo) || has_replace_refs(repo) {
        return None;
    }
    let odb = &repo.objects;
    match (odb.try_header(&a_id), odb.try_header(&b_id)) {
        (Ok(Some(ha)), Ok(Some(hb))) if ha.kind == Kind::Commit && hb.kind == Kind::Commit => {}
        _ => return None,
    }
    if a_id == b_id {
        return Some(Some(a.to_owned()));
    }
    match repo.merge_base(a_id, b_id) {
        Ok(base) => Some(Some(base.detach().to_hex().to_string())),
        Err(gix::repository::merge_base::Error::NotFound { .. }) => Some(None),
        Err(_) => None,
    }
}

/// Equivalent of `git merge-base <a> <b>`.
pub(crate) fn merge_base(root: &Utf8Path, a: &str, b: &str) -> Option<Option<String>> {
    if let Some((git_dir, common_dir, _)) =
        lookup_known_git_and_common_dir_for_root(root.as_std_path())
        && alternates_stamp_for_common_dir(&common_dir).is_none()
        && let Some(res) = merge_base_direct(&git_dir, &common_dir, a, b)
    {
        return Some(res);
    }
    let repo = open_isolated(root.as_std_path())?;
    merge_base_in_repo(&repo, a, b)
}

/// Parse only the `parent <40-hex>\n` header lines from a raw SHA-1 commit
/// object, avoiding full author/committer/message parsing during commit walks.
fn parse_commit_parents_fast(raw: &[u8], out: &mut Vec<gix::ObjectId>) -> Option<()> {
    out.clear();
    // Commit objects always start with `tree <40-hex>\n`.
    if raw.len() < 46 || !raw.starts_with(b"tree ") || raw[45] != b'\n' {
        return None;
    }
    let mut rest = &raw[46..];
    while let Some(after) = rest.strip_prefix(b"parent ") {
        if after.len() < 41 || after[40] != b'\n' {
            return None;
        }
        out.push(gix::ObjectId::from_hex(&after[..40]).ok()?);
        rest = &after[41..];
    }
    Some(())
}

/// Count commits reachable from `commit_oid` (`git rev-list --count <commit>`),
/// without ever lazy fetching. Returns `None` if any reachable commit is
/// missing or unreadable so the caller falls back to `git rev-list`.
pub(crate) fn rev_list_count(root: &Utf8Path, commit_oid: &str) -> Option<u64> {
    let start = gix::ObjectId::from_hex(commit_oid.as_bytes()).ok()?;
    let odb = FastLocalOdb::open(root.as_std_path())?;
    let mut buf = Vec::new();
    let mut parents = Vec::with_capacity(2);

    // Fast path for the common linear single-parent chain: walk without
    // allocating a HashSet until a merge commit is encountered.
    let mut cur = start;
    let mut linear_count = 0u64;
    let merge_start: Option<(gix::ObjectId, Vec<gix::ObjectId>)> = loop {
        buf.clear();
        match odb.try_find(&cur, &mut buf) {
            Ok(Some(data)) if data.kind == Kind::Commit => {
                parse_commit_parents_fast(data.data, &mut parents)?;
                linear_count += 1;
                match parents.as_slice() {
                    [] => return Some(linear_count),
                    [p] => cur = *p,
                    _ => break Some((cur, std::mem::take(&mut parents))),
                }
            }
            _ => return None,
        }
    };

    let (merge_id, merge_parents) = merge_start?;
    // Because git commit DAGs are acyclic, none of the `linear_count - 1`
    // strict descendants of `merge_id` can be reached from `merge_id`'s
    // parents; we only need to deduplicate the subgraph rooted at `merge_id`.
    let mut seen: HashSet<gix::ObjectId> = HashSet::new();
    seen.insert(merge_id);
    let mut stack = merge_parents;
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        buf.clear();
        match odb.try_find(&id, &mut buf) {
            Ok(Some(data)) if data.kind == Kind::Commit => {
                parse_commit_parents_fast(data.data, &mut parents)?;
                for &parent in &parents {
                    if !seen.contains(&parent) {
                        stack.push(parent);
                    }
                }
            }
            _ => return None,
        }
    }
    Some((linear_count - 1) + seen.len() as u64)
}

/// Count commits in `exclude..include`, stopping early once `count > limit`.
pub(crate) fn rev_list_count_range(
    root: &Utf8Path,
    exclude: &str,
    include: &str,
    limit: u64,
) -> Option<u64> {
    let exc_id = gix::ObjectId::from_hex(exclude.as_bytes()).ok()?;
    let inc_id = gix::ObjectId::from_hex(include.as_bytes()).ok()?;
    let odb = FastLocalOdb::open(root.as_std_path())?;
    match (odb.try_header(&exc_id), odb.try_header(&inc_id)) {
        (Ok(Some(h1)), Ok(Some(h2))) if h1.kind == Kind::Commit && h2.kind == Kind::Commit => {}
        _ => return None,
    }
    if exc_id == inc_id {
        return Some(0);
    }
    // Fast path for the common linear single-parent chain `exc_id -> ... -> inc_id`.
    {
        let mut buf = Vec::new();
        let mut cur = inc_id;
        let mut steps = 0u64;
        loop {
            buf.clear();
            let Ok(Some(d)) = odb.try_find(&cur, &mut buf) else {
                break;
            };
            if d.kind != Kind::Commit {
                return None;
            }
            let Ok(commit) = gix::objs::CommitRef::from_bytes(d.data, gix::hash::Kind::Sha1) else {
                return None;
            };
            steps += 1;
            let mut parents = commit.parents();
            let Some(p1) = parents.next() else {
                break;
            };
            if parents.next().is_some() {
                break;
            }
            if p1 == exc_id {
                return Some(steps);
            }
            if steps > limit {
                break;
            }
            cur = p1;
        }
    }
    let repo = open_isolated(root.as_std_path())?;
    let walk = repo.rev_walk([inc_id]).with_hidden([exc_id]).all().ok()?;
    let mut count = 0u64;
    for item in walk {
        item.ok()?;
        count += 1;
        if count > limit {
            return Some(count);
        }
    }
    Some(count)
}

/// For a single-commit step (`pushed`'s only parent is `tip`), return every
/// tree or blob OID reachable from `pushed` that is not shared with `tip` and
/// is missing from the local ODB (matching `git rev-list --objects
/// --missing=print --no-object-names <pushed> --not <tip>`).
///
/// Returns `None` if `pushed` is not a direct single-parent child of `tip` or
/// if the ODB cannot be inspected cleanly (caller falls back to `git rev-list`).
pub(crate) fn missing_objects_direct_child(
    root: &Utf8Path,
    tip: &str,
    pushed: &str,
) -> Option<Vec<String>> {
    let tip_id = gix::ObjectId::from_hex(tip.as_bytes()).ok()?;
    let pushed_id = gix::ObjectId::from_hex(pushed.as_bytes()).ok()?;
    let odb = FastLocalOdb::open(root.as_std_path())?;
    let mut buf = Vec::new();
    let pushed_tree = {
        let pushed_data = match odb.try_find(&pushed_id, &mut buf) {
            Ok(Some(d)) if d.kind == Kind::Commit => d,
            _ => return None,
        };
        let pushed_commit =
            gix::objs::CommitRef::from_bytes(pushed_data.data, gix::hash::Kind::Sha1).ok()?;
        let mut parents = pushed_commit.parents();
        if parents.next() != Some(tip_id) || parents.next().is_some() {
            return None;
        }
        pushed_commit.tree()
    };
    buf.clear();
    let tip_tree = {
        let tip_data = match odb.try_find(&tip_id, &mut buf) {
            Ok(Some(d)) if d.kind == Kind::Commit => d,
            _ => return None,
        };
        let tip_commit =
            gix::objs::CommitRef::from_bytes(tip_data.data, gix::hash::Kind::Sha1).ok()?;
        tip_commit.tree()
    };

    let mut missing = BTreeSet::new();
    let mut visited_trees = HashSet::new();
    collect_missing_diff_objects(
        &odb,
        Some(tip_tree),
        pushed_tree,
        &mut visited_trees,
        &mut missing,
    )?;
    Some(missing.into_iter().collect())
}

fn collect_missing_subtree_objects<O: TreeReader>(
    odb: &O,
    tree_id: gix::ObjectId,
    visited_trees: &mut HashSet<gix::ObjectId>,
    missing: &mut BTreeSet<String>,
) -> Option<()> {
    if !visited_trees.insert(tree_id) {
        return Some(());
    }
    let Some(entries) = read_tree_entries(odb, tree_id) else {
        match odb.try_header(&tree_id) {
            Ok(None) => {
                missing.insert(tree_id.to_hex().to_string());
                return Some(());
            }
            _ => return None,
        }
    };
    for e in entries.iter() {
        if e.mode.is_tree() {
            collect_missing_subtree_objects(odb, e.oid, visited_trees, missing)?;
        } else if !e.mode.is_commit() {
            match odb.try_header(&e.oid) {
                Ok(Some(_)) => {}
                Ok(None) => {
                    missing.insert(e.oid.to_hex().to_string());
                }
                Err(_) => return None,
            }
        }
    }
    Some(())
}

fn collect_missing_diff_objects<O: TreeReader>(
    odb: &O,
    old_tree: Option<gix::ObjectId>,
    new_tree: gix::ObjectId,
    visited_trees: &mut HashSet<gix::ObjectId>,
    missing: &mut BTreeSet<String>,
) -> Option<()> {
    if old_tree == Some(new_tree) {
        return Some(());
    }
    let Some(old_id) = old_tree else {
        return collect_missing_subtree_objects(odb, new_tree, visited_trees, missing);
    };
    let old_entries = read_tree_entries(odb, old_id)?;
    let Some(new_entries) = read_tree_entries(odb, new_tree) else {
        match odb.try_header(&new_tree) {
            Ok(None) => {
                missing.insert(new_tree.to_hex().to_string());
                return Some(());
            }
            _ => return None,
        }
    };
    let (mut i, mut j) = (0, 0);
    while j < new_entries.len() {
        let ord = match old_entries.get(i) {
            Some(a) => cmp_tree_entry(
                &a.filename,
                a.mode.is_tree(),
                &new_entries[j].filename,
                new_entries[j].mode.is_tree(),
            ),
            None => Ordering::Greater,
        };
        match ord {
            Ordering::Less => {
                i += 1;
            }
            Ordering::Greater => {
                let b = &new_entries[j];
                if b.mode.is_tree() {
                    collect_missing_subtree_objects(odb, b.oid, visited_trees, missing)?;
                } else if !b.mode.is_commit() {
                    match odb.try_header(&b.oid) {
                        Ok(Some(_)) => {}
                        Ok(None) => {
                            missing.insert(b.oid.to_hex().to_string());
                        }
                        Err(_) => return None,
                    }
                }
                j += 1;
            }
            Ordering::Equal => {
                let a = &old_entries[i];
                let b = &new_entries[j];
                if a.oid != b.oid {
                    if b.mode.is_tree() {
                        let sub_old = a.mode.is_tree().then_some(a.oid);
                        collect_missing_diff_objects(odb, sub_old, b.oid, visited_trees, missing)?;
                    } else if !b.mode.is_commit() {
                        match odb.try_header(&b.oid) {
                            Ok(Some(_)) => {}
                            Ok(None) => {
                                missing.insert(b.oid.to_hex().to_string());
                            }
                            Err(_) => return None,
                        }
                    }
                }
                i += 1;
                j += 1;
            }
        }
    }
    Some(())
}

/// Direct loose-first resolution of `HEAD` to its raw target OID without
/// going through `gix-ref`'s `packed-refs` stat on every call.
///
/// Returns `Some(Ok(oid))` on a valid target OID, `Some(Err(()))` on an unborn
/// branch, or `None` to fall back to `gix-ref` (e.g. reftable or chained symref).
fn resolve_head_oid_direct(git_dir: &Path, common_dir: &Path) -> Option<Result<gix::ObjectId, ()>> {
    let head_raw = read_head_raw_cached(git_dir)?;
    let head_trimmed = head_raw.trim_end_matches(['\r', '\n']);
    if head_trimmed.len() == 40 {
        let oid = gix::ObjectId::from_hex(head_trimmed.as_bytes()).ok()?;
        return Some(Ok(oid));
    }
    let refname = head_trimmed.strip_prefix("ref:")?.trim();
    // Reftable repositories always store the sentinel `ref: refs/heads/.invalid`
    // in `HEAD`; fall back to `gix-ref` when that sentinel is seen.
    if refname == "refs/heads/.invalid" {
        return None;
    }
    let allowed = if git_dir == common_dir {
        refname.starts_with("refs/")
    } else {
        refname.starts_with("refs/heads/")
    };
    if !allowed || refname.contains("..") || refname.contains('\\') {
        return None;
    }
    match read_loose_ref_oid_cached(common_dir, refname)? {
        Ok(oid) => Some(Ok(oid)),
        Err(std::io::ErrorKind::NotFound) => {
            let packed = read_packed_refs_cached(common_dir)?;
            match packed.refs.get(refname) {
                Some(&oid) => Some(Ok(oid)),
                None => Some(Err(())),
            }
        }
        Err(_) => None,
    }
}

/// True iff this thread already verified `<common_dir>` has no active
/// `objects/info/alternates`, ensuring `ODB_OBJ_CACHE` never caches
/// alternate-only objects that would become stale if `alternates` is removed.
fn odb_known_without_alternates(common_dir: &Path) -> bool {
    ISOLATED_REPO_CACHE.with(|cell| {
        cell.borrow()
            .iter()
            .rev()
            .find(|e| {
                e.common_dir == common_dir
                    && (e.repo.is_some() || e.odb.is_some() || e.local_odb.is_some())
            })
            .is_some_and(|e| e.odb_alternates_stamp.is_none())
    })
}

/// Peel `oid` (following annotated tags if any) to `(commit_id, tree_id)`
/// using the bounded content-addressed `ODB_OBJ_CACHE` so repeated reads of
/// the same commit (e.g. `HEAD` / `base` across `resolve`, `head_tree`,
/// `tree_of`, `show_file`, `show_files`) pay one `try_find` instead of 15+.
fn peel_to_commit_and_tree_cached(
    common_dir: &Path,
    odb: &gix::OdbHandle,
    mut id: gix::ObjectId,
    buf: &mut Vec<u8>,
) -> Option<Option<(gix::ObjectId, gix::ObjectId)>> {
    if let Some(tree_id) = odb_cache_get_commit_tree(common_dir, id) {
        return Some(Some((id, tree_id)));
    }
    let cache_ok = odb_known_without_alternates(common_dir);
    for _ in 0..16 {
        buf.clear();
        let data = match odb.try_find(&id, buf) {
            Ok(Some(d)) => d,
            Ok(None) => return Some(None),
            Err(_) => return None,
        };
        match data.kind {
            Kind::Commit => {
                let commit =
                    gix::objs::CommitRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
                let tree_id = commit.tree();
                if cache_ok {
                    odb_cache_put_commit_tree(common_dir, id, tree_id);
                }
                return Some(Some((id, tree_id)));
            }
            Kind::Tag => {
                let tag = gix::objs::TagRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
                id = tag.target();
                if let Some(tree_id) = odb_cache_get_commit_tree(common_dir, id) {
                    return Some(Some((id, tree_id)));
                }
            }
            Kind::Tree | Kind::Blob => return Some(None),
        }
    }
    Some(None)
}

fn read_tree_entries_cached(
    common_dir: &Path,
    odb: &gix::OdbHandle,
    tree_id: gix::ObjectId,
) -> Option<std::sync::Arc<Vec<OwnedEntry>>> {
    if let Some(cached) = odb_cache_get_tree(common_dir, tree_id) {
        return Some(cached);
    }
    let mut buf = Vec::new();
    let data = match odb.try_find(&tree_id, &mut buf) {
        Ok(Some(d)) if d.kind == Kind::Tree => d,
        _ => return None,
    };
    let raw_len = data.data.len();
    let tree = gix::objs::TreeRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
    let entries = std::sync::Arc::new(
        tree.entries
            .into_iter()
            .map(|e| OwnedEntry {
                mode: e.mode,
                filename: e.filename.to_vec(),
                oid: e.oid.to_owned(),
            })
            .collect::<Vec<_>>(),
    );
    if raw_len <= ODB_OBJ_CACHE_MAX_TREE_BYTES && odb_known_without_alternates(common_dir) {
        odb_cache_put_tree(common_dir, tree_id, std::sync::Arc::clone(&entries));
    }
    Some(entries)
}

/// Resolve `HEAD` to its commit OID in `odb` (`refresh_never`).
///
/// Returns `Some(Ok(id))` on a valid commit, `Some(Err(()))` on an unborn
/// branch (dangling symref -> `GitError::NoCommits`), or `None` to fall back.
fn resolve_head_commit_in_repo(
    repo: &gix::Repository,
    odb: &gix::OdbHandle,
    buf: &mut Vec<u8>,
) -> Option<Result<gix::ObjectId, ()>> {
    let target = match resolve_head_oid_direct(repo.git_dir(), repo.common_dir()) {
        Some(Ok(id)) => id,
        Some(Err(())) => return Some(Err(())),
        None => {
            let r = match repo.try_find_reference("HEAD") {
                Ok(Some(r)) => r,
                _ => return None,
            };
            let Some(t) = resolve_ref_target(repo, r).ok()? else {
                return Some(Err(()));
            };
            t
        }
    };
    peel_to_commit_and_tree_cached(repo.common_dir(), odb, target, buf)?.map(|(cid, _)| Ok(cid))
}

/// Resolve `HEAD^{commit}` in-process on an already-open repo.
///
/// `Some(Ok(oid))` = commit OID, `Some(Err(()))` = unborn HEAD (`NoCommits`),
/// `None` = fall back to `git`.
pub(crate) fn head_commit_in_repo(repo: &gix::Repository) -> Option<Result<String, ()>> {
    let mut buf = Vec::new();
    match resolve_head_commit_in_repo(repo, &repo.objects, &mut buf)? {
        Ok(id) => Some(Ok(id.to_hex().to_string())),
        Err(()) => Some(Err(())),
    }
}

/// Resolve `HEAD^{commit}` in-process.
///
/// `Some(Ok(oid))` = commit OID, `Some(Err(()))` = unborn HEAD (`NoCommits`),
/// `None` = fall back to `git`.
#[allow(dead_code)]
pub(crate) fn head_commit(root: &Utf8Path) -> Option<Result<String, ()>> {
    let repo = open_isolated(root.as_std_path())?;
    head_commit_in_repo(&repo)
}

/// Read the tree OID of `commit_id` from `odb`, verifying the tree header is
/// present locally.
fn commit_tree_id_in_odb(
    common_dir: &Path,
    odb: &gix::OdbHandle,
    commit_id: gix::ObjectId,
    buf: &mut Vec<u8>,
) -> Option<gix::ObjectId> {
    let (_, tree_id) = peel_to_commit_and_tree_cached(common_dir, odb, commit_id, buf)??;
    if odb_cache_get_tree(common_dir, tree_id).is_some() {
        return Some(tree_id);
    }
    match odb.try_header(&tree_id) {
        Ok(Some(h)) if h.kind == Kind::Tree => Some(tree_id),
        _ => None,
    }
}

/// Resolve `HEAD^{tree}` in-process on an already-open repo.
pub(crate) fn head_tree_in_repo(repo: &gix::Repository) -> Option<String> {
    let odb = &repo.objects;
    let mut buf = Vec::new();
    let head_id = resolve_head_commit_in_repo(repo, odb, &mut buf)?.ok()?;
    let tree_id = commit_tree_id_in_odb(repo.common_dir(), odb, head_id, &mut buf)?;
    Some(tree_id.to_hex().to_string())
}

/// Resolve `HEAD^{tree}` in-process.
#[allow(dead_code)]
pub(crate) fn head_tree(root: &Utf8Path) -> Option<String> {
    let repo = open_isolated(root.as_std_path())?;
    head_tree_in_repo(&repo)
}

const REPO_ID_CACHE_VERSION: &str = "v1";
const REPO_ID_CACHE_MAX_ENTRIES: usize = 64;
const XDG_REPO_ID_CACHE_MAX_ENTRIES: usize = 256;
const REPO_ID_CACHE_MAX_BYTES: usize = 64 * 1024;

fn is_lower_hex_sha1(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Resolve the user-level XDG cache file (`$XDG_CACHE_HOME/vci/repo-id`, or
/// `$HOME/.cache/vci/repo-id` on Unix / `$LOCALAPPDATA/vci/repo-id` on Windows).
///
/// Entries are keyed by full 40-char SHA-1 commit OID (`head_oid -> min_root_oid`),
/// which cryptographically binds the ancestor DAG in non-shallow, non-grafted,
/// non-replace repositories, making sharing safe across clones and worktrees.
/// Rejects relative paths and paths inside the repository or its git directories
/// so untrusted or in-tree cache dirs are never used.
fn xdg_repo_id_cache_path(common_dir: &Path, git_dir: Option<&Path>) -> Option<std::path::PathBuf> {
    let xdg = std::env::var_os("XDG_CACHE_HOME");
    #[cfg(windows)]
    let home = std::env::var_os("LOCALAPPDATA");
    #[cfg(not(windows))]
    let home = std::env::var_os("HOME");
    xdg_repo_id_cache_path_from(xdg.as_deref(), home.as_deref(), common_dir, git_dir)
}

fn xdg_repo_id_cache_path_from(
    xdg_cache_home: Option<&std::ffi::OsStr>,
    home_or_localappdata: Option<&std::ffi::OsStr>,
    common_dir: &Path,
    git_dir: Option<&Path>,
) -> Option<std::path::PathBuf> {
    let base = if let Some(xdg) = xdg_cache_home {
        let p = std::path::PathBuf::from(xdg);
        if p.as_os_str().is_empty() || !p.is_absolute() {
            return None;
        }
        p
    } else {
        #[cfg(windows)]
        let fallback = home_or_localappdata
            .filter(|h| !h.is_empty())
            .map(std::path::PathBuf::from);
        #[cfg(not(windows))]
        let fallback = home_or_localappdata
            .filter(|h| !h.is_empty())
            .map(|h| std::path::PathBuf::from(h).join(".cache"));
        let p = fallback?;
        if !p.is_absolute() {
            return None;
        }
        p
    };
    let candidate = base.join("vci").join("repo-id");
    // Reject caches placed inside the repo worktree, git_dir, or common_dir.
    if candidate.starts_with(common_dir) || git_dir.is_some_and(|gd| candidate.starts_with(gd)) {
        return None;
    }
    if common_dir.file_name() == Some(std::ffi::OsStr::new(".git"))
        && let Some(worktree) = common_dir.parent()
        && candidate.starts_with(worktree)
    {
        return None;
    }
    Some(candidate)
}

/// Read a `repo-id` cache file up to `max_entries`. Opens directly without a
/// pre-open `statx`, validates regular-file & size via `fstat`, and reads into
/// a pre-sized buffer. Returns an empty vector on missing, unreadable,
/// non-regular, oversized, or malformed/corrupted files so callers fail closed
/// and recompute cleanly.
fn read_repo_id_cache_bounded(
    path: &Path,
    max_entries: usize,
) -> Vec<(gix::ObjectId, gix::ObjectId)> {
    use std::io::Read as _;
    let Ok(mut f) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = f.metadata() else {
        return Vec::new();
    };
    if !meta.is_file() || meta.len() as usize > REPO_ID_CACHE_MAX_BYTES {
        return Vec::new();
    }
    let len = meta.len() as usize;
    let mut bytes = Vec::with_capacity(len.saturating_add(1));
    if f.read_to_end(&mut bytes).is_err() {
        return Vec::new();
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Vec::new();
    };
    let mut lines = text.lines();
    if lines.next() != Some(REPO_ID_CACHE_VERSION) {
        return Vec::new();
    }
    let mut entries = Vec::new();
    let mut seen: HashMap<gix::ObjectId, gix::ObjectId> = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((head_hex, root_hex)) = line.split_once(' ') else {
            return Vec::new();
        };
        if !is_lower_hex_sha1(head_hex) || !is_lower_hex_sha1(root_hex) {
            return Vec::new();
        }
        let (Ok(head), Ok(root)) = (
            gix::ObjectId::from_hex(head_hex.as_bytes()),
            gix::ObjectId::from_hex(root_hex.as_bytes()),
        ) else {
            return Vec::new();
        };
        if let Some(&prev) = seen.get(&head) {
            if prev != root {
                return Vec::new();
            }
            continue;
        }
        seen.insert(head, root);
        if entries.len() < max_entries {
            entries.push((head, root));
        }
    }
    entries
}

/// Read `<common-dir>/vci/repo-id`. Returns an empty vector on missing,
/// unreadable, or malformed/corrupted files so callers recompute cleanly.
fn read_repo_id_cache(path: &Path) -> Vec<(gix::ObjectId, gix::ObjectId)> {
    read_repo_id_cache_bounded(path, REPO_ID_CACHE_MAX_ENTRIES)
}

/// Atomically write a `repo-id` cache file with `(head_id, root_id)` first,
/// preserving up to `max_entries` recent entries. Best-effort with zero fsyncs:
/// ignores any I/O failure (e.g. read-only `.git` or cache directory).
fn write_repo_id_cache_bounded(
    path: &Path,
    head_id: gix::ObjectId,
    root_id: gix::ObjectId,
    existing: &[(gix::ObjectId, gix::ObjectId)],
    max_entries: usize,
) {
    use std::fmt::Write as _;
    use std::io::Write as _;

    let Some(dir) = path.parent() else {
        return;
    };
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let cap = (existing.len().min(max_entries) + 1) * 82 + 4;
    let mut out = String::with_capacity(cap);
    let _ = writeln!(out, "{REPO_ID_CACHE_VERSION}");
    let _ = writeln!(out, "{} {}", head_id.to_hex(), root_id.to_hex());
    let mut count = 1usize;
    for &(k, v) in existing {
        if count >= max_entries {
            break;
        }
        if k == head_id {
            continue;
        }
        let _ = writeln!(out, "{} {}", k.to_hex(), v.to_hex());
        count += 1;
    }
    let Ok(mut tmp) = tempfile::NamedTempFile::new_in(dir) else {
        return;
    };
    if tmp.write_all(out.as_bytes()).is_err() {
        return;
    }
    let _ = tmp.persist(path);
}

/// Atomically write `<common-dir>/vci/repo-id` with `(head_id, root_id)` first,
/// preserving up to `REPO_ID_CACHE_MAX_ENTRIES` recent entries. Best-effort:
/// ignores any I/O failure (e.g. read-only `.git`).
fn write_repo_id_cache(
    path: &Path,
    head_id: gix::ObjectId,
    root_id: gix::ObjectId,
    existing: &[(gix::ObjectId, gix::ObjectId)],
) {
    write_repo_id_cache_bounded(path, head_id, root_id, existing, REPO_ID_CACHE_MAX_ENTRIES);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PartialCommitHeader {
    Complete,
    NeedMore,
    Malformed,
}

/// Incrementally parse `tree <40-hex>\n(parent <40-hex>\n)*` from a partially
/// inflated SHA-1 commit object. Returns `Complete` as soon as the first line
/// after `tree`/`parent` cannot start with `parent ` (typically at byte ~95,
/// avoiding decompression of author/committer/message/signature payloads).
fn parse_commit_parents_partial(
    raw: &[u8],
    stream_end: bool,
    out: &mut Vec<gix::ObjectId>,
) -> PartialCommitHeader {
    out.clear();
    if raw.len() < 46 {
        return if stream_end {
            PartialCommitHeader::Malformed
        } else {
            PartialCommitHeader::NeedMore
        };
    }
    if !raw.starts_with(b"tree ")
        || raw[45] != b'\n'
        || gix::ObjectId::from_hex(&raw[5..45]).is_err()
    {
        return PartialCommitHeader::Malformed;
    }
    let mut rest = &raw[46..];
    loop {
        if rest.is_empty() {
            return if stream_end {
                PartialCommitHeader::Complete
            } else {
                PartialCommitHeader::NeedMore
            };
        }
        if let Some(after) = rest.strip_prefix(b"parent ") {
            if after.len() < 41 {
                return if stream_end {
                    PartialCommitHeader::Malformed
                } else {
                    PartialCommitHeader::NeedMore
                };
            }
            if after[40] != b'\n' {
                return PartialCommitHeader::Malformed;
            }
            let Ok(oid) = gix::ObjectId::from_hex(&after[..40]) else {
                return PartialCommitHeader::Malformed;
            };
            out.push(oid);
            rest = &after[41..];
            continue;
        }
        if b"parent ".starts_with(rest) {
            return if stream_end {
                PartialCommitHeader::Complete
            } else {
                PartialCommitHeader::NeedMore
            };
        }
        return PartialCommitHeader::Complete;
    }
}

fn read_git_delta_varint(data: &[u8], pos: &mut usize) -> Option<usize> {
    let mut val = 0usize;
    let mut shift = 0u32;
    loop {
        let b = *data.get(*pos)?;
        *pos += 1;
        val |= ((b & 0x7f) as usize).checked_shl(shift)?;
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
        if shift >= usize::BITS {
            return None;
        }
    }
}

fn apply_git_delta(base: &[u8], delta: &[u8]) -> Option<Vec<u8>> {
    const MAX_DELTA_COMMIT_BYTES: usize = 4 * 1024 * 1024;
    let mut pos = 0usize;
    let src_size = read_git_delta_varint(delta, &mut pos)?;
    if src_size != base.len() {
        return None;
    }
    let dst_size = read_git_delta_varint(delta, &mut pos)?;
    if dst_size > MAX_DELTA_COMMIT_BYTES {
        return None;
    }
    let mut out = Vec::with_capacity(dst_size);
    while pos < delta.len() {
        let cmd = delta[pos];
        pos += 1;
        if cmd & 0x80 != 0 {
            let mut off = 0usize;
            let mut len = 0usize;
            if cmd & 0x01 != 0 {
                off |= *delta.get(pos)? as usize;
                pos += 1;
            }
            if cmd & 0x02 != 0 {
                off |= (*delta.get(pos)? as usize) << 8;
                pos += 1;
            }
            if cmd & 0x04 != 0 {
                off |= (*delta.get(pos)? as usize) << 16;
                pos += 1;
            }
            if cmd & 0x08 != 0 {
                off |= (*delta.get(pos)? as usize) << 24;
                pos += 1;
            }
            if cmd & 0x10 != 0 {
                len |= *delta.get(pos)? as usize;
                pos += 1;
            }
            if cmd & 0x20 != 0 {
                len |= (*delta.get(pos)? as usize) << 8;
                pos += 1;
            }
            if cmd & 0x40 != 0 {
                len |= (*delta.get(pos)? as usize) << 16;
                pos += 1;
            }
            if len == 0 {
                len = 0x10000;
            }
            let end = off.checked_add(len)?;
            out.extend_from_slice(base.get(off..end)?);
        } else if cmd != 0 {
            let n = cmd as usize;
            let end = pos.checked_add(n)?;
            out.extend_from_slice(delta.get(pos..end)?);
            pos = end;
        } else {
            return None;
        }
    }
    (out.len() == dst_size).then_some(out)
}

fn inflate_pack_entry_full(
    pack: &gix::odb::pack::data::File<gix::odb::pack::MMap>,
    entry: &gix::odb::pack::data::Entry,
    inflate: &mut gix::zlib::Decompress,
) -> Option<Vec<u8>> {
    const MAX_PACK_COMMIT_BYTES: usize = 4 * 1024 * 1024;
    let expected = usize::try_from(entry.decompressed_size).ok()?;
    if expected > MAX_PACK_COMMIT_BYTES {
        return None;
    }
    let slice = pack.entry_slice(entry.data_offset..pack.pack_end() as u64)?;
    inflate.reset();
    let mut out = vec![0u8; expected];
    let mut in_pos = 0usize;
    let mut filled = 0usize;
    loop {
        let before_in = inflate.total_in();
        let before_out = inflate.total_out();
        let status = inflate
            .decompress(
                &slice[in_pos..],
                &mut out[filled..],
                gix::zlib::FlushDecompress::None,
            )
            .ok()?;
        let consumed = (inflate.total_in() - before_in) as usize;
        let produced = (inflate.total_out() - before_out) as usize;
        in_pos += consumed;
        filled += produced;
        if status == gix::zlib::Status::StreamEnd {
            return (filled == expected).then_some(out);
        }
        if consumed == 0 && produced == 0 {
            return None;
        }
    }
}

fn read_pack_delta_result_size(
    pack: &gix::odb::pack::data::File<gix::odb::pack::MMap>,
    entry: &gix::odb::pack::data::Entry,
    inflate: &mut gix::zlib::Decompress,
) -> Option<u64> {
    let slice = pack.entry_slice(entry.data_offset..pack.pack_end() as u64)?;
    inflate.reset();
    let mut out = [0u8; 32];
    let _ = inflate
        .decompress(slice, &mut out, gix::zlib::FlushDecompress::None)
        .ok()?;
    let filled = inflate.total_out() as usize;
    let buf = &out[..filled];
    let mut pos = 0usize;
    let read_varint = |buf: &[u8], pos: &mut usize| -> Option<u64> {
        let mut val = 0u64;
        let mut shift = 0u32;
        loop {
            let b = *buf.get(*pos)?;
            *pos += 1;
            if shift >= 64 {
                return None;
            }
            val |= u64::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return Some(val);
            }
            shift += 7;
        }
    };
    let _base_size = read_varint(buf, &mut pos)?;
    read_varint(buf, &mut pos)
}

impl CachedPacks {
    fn lookup(&self, id: gix::ObjectId) -> Option<(usize, u64)> {
        for (i, slot) in self.packs.iter().enumerate() {
            if let Some(entry_idx) = slot.idx.lookup(id) {
                return Some((i, slot.idx.pack_offset_at_index(entry_idx)));
            }
        }
        None
    }

    fn resolve_kind_at(&self, slot_i: usize, offset: u64, depth: u8) -> Option<Kind> {
        if depth > 64 {
            return None;
        }
        let pack = self.packs.get(slot_i)?.pack()?;
        let entry = pack.entry(offset).ok()?;
        match entry.header {
            gix::odb::pack::data::entry::Header::Commit => Some(Kind::Commit),
            gix::odb::pack::data::entry::Header::Tree => Some(Kind::Tree),
            gix::odb::pack::data::entry::Header::Blob => Some(Kind::Blob),
            gix::odb::pack::data::entry::Header::Tag => Some(Kind::Tag),
            gix::odb::pack::data::entry::Header::OfsDelta { base_distance } => {
                let base_offset = offset.checked_sub(base_distance)?;
                self.resolve_kind_at(slot_i, base_offset, depth + 1)
            }
            gix::odb::pack::data::entry::Header::RefDelta { base_id } => {
                let (base_slot, base_offset) = self.lookup(base_id)?;
                self.resolve_kind_at(base_slot, base_offset, depth + 1)
            }
        }
    }

    fn object_header_at(
        &self,
        slot_i: usize,
        offset: u64,
        depth: u8,
        inflate: &mut gix::zlib::Decompress,
    ) -> Option<(Kind, u64)> {
        if depth > 64 {
            return None;
        }
        let pack = self.packs.get(slot_i)?.pack()?;
        let entry = pack.entry(offset).ok()?;
        match entry.header {
            gix::odb::pack::data::entry::Header::Commit => {
                Some((Kind::Commit, entry.decompressed_size))
            }
            gix::odb::pack::data::entry::Header::Tree => {
                Some((Kind::Tree, entry.decompressed_size))
            }
            gix::odb::pack::data::entry::Header::Blob => {
                Some((Kind::Blob, entry.decompressed_size))
            }
            gix::odb::pack::data::entry::Header::Tag => Some((Kind::Tag, entry.decompressed_size)),
            gix::odb::pack::data::entry::Header::OfsDelta { base_distance } => {
                let base_offset = offset.checked_sub(base_distance)?;
                let kind = self.resolve_kind_at(slot_i, base_offset, depth + 1)?;
                let size = read_pack_delta_result_size(pack, &entry, inflate)?;
                Some((kind, size))
            }
            gix::odb::pack::data::entry::Header::RefDelta { base_id } => {
                let (base_slot, base_offset) = self.lookup(base_id)?;
                let kind = self.resolve_kind_at(base_slot, base_offset, depth + 1)?;
                let size = read_pack_delta_result_size(pack, &entry, inflate)?;
                Some((kind, size))
            }
        }
    }

    fn read_object_full_at_cached(
        &self,
        slot_i: usize,
        offset: u64,
        depth: u8,
        inflate: &mut gix::zlib::Decompress,
        delta_cache: &mut PackDeltaCache,
    ) -> Option<(Kind, Vec<u8>)> {
        if depth > 64 {
            return None;
        }
        if depth > 0
            && let Some((kind, bytes)) = delta_cache.get(&(slot_i, offset))
        {
            return Some((*kind, bytes.clone()));
        }
        let pack = self.packs.get(slot_i)?.pack()?;
        let entry = pack.entry(offset).ok()?;
        let res = match entry.header {
            gix::odb::pack::data::entry::Header::Commit => (
                Kind::Commit,
                inflate_pack_entry_full(pack, &entry, inflate)?,
            ),
            gix::odb::pack::data::entry::Header::Tree => {
                (Kind::Tree, inflate_pack_entry_full(pack, &entry, inflate)?)
            }
            gix::odb::pack::data::entry::Header::Blob => {
                (Kind::Blob, inflate_pack_entry_full(pack, &entry, inflate)?)
            }
            gix::odb::pack::data::entry::Header::Tag => {
                (Kind::Tag, inflate_pack_entry_full(pack, &entry, inflate)?)
            }
            gix::odb::pack::data::entry::Header::OfsDelta { base_distance } => {
                let delta = inflate_pack_entry_full(pack, &entry, inflate)?;
                let base_offset = offset.checked_sub(base_distance)?;
                let (kind, base) = self.read_object_full_at_cached(
                    slot_i,
                    base_offset,
                    depth + 1,
                    inflate,
                    delta_cache,
                )?;
                (kind, apply_git_delta(&base, &delta)?)
            }
            gix::odb::pack::data::entry::Header::RefDelta { base_id } => {
                let delta = inflate_pack_entry_full(pack, &entry, inflate)?;
                let (base_slot, base_offset) = self.lookup(base_id)?;
                let (kind, base) = self.read_object_full_at_cached(
                    base_slot,
                    base_offset,
                    depth + 1,
                    inflate,
                    delta_cache,
                )?;
                (kind, apply_git_delta(&base, &delta)?)
            }
        };
        if depth > 0 {
            delta_cache.insert((slot_i, offset), res.0, &res.1);
        }
        Some(res)
    }

    fn read_object_full_at(
        &self,
        slot_i: usize,
        offset: u64,
        depth: u8,
        inflate: &mut gix::zlib::Decompress,
    ) -> Option<(Kind, Vec<u8>)> {
        if depth > 64 {
            return None;
        }
        let pack = self.packs.get(slot_i)?.pack()?;
        let entry = pack.entry(offset).ok()?;
        match entry.header {
            gix::odb::pack::data::entry::Header::Commit => Some((
                Kind::Commit,
                inflate_pack_entry_full(pack, &entry, inflate)?,
            )),
            gix::odb::pack::data::entry::Header::Tree => {
                Some((Kind::Tree, inflate_pack_entry_full(pack, &entry, inflate)?))
            }
            gix::odb::pack::data::entry::Header::Blob => {
                Some((Kind::Blob, inflate_pack_entry_full(pack, &entry, inflate)?))
            }
            gix::odb::pack::data::entry::Header::Tag => {
                Some((Kind::Tag, inflate_pack_entry_full(pack, &entry, inflate)?))
            }
            gix::odb::pack::data::entry::Header::OfsDelta { base_distance } => {
                let delta = inflate_pack_entry_full(pack, &entry, inflate)?;
                let base_offset = offset.checked_sub(base_distance)?;
                let (kind, base) =
                    self.read_object_full_at(slot_i, base_offset, depth + 1, inflate)?;
                Some((kind, apply_git_delta(&base, &delta)?))
            }
            gix::odb::pack::data::entry::Header::RefDelta { base_id } => {
                let delta = inflate_pack_entry_full(pack, &entry, inflate)?;
                let (base_slot, base_offset) = self.lookup(base_id)?;
                let (kind, base) =
                    self.read_object_full_at(base_slot, base_offset, depth + 1, inflate)?;
                Some((kind, apply_git_delta(&base, &delta)?))
            }
        }
    }

    fn read_commit_full_at(
        &self,
        slot_i: usize,
        offset: u64,
        depth: u8,
        inflate: &mut gix::zlib::Decompress,
    ) -> Option<Vec<u8>> {
        let (kind, bytes) = self.read_object_full_at(slot_i, offset, depth, inflate)?;
        (kind == Kind::Commit).then_some(bytes)
    }

    /// Resolve the object kind at `(slot_i, offset)` without inflating non-delta
    /// payloads (only following delta chain headers when deltified).
    fn object_kind_at(&self, slot_i: usize, offset: u64, depth: u8) -> Option<Kind> {
        if depth > 64 {
            return None;
        }
        let pack = self.packs.get(slot_i)?.pack()?;
        let entry = pack.entry(offset).ok()?;
        match entry.header {
            gix::odb::pack::data::entry::Header::Commit => Some(Kind::Commit),
            gix::odb::pack::data::entry::Header::Tree => Some(Kind::Tree),
            gix::odb::pack::data::entry::Header::Blob => Some(Kind::Blob),
            gix::odb::pack::data::entry::Header::Tag => Some(Kind::Tag),
            gix::odb::pack::data::entry::Header::OfsDelta { base_distance } => {
                let base_offset = offset.checked_sub(base_distance)?;
                self.object_kind_at(slot_i, base_offset, depth + 1)
            }
            gix::odb::pack::data::entry::Header::RefDelta { base_id } => {
                let (base_slot, base_offset) = self.lookup(base_id)?;
                self.object_kind_at(base_slot, base_offset, depth + 1)
            }
        }
    }
}

/// Fast partial-inflate reader for `OBJ_COMMIT` headers (including `OFS_DELTA`
/// and `REF_DELTA` commits) backed by the process-wide stamp-validated
/// [`PACK_CACHE`]. Reuses a single `zlib_rs::Inflate` instance and stops
/// decompressing non-delta commits as soon as all `parent ` header lines are
/// read (~192 B vs ~1.6 KiB full commit average).
struct PackCommitHeaderReader {
    packs: std::sync::Arc<CachedPacks>,
    inflate: gix::zlib::Decompress,
    out: Vec<u8>,
}

impl PackCommitHeaderReader {
    fn from_packs(packs: std::sync::Arc<CachedPacks>) -> Option<Self> {
        if packs.packs.is_empty() {
            return None;
        }
        Some(Self {
            packs,
            inflate: gix::zlib::Decompress::new(),
            out: vec![0u8; 128],
        })
    }

    fn open(objects_dir: &Path) -> Option<Self> {
        Self::from_packs(open_cached_packs(objects_dir)?)
    }

    fn read_commit_parents(
        &mut self,
        id: gix::ObjectId,
        parents: &mut Vec<gix::ObjectId>,
    ) -> Option<Option<gix::ObjectId>> {
        let (slot_i, offset) = self.packs.lookup(id)?;
        let pack = self.packs.packs[slot_i].pack()?;
        let entry = pack.entry(offset).ok()?;
        match entry.header {
            gix::odb::pack::data::entry::Header::Commit => {
                let slice = pack.entry_slice(entry.data_offset..pack.pack_end() as u64)?;
                self.inflate.reset();
                let mut in_pos = 0usize;
                let mut filled = 0usize;
                let mut cap = 128usize;
                if self.out.len() < cap {
                    self.out.resize(cap, 0);
                }
                loop {
                    let before_in = self.inflate.total_in();
                    let before_out = self.inflate.total_out();
                    let status = self
                        .inflate
                        .decompress(
                            &slice[in_pos..],
                            &mut self.out[filled..cap],
                            gix::zlib::FlushDecompress::None,
                        )
                        .ok()?;
                    let consumed = (self.inflate.total_in() - before_in) as usize;
                    let produced = (self.inflate.total_out() - before_out) as usize;
                    in_pos += consumed;
                    filled += produced;
                    let done = status == gix::zlib::Status::StreamEnd;
                    match parse_commit_parents_partial(&self.out[..filled], done, parents) {
                        PartialCommitHeader::Complete => {
                            let tree = self
                                .out
                                .get(5..45)
                                .and_then(|h| gix::ObjectId::from_hex(h).ok());
                            return Some(tree);
                        }
                        PartialCommitHeader::Malformed => return None,
                        PartialCommitHeader::NeedMore => {
                            if done || (consumed == 0 && produced == 0) {
                                return None;
                            }
                            if filled == cap {
                                if cap >= 16 * 1024 {
                                    return None;
                                }
                                cap *= 2;
                                if self.out.len() < cap {
                                    self.out.resize(cap, 0);
                                }
                            }
                        }
                    }
                }
            }
            gix::odb::pack::data::entry::Header::OfsDelta { .. }
            | gix::odb::pack::data::entry::Header::RefDelta { .. } => {
                let full = self
                    .packs
                    .read_commit_full_at(slot_i, offset, 0, &mut self.inflate)?;
                match parse_commit_parents_partial(&full, true, parents) {
                    PartialCommitHeader::Complete => {
                        let tree = full
                            .get(5..45)
                            .and_then(|h| gix::ObjectId::from_hex(h).ok());
                        Some(tree)
                    }
                    PartialCommitHeader::Malformed | PartialCommitHeader::NeedMore => None,
                }
            }
            _ => None,
        }
    }
}

/// Walk the commit DAG from `head_id` to compute the minimum root commit OID,
/// short-circuiting any ancestor present in `cache_map`.
///
/// Soundness: in a non-shallow, non-grafted, non-replace repository, a commit's
/// ancestor DAG is content-addressed and immutable. Because `min` over the
/// union of root sets distributes over parents (`min(Roots(c)) = min_p min(Roots(p))`),
/// folding a cached ancestor's `min_root` into `min_root` and skipping its
/// parents yields the exact minimum root even across 2-parent and octopus
/// merges joining unrelated histories, while still walking every uncached
/// branch completely.
///
/// Returns `(min_root, commits_read)`.
fn walk_min_root_counted(
    repo: &gix::Repository,
    odb: &gix::OdbHandle,
    head_id: gix::ObjectId,
    cache_map: &HashMap<gix::ObjectId, gix::ObjectId>,
    buf: &mut Vec<u8>,
) -> Option<(gix::ObjectId, usize)> {
    let graph = repo.commit_graph_if_enabled().ok().flatten();
    let mut visited: gix::hashtable::HashSet = gix::hashtable::HashSet::default();
    let mut stack = vec![head_id];
    visited.insert(head_id);
    let mut min_root: Option<gix::ObjectId> = None;
    let mut commits_read = 0usize;
    let mut pack_reader: Option<Option<PackCommitHeaderReader>> = None;
    let mut parents = Vec::with_capacity(4);
    while let Some(id) = stack.pop() {
        if let Some(&cached_root) = cache_map.get(&id) {
            if min_root.is_none_or(|m| cached_root < m) {
                min_root = Some(cached_root);
            }
            continue;
        }
        commits_read += 1;
        if let Some((g, c)) = graph
            .as_ref()
            .and_then(|g| g.commit_by_id(id).map(|c| (g, c)))
        {
            let mut has_parent = false;
            for p_pos in c.iter_parents() {
                has_parent = true;
                let p_id = g.id_at(p_pos.ok()?).to_owned();
                if visited.insert(p_id) {
                    stack.push(p_id);
                }
            }
            if !has_parent && min_root.is_none_or(|m| id < m) {
                min_root = Some(id);
            }
            continue;
        }
        let reader = pack_reader.get_or_insert_with(|| {
            PackCommitHeaderReader::open(&repo.common_dir().join("objects"))
        });
        if let Some(r) = reader.as_mut()
            && r.read_commit_parents(id, &mut parents).is_some()
        {
            if parents.is_empty() {
                if min_root.is_none_or(|m| id < m) {
                    min_root = Some(id);
                }
            } else {
                for &p_id in &parents {
                    if visited.insert(p_id) {
                        stack.push(p_id);
                    }
                }
            }
            continue;
        }
        buf.clear();
        let data = match odb.try_find(&id, buf) {
            Ok(Some(d)) if d.kind == Kind::Commit => d,
            _ => return None,
        };
        if parse_commit_parents_fast(data.data, &mut parents).is_some() {
            if parents.is_empty() {
                if min_root.is_none_or(|m| id < m) {
                    min_root = Some(id);
                }
            } else {
                for &p_id in &parents {
                    if visited.insert(p_id) {
                        stack.push(p_id);
                    }
                }
            }
        } else {
            let mut has_parent = false;
            for token in gix::objs::CommitRefIter::from_bytes(data.data, gix::hash::Kind::Sha1) {
                match token.ok()? {
                    gix::objs::commit::ref_iter::Token::Tree { .. } => {}
                    gix::objs::commit::ref_iter::Token::Parent { id: p_id } => {
                        has_parent = true;
                        if visited.insert(p_id) {
                            stack.push(p_id);
                        }
                    }
                    _ => break,
                }
            }
            if !has_parent && min_root.is_none_or(|m| id < m) {
                min_root = Some(id);
            }
        }
    }
    Some((min_root?, commits_read))
}

fn repo_id_in_repo_inner(
    repo: &gix::Repository,
    mem_cache: Option<&std::sync::Mutex<Option<(gix::ObjectId, gix::ObjectId)>>>,
) -> Option<Result<String, ()>> {
    let xdg_path = xdg_repo_id_cache_path(repo.common_dir(), Some(repo.git_dir()));
    repo_id_in_repo_with_xdg(repo, mem_cache, xdg_path.as_deref())
}

fn repo_id_in_repo_with_xdg(
    repo: &gix::Repository,
    mem_cache: Option<&std::sync::Mutex<Option<(gix::ObjectId, gix::ObjectId)>>>,
    xdg_path: Option<&Path>,
) -> Option<Result<String, ()>> {
    let odb = &repo.objects;
    let mut buf = Vec::new();
    let head_id = match resolve_head_commit_in_repo(repo, odb, &mut buf)? {
        Ok(id) => id,
        Err(()) => return Some(Err(())),
    };
    if has_shallow_or_grafts(repo) || has_replace_refs(repo) {
        return None;
    }
    if let Some(mem) = mem_cache {
        let guard = mem.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((cached_head, cached_root)) = *guard
            && cached_head == head_id
        {
            return Some(Ok(cached_root.to_hex().to_string()));
        }
    }
    let xdg_entries = xdg_path
        .map(|p| read_repo_id_cache_bounded(p, XDG_REPO_ID_CACHE_MAX_ENTRIES))
        .unwrap_or_default();
    let cache_path = repo.common_dir().join("vci").join("repo-id");
    if let Some(&(_, cached_root)) = xdg_entries.iter().find(|(k, _)| *k == head_id) {
        if let Some(mem) = mem_cache {
            *mem.lock().unwrap_or_else(|e| e.into_inner()) = Some((head_id, cached_root));
        }
        // Zero writes on a fresh clone (local cache absent). Only repair an
        // existing local cache file if it is corrupted or missing this entry.
        if cache_path.exists() {
            let local_entries = read_repo_id_cache(&cache_path);
            if !local_entries.iter().any(|(k, _)| *k == head_id) {
                write_repo_id_cache(&cache_path, head_id, cached_root, &local_entries);
            }
        }
        return Some(Ok(cached_root.to_hex().to_string()));
    }
    let entries = read_repo_id_cache(&cache_path);
    if let Some(&(_, cached_root)) = entries.iter().find(|(k, _)| *k == head_id) {
        if let Some(xp) = xdg_path {
            write_repo_id_cache_bounded(
                xp,
                head_id,
                cached_root,
                &xdg_entries,
                XDG_REPO_ID_CACHE_MAX_ENTRIES,
            );
        }
        if let Some(mem) = mem_cache {
            *mem.lock().unwrap_or_else(|e| e.into_inner()) = Some((head_id, cached_root));
        }
        return Some(Ok(cached_root.to_hex().to_string()));
    }
    let mut cache_map: HashMap<gix::ObjectId, gix::ObjectId> =
        HashMap::with_capacity(entries.len() + xdg_entries.len());
    for &(k, v) in &xdg_entries {
        cache_map.insert(k, v);
    }
    for &(k, v) in &entries {
        cache_map.insert(k, v);
    }
    let (root, _) = walk_min_root_counted(repo, odb, head_id, &cache_map, &mut buf)?;
    if let Some(xp) = xdg_path {
        write_repo_id_cache_bounded(
            xp,
            head_id,
            root,
            &xdg_entries,
            XDG_REPO_ID_CACHE_MAX_ENTRIES,
        );
    }
    write_repo_id_cache(&cache_path, head_id, root, &entries);
    if let Some(mem) = mem_cache {
        *mem.lock().unwrap_or_else(|e| e.into_inner()) = Some((head_id, root));
    }
    Some(Ok(root.to_hex().to_string()))
}

/// Fast path for [`Repo::repo_id`] on a warm cache hit without opening a
/// `gix::Repository` (useful when a worker thread calls `repo_id()` before
/// populating its thread-local `ISOLATED_REPO_CACHE`).
///
/// Returns `Some(root_hex)` only when `HEAD` resolves unambiguously to a
/// SHA-1 commit OID in a standard files-backend repository with no shallow
/// boundary, grafts, or replace refs, and that `HEAD` OID is already present
/// in either `mem_cache` or `<common_dir>/vci/repo-id`. Any other case
/// (including cache misses, unborn `HEAD`, reftable, or exotic refs) returns
/// `None` so the caller falls through to [`repo_id_in_repo_cached`].
#[cfg(test)]
pub(crate) fn repo_id_fast_cache_hit(
    git_dir: &Path,
    common_dir: &Path,
    mem_cache: &std::sync::Mutex<Option<(gix::ObjectId, gix::ObjectId)>>,
) -> Option<String> {
    let xdg_path = xdg_repo_id_cache_path(common_dir, Some(git_dir));
    repo_id_fast_cache_hit_with_xdg(git_dir, common_dir, mem_cache, xdg_path.as_deref())
}

#[cfg(test)]
fn repo_id_fast_cache_hit_with_xdg(
    git_dir: &Path,
    common_dir: &Path,
    mem_cache: &std::sync::Mutex<Option<(gix::ObjectId, gix::ObjectId)>>,
    xdg_path: Option<&Path>,
) -> Option<String> {
    match repo_id_cache_probe_with_xdg(git_dir, common_dir, mem_cache, xdg_path) {
        RepoIdCacheProbe::Hit(id) => Some(id),
        _ => None,
    }
}

enum RepoIdCacheProbe {
    Hit(String),
    Unborn,
    Fallback,
    Miss {
        head_id: gix::ObjectId,
        xdg_entries: Vec<(gix::ObjectId, gix::ObjectId)>,
        local_entries: Vec<(gix::ObjectId, gix::ObjectId)>,
    },
}

fn repo_id_cache_probe_with_xdg(
    git_dir: &Path,
    common_dir: &Path,
    mem_cache: &std::sync::Mutex<Option<(gix::ObjectId, gix::ObjectId)>>,
    xdg_path: Option<&Path>,
) -> RepoIdCacheProbe {
    if has_scrubbed_git_env() {
        return RepoIdCacheProbe::Fallback;
    }
    let has_mem = mem_cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_some();
    let cache_path = common_dir.join("vci").join("repo-id");
    // Open cache files directly (zero pre-open `statx`) once, carrying the
    // parsed entries forward on miss so `repo_id_from_paths_cached` never
    // re-probes either path.
    let mut xdg_entries = Vec::new();
    let mut local_entries = Vec::new();
    if !has_mem {
        if let Some(xp) = xdg_path {
            xdg_entries = read_repo_id_cache_bounded(xp, XDG_REPO_ID_CACHE_MAX_ENTRIES);
        }
        if xdg_entries.is_empty() {
            local_entries = read_repo_id_cache(&cache_path);
        }
    }
    let Some(reftable_or_shallow) = has_reftable_or_non_empty_shallow(common_dir) else {
        return RepoIdCacheProbe::Fallback;
    };
    if reftable_or_shallow {
        return RepoIdCacheProbe::Fallback;
    }
    if has_info_grafts_cached(common_dir) {
        return RepoIdCacheProbe::Fallback;
    }
    if has_loose_replace_refs_cached(common_dir)
        || (git_dir != common_dir && has_loose_replace_refs_cached(git_dir))
    {
        return RepoIdCacheProbe::Fallback;
    }
    let Some(packed) = read_packed_refs_cached(common_dir) else {
        return RepoIdCacheProbe::Fallback;
    };
    if packed.has_replace {
        return RepoIdCacheProbe::Fallback;
    }
    let head_id = match resolve_head_oid_direct(git_dir, common_dir) {
        Some(Ok(id)) => id,
        Some(Err(())) => return RepoIdCacheProbe::Unborn,
        None => return RepoIdCacheProbe::Fallback,
    };

    if let Some((cached_head, cached_root)) = *mem_cache.lock().unwrap_or_else(|e| e.into_inner())
        && cached_head == head_id
    {
        return RepoIdCacheProbe::Hit(cached_root.to_hex().to_string());
    }
    if has_mem && let Some(xp) = xdg_path {
        xdg_entries = read_repo_id_cache_bounded(xp, XDG_REPO_ID_CACHE_MAX_ENTRIES);
    }
    if let Some(root) = xdg_entries
        .iter()
        .find_map(|&(h, r)| (h == head_id).then_some(r))
    {
        *mem_cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((head_id, root));
        return RepoIdCacheProbe::Hit(root.to_hex().to_string());
    }
    if (has_mem || !xdg_entries.is_empty()) && local_entries.is_empty() {
        local_entries = read_repo_id_cache(&cache_path);
    }
    if let Some(root) = local_entries
        .iter()
        .find_map(|&(h, r)| (h == head_id).then_some(r))
    {
        if let Some(xp) = xdg_path {
            write_repo_id_cache_bounded(
                xp,
                head_id,
                root,
                &xdg_entries,
                XDG_REPO_ID_CACHE_MAX_ENTRIES,
            );
        }
        *mem_cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((head_id, root));
        return RepoIdCacheProbe::Hit(root.to_hex().to_string());
    }
    RepoIdCacheProbe::Miss {
        head_id,
        xdg_entries,
        local_entries,
    }
}

/// Direct path-based `git symbolic-ref -q HEAD` without opening `gix::Repository`.
pub(crate) fn head_symbolic_ref_direct(
    git_dir: &Path,
    common_dir: &Path,
) -> Option<Option<String>> {
    if has_scrubbed_git_env() || has_reftable_cached(common_dir) {
        return None;
    }
    let raw = read_head_raw_cached(git_dir)?;
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.len() == 40 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(None);
    }
    if let Some(rest) = trimmed.strip_prefix("ref:") {
        let name = rest.trim();
        if !name.is_empty() && name.starts_with("refs/") {
            return Some(Some(name.to_owned()));
        }
    }
    None
}

/// Direct path-based commit tree lookup using `ODB_OBJ_CACHE`, `PACK_CACHE`,
/// and loose objects without opening `gix::Repository`.
fn read_commit_tree_direct(common_dir: &Path, id: gix::ObjectId) -> Option<gix::ObjectId> {
    if let Some(tree_id) = odb_cache_get_commit_tree(common_dir, id) {
        return Some(tree_id);
    }
    if let Some((Kind::Commit, raw)) = scoped_object_get(common_dir, &id)
        && let Ok(c) = gix::objs::CommitRef::from_bytes(&raw, gix::hash::Kind::Sha1)
    {
        let tree_id = c.tree();
        let parents: Vec<_> = c.parents().collect();
        odb_cache_put_commit_parents(common_dir, id, Some(tree_id), &parents);
        return Some(tree_id);
    }
    let objects_dir = common_dir.join("objects");
    let mut parents = Vec::with_capacity(4);
    let mut checked_fresh = false;
    let mut prev_packs = None;
    if let Some(peeked) = peek_cached_packs(&objects_dir) {
        if let Some(mut r) = PackCommitHeaderReader::from_packs(std::sync::Arc::clone(&peeked))
            && let Some(Some(tree_id)) = r.read_commit_parents(id, &mut parents)
        {
            odb_cache_put_commit_parents(common_dir, id, Some(tree_id), &parents);
            return Some(tree_id);
        }
        prev_packs = Some(peeked);
    } else {
        checked_fresh = true;
        if let Some(mut r) = PackCommitHeaderReader::open(&objects_dir)
            && let Some(Some(tree_id)) = r.read_commit_parents(id, &mut parents)
        {
            odb_cache_put_commit_parents(common_dir, id, Some(tree_id), &parents);
            return Some(tree_id);
        }
    }
    let mut inflate = gix::zlib::Decompress::new();
    let mut compressed = Vec::with_capacity(512);
    let mut out = Vec::with_capacity(512);
    if let Some(Some(tree_id)) = read_loose_commit_parents(
        &objects_dir,
        id,
        &mut inflate,
        &mut compressed,
        &mut out,
        &mut parents,
    ) {
        odb_cache_put_commit_parents(common_dir, id, Some(tree_id), &parents);
        return Some(tree_id);
    }
    if !checked_fresh
        && let Some(fresh) = refresh_cached_packs(&objects_dir, prev_packs.as_ref())
        && let Some(mut r) = PackCommitHeaderReader::from_packs(fresh)
        && let Some(Some(tree_id)) = r.read_commit_parents(id, &mut parents)
    {
        odb_cache_put_commit_parents(common_dir, id, Some(tree_id), &parents);
        return Some(tree_id);
    }
    None
}

/// Direct path-based `HEAD^{commit}` resolution using loose refs,
/// `PACKED_REFS_CACHE`, `ODB_OBJ_CACHE`, and `PACK_CACHE` without opening
/// `gix::Repository`.
pub(crate) fn head_commit_cached_direct(
    git_dir: &Path,
    common_dir: &Path,
) -> Option<Result<String, ()>> {
    if has_scrubbed_git_env() {
        return None;
    }
    match resolve_head_oid_direct(git_dir, common_dir)? {
        Ok(id) if read_commit_tree_direct(common_dir, id).is_some() => {
            Some(Ok(id.to_hex().to_string()))
        }
        Ok(_) => None,
        Err(()) => Some(Err(())),
    }
}

/// Direct path-based `HEAD^{tree}` lookup using `ODB_OBJ_CACHE` + `PACK_CACHE`
/// without opening `gix::Repository`.
pub(crate) fn head_tree_cached_direct(git_dir: &Path, common_dir: &Path) -> Option<String> {
    if has_scrubbed_git_env() {
        return None;
    }
    let head_id = resolve_head_oid_direct(git_dir, common_dir)?.ok()?;
    let tree_id = read_commit_tree_direct(common_dir, head_id)?;
    Some(tree_id.to_hex().to_string())
}

/// Direct path-based `<rev>^{tree}` resolution for a 40-hex commit OID or
/// simple ref (including symbolic refs like `origin/HEAD`) without opening
/// `gix::Repository`.
pub(crate) fn commit_tree_direct(git_dir: &Path, common_dir: &Path, rev: &str) -> Option<String> {
    if has_scrubbed_git_env() {
        return None;
    }
    let id = if rev.len() == 40 && rev.bytes().all(|b| b.is_ascii_hexdigit()) {
        gix::ObjectId::from_hex(rev.as_bytes()).ok()?
    } else if rev == "HEAD" {
        resolve_head_oid_direct(git_dir, common_dir)?.ok()?
    } else {
        resolve_simple_ref_direct(git_dir, common_dir, rev)?.ok()?
    };
    let tree_id = read_commit_tree_direct(common_dir, id)?;
    Some(tree_id.to_hex().to_string())
}

/// Direct path-based `<rev>^{commit}` resolution for a 40-hex commit OID or
/// simple ref (including symbolic refs like `origin/HEAD`) without opening
/// `gix::Repository`.
///
/// Returns `Some(Ok(oid))` when resolved to a verified commit, `Some(Err(()))`
/// when a simple ref is definitively absent locally (avoiding `gix::open_opts`),
/// or `None` to fall back to `gix::Repository` / `git`.
pub(crate) fn resolve_commit_direct(
    git_dir: &Path,
    common_dir: &Path,
    rev: &str,
) -> Option<Result<String, ()>> {
    if has_scrubbed_git_env() {
        return None;
    }
    let id = if rev.len() == 40 && rev.bytes().all(|b| b.is_ascii_hexdigit()) {
        gix::ObjectId::from_hex(rev.as_bytes()).ok()?
    } else if rev == "HEAD" {
        match resolve_head_oid_direct(git_dir, common_dir)? {
            Ok(id) => id,
            Err(()) => return Some(Err(())),
        }
    } else {
        match resolve_simple_ref_direct(git_dir, common_dir, rev)? {
            Ok(id) => id,
            Err(()) => return Some(Err(())),
        }
    };
    read_commit_tree_direct(common_dir, id)?;
    Some(Ok(id.to_hex().to_string()))
}

fn read_loose_object_full(
    objects_dir: &Path,
    id: gix::ObjectId,
    inflate: &mut gix::zlib::Decompress,
) -> Option<(Kind, Vec<u8>)> {
    use std::io::Read as _;
    let mut hex_buf = [0u8; 40];
    let mut cursor = &mut hex_buf[..];
    id.write_hex_to(&mut cursor).ok()?;
    let hex_s = std::str::from_utf8(&hex_buf).ok()?;
    let mut path = std::path::PathBuf::with_capacity(objects_dir.as_os_str().len() + 44);
    path.push(objects_dir);
    path.push(&hex_s[..2]);
    path.push(&hex_s[2..]);
    let mut file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::NotFound
                && let Some(cd) = objects_dir.parent()
            {
                scoped_mark_missing_loose(cd, id);
            }
            return None;
        }
    };
    inflate.reset();
    let mut compressed = [0u8; 8192];
    let mut chunk = [0u8; 8192];
    let mut out = Vec::with_capacity(512);
    let mut stream_end = false;
    while !stream_end {
        let n = loop {
            match file.read(&mut compressed) {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        };
        if n == 0 {
            return None;
        }
        let mut in_pos = 0usize;
        loop {
            let before_in = inflate.total_in();
            let before_out = inflate.total_out();
            let status = inflate
                .decompress(
                    &compressed[in_pos..n],
                    &mut chunk,
                    gix::zlib::FlushDecompress::None,
                )
                .ok()?;
            let consumed = (inflate.total_in() - before_in) as usize;
            let produced = (inflate.total_out() - before_out) as usize;
            in_pos += consumed;
            if produced > 0 {
                out.extend_from_slice(&chunk[..produced]);
                if out.len() > 64 * 1024 * 1024 {
                    return None;
                }
            }
            if matches!(status, gix::zlib::Status::StreamEnd) {
                stream_end = true;
                break;
            }
            if consumed == 0 && produced == 0 {
                if in_pos < n {
                    return None;
                }
                break;
            }
        }
    }
    let nul = out.iter().position(|&b| b == 0)?;
    let (kind, expected_len) = {
        let header = std::str::from_utf8(&out[..nul]).ok()?;
        let (kind_str, len_str) = header.split_once(' ')?;
        let expected_len: usize = len_str.parse().ok()?;
        let kind = match kind_str {
            "commit" => Kind::Commit,
            "tree" => Kind::Tree,
            "blob" => Kind::Blob,
            "tag" => Kind::Tag,
            _ => return None,
        };
        (kind, expected_len)
    };
    let body_start = nul + 1;
    let body_len = out.len() - body_start;
    if body_len != expected_len {
        return None;
    }
    out.copy_within(body_start.., 0);
    out.truncate(body_len);
    Some((kind, out))
}

fn read_object_direct(
    objects_dir: &Path,
    packs: Option<&CachedPacks>,
    id: gix::ObjectId,
    inflate: &mut gix::zlib::Decompress,
) -> Option<(Kind, Vec<u8>)> {
    let common_dir = objects_dir.parent();
    if let Some(cd) = common_dir {
        if let Some((kind, bytes)) = scoped_object_get(cd, &id) {
            return Some((kind, bytes.to_vec()));
        }
        if let Some((kind, raw)) = odb_cache_get_raw_object(cd, id) {
            return Some((kind, raw.to_vec()));
        }
    }
    if let Some(packs) = packs
        && let Some((slot_i, offset)) = packs.lookup(id)
    {
        let res = packs.read_object_full_at(slot_i, offset, 0, inflate)?;
        if let Some(cd) = common_dir {
            scoped_object_put(cd, id, res.0, &res.1);
            if res.1.len() <= ODB_OBJ_CACHE_MAX_LOOSE_SINGLE_BYTES {
                odb_cache_put_raw_object(cd, id, res.0, std::sync::Arc::from(res.1.as_slice()));
            }
        }
        return Some(res);
    }
    if let Some(cd) = common_dir
        && scoped_is_missing_loose(cd, id)
    {
        return None;
    }
    let res = read_loose_object_full(objects_dir, id, inflate);
    if let Some(cd) = common_dir {
        match res {
            Some((kind, ref data)) => {
                scoped_object_put(cd, id, kind, data);
                if data.len() <= ODB_OBJ_CACHE_MAX_LOOSE_SINGLE_BYTES {
                    odb_cache_put_raw_object(cd, id, kind, std::sync::Arc::from(data.as_slice()));
                }
            }
            None => {
                scoped_mark_missing_loose(cd, id);
            }
        }
    }
    res
}

fn read_object_direct_refreshing(
    objects_dir: &Path,
    packs: &mut Option<std::sync::Arc<CachedPacks>>,
    packs_refreshed: &mut bool,
    id: gix::ObjectId,
    inflate: &mut gix::zlib::Decompress,
) -> Option<(Kind, Vec<u8>)> {
    if let Some(res) = read_object_direct(objects_dir, packs.as_deref(), id, inflate) {
        return Some(res);
    }
    if !*packs_refreshed {
        *packs_refreshed = true;
        let refreshed = refresh_cached_packs(objects_dir, packs.as_ref());
        let packs_changed = match (packs.as_ref(), refreshed.as_ref()) {
            (Some(a), Some(b)) => !std::sync::Arc::ptr_eq(a, b),
            (None, Some(_)) => true,
            _ => false,
        };
        *packs = refreshed;
        if packs_changed
            && let Some(p) = packs.as_deref()
            && let Some((slot_i, offset)) = p.lookup(id)
        {
            let res = p.read_object_full_at(slot_i, offset, 0, inflate)?;
            if let Some(cd) = objects_dir.parent() {
                scoped_object_put(cd, id, res.0, &res.1);
                if matches!(res.0, Kind::Commit | Kind::Tree | Kind::Blob)
                    && res.1.len() <= ODB_OBJ_CACHE_MAX_LOOSE_SINGLE_BYTES
                {
                    let arc: std::sync::Arc<[u8]> = std::sync::Arc::from(res.1.as_slice());
                    odb_cache_put_raw_object(cd, id, res.0, std::sync::Arc::clone(&arc));
                    if res.0 == Kind::Tree {
                        odb_cache_put_raw_tree(cd, id, arc);
                    }
                }
            }
            return Some(res);
        }
    }
    None
}

fn read_tree_entries_direct(
    common_dir: &Path,
    objects_dir: &Path,
    packs: &mut Option<std::sync::Arc<CachedPacks>>,
    packs_refreshed: &mut bool,
    tree_id: gix::ObjectId,
    inflate: &mut gix::zlib::Decompress,
) -> Option<std::sync::Arc<Vec<OwnedEntry>>> {
    if let Some(cached) = odb_cache_get_tree(common_dir, tree_id) {
        return Some(cached);
    }
    let (kind, data) =
        read_object_direct_refreshing(objects_dir, packs, packs_refreshed, tree_id, inflate)?;
    if kind != Kind::Tree {
        return None;
    }
    let raw_len = data.len();
    let tree = gix::objs::TreeRef::from_bytes(&data, gix::hash::Kind::Sha1).ok()?;
    let entries = std::sync::Arc::new(
        tree.entries
            .into_iter()
            .map(|e| OwnedEntry {
                mode: e.mode,
                filename: e.filename.to_vec(),
                oid: e.oid.to_owned(),
            })
            .collect::<Vec<_>>(),
    );
    if raw_len <= ODB_OBJ_CACHE_MAX_TREE_BYTES {
        odb_cache_put_tree(common_dir, tree_id, std::sync::Arc::clone(&entries));
    }
    Some(entries)
}

/// Direct path-based `show_files` backed by `PACK_CACHE` + `ODB_OBJ_CACHE` +
/// loose objects without opening `gix::Repository` (avoids a duplicate pack
/// mmap and `packed-refs`/`commondir` open on `vci plan`).
pub(crate) fn show_files_direct(
    git_dir: &Path,
    common_dir: &Path,
    rev: &str,
    paths: &[&str],
) -> Option<Result<Vec<ShowFileSlot>, ()>> {
    if has_scrubbed_git_env() {
        return None;
    }
    let id = if rev.len() == 40 && rev.bytes().all(|b| b.is_ascii_hexdigit()) {
        gix::ObjectId::from_hex(rev.as_bytes()).ok()?
    } else if rev == "HEAD" {
        match resolve_head_oid_direct(git_dir, common_dir)? {
            Ok(id) => id,
            Err(()) => return Some(Err(())),
        }
    } else {
        match resolve_simple_ref_direct(git_dir, common_dir, rev)? {
            Ok(id) => id,
            Err(()) => return Some(Err(())),
        }
    };
    let root_tree = read_commit_tree_direct(common_dir, id)?;
    let objects_dir = common_dir.join("objects");
    let (mut packs, mut packs_refreshed) = match peek_cached_packs(&objects_dir) {
        Some(p) => (Some(p), false),
        None => (open_cached_packs(&objects_dir), true),
    };
    let mut inflate = gix::zlib::Decompress::new();
    let mut tree_cache: BTreeMap<gix::ObjectId, std::sync::Arc<Vec<OwnedEntry>>> = BTreeMap::new();
    let mut blob_cache: BTreeMap<gix::ObjectId, Vec<u8>> = BTreeMap::new();
    let mut results = Vec::with_capacity(paths.len());

    for &path in paths {
        let mut cur_tree = root_tree;
        let mut comps = path.split('/').peekable();
        let mut slot: Option<ShowFileSlot> = None;
        while let Some(comp) = comps.next() {
            let entries = match tree_cache.entry(cur_tree) {
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert(read_tree_entries_direct(
                        common_dir,
                        &objects_dir,
                        &mut packs,
                        &mut packs_refreshed,
                        cur_tree,
                        &mut inflate,
                    )?)
                }
            };
            let found = entries.iter().find(|e| e.filename == comp.as_bytes());
            let Some(entry) = found else {
                slot = Some(Ok(None));
                break;
            };
            let mode = entry.mode;
            let entry_oid = entry.oid;
            if comps.peek().is_some() {
                if mode.is_tree() {
                    cur_tree = entry_oid;
                } else {
                    slot = Some(Ok(None));
                    break;
                }
            } else {
                use gix::objs::tree::EntryKind;
                match mode.kind() {
                    EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link => {
                        let bytes = match blob_cache.entry(entry_oid) {
                            std::collections::btree_map::Entry::Occupied(e) => e.get().clone(),
                            std::collections::btree_map::Entry::Vacant(e) => {
                                let (kind, data) = read_object_direct_refreshing(
                                    &objects_dir,
                                    &mut packs,
                                    &mut packs_refreshed,
                                    entry_oid,
                                    &mut inflate,
                                )?;
                                if kind != Kind::Blob {
                                    return None;
                                }
                                e.insert(data).clone()
                            }
                        };
                        slot = Some(Ok(Some(bytes)));
                    }
                    EntryKind::Tree => slot = Some(Err("tree")),
                    EntryKind::Commit => slot = Some(Err("commit")),
                }
            }
        }
        results.push(slot.unwrap_or(Ok(None)));
    }
    Some(Ok(results))
}

/// Read a loose SHA-1 commit object's header from `objects/<xx>/<yy>` and
/// extract its parent OIDs (plus optionally its tree OID) without opening
/// `gix::Repository`.
fn read_loose_commit_parents(
    objects_dir: &Path,
    id: gix::ObjectId,
    inflate: &mut gix::zlib::Decompress,
    compressed: &mut Vec<u8>,
    out: &mut Vec<u8>,
    parents: &mut Vec<gix::ObjectId>,
) -> Option<Option<gix::ObjectId>> {
    use std::io::Read as _;
    let hex = id.to_hex();
    let hex_s = hex.to_string();
    let path = objects_dir.join(&hex_s[..2]).join(&hex_s[2..]);
    let mut f = std::fs::File::open(path).ok()?;
    compressed.clear();
    f.read_to_end(compressed).ok()?;
    inflate.reset();
    let mut in_pos = 0usize;
    let mut filled = 0usize;
    let mut cap = 256usize;
    if out.len() < cap {
        out.resize(cap, 0);
    }
    loop {
        let before_in = inflate.total_in();
        let before_out = inflate.total_out();
        let status = inflate
            .decompress(
                &compressed[in_pos..],
                &mut out[filled..cap],
                gix::zlib::FlushDecompress::None,
            )
            .ok()?;
        let consumed = (inflate.total_in() - before_in) as usize;
        let produced = (inflate.total_out() - before_out) as usize;
        in_pos += consumed;
        filled += produced;
        let done = status == gix::zlib::Status::StreamEnd;
        if let Some(nul) = out[..filled].iter().position(|&b| b == 0) {
            if !out[..nul].starts_with(b"commit ") {
                return None;
            }
            let body = &out[nul + 1..filled];
            match parse_commit_parents_partial(body, done, parents) {
                PartialCommitHeader::Complete => {
                    let tree = body
                        .strip_prefix(b"tree ")
                        .and_then(|r| r.get(..40))
                        .and_then(|h| gix::ObjectId::from_hex(h).ok());
                    return Some(tree);
                }
                PartialCommitHeader::Malformed => return None,
                PartialCommitHeader::NeedMore => {}
            }
        }
        if done || (consumed == 0 && produced == 0) {
            return None;
        }
        if filled == cap {
            if cap >= 16 * 1024 {
                return None;
            }
            cap *= 2;
            if out.len() < cap {
                out.resize(cap, 0);
            }
        }
    }
}

/// Path-based [`Repo::repo_id`] that checks caches first and, on a cold miss,
/// walks the commit DAG directly via [`PackCommitHeaderReader`] + loose commit
/// objects without opening a `gix::Repository` (avoiding `gix::open_opts`'s
/// `commondir`/`.git/config`/`packed-refs` reads and duplicate packfile mmap).
/// Returns `None` on reftable, shallow/grafted/replace repos, commit-graphs,
/// alternates, or deltified commits so callers fall back to `gix_repo()`.
pub(crate) fn repo_id_from_paths_cached(
    git_dir: &Path,
    common_dir: &Path,
    mem_cache: &std::sync::Mutex<Option<(gix::ObjectId, gix::ObjectId)>>,
) -> Option<Result<String, ()>> {
    let xdg_path = xdg_repo_id_cache_path(common_dir, Some(git_dir));
    let (head_id, xdg_entries, entries) =
        match repo_id_cache_probe_with_xdg(git_dir, common_dir, mem_cache, xdg_path.as_deref()) {
            RepoIdCacheProbe::Hit(hit) => return Some(Ok(hit)),
            RepoIdCacheProbe::Unborn => return Some(Err(())),
            RepoIdCacheProbe::Fallback => return None,
            RepoIdCacheProbe::Miss {
                head_id,
                xdg_entries,
                local_entries,
            } => (head_id, xdg_entries, local_entries),
        };
    let objects_dir = common_dir.join("objects");
    if objects_dir.join("info/commit-graph").exists()
        || objects_dir.join("info/commit-graphs").exists()
    {
        return None;
    }
    let cache_path = common_dir.join("vci").join("repo-id");
    let mut cache_map: HashMap<gix::ObjectId, gix::ObjectId> =
        HashMap::with_capacity(entries.len() + xdg_entries.len());
    for &(k, v) in &xdg_entries {
        cache_map.insert(k, v);
    }
    for &(k, v) in &entries {
        cache_map.insert(k, v);
    }
    let mut visited: gix::hashtable::HashSet = gix::hashtable::HashSet::default();
    let mut stack = vec![head_id];
    visited.insert(head_id);
    let mut min_root: Option<gix::ObjectId> = None;
    let mut pack_reader = PackCommitHeaderReader::open(&objects_dir);
    let mut loose_inflate = gix::zlib::Decompress::new();
    let mut loose_in = Vec::with_capacity(512);
    let mut loose_out = Vec::with_capacity(512);
    let mut parents = Vec::with_capacity(4);
    while let Some(id) = stack.pop() {
        if let Some(&cached_root) = cache_map.get(&id) {
            if min_root.is_none_or(|m| cached_root < m) {
                min_root = Some(cached_root);
            }
            continue;
        }
        let read_ok = if let Some(r) = pack_reader.as_mut()
            && let Some(tree_opt) = r.read_commit_parents(id, &mut parents)
        {
            if id == head_id
                && let Some(tree_id) = tree_opt
            {
                odb_cache_put_commit_tree(common_dir, id, tree_id);
            }
            true
        } else if let Some(tree_opt) = read_loose_commit_parents(
            &objects_dir,
            id,
            &mut loose_inflate,
            &mut loose_in,
            &mut loose_out,
            &mut parents,
        ) {
            if id == head_id
                && let Some(tree_id) = tree_opt
            {
                odb_cache_put_commit_tree(common_dir, id, tree_id);
            }
            true
        } else {
            false
        };
        if !read_ok {
            return None;
        }
        if parents.is_empty() {
            if min_root.is_none_or(|m| id < m) {
                min_root = Some(id);
            }
        } else {
            for &p_id in &parents {
                if visited.insert(p_id) {
                    stack.push(p_id);
                }
            }
        }
    }
    let root = min_root?;
    if let Some(xp) = xdg_path.as_deref() {
        write_repo_id_cache_bounded(
            xp,
            head_id,
            root,
            &xdg_entries,
            XDG_REPO_ID_CACHE_MAX_ENTRIES,
        );
    }
    write_repo_id_cache(&cache_path, head_id, root, &entries);
    *mem_cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((head_id, root));
    Some(Ok(root.to_hex().to_string()))
}

/// Lexicographically smallest root commit reachable from `HEAD` on an
/// already-open repo, using both the in-memory `HEAD -> root` cache and the
/// `<common-dir>/vci/repo-id` on-disk cache.
pub(crate) fn repo_id_in_repo_cached(
    repo: &gix::Repository,
    mem_cache: &std::sync::Mutex<Option<(gix::ObjectId, gix::ObjectId)>>,
) -> Option<Result<String, ()>> {
    repo_id_in_repo_inner(repo, Some(mem_cache))
}

/// Lexicographically smallest root commit reachable from `HEAD`
/// (`git rev-list --max-parents=0 HEAD`).
///
/// `Some(Ok(oid))` = root commit OID, `Some(Err(()))` = unborn HEAD
/// (`NoCommits`), `None` = fall back to `git` (e.g. shallow/grafted/replace
/// repo or missing parent commit).
#[allow(dead_code)]
pub(crate) fn repo_id(root: &Utf8Path) -> Option<Result<String, ()>> {
    let repo = open_isolated(root.as_std_path())?;
    repo_id_in_repo_inner(&repo, None)
}

/// Resolve a validated full `refs/...` refname reusing a caller-owned
/// `packed-refs` cache slot so multi-ref callers (`read_refs_commits`,
/// `unreadable_refs`) check `has_reftable` and `packed-refs` at most once.
fn resolve_full_ref_direct_with_packed(
    git_dir: &Path,
    common_dir: &Path,
    rev: &str,
    packed_slot: &mut Option<std::sync::Arc<ParsedPackedRefs>>,
) -> Option<Result<gix::ObjectId, ()>> {
    if !rev.starts_with("refs/")
        || rev.contains("..")
        || rev.bytes().any(|b| {
            !b.is_ascii()
                || b.is_ascii_control()
                || matches!(
                    b,
                    b'^' | b'~' | b':' | b'@' | b'{' | b'}' | b'*' | b'?' | b'[' | b' ' | b'\\'
                )
        })
    {
        return None;
    }
    let read_loose = |cand: &str| -> Option<CachedLooseRef> {
        let base = if git_dir != common_dir && !cand.starts_with("refs/") {
            git_dir
        } else {
            common_dir
        };
        if base == common_dir && cand.starts_with("refs/") {
            return read_loose_ref_cached(common_dir, cand);
        }
        match read_small_ref_file(&base.join(cand)) {
            Ok(s) => {
                let t = s.trim_end_matches(['\r', '\n']);
                if t.len() == 40 {
                    gix::ObjectId::from_hex(t.as_bytes())
                        .ok()
                        .map(CachedLooseRef::Oid)
                } else if let Some(rest) = t.strip_prefix("ref:") {
                    let target = rest.trim();
                    if target.starts_with("refs/") {
                        Some(CachedLooseRef::Symref(target.to_owned()))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(CachedLooseRef::Missing),
            Err(_) => None,
        }
    };
    let mut cur = rev.to_owned();
    for _ in 0..5 {
        match read_loose(&cur)? {
            CachedLooseRef::Oid(id) => return Some(Ok(id)),
            CachedLooseRef::Symref(next) => cur = next,
            CachedLooseRef::Missing => {
                let packed = match packed_slot.as_ref() {
                    Some(p) => p,
                    None => {
                        let loaded = read_packed_refs_cached(common_dir)?;
                        packed_slot.insert(loaded)
                    }
                };
                return Some(packed.refs.get(cur.as_str()).copied().ok_or(()));
            }
        }
    }
    None
}

/// Fast loose+cached-packed-refs resolution for simple non-revspec reference
/// names (e.g. `origin/main`, `main`, `refs/heads/main`) following git's exact
/// ref-precedence rules while avoiding `gix-ref`'s repeated `packed-refs` statx
/// and caching directory-stamp-validated `refs/` subdirs + scoped negative hits.
fn resolve_simple_ref_direct(
    git_dir: &Path,
    common_dir: &Path,
    rev: &str,
) -> Option<Result<gix::ObjectId, ()>> {
    if rev.is_empty()
        || rev == "HEAD"
        || rev == "@"
        || rev.contains("..")
        || rev.bytes().any(|b| {
            !b.is_ascii()
                || b.is_ascii_control()
                || matches!(
                    b,
                    b'^' | b'~' | b':' | b'@' | b'{' | b'}' | b'*' | b'?' | b'[' | b' ' | b'\\'
                )
        })
    {
        return None;
    }
    if (4..=40).contains(&rev.len()) && rev.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    // Root-level pseudorefs (e.g. `FETCH_HEAD`, `ORIG_HEAD`, `MERGE_HEAD`,
    // `CHERRY_PICK_HEAD`, `AUTO_MERGE`) live directly under `git_dir` rather
    // than `refs/`; fall back to `gix::Repository` / `git` so they are never
    // misclassified as missing.
    if !rev.contains('/') && rev.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') {
        return None;
    }
    if let Some(scoped) = REPO_SCOPE.with(|cell| {
        cell.borrow()
            .iter()
            .rev()
            .find(|e| e.common_dir.as_deref() == Some(common_dir))
            .and_then(|e| e.resolved_simple_refs.get(rev).copied())
    }) {
        return Some(scoped.ok_or(()));
    }
    let (has_reftable, dir_stamp) = has_reftable_and_dir_stamp(common_dir);
    if has_reftable {
        return None;
    }
    let cache_scoped_result = |res: Result<gix::ObjectId, ()>| {
        REPO_SCOPE.with(|cell| {
            let mut scopes = cell.borrow_mut();
            for entry in scopes
                .iter_mut()
                .filter(|e| e.common_dir.as_deref() == Some(common_dir))
            {
                if entry.resolved_simple_refs.len() >= SCOPED_RESOLVED_SIMPLE_REFS_MAX
                    && !entry.resolved_simple_refs.contains_key(rev)
                {
                    entry.resolved_simple_refs.clear();
                }
                entry.resolved_simple_refs.insert(rev.to_owned(), res.ok());
            }
        });
    };
    let read_loose = |cand: &str| -> Option<CachedLooseRef> {
        let base = if git_dir != common_dir && !cand.starts_with("refs/") {
            git_dir
        } else {
            common_dir
        };
        if base == common_dir && cand.starts_with("refs/") {
            return read_loose_ref_cached(common_dir, cand);
        }
        match read_small_ref_file(&base.join(cand)) {
            Ok(s) => {
                let t = s.trim_end_matches(['\r', '\n']);
                if t.len() == 40 {
                    gix::ObjectId::from_hex(t.as_bytes())
                        .ok()
                        .map(CachedLooseRef::Oid)
                } else if let Some(rest) = t.strip_prefix("ref:") {
                    let target = rest.trim();
                    if target.starts_with("refs/") {
                        Some(CachedLooseRef::Symref(target.to_owned()))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(CachedLooseRef::Missing),
            Err(_) => None,
        }
    };
    let resolve_full_ref =
        |start: &str, packed: &ParsedPackedRefs| -> Option<Result<gix::ObjectId, ()>> {
            let mut cur = start.to_owned();
            for _ in 0..4 {
                match read_loose(&cur)? {
                    CachedLooseRef::Oid(id) => return Some(Ok(id)),
                    CachedLooseRef::Symref(next) => cur = next,
                    CachedLooseRef::Missing => {
                        return Some(packed.refs.get(cur.as_str()).copied().ok_or(()));
                    }
                }
            }
            None
        };
    if rev.starts_with("refs/") {
        let res = match read_loose(rev)? {
            CachedLooseRef::Oid(id) => Ok(id),
            CachedLooseRef::Symref(next) => {
                let packed = read_packed_refs_cached_with_dir_stamp(common_dir, dir_stamp)?;
                resolve_full_ref(&next, &packed)?
            }
            CachedLooseRef::Missing => {
                let packed = read_packed_refs_cached_with_dir_stamp(common_dir, dir_stamp)?;
                packed.refs.get(rev).copied().ok_or(())
            }
        };
        cache_scoped_result(res);
        return Some(res);
    }
    let mut packed: Option<std::sync::Arc<ParsedPackedRefs>> = None;
    let mut local_dirs: HashMap<String, Option<RefDirContents>> = HashMap::new();
    let eager_refs = bump_ref_dir_probe(common_dir, "refs") >= 3;
    let candidates = [
        (format!("refs/{rev}"), None),
        (format!("refs/tags/{rev}"), Some("refs/tags")),
        (format!("refs/heads/{rev}"), Some("refs/heads")),
        (format!("refs/remotes/{rev}"), Some("refs/remotes")),
        (format!("refs/remotes/{rev}/HEAD"), None),
    ];
    let mut remotes_direct_missing = false;
    let mut remotes_eager = false;
    for (idx, (cand, sub_key)) in candidates.iter().enumerate() {
        let loose = if idx == 4 && remotes_direct_missing {
            // `refs/remotes/{rev}` returned ENOENT (neither file nor dir), so
            // loose `refs/remotes/{rev}/HEAD` cannot exist on disk.
            CachedLooseRef::Missing
        } else {
            let eager_leaf = match sub_key {
                Some(sub) => {
                    let e = bump_ref_dir_probe(common_dir, sub) >= 3;
                    if idx == 3 {
                        remotes_eager = e;
                    }
                    e
                }
                None if idx == 4 => remotes_eager,
                None => false,
            };
            if !ref_dir_may_contain(common_dir, cand, eager_refs, eager_leaf, &mut local_dirs) {
                CachedLooseRef::Missing
            } else {
                read_loose(cand)?
            }
        };
        if idx == 3 && matches!(loose, CachedLooseRef::Missing) {
            remotes_direct_missing = true;
        }
        match loose {
            CachedLooseRef::Oid(id) => {
                cache_scoped_result(Ok(id));
                return Some(Ok(id));
            }
            CachedLooseRef::Symref(next) => {
                let p = match &packed {
                    Some(p) => p,
                    None => {
                        packed = Some(read_packed_refs_cached_with_dir_stamp(
                            common_dir, dir_stamp,
                        )?);
                        packed.as_ref().expect("just set")
                    }
                };
                let res = resolve_full_ref(&next, p)?;
                cache_scoped_result(res);
                return Some(res);
            }
            CachedLooseRef::Missing => {
                let p = match &packed {
                    Some(p) => p,
                    None => {
                        packed = Some(read_packed_refs_cached_with_dir_stamp(
                            common_dir, dir_stamp,
                        )?);
                        packed.as_ref().expect("just set")
                    }
                };
                if let Some(&id) = p.refs.get(cand.as_str()) {
                    cache_scoped_result(Ok(id));
                    return Some(Ok(id));
                }
            }
        }
    }
    cache_scoped_result(Err(()));
    Some(Err(()))
}

/// Resolve `rev` to an `ObjectId` in `repo` without ever lazy-fetching.
///
/// `Some(Ok(id))` = resolved OID, `Some(Err(()))` = definitely missing locally,
/// `None` = fall back to `git` (e.g. reflog/upstream syntax or unrecognized).
fn resolve_rev_to_oid(
    repo: &gix::Repository,
    odb: &gix::OdbHandle,
    rev: &str,
    buf: &mut Vec<u8>,
) -> Option<Result<gix::ObjectId, ()>> {
    if rev == "HEAD" {
        return resolve_head_commit_in_repo(repo, odb, buf);
    }
    if rev.len() == 40 && rev.bytes().all(|b| b.is_ascii_hexdigit()) {
        let id = gix::ObjectId::from_hex(rev.as_bytes()).ok()?;
        if odb_cache_get_commit_tree(repo.common_dir(), id).is_some()
            || odb_cache_get_tree(repo.common_dir(), id).is_some()
        {
            return Some(Ok(id));
        }
        match odb.try_header(&id) {
            Ok(Some(_)) => return Some(Ok(id)),
            Ok(None) => {
                // Only definitively missing if no reference literally has this 40-hex name.
                if matches!(repo.try_find_reference(rev), Ok(None)) {
                    return Some(Err(()));
                }
            }
            Err(_) => return None,
        }
    }
    if rev.contains("@{") {
        return None;
    }
    if let Some(res) = resolve_simple_ref_direct(repo.git_dir(), repo.common_dir(), rev) {
        return Some(res);
    }
    match repo.rev_parse_single(rev) {
        Ok(id) => Some(Ok(id.detach())),
        Err(_) => {
            if is_definitely_absent_simple_ref(repo, rev) {
                Some(Err(()))
            } else {
                None
            }
        }
    }
}

/// Return `true` only when `rev` is a simple ref-like name (no revspec
/// operators, not a short hex OID prefix) whose reference lookup in `repo`
/// proves it does not exist (either absent in all 6 standard git ref
/// namespaces or a dangling symbolic ref chain). Fail-closed: returns
/// `false` on any ambiguity or I/O error so callers fall back to `git`.
fn is_definitely_absent_simple_ref(repo: &gix::Repository, rev: &str) -> bool {
    if rev.is_empty()
        || rev == "HEAD"
        || rev == "@"
        || rev.contains("..")
        || rev.bytes().any(|b| {
            !b.is_ascii()
                || b.is_ascii_control()
                || matches!(
                    b,
                    b'^' | b'~' | b':' | b'@' | b'{' | b'}' | b'*' | b'?' | b'[' | b' ' | b'\\'
                )
        })
    {
        return false;
    }
    if (4..=40).contains(&rev.len()) && rev.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let mut cur = rev.to_owned();
    for _ in 0..8 {
        match repo.try_find_reference(cur.as_str()) {
            Ok(None) => return true,
            Ok(Some(r)) => match r.target() {
                gix::refs::TargetRef::Object(_) => return false,
                gix::refs::TargetRef::Symbolic(target) => {
                    cur = target.as_bstr().to_string();
                }
            },
            Err(_) => return false,
        }
    }
    false
}

/// Equivalent of `git symbolic-ref -q HEAD` on an already-open repo:
/// returns `Some(Some("refs/heads/..."))` when `HEAD` is a symbolic ref
/// (including unborn branches), `Some(None)` when `HEAD` is detached, or
/// `None` to fall back to `git`.
pub(crate) fn head_symbolic_ref_in_repo(repo: &gix::Repository) -> Option<Option<String>> {
    if !has_reftable_cached(repo.common_dir())
        && let Some(raw) = read_head_raw_cached(repo.git_dir())
    {
        let trimmed = raw.trim_end_matches(['\r', '\n']);
        if trimmed.len() == 40 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(None);
        }
        if let Some(rest) = trimmed.strip_prefix("ref:") {
            let name = rest.trim();
            if !name.is_empty() && name.starts_with("refs/") {
                return Some(Some(name.to_owned()));
            }
        }
    }
    match repo.head().ok()?.kind {
        gix::head::Kind::Symbolic(r) => Some(Some(r.name.as_bstr().to_string())),
        gix::head::Kind::Unborn(name) => Some(Some(name.as_bstr().to_string())),
        gix::head::Kind::Detached { .. } => Some(None),
    }
}

/// Equivalent of `git ls-files -z` (deduplicated repo-relative UTF-8 tracked
/// paths from the index) on an already-open repo. Returns `None` on bare
/// repos, sparse indexes, unreadable indexes, or non-UTF-8 paths so callers
/// fall back cleanly to `git ls-files -z`.
pub(crate) fn tracked_files_in_repo(repo: &gix::Repository) -> Option<Vec<String>> {
    if repo.is_bare() {
        return None;
    }
    let index = repo.index_or_empty().ok()?;
    if index.is_sparse() {
        return None;
    }
    let backing = index.path_backing();
    let entries = index.entries();
    let mut out = Vec::with_capacity(entries.len());
    let mut prev: Option<&[u8]> = None;
    for entry in entries {
        let raw = entry.path_in(backing).as_bytes();
        if prev == Some(raw) {
            continue;
        }
        let s = std::str::from_utf8(raw).ok()?;
        out.push(s.to_owned());
        prev = Some(raw);
    }
    Some(out)
}

/// Equivalent of `git check-ignore --stdin` (without `--no-index`): returns
/// the subset of `paths` ignored by git in input order, preserving each input
/// string verbatim. Returns `None` on bare repos, sparse indexes, case-folded
/// repos, symlinks along any path component, or exotic/non-relative paths so
/// callers fall back cleanly to `git check-ignore --stdin`.
pub(crate) fn check_ignore(root: &Utf8Path, paths: &[&str]) -> Option<Vec<String>> {
    if paths.is_empty() {
        return Some(Vec::new());
    }
    if has_scrubbed_git_env() {
        return None;
    }
    let repo = open_with_config(root.as_std_path())?;
    check_ignore_in_repo(&repo, paths)
}

pub(crate) fn check_ignore_in_repo(repo: &gix::Repository, paths: &[&str]) -> Option<Vec<String>> {
    if paths.is_empty() {
        return Some(Vec::new());
    }
    if repo.is_bare() {
        return None;
    }
    let workdir = repo.workdir()?;
    if repo.config_snapshot().boolean("core.ignorecase") == Some(true) {
        return None;
    }
    let index = repo.index_or_empty().ok()?;
    if index.is_sparse() {
        return None;
    }
    // Validate inputs up front: fail closed on absolute, parent-traversing,
    // backslash, control-char, or `./`-prefixed paths where git's pathspec
    // normalization differs from bare repo-relative paths.
    for &p in paths {
        if p.is_empty()
            || p == "."
            || p.starts_with('/')
            || p.starts_with("./")
            || p.contains('\\')
            || p.contains('\n')
            || p.contains('\r')
            || p.contains('\0')
            || p.split('/').any(|seg| seg == "..")
        {
            return None;
        }
    }
    let mut stack = repo
        .excludes(
            &index,
            None,
            gix::worktree::stack::state::ignore::Source::WorktreeThenIdMappingIfNotSkipped,
        )
        .ok()?;

    let mut ignored = Vec::new();
    let mut checked_parents: HashSet<&str> = HashSet::new();
    for &raw_path in paths {
        let trailing_slash = raw_path.ends_with('/');
        let rel = raw_path.trim_end_matches('/');
        if rel.is_empty() || rel.contains("//") {
            return None;
        }
        // Fail closed if any ancestor component on disk is a symlink (git
        // refuses to traverse symlinks when loading nested `.gitignore`).
        let mut prefix_end = 0usize;
        while let Some(pos) = rel[prefix_end..].find('/') {
            let dir_rel = &rel[..prefix_end + pos];
            if checked_parents.insert(dir_rel)
                && let Ok(meta) = std::fs::symlink_metadata(workdir.join(dir_rel))
                && meta.file_type().is_symlink()
            {
                return None;
            }
            prefix_end += pos + 1;
        }
        // Without `--no-index`, `git check-ignore` skips both tracked files
        // and directories that contain any tracked entry in the index.
        let disk_meta = std::fs::symlink_metadata(workdir.join(rel)).ok();
        let is_dir = trailing_slash || disk_meta.as_ref().is_some_and(|m| m.is_dir());
        if !trailing_slash && index.entry_by_path(rel.as_bytes().as_bstr()).is_some() {
            continue;
        }
        if is_dir {
            let mut dir_prefix = Vec::with_capacity(rel.len() + 1);
            dir_prefix.extend_from_slice(rel.as_bytes());
            dir_prefix.push(b'/');
            let backing = index.path_backing();
            let entries = index.entries();
            let idx =
                entries.partition_point(|e| e.path_in(backing).as_bytes() < dir_prefix.as_slice());
            if entries
                .get(idx)
                .is_some_and(|e| e.path_in(backing).as_bytes().starts_with(&dir_prefix))
            {
                continue;
            }
        }
        let mode = if is_dir {
            Some(gix::index::entry::Mode::DIR)
        } else if disk_meta
            .as_ref()
            .is_some_and(|m| m.file_type().is_symlink())
        {
            Some(gix::index::entry::Mode::SYMLINK)
        } else {
            None
        };
        let platform = stack.at_path(rel, mode).ok()?;
        if platform.is_excluded() {
            ignored.push(raw_path.to_owned());
        }
    }
    Some(ignored)
}

/// Equivalent of `git rev-parse --verify --quiet <rev>^{commit}` with
/// `GIT_NO_LAZY_FETCH=1`, on an already-open repo.
///
/// `Some(Ok(oid))` = resolved commit OID, `Some(Err(()))` = definitely unknown
/// (`GitError::UnknownRevision`), `None` = fall back to `git`.
pub(crate) fn resolve_commit_in_repo(
    repo: &gix::Repository,
    rev: &str,
) -> Option<Result<String, ()>> {
    let odb = &repo.objects;
    let common_dir = repo.common_dir();
    let mut buf = Vec::new();
    if rev.len() == 40
        && rev.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(id) = gix::ObjectId::from_hex(rev.as_bytes())
    {
        if let Some((cid, _)) = peel_to_commit_and_tree_cached(common_dir, odb, id, &mut buf)? {
            return Some(Ok(cid.to_hex().to_string()));
        }
        // Only definitively missing if no reference literally has this 40-hex name.
        if matches!(repo.try_find_reference(rev), Ok(None)) {
            return Some(Err(()));
        }
    }
    let oid = match resolve_rev_to_oid(repo, odb, rev, &mut buf)? {
        Ok(id) => id,
        Err(()) => return Some(Err(())),
    };
    match peel_to_commit_and_tree_cached(common_dir, odb, oid, &mut buf)? {
        Some((cid, _)) => Some(Ok(cid.to_hex().to_string())),
        None => Some(Err(())),
    }
}

/// Equivalent of `git rev-parse --verify --quiet <rev>^{commit}` with
/// `GIT_NO_LAZY_FETCH=1`.
///
/// `Some(Ok(oid))` = resolved commit OID, `Some(Err(()))` = definitely unknown
/// (`GitError::UnknownRevision`), `None` = fall back to `git`.
#[allow(dead_code)]
pub(crate) fn resolve_commit(root: &Utf8Path, rev: &str) -> Option<Result<String, ()>> {
    let repo = open_isolated(root.as_std_path())?;
    resolve_commit_in_repo(&repo, rev)
}

/// Equivalent of `git rev-parse --verify --quiet <rev>^{tree}` on an already-open repo.
pub(crate) fn resolve_tree_in_repo(repo: &gix::Repository, rev: &str) -> Option<String> {
    let odb = &repo.objects;
    let common_dir = repo.common_dir();
    let mut buf = Vec::new();
    let mut id = if rev.len() == 40 && rev.bytes().all(|b| b.is_ascii_hexdigit()) {
        gix::ObjectId::from_hex(rev.as_bytes()).ok()?
    } else {
        resolve_rev_to_oid(repo, odb, rev, &mut buf)?.ok()?
    };
    if let Some(tree_id) = odb_cache_get_commit_tree(common_dir, id) {
        if odb_cache_get_tree(common_dir, tree_id).is_some()
            || matches!(odb.try_header(&tree_id), Ok(Some(h)) if h.kind == Kind::Tree)
        {
            return Some(tree_id.to_hex().to_string());
        }
        return None;
    }
    if odb_cache_get_tree(common_dir, id).is_some() {
        return Some(id.to_hex().to_string());
    }
    for _ in 0..16 {
        buf.clear();
        let data = match odb.try_find(&id, &mut buf) {
            Ok(Some(d)) => d,
            _ => return None,
        };
        match data.kind {
            Kind::Tree => return Some(id.to_hex().to_string()),
            Kind::Commit => {
                let commit =
                    gix::objs::CommitRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
                let tree_id = commit.tree();
                odb_cache_put_commit_tree(common_dir, id, tree_id);
                if odb_cache_get_tree(common_dir, tree_id).is_some()
                    || matches!(odb.try_header(&tree_id), Ok(Some(h)) if h.kind == Kind::Tree)
                {
                    return Some(tree_id.to_hex().to_string());
                }
                return None;
            }
            Kind::Tag => {
                let tag = gix::objs::TagRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
                id = tag.target();
            }
            Kind::Blob => return None,
        }
    }
    None
}

/// Equivalent of `git rev-parse --verify --quiet <rev>^{tree}`.
#[allow(dead_code)]
pub(crate) fn resolve_tree(root: &Utf8Path, rev: &str) -> Option<String> {
    let repo = open_isolated(root.as_std_path())?;
    resolve_tree_in_repo(&repo, rev)
}

/// Per-path outcome of [`show_files`]: `Ok(Some(bytes))` for a regular file or
/// symlink, `Ok(None)` when absent at that revision, or `Err(kind)` (`"tree"`
/// or `"commit"`) when the path is not a file.
pub(crate) type ShowFileSlot = Result<Option<Vec<u8>>, &'static str>;

/// In-process equivalent of `Repo::show_files(rev, paths)` on an already-open repo.
///
/// Outer `None` falls back to `git` (e.g. missing tree/blob in a code partial
/// clone that needs a promisor lazy fetch, SHA-256, or unrecognized revspec).
/// `Some(Err(()))` means `rev` is definitely unknown (`UnknownRevision`).
pub(crate) fn show_files_in_repo(
    repo: &gix::Repository,
    rev: &str,
    paths: &[&str],
) -> Option<Result<Vec<ShowFileSlot>, ()>> {
    let odb = &repo.objects;
    let common_dir = repo.common_dir();
    let mut buf = Vec::new();
    let root_tree = if rev.len() == 40
        && rev.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(id) = gix::ObjectId::from_hex(rev.as_bytes())
    {
        if let Some((_, tree_id)) = peel_to_commit_and_tree_cached(common_dir, odb, id, &mut buf)? {
            tree_id
        } else if matches!(repo.try_find_reference(rev), Ok(None)) {
            return Some(Err(()));
        } else {
            let oid = match resolve_rev_to_oid(repo, odb, rev, &mut buf)? {
                Ok(id) => id,
                Err(()) => return Some(Err(())),
            };
            let Some((_, tree_id)) =
                peel_to_commit_and_tree_cached(common_dir, odb, oid, &mut buf)?
            else {
                return Some(Err(()));
            };
            tree_id
        }
    } else {
        let oid = match resolve_rev_to_oid(repo, odb, rev, &mut buf)? {
            Ok(id) => id,
            Err(()) => return Some(Err(())),
        };
        let Some((_, tree_id)) = peel_to_commit_and_tree_cached(common_dir, odb, oid, &mut buf)?
        else {
            return Some(Err(()));
        };
        tree_id
    };

    let mut tree_cache: BTreeMap<gix::ObjectId, std::sync::Arc<Vec<OwnedEntry>>> = BTreeMap::new();
    let mut blob_cache: BTreeMap<gix::ObjectId, Vec<u8>> = BTreeMap::new();
    let mut results = Vec::with_capacity(paths.len());

    for &path in paths {
        let mut cur_tree = root_tree;
        let mut comps = path.split('/').peekable();
        let mut slot: Option<ShowFileSlot> = None;
        while let Some(comp) = comps.next() {
            let entries = match tree_cache.entry(cur_tree) {
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert(read_tree_entries_cached(common_dir, odb, cur_tree)?)
                }
            };
            let found = entries.iter().find(|e| e.filename == comp.as_bytes());
            let Some(entry) = found else {
                slot = Some(Ok(None));
                break;
            };
            let mode = entry.mode;
            let entry_oid = entry.oid;
            if comps.peek().is_some() {
                if mode.is_tree() {
                    cur_tree = entry_oid;
                } else {
                    slot = Some(Ok(None));
                    break;
                }
            } else {
                use gix::objs::tree::EntryKind;
                match mode.kind() {
                    EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link => {
                        let bytes = match blob_cache.entry(entry_oid) {
                            std::collections::btree_map::Entry::Occupied(e) => e.get().clone(),
                            std::collections::btree_map::Entry::Vacant(e) => {
                                buf.clear();
                                let data = match odb.try_find(&entry_oid, &mut buf) {
                                    Ok(Some(d)) if d.kind == Kind::Blob => d.data.to_vec(),
                                    // Missing blob (e.g. code partial clone) or error -> fall back to git.
                                    _ => return None,
                                };
                                e.insert(data).clone()
                            }
                        };
                        slot = Some(Ok(Some(bytes)));
                    }
                    EntryKind::Tree => slot = Some(Err("tree")),
                    EntryKind::Commit => slot = Some(Err("commit")),
                }
            }
        }
        results.push(slot.unwrap_or(Ok(None)));
    }
    Some(Ok(results))
}

/// In-process equivalent of `Repo::show_files(rev, paths)`.
///
/// Outer `None` falls back to `git` (e.g. missing tree/blob in a code partial
/// clone that needs a promisor lazy fetch, SHA-256, or unrecognized revspec).
/// `Some(Err(()))` means `rev` is definitely unknown (`UnknownRevision`).
#[allow(dead_code)]
pub(crate) fn show_files(
    root: &Utf8Path,
    rev: &str,
    paths: &[&str],
) -> Option<Result<Vec<ShowFileSlot>, ()>> {
    let repo = open_isolated(root.as_std_path())?;
    show_files_in_repo(&repo, rev, paths)
}

/// `refs/remotes/<remote>/<branch>` for every configured remote when `HEAD` is
/// on a branch (`refs/heads/<branch>`), or empty when detached.
pub(crate) fn branch_namesakes(root: &Utf8Path) -> Option<Vec<String>> {
    if !has_scrubbed_git_env()
        && let Some((git_dir, common_dir)) = resolve_git_dirs_fast(root.as_std_path())
    {
        let (has_reftable, has_remotes, has_branches) = has_namesake_legacy_dirs(&common_dir);
        if !has_reftable
            && let Some(raw_head) = read_head_raw_cached(&git_dir)
            && let Some(cfg) = load_config_fast(root.as_std_path())
        {
            let trimmed = raw_head.trim_end_matches(['\r', '\n']);
            if trimmed.len() == 40 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(Vec::new());
            }
            if let Some(rest) = trimmed.strip_prefix("ref:")
                && let Some(branch) = rest.trim().strip_prefix("refs/heads/")
            {
                if has_remotes && dir_is_non_empty(&common_dir.join("remotes")) {
                    return None;
                }
                if has_branches && dir_is_non_empty(&common_dir.join("branches")) {
                    return None;
                }
                let mut names = std::collections::BTreeSet::new();
                if let Some(sections) = cfg.sections_by_name("remote") {
                    for sec in sections {
                        if let Some(sub) = sec.header().subsection_name() {
                            let name = sub.to_str().ok()?.trim();
                            if !name.is_empty() {
                                names.insert(name.to_owned());
                            }
                        }
                    }
                }
                let mut out = Vec::with_capacity(names.len());
                for name in names {
                    out.push(format!("refs/remotes/{name}/{branch}"));
                }
                return Some(out);
            }
        }
    }
    let repo = open_with_config(root.as_std_path())?;
    let head = match repo.try_find_reference("HEAD") {
        Ok(Some(r)) => r,
        _ => return None,
    };
    let branch = match head.target() {
        gix::refs::TargetRef::Object(_) => return Some(Vec::new()),
        gix::refs::TargetRef::Symbolic(sym) => {
            let full = sym.as_bstr().to_str().ok()?;
            full.strip_prefix("refs/heads/")?.to_owned()
        }
    };
    // Fall back if legacy `.git/remotes` or `.git/branches` files exist.
    if has_remotes_dir_cached(repo.common_dir())
        && dir_is_non_empty(&repo.common_dir().join("remotes"))
    {
        return None;
    }
    if has_branches_dir_cached(repo.common_dir())
        && dir_is_non_empty(&repo.common_dir().join("branches"))
    {
        return None;
    }
    let names = repo.remote_names();
    let mut out = Vec::with_capacity(names.len());
    for r in names {
        let name = r.to_str().ok()?.trim();
        if !name.is_empty() {
            out.push(format!("refs/remotes/{name}/{branch}"));
        }
    }
    Some(out)
}

/// Peel `id` to its commit's tree OID (matching `git for-each-ref
/// --format=%(tree)%09%(*tree)`): commits and annotated tags pointing to
/// commits yield `Some(Some(tree_id))`; direct trees/blobs or tags of them
/// yield `Some(None)`; missing objects or ODB errors yield `None` (fall back).
fn ref_target_commit_tree(
    odb: &gix::OdbHandle,
    mut id: gix::ObjectId,
    buf: &mut Vec<u8>,
) -> Option<Option<gix::ObjectId>> {
    for _ in 0..16 {
        let hdr = match odb.try_header(&id) {
            Ok(Some(h)) => h,
            Ok(None) | Err(_) => return None,
        };
        match hdr.kind {
            Kind::Commit => {
                buf.clear();
                let data = match odb.try_find(&id, buf) {
                    Ok(Some(d)) if d.kind == Kind::Commit => d,
                    _ => return None,
                };
                let commit =
                    gix::objs::CommitRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
                return Some(Some(commit.tree()));
            }
            Kind::Tag => {
                buf.clear();
                let data = match odb.try_find(&id, buf) {
                    Ok(Some(d)) => d,
                    _ => return None,
                };
                let tag = gix::objs::TagRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
                id = tag.target();
            }
            Kind::Tree | Kind::Blob => return Some(None),
        }
    }
    Some(None)
}

/// Direct zero-`gix::open_opts` equivalent of `Repo::live_trees` for standard
/// SHA-1 files-backed repositories. Walks `packed-refs` and loose
/// `refs/{heads,remotes,tags}` once, checking `reftable` once, and resolves
/// deduplicated commit OIDs via `read_commit_tree_direct`. Falls back (`None`)
/// on reftables, symbolic refs, annotated tags, or non-commit targets so
/// `live_trees_in_repo` handles every edge case identically.
pub(crate) fn live_trees_direct(
    _git_dir: &Path,
    common_dir: &Path,
    namesakes: &[String],
) -> Option<BTreeSet<String>> {
    if has_scrubbed_git_env() || !common_dir_is_sha1(common_dir) {
        return None;
    }
    let (has_reftable, dir_stamp) = has_reftable_and_dir_stamp(common_dir);
    if has_reftable {
        return None;
    }
    let packed = read_packed_refs_cached_with_dir_stamp(common_dir, dir_stamp)?;
    let mut refs_map: HashMap<String, gix::ObjectId> = HashMap::new();
    for (name, &oid) in &packed.refs {
        if (name.starts_with("refs/heads/")
            || name.starts_with("refs/remotes/")
            || name.starts_with("refs/tags/"))
            && !name.ends_with("/HEAD")
            && !namesakes.iter().any(|n| n == name)
        {
            refs_map.insert(name.clone(), oid);
        }
    }

    fn walk_loose_refs(
        dir: &Path,
        prefix: &str,
        namesakes: &[String],
        refs_map: &mut HashMap<String, gix::ObjectId>,
    ) -> Option<()> {
        let rd = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(()),
            Err(_) => return None,
        };
        for item in rd {
            let entry = item.ok()?;
            let fname_os = entry.file_name();
            let fname = fname_os.to_str()?;
            if fname.ends_with(".lock") {
                return None;
            }
            let ft = entry.file_type().ok()?;
            let path = entry.path();
            if ft.is_dir() {
                let mut next_prefix = String::with_capacity(prefix.len() + fname.len() + 1);
                next_prefix.push_str(prefix);
                next_prefix.push_str(fname);
                next_prefix.push('/');
                walk_loose_refs(&path, &next_prefix, namesakes, refs_map)?;
            } else if ft.is_file() {
                let mut full_name = String::with_capacity(prefix.len() + fname.len());
                full_name.push_str(prefix);
                full_name.push_str(fname);
                if full_name.ends_with("/HEAD") || namesakes.iter().any(|n| n == &full_name) {
                    refs_map.remove(&full_name);
                    continue;
                }
                let raw = read_small_ref_file(&path).ok()?;
                let trimmed = raw.trim_end_matches(['\r', '\n']);
                if trimmed.len() == 40
                    && let Ok(oid) = gix::ObjectId::from_hex(trimmed.as_bytes())
                {
                    refs_map.insert(full_name, oid);
                } else {
                    return None;
                }
            } else {
                return None;
            }
        }
        Some(())
    }

    let refs_root = common_dir.join("refs");
    for (sub, prefix) in [
        ("heads", "refs/heads/"),
        ("remotes", "refs/remotes/"),
        ("tags", "refs/tags/"),
    ] {
        walk_loose_refs(&refs_root.join(sub), prefix, namesakes, &mut refs_map)?;
    }

    let mut seen_commits: HashSet<gix::ObjectId> = HashSet::with_capacity(refs_map.len());
    let mut trees = BTreeSet::new();
    for oid in refs_map.into_values() {
        if !seen_commits.insert(oid) {
            continue;
        }
        let tree_id = read_commit_tree_direct(common_dir, oid)?;
        trees.insert(tree_id.to_hex().to_string());
    }
    Some(trees)
}

/// In-process equivalent of `Repo::live_trees` given precomputed `namesakes`
/// on an already-open repo.
pub(crate) fn live_trees_in_repo(
    repo: &gix::Repository,
    namesakes: &[String],
) -> Option<BTreeSet<String>> {
    let odb = &repo.objects;
    let platform = repo.references().ok()?;
    let mut buf = Vec::new();
    let mut trees = BTreeSet::new();
    for prefix in ["refs/heads/", "refs/remotes/", "refs/tags/"] {
        let iter = platform.prefixed(prefix).ok()?;
        for item in iter {
            let r = item.ok()?;
            let name = r.name().as_bstr().to_str().ok()?;
            if name.ends_with("/HEAD") || namesakes.iter().any(|n| n == name) {
                continue;
            }
            let Some(target) = resolve_ref_target(repo, r).ok()? else {
                continue;
            };
            if let Some(tree_id) = ref_target_commit_tree(odb, target, &mut buf)? {
                trees.insert(tree_id.to_hex().to_string());
            }
        }
    }
    Some(trees)
}

/// In-process equivalent of `Repo::live_trees` given precomputed `namesakes`.
#[allow(dead_code)]
pub(crate) fn live_trees(root: &Utf8Path, namesakes: &[String]) -> Option<BTreeSet<String>> {
    let repo = open_isolated(root.as_std_path())?;
    live_trees_in_repo(&repo, namesakes)
}

/// In-process equivalent of `Repo::top_file_at_ref_tips(name)` on an already-open repo.
///
/// Outer `None` falls back to `git`. Inner `Err(msg)` maps to `GitError::Meta(msg)`.
pub(crate) fn top_file_at_ref_tips_in_repo(
    repo: &gix::Repository,
    name: &str,
) -> Option<Result<Vec<Option<Vec<u8>>>, String>> {
    let odb = &repo.objects;
    let platform = repo.references().ok()?;
    let mut buf = Vec::new();
    let mut trees: BTreeSet<gix::ObjectId> = BTreeSet::new();
    for prefix in ["refs/heads/", "refs/remotes/", "refs/tags/"] {
        let iter = platform.prefixed(prefix).ok()?;
        for item in iter {
            let r = item.ok()?;
            let Some(target) = resolve_ref_target(repo, r).ok()? else {
                continue;
            };
            if let Some(tree_id) = ref_target_commit_tree(odb, target, &mut buf)? {
                trees.insert(tree_id);
            }
        }
    }
    if trees.is_empty() {
        return Some(Ok(Vec::new()));
    }
    let mut blobs: BTreeSet<gix::ObjectId> = BTreeSet::new();
    let mut without = false;
    for tree_id in &trees {
        buf.clear();
        let data = match odb.try_find(tree_id, &mut buf) {
            Ok(Some(d)) if d.kind == Kind::Tree => d,
            Ok(Some(_)) | Ok(None) => {
                return Some(Err(format!("tree {} is not here", tree_id.to_hex())));
            }
            Err(_) => return None,
        };
        let tree = gix::objs::TreeRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
        let found = tree
            .entries
            .into_iter()
            .find(|e| e.filename.as_bytes() == name.as_bytes());
        match found {
            None => without = true,
            Some(entry)
                if matches!(
                    entry.mode.kind(),
                    gix::objs::tree::EntryKind::Blob | gix::objs::tree::EntryKind::BlobExecutable
                ) =>
            {
                blobs.insert(entry.oid.to_owned());
            }
            Some(_) => {
                return Some(Err(format!(
                    "{name} at tree {} is not a regular file",
                    tree_id.to_hex()
                )));
            }
        }
    }
    let mut contents: Vec<Option<Vec<u8>>> = Vec::new();
    if without {
        contents.push(None);
    }
    for blob_id in &blobs {
        buf.clear();
        match odb.try_find(blob_id, &mut buf) {
            Ok(Some(d)) if d.kind == Kind::Blob => contents.push(Some(d.data.to_vec())),
            Ok(Some(_)) | Ok(None) => {
                return Some(Err(format!("{name} ({}) is not here", blob_id.to_hex())));
            }
            Err(_) => return None,
        }
    }
    Some(Ok(contents))
}

/// In-process equivalent of `Repo::top_file_at_ref_tips(name)`.
///
/// Outer `None` falls back to `git`. Inner `Err(msg)` maps to `GitError::Meta(msg)`.
#[allow(dead_code)]
pub(crate) fn top_file_at_ref_tips(
    root: &Utf8Path,
    name: &str,
) -> Option<Result<Vec<Option<Vec<u8>>>, String>> {
    let repo = open_isolated(root.as_std_path())?;
    top_file_at_ref_tips_in_repo(&repo, name)
}

/// Collect unique commit OIDs pointed to by non-excluded refs under
/// `refs/heads`, `refs/remotes`, `refs/tags`.
fn non_excluded_ref_commits(
    repo: &gix::Repository,
    odb: &gix::OdbHandle,
    namesakes: &[String],
) -> Option<Vec<gix::ObjectId>> {
    let platform = repo.references().ok()?;
    let mut buf = Vec::new();
    let mut seen = HashSet::new();
    let mut tips = Vec::new();
    for prefix in ["refs/heads/", "refs/remotes/", "refs/tags/"] {
        let iter = platform.prefixed(prefix).ok()?;
        for item in iter {
            let r = item.ok()?;
            let name = r.name().as_bstr().to_str().ok()?;
            if name.ends_with("/HEAD") || namesakes.iter().any(|n| n == name) {
                continue;
            }
            let Some(target) = resolve_ref_target(repo, r).ok()? else {
                continue;
            };
            // If target is missing from ODB, bail out to git.
            let hdr = match odb.try_header(&target) {
                Ok(Some(h)) => h,
                Ok(None) | Err(_) => return None,
            };
            if matches!(hdr.kind, Kind::Tree | Kind::Blob) {
                continue;
            }
            if let Some(cid) = peel_to_commit_in_odb(odb, target, &mut buf)?
                && seen.insert(cid)
            {
                tips.push(cid);
            }
        }
    }
    Some(tips)
}

fn is_ancestor_with_graph(
    repo: &gix::Repository,
    odb: &gix::OdbHandle,
    a_id: gix::ObjectId,
    b_id: gix::ObjectId,
    graph: &mut gix::revwalk::Graph<
        '_,
        '_,
        gix::revwalk::graph::Commit<gix::revision::plumbing::merge_base::Flags>,
    >,
) -> Option<bool> {
    if a_id == b_id {
        return Some(true);
    }
    match (odb.try_header(&a_id), odb.try_header(&b_id)) {
        (Ok(Some(ha)), Ok(Some(hb))) if ha.kind == Kind::Commit && hb.kind == Kind::Commit => {}
        _ => return None,
    }
    match repo.merge_base_with_graph(a_id, b_id, graph) {
        Ok(base) => Some(base.detach() == a_id),
        Err(gix::repository::merge_base_with_graph::Error::NotFound { .. }) => Some(false),
        Err(_) => None,
    }
}

/// In-process equivalent of `Repo::only_on(new)` given `namesakes` on an already-open repo.
pub(crate) fn only_on_in_repo(
    repo: &gix::Repository,
    new_hex: &str,
    namesakes: &[String],
) -> Option<BTreeSet<String>> {
    let new_id = gix::ObjectId::from_hex(new_hex.as_bytes()).ok()?;
    if has_shallow_or_grafts(repo) || has_replace_refs(repo) {
        return None;
    }
    let odb = &repo.objects;
    match odb.try_header(&new_id) {
        Ok(Some(h)) if h.kind == Kind::Commit => {}
        _ => return None,
    }
    let tips = non_excluded_ref_commits(repo, odb, namesakes)?;
    let cache = repo.commit_graph_if_enabled().ok().flatten();
    let mut graph = repo.revision_graph(cache.as_ref());
    let mut hidden = Vec::new();
    for tip in tips {
        if tip != new_id && !is_ancestor_with_graph(repo, odb, new_id, tip, &mut graph)? {
            hidden.push(tip);
        }
    }
    let walk = if hidden.is_empty() {
        repo.rev_walk([new_id]).all().ok()?
    } else {
        repo.rev_walk([new_id]).with_hidden(hidden).all().ok()?
    };
    let mut out = BTreeSet::new();
    for item in walk {
        let info = item.ok()?;
        out.insert(info.id.to_hex().to_string());
    }
    Some(out)
}

/// In-process equivalent of `Repo::only_on(new)` given `namesakes`.
#[allow(dead_code)]
pub(crate) fn only_on(
    root: &Utf8Path,
    new_hex: &str,
    namesakes: &[String],
) -> Option<BTreeSet<String>> {
    let repo = open_isolated(root.as_std_path())?;
    only_on_in_repo(&repo, new_hex, namesakes)
}

/// In-process equivalent of the `for-each-ref --contains` check in
/// `Repo::moved_on(old, new)`, given `is_anc = is_ancestor(old, new)`, on an
/// already-open repo.
pub(crate) fn moved_on_refs_in_repo(
    repo: &gix::Repository,
    old_hex: &str,
    new_hex: &str,
    is_anc: bool,
    namesakes: &[String],
) -> Option<bool> {
    let old_id = gix::ObjectId::from_hex(old_hex.as_bytes()).ok()?;
    let new_id = gix::ObjectId::from_hex(new_hex.as_bytes()).ok()?;
    if has_shallow_or_grafts(repo) || has_replace_refs(repo) {
        return None;
    }
    let odb = &repo.objects;
    let tips = non_excluded_ref_commits(repo, odb, namesakes)?;
    let cache = repo.commit_graph_if_enabled().ok().flatten();
    let mut graph = repo.revision_graph(cache.as_ref());
    for tip in tips {
        let has_old = is_ancestor_with_graph(repo, odb, old_id, tip, &mut graph)?;
        if !has_old {
            continue;
        }
        if !is_anc {
            return Some(false);
        }
        let has_new = is_ancestor_with_graph(repo, odb, new_id, tip, &mut graph)?;
        if !has_new {
            return Some(false);
        }
    }
    Some(true)
}

/// In-process equivalent of the `for-each-ref --contains` check in
/// `Repo::moved_on(old, new)`, given `is_anc = is_ancestor(old, new)`.
#[allow(dead_code)]
pub(crate) fn moved_on_refs(
    root: &Utf8Path,
    old_hex: &str,
    new_hex: &str,
    is_anc: bool,
    namesakes: &[String],
) -> Option<bool> {
    let repo = open_isolated(root.as_std_path())?;
    moved_on_refs_in_repo(&repo, old_hex, new_hex, is_anc, namesakes)
}

/// Submodule (gitlink, mode `160000`) paths recorded in the index on an already-open repo,
/// matching `git ls-files --stage -z` filtered to `160000 `.
pub(crate) fn index_gitlinks_in_repo(repo: &gix::Repository) -> Option<Vec<String>> {
    let index = repo.index_or_empty().ok()?;
    if index.is_sparse() {
        return None;
    }
    let mut paths = Vec::new();
    for entry in index.entries() {
        if entry.mode == gix::index::entry::Mode::COMMIT {
            let path = entry.path(&index);
            if let Ok(s) = std::str::from_utf8(path.as_ref()) {
                paths.push(s.to_owned());
            }
        }
    }
    Some(paths)
}

/// Submodule (gitlink, mode `160000`) paths recorded in the index at `root`,
/// matching `git ls-files --stage -z` filtered to `160000 `.
pub(crate) fn index_gitlinks(root: &Utf8Path) -> Option<Vec<String>> {
    let repo = open_isolated(root.as_std_path())?;
    index_gitlinks_in_repo(&repo)
}

const EMPTY_BLOB_ID: gix::ObjectId = gix::ObjectId::Sha1([
    0xe6, 0x9d, 0xe2, 0x9b, 0xb2, 0xd1, 0xd6, 0x43, 0x4b, 0x8b, 0x29, 0xae, 0x77, 0x5a, 0xd8, 0xc2,
    0xe4, 0x8c, 0x53, 0x91,
]);

/// Fast in-process equivalent of
/// `git status --porcelain=v1 -z --untracked-files=normal --ignore-submodules=none`
/// returning whether the worktree or index is dirty.
///
/// Never mutates `.git/index` and never triggers promisor network fetches.
/// Returns `None` on any repository configuration or state that requires full
/// `git status` semantics (clean/smudge filters, `.gitattributes`, non-default
/// `core.autocrlf`/`core.eol`/`core.filemode`/`core.symlinks`/`core.ignorecase`,
/// sparse checkout, split index, SHA-256, bare repo, or I/O errors), so the
/// caller falls back cleanly to `git status`.
pub(crate) fn is_dirty(root: &Utf8Path) -> Option<bool> {
    let _s = vci_core::span!(debug, "vci.gix", op = "is_dirty");
    is_dirty_depth(root, 0)
}

fn has_non_comment_lines(path: &Path) -> Option<bool> {
    match std::fs::read(path) {
        Ok(bytes) => {
            for line in bytes.split(|&b| b == b'\n') {
                if let Some(&first) = line.iter().find(|b| !b.is_ascii_whitespace())
                    && first != b'#'
                {
                    return Some(true);
                }
            }
            Some(false)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

fn config_bool_or(config: &gix::config::Snapshot<'_>, key: &str, default: bool) -> Option<bool> {
    match config.boolean(key) {
        Some(v) => Some(v),
        None => {
            if config.string(key).is_some() {
                None
            } else {
                Some(default)
            }
        }
    }
}

fn tree_mode_matches_index(
    tree_mode: gix::objs::tree::EntryMode,
    index_mode: gix::index::entry::Mode,
) -> Option<bool> {
    use gix::index::entry::Mode;
    use gix::objs::tree::EntryKind;
    match tree_mode.kind() {
        EntryKind::Blob => Some(index_mode == Mode::FILE),
        EntryKind::BlobExecutable => Some(index_mode == Mode::FILE_EXECUTABLE),
        EntryKind::Link => Some(index_mode == Mode::SYMLINK),
        EntryKind::Commit => Some(index_mode == Mode::COMMIT),
        EntryKind::Tree => None,
    }
}

/// Compare `bytes` against `concat(prefix, [suffix])` lexicographically without
/// allocating.
#[inline]
fn cmp_bytes_with_suffix(bytes: &[u8], prefix: &[u8], suffix: u8) -> Ordering {
    let common = bytes.len().min(prefix.len());
    match bytes[..common].cmp(&prefix[..common]) {
        Ordering::Equal => {
            if bytes.len() <= prefix.len() {
                Ordering::Less
            } else {
                bytes[prefix.len()].cmp(&suffix)
            }
        }
        ord => ord,
    }
}

#[inline]
fn path_starts_with_dir(path: &[u8], dir: &[u8]) -> bool {
    path.len() > dir.len() && &path[..dir.len()] == dir && path[dir.len()] == b'/'
}

/// Compare `tree_id` against `index.entries()` in depth-first git tree order
/// (which equals index path byte-lexicographical order).
///
/// Uses zero-clone `TreeRefIter` over a depth-reused buffer pool and skips
/// valid `TREE` cache-tree subtrees in O(1).
///
/// Returns `Some(true)` if any entry differs (dirty), `Some(false)` if all
/// entries in this subtree match, or `None` on missing tree / ODB error.
fn compare_tree_to_index(
    odb: &gix::OdbHandle,
    tree_id: gix::ObjectId,
    index: &gix::index::State,
    cache_node: Option<&gix::index::extension::Tree>,
    cursor: &mut usize,
    prefix: &mut Vec<u8>,
    bufs: &mut Vec<Vec<u8>>,
) -> Option<bool> {
    let mut buf = bufs.pop().unwrap_or_default();
    buf.clear();
    let data = match odb.try_find(&tree_id, &mut buf) {
        Ok(Some(d)) if d.kind == Kind::Tree => d,
        _ => {
            bufs.push(buf);
            return None;
        }
    };

    let entries = index.entries();
    let base_len = prefix.len();
    let mut result = Some(false);
    for entry_res in gix::objs::TreeRefIter::from_bytes(data.data, gix::hash::Kind::Sha1) {
        let Ok(te) = entry_res else {
            result = None;
            break;
        };
        prefix.truncate(base_len);
        if base_len > 0 {
            prefix.push(b'/');
        }
        prefix.extend_from_slice(te.filename.as_bytes());
        if te.mode.is_tree() {
            let child_cache = cache_node.and_then(|node| {
                node.children
                    .binary_search_by(|c| c.name.as_slice().cmp(te.filename.as_bytes()))
                    .ok()
                    .map(|idx| &node.children[idx])
            });
            let oid = te.oid.to_owned();
            if let Some(child) = child_cache
                && let Some(n) = child.num_entries
                && child.id == oid
            {
                let n = n as usize;
                if let Some(end) = cursor.checked_add(n)
                    && end <= entries.len()
                {
                    let range_ok = if n == 0 {
                        end == entries.len()
                            || !path_starts_with_dir(entries[end].path(index).as_bytes(), prefix)
                    } else {
                        path_starts_with_dir(entries[*cursor].path(index).as_bytes(), prefix)
                            && path_starts_with_dir(entries[end - 1].path(index).as_bytes(), prefix)
                            && (end == entries.len()
                                || !path_starts_with_dir(
                                    entries[end].path(index).as_bytes(),
                                    prefix,
                                ))
                    };
                    if range_ok {
                        *cursor = end;
                        continue;
                    }
                }
            }
            match compare_tree_to_index(odb, oid, index, child_cache, cursor, prefix, bufs) {
                Some(false) => {}
                other => {
                    result = other;
                    break;
                }
            }
        } else {
            let Some(entry) = entries.get(*cursor) else {
                result = Some(true);
                break;
            };
            if entry.path(index).as_bytes() != prefix.as_slice() {
                result = Some(true);
                break;
            }
            if entry.id.as_slice() != te.oid.as_bytes() {
                result = Some(true);
                break;
            }
            match tree_mode_matches_index(te.mode, entry.mode) {
                Some(true) => {}
                Some(false) => {
                    result = Some(true);
                    break;
                }
                None => {
                    result = None;
                    break;
                }
            }
            *cursor += 1;
        }
    }
    prefix.truncate(base_len);
    bufs.push(buf);
    result
}

/// Hardware-accelerated SHA-1 (x86_64 SHA-NI when available, falling back to
/// `gix::hash::hasher(Sha1)` on other CPUs).
///
/// Produces bit-for-bit identical RFC 3174 SHA-1 digests for all standard inputs
/// (~6x faster per core than software collision-detecting SHA-1DC when SHA-NI
/// is present).
enum FastSha1 {
    #[cfg(target_arch = "x86_64")]
    ShaNi(ShaNiHasher),
    Gix(Box<gix::hash::Hasher>),
}

#[cfg(target_arch = "x86_64")]
struct ShaNiHasher {
    state: [u32; 5],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn has_x86_sha_ni() -> bool {
    std::is_x86_feature_detected!("sha")
        && std::is_x86_feature_detected!("ssse3")
        && std::is_x86_feature_detected!("sse4.1")
}

#[cfg(target_arch = "x86_64")]
impl ShaNiHasher {
    #[inline]
    fn new() -> Self {
        Self {
            state: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    #[inline]
    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                // SAFETY: caller only constructs `ShaNiHasher` when `has_x86_sha_ni()` is true.
                unsafe { sha1_compress_x86_shani(&mut self.state, &self.buf) };
                self.buf_len = 0;
            }
        }
        let full_len = data.len() & !63;
        if full_len > 0 {
            // SAFETY: caller only constructs `ShaNiHasher` when `has_x86_sha_ni()` is true.
            unsafe { sha1_compress_x86_shani(&mut self.state, &data[..full_len]) };
            data = &data[full_len..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    #[inline]
    fn finalize(mut self) -> gix::ObjectId {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            // SAFETY: caller only constructs `ShaNiHasher` when `has_x86_sha_ni()` is true.
            unsafe { sha1_compress_x86_shani(&mut self.state, &self.buf) };
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        // SAFETY: caller only constructs `ShaNiHasher` when `has_x86_sha_ni()` is true.
        unsafe { sha1_compress_x86_shani(&mut self.state, &self.buf) };

        let mut out = [0u8; 20];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        gix::ObjectId::Sha1(out)
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sha,ssse3,sse4.1")]
unsafe fn sha1_compress_x86_shani(state: &mut [u32; 5], blocks: &[u8]) {
    use std::arch::x86_64::*;

    debug_assert_eq!(blocks.len() % 64, 0);
    let shuf_mask = _mm_set_epi64x(0x0001_0203_0405_0607, 0x0809_0a0b_0c0d_0e0f);
    let mut abcd = _mm_set_epi32(
        state[0] as i32,
        state[1] as i32,
        state[2] as i32,
        state[3] as i32,
    );
    let mut e0 = _mm_set_epi32(state[4] as i32, 0, 0, 0);

    macro_rules! sha1_schedule_and_rounds {
        ($func:literal, $abcd:ident, $e0:ident, $e1:ident, $m0:ident, $m1:ident, $m2:ident, $m3:ident) => {
            $e0 = _mm_sha1nexte_epu32($e0, $m0);
            $e1 = $abcd;
            $abcd = _mm_sha1rnds4_epu32::<$func>($abcd, $e0);
            $m1 = _mm_sha1msg2_epu32($m1, $m0);
            $m3 = _mm_sha1msg1_epu32($m3, $m0);
            $m2 = _mm_xor_si128($m2, $m0);
        };
    }

    let mut offset = 0usize;
    while offset < blocks.len() {
        // SAFETY: `offset + 64 <= blocks.len()` because `blocks.len()` is a multiple of 64.
        let ptr = unsafe { blocks.as_ptr().add(offset) };
        let abcd_save = abcd;
        let e0_save = e0;

        let mut msg0 =
            _mm_shuffle_epi8(unsafe { _mm_loadu_si128(ptr.cast::<__m128i>()) }, shuf_mask);
        e0 = _mm_add_epi32(e0, msg0);
        let mut e1 = abcd;
        abcd = _mm_sha1rnds4_epu32::<0>(abcd, e0);

        let mut msg1 = _mm_shuffle_epi8(
            unsafe { _mm_loadu_si128(ptr.add(16).cast::<__m128i>()) },
            shuf_mask,
        );
        e1 = _mm_sha1nexte_epu32(e1, msg1);
        e0 = abcd;
        abcd = _mm_sha1rnds4_epu32::<0>(abcd, e1);
        msg0 = _mm_sha1msg1_epu32(msg0, msg1);

        let mut msg2 = _mm_shuffle_epi8(
            unsafe { _mm_loadu_si128(ptr.add(32).cast::<__m128i>()) },
            shuf_mask,
        );
        e0 = _mm_sha1nexte_epu32(e0, msg2);
        e1 = abcd;
        abcd = _mm_sha1rnds4_epu32::<0>(abcd, e0);
        msg1 = _mm_sha1msg1_epu32(msg1, msg2);
        msg0 = _mm_xor_si128(msg0, msg2);

        let mut msg3 = _mm_shuffle_epi8(
            unsafe { _mm_loadu_si128(ptr.add(48).cast::<__m128i>()) },
            shuf_mask,
        );
        e1 = _mm_sha1nexte_epu32(e1, msg3);
        e0 = abcd;
        abcd = _mm_sha1rnds4_epu32::<0>(abcd, e1);
        msg0 = _mm_sha1msg2_epu32(msg0, msg3);
        msg2 = _mm_sha1msg1_epu32(msg2, msg3);
        msg1 = _mm_xor_si128(msg1, msg3);

        // Rounds 16..31
        sha1_schedule_and_rounds!(0, abcd, e0, e1, msg0, msg1, msg2, msg3);
        sha1_schedule_and_rounds!(1, abcd, e1, e0, msg1, msg2, msg3, msg0);
        sha1_schedule_and_rounds!(1, abcd, e0, e1, msg2, msg3, msg0, msg1);
        sha1_schedule_and_rounds!(1, abcd, e1, e0, msg3, msg0, msg1, msg2);

        // Rounds 32..47
        sha1_schedule_and_rounds!(1, abcd, e0, e1, msg0, msg1, msg2, msg3);
        sha1_schedule_and_rounds!(1, abcd, e1, e0, msg1, msg2, msg3, msg0);
        sha1_schedule_and_rounds!(2, abcd, e0, e1, msg2, msg3, msg0, msg1);
        sha1_schedule_and_rounds!(2, abcd, e1, e0, msg3, msg0, msg1, msg2);

        // Rounds 48..63
        sha1_schedule_and_rounds!(2, abcd, e0, e1, msg0, msg1, msg2, msg3);
        sha1_schedule_and_rounds!(2, abcd, e1, e0, msg1, msg2, msg3, msg0);
        sha1_schedule_and_rounds!(2, abcd, e0, e1, msg2, msg3, msg0, msg1);
        sha1_schedule_and_rounds!(3, abcd, e1, e0, msg3, msg0, msg1, msg2);

        // Rounds 64..79
        sha1_schedule_and_rounds!(3, abcd, e0, e1, msg0, msg1, msg2, msg3);

        e1 = _mm_sha1nexte_epu32(e1, msg1);
        e0 = abcd;
        abcd = _mm_sha1rnds4_epu32::<3>(abcd, e1);
        msg2 = _mm_sha1msg2_epu32(msg2, msg1);
        msg3 = _mm_xor_si128(msg3, msg1);

        e0 = _mm_sha1nexte_epu32(e0, msg2);
        e1 = abcd;
        abcd = _mm_sha1rnds4_epu32::<3>(abcd, e0);
        msg3 = _mm_sha1msg2_epu32(msg3, msg2);

        e1 = _mm_sha1nexte_epu32(e1, msg3);
        e0 = abcd;
        abcd = _mm_sha1rnds4_epu32::<3>(abcd, e1);

        e0 = _mm_sha1nexte_epu32(e0, e0_save);
        abcd = _mm_add_epi32(abcd, abcd_save);
        offset += 64;
    }

    state[0] = _mm_extract_epi32::<3>(abcd) as u32;
    state[1] = _mm_extract_epi32::<2>(abcd) as u32;
    state[2] = _mm_extract_epi32::<1>(abcd) as u32;
    state[3] = _mm_extract_epi32::<0>(abcd) as u32;
    state[4] = _mm_extract_epi32::<3>(e0) as u32;
}

impl FastSha1 {
    #[inline]
    fn new() -> Self {
        #[cfg(target_arch = "x86_64")]
        if has_x86_sha_ni() {
            return Self::ShaNi(ShaNiHasher::new());
        }
        Self::Gix(Box::new(gix::hash::hasher(gix::hash::Kind::Sha1)))
    }

    #[inline]
    fn update(&mut self, data: &[u8]) {
        match self {
            #[cfg(target_arch = "x86_64")]
            Self::ShaNi(h) => h.update(data),
            Self::Gix(h) => h.update(data),
        }
    }

    #[inline]
    fn finalize(self) -> Option<gix::ObjectId> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Self::ShaNi(h) => Some(h.finalize()),
            Self::Gix(h) => h.try_finalize().ok(),
        }
    }
}

#[inline]
fn format_blob_header(len: u64, buf: &mut [u8; 32]) -> &[u8] {
    buf[..5].copy_from_slice(b"blob ");
    let mut digits = [0u8; 20];
    let mut n = len;
    let mut d = 0usize;
    if n == 0 {
        digits[0] = b'0';
        d = 1;
    } else {
        while n > 0 {
            digits[d] = b'0' + (n % 10) as u8;
            n /= 10;
            d += 1;
        }
    }
    for i in 0..d {
        buf[5 + i] = digits[d - 1 - i];
    }
    buf[5 + d] = 0;
    &buf[..6 + d]
}

fn sha1_bytes(bytes: &[u8]) -> Option<gix::ObjectId> {
    let mut hasher = FastSha1::new();
    hasher.update(bytes);
    hasher.finalize()
}

fn sha1_blob_bytes(bytes: &[u8]) -> Option<gix::ObjectId> {
    let mut hdr_buf = [0u8; 32];
    let header = format_blob_header(bytes.len() as u64, &mut hdr_buf);
    let mut hasher = FastSha1::new();
    hasher.update(header);
    hasher.update(bytes);
    hasher.finalize()
}

fn sha1_blob_file_with_buf(
    path: &Path,
    expected_len: u64,
    buf: &mut [u8],
) -> std::io::Result<gix::ObjectId> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path)?;
    let mut hdr_buf = [0u8; 32];
    let header = format_blob_header(expected_len, &mut hdr_buf);
    let mut hasher = FastSha1::new();
    hasher.update(header);
    if expected_len == 0 {
        let mut probe = [0u8; 1];
        if file.read(&mut probe)? != 0 {
            return Err(std::io::Error::other("file size changed during read"));
        }
        return hasher
            .finalize()
            .ok_or_else(|| std::io::Error::other("sha1 finalize failed"));
    }
    let mut total = 0u64;
    loop {
        let n = file.read(buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > expected_len {
            return Err(std::io::Error::other("file size changed during read"));
        }
        hasher.update(&buf[..n]);
    }
    if total != expected_len {
        // File changed size while reading; signal caller via unexpected error
        // so it falls back to git status.
        return Err(std::io::Error::other("file size changed during read"));
    }
    hasher
        .finalize()
        .ok_or_else(|| std::io::Error::other("sha1 finalize failed"))
}

#[cfg(unix)]
fn stat_matches_non_racy(
    entry: &gix::index::Entry,
    meta: &std::fs::Metadata,
    idx_mtime_sec: i64,
    idx_mtime_nsec: i64,
) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    if entry.stat.size == 0 || meta.len() != u64::from(entry.stat.size) {
        return false;
    }
    if !(entry.stat.mtime.secs == (meta.mtime() as u32)
        && entry.stat.mtime.nsecs == (meta.mtime_nsec() as u32)
        && entry.stat.ctime.secs == (meta.ctime() as u32)
        && entry.stat.ctime.nsecs == (meta.ctime_nsec() as u32)
        && entry.stat.dev == (meta.dev() as u32)
        && entry.stat.ino == (meta.ino() as u32)
        && entry.stat.uid == meta.uid()
        && entry.stat.gid == meta.gid())
    {
        return false;
    }
    // Racy-git check: strictly earlier whole second is always non-racy.
    // When both `.git/index` and the entry carry sub-second timestamps, mirror
    // `gix_index::entry::Stat::is_racy(..., use_nsec: true)` with a 10 ms
    // safety margin (>2 Linux HZ=250 coarse ticks) so freshly cloned files
    // written well before `.git/index` avoid full-repo re-hashing while any
    // same-tick edit is still hashed.
    if meta.mtime() < idx_mtime_sec && meta.ctime() < idx_mtime_sec {
        return true;
    }
    if idx_mtime_nsec != 0 && entry.stat.mtime.nsecs != 0 && entry.stat.ctime.nsecs != 0 {
        const RACY_MARGIN_NS: i128 = 10_000_000;
        let idx_ns = i128::from(idx_mtime_sec) * 1_000_000_000 + i128::from(idx_mtime_nsec);
        let mtime_ns = i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec());
        let ctime_ns = i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec());
        return (idx_ns - mtime_ns) >= RACY_MARGIN_NS && (idx_ns - ctime_ns) >= RACY_MARGIN_NS;
    }
    false
}

#[cfg(not(unix))]
fn stat_matches_non_racy(
    _entry: &gix::index::Entry,
    _meta: &std::fs::Metadata,
    _idx_mtime_sec: i64,
    _idx_mtime_nsec: i64,
) -> bool {
    false
}

/// Load `.git/index` in one `open` + `fstat` + `read` + hardware-SHA-1 verify,
/// avoiding `mmap`/`munmap` and redundant `stat` syscalls for typical index
/// sizes (<= 16 MiB). Returns `(index_state, idx_mtime_sec, idx_mtime_nsec)`.
fn load_index_fast(
    repo: &gix::Repository,
    skip_hash: bool,
) -> Option<(gix::index::State, i64, i64)> {
    use std::io::Read as _;
    const MAX_READ_BYTES: u64 = 16 * 1024 * 1024;
    let index_path = repo.git_dir().join("index");
    let mut file = match std::fs::File::open(&index_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            let ts = (i64::MAX, 0);
            #[cfg(not(unix))]
            let ts = (0, 0);
            return Some((gix::index::State::new(gix::hash::Kind::Sha1), ts.0, ts.1));
        }
        Err(_) => return None,
    };
    let meta = file.metadata().ok()?;
    #[cfg(unix)]
    let (idx_mtime_sec, idx_mtime_nsec) = {
        use std::os::unix::fs::MetadataExt as _;
        (meta.mtime(), meta.mtime_nsec())
    };
    #[cfg(not(unix))]
    let (idx_mtime_sec, idx_mtime_nsec) = (0i64, 0i64);

    let len = meta.len();
    if len > MAX_READ_BYTES {
        let index = repo.index_or_empty().ok()?;
        let state = gix::index::State::clone(&index);
        return Some((state, idx_mtime_sec, idx_mtime_nsec));
    }
    if len < 32 {
        return None;
    }
    let mut bytes = Vec::with_capacity(len as usize);
    file.read_to_end(&mut bytes).ok()?;
    if bytes.len() < 32 {
        return None;
    }
    if !skip_hash {
        let payload_len = bytes.len() - 20;
        let expected = &bytes[payload_len..];
        if expected.iter().any(|&b| b != 0) {
            let actual = sha1_bytes(&bytes[..payload_len])?;
            if actual.as_slice() != expected {
                return None;
            }
        }
    }
    let mtime = gix::index::State::new(gix::hash::Kind::Sha1).timestamp();
    let (state, _checksum) = gix::index::State::from_bytes(
        &bytes,
        mtime,
        gix::hash::Kind::Sha1,
        gix::index::decode::Options::default(),
    )
    .ok()?;
    if state.link().is_some() || state.is_sparse() {
        return None;
    }
    Some((state, idx_mtime_sec, idx_mtime_nsec))
}

#[cfg(unix)]
struct WorkdirPathBuf {
    buf: Vec<u8>,
    base_len: usize,
}

#[cfg(unix)]
impl WorkdirPathBuf {
    fn new(workdir: &Path) -> Self {
        use std::os::unix::ffi::OsStrExt as _;
        let base = workdir.as_os_str().as_bytes();
        let mut buf = Vec::with_capacity(base.len() + 128);
        buf.extend_from_slice(base);
        let base_len = buf.len();
        Self { buf, base_len }
    }

    #[inline]
    fn set_rel(&mut self, rel: &[u8]) -> &Path {
        use std::os::unix::ffi::OsStrExt as _;
        self.buf.truncate(self.base_len);
        if !rel.is_empty() {
            self.buf.push(b'/');
            self.buf.extend_from_slice(rel);
        }
        Path::new(std::ffi::OsStr::from_bytes(&self.buf))
    }

    #[inline]
    fn set_rel_two(&mut self, dir: &[u8], name: &[u8]) -> &Path {
        use std::os::unix::ffi::OsStrExt as _;
        self.buf.truncate(self.base_len);
        if !dir.is_empty() {
            self.buf.push(b'/');
            self.buf.extend_from_slice(dir);
        }
        self.buf.push(b'/');
        self.buf.extend_from_slice(name);
        Path::new(std::ffi::OsStr::from_bytes(&self.buf))
    }
}

#[cfg(not(unix))]
struct WorkdirPathBuf {
    workdir: std::path::PathBuf,
    cur: std::path::PathBuf,
}

#[cfg(not(unix))]
impl WorkdirPathBuf {
    fn new(workdir: &Path) -> Self {
        Self {
            workdir: workdir.to_path_buf(),
            cur: workdir.to_path_buf(),
        }
    }

    #[inline]
    fn set_rel(&mut self, rel: &[u8]) -> &Path {
        self.cur.clear();
        self.cur.push(&self.workdir);
        if !rel.is_empty() {
            self.cur.push(gix::path::from_bstr(rel.as_bstr()));
        }
        &self.cur
    }

    #[inline]
    fn set_rel_two(&mut self, dir: &[u8], name: &[u8]) -> &Path {
        self.cur.clear();
        self.cur.push(&self.workdir);
        if !dir.is_empty() {
            self.cur.push(gix::path::from_bstr(dir.as_bstr()));
        }
        self.cur.push(gix::path::from_bstr(name.as_bstr()));
        &self.cur
    }
}

/// Outcome of scanning one tracked directory subtree or one chunk of tracked
/// index entries.
enum CheckOutcome {
    Clean,
    Dirty,
    Fallback,
}

struct WorkerAccum {
    need_hash: Vec<(usize, u64)>,
    submodules: Vec<usize>,
    untracked: Vec<(Vec<u8>, bool)>,
}

fn check_tracked_entry_range(
    workdir: &Path,
    index: &gix::index::State,
    range: std::ops::Range<usize>,
    idx_mtime: (i64, i64),
    accum: &mut WorkerAccum,
    early_stop: Option<&std::sync::atomic::AtomicBool>,
) -> CheckOutcome {
    use gix::index::entry::{Flags, Mode};
    use std::sync::atomic::Ordering as AtomicOrdering;

    let (idx_mtime_sec, idx_mtime_nsec) = idx_mtime;
    let entries = index.entries();
    let mut path_buf = WorkdirPathBuf::new(workdir);

    for i in range {
        if let Some(stop) = early_stop
            && (i & 15) == 0
            && stop.load(AtomicOrdering::Relaxed)
        {
            return CheckOutcome::Clean;
        }
        let entry = &entries[i];
        if entry.mode == Mode::COMMIT {
            if !entry.flags.contains(Flags::ASSUME_VALID) {
                accum.submodules.push(i);
            }
            continue;
        }
        if entry.flags.contains(Flags::ASSUME_VALID) {
            continue;
        }
        let rel_bytes: &[u8] = entry.path(index).as_ref();
        let full = path_buf.set_rel(rel_bytes);
        let meta = match std::fs::symlink_metadata(full) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return CheckOutcome::Dirty,
            Err(_) => return CheckOutcome::Fallback,
        };
        let ft = meta.file_type();
        match entry.mode {
            Mode::SYMLINK => {
                if !ft.is_symlink() {
                    return CheckOutcome::Dirty;
                }
                let Ok(target) = std::fs::read_link(full) else {
                    return CheckOutcome::Fallback;
                };
                #[cfg(unix)]
                let target_bytes = {
                    use std::os::unix::ffi::OsStrExt as _;
                    target.as_os_str().as_bytes()
                };
                #[cfg(not(unix))]
                let Some(target_bytes) = target.to_str().map(str::as_bytes) else {
                    return CheckOutcome::Fallback;
                };
                let Some(oid) = sha1_blob_bytes(target_bytes) else {
                    return CheckOutcome::Fallback;
                };
                if oid != entry.id {
                    return CheckOutcome::Dirty;
                }
            }
            Mode::FILE | Mode::FILE_EXECUTABLE => {
                if !ft.is_file() {
                    return CheckOutcome::Dirty;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    let is_exec = (meta.mode() & 0o100) != 0;
                    if is_exec != (entry.mode == Mode::FILE_EXECUTABLE) {
                        return CheckOutcome::Dirty;
                    }
                }
                let len = meta.len();
                if len == 0 {
                    if entry.id == EMPTY_BLOB_ID {
                        continue;
                    }
                    // Defer dirty verdict until after Phase 3 finishes scanning
                    // for untracked `.gitattributes` filters.
                    accum.need_hash.push((i, 0));
                    continue;
                }
                if !stat_matches_non_racy(entry, &meta, idx_mtime_sec, idx_mtime_nsec) {
                    accum.need_hash.push((i, len));
                }
            }
            _ => return CheckOutcome::Fallback,
        }
    }
    CheckOutcome::Clean
}

/// Collect every unique tracked directory `(dir_rel, lo..hi)` (always including
/// root `b""` covering `0..entries.len()`) in a single O(N) pass over sorted
/// `index.entries()`, borrowing every `dir_rel` slice directly from `index`'s
/// path backing with zero per-directory heap allocations.
fn collect_tracked_dirs<'a>(
    index: &'a gix::index::State,
) -> Vec<(&'a [u8], std::ops::Range<usize>)> {
    let entries = index.entries();
    let mut dirs: Vec<(&'a [u8], std::ops::Range<usize>)> =
        Vec::with_capacity(entries.len() / 4 + 1);
    dirs.push((b"", 0..entries.len()));

    let mut open: Vec<(&'a [u8], usize)> = Vec::with_capacity(16);
    for (i, entry) in entries.iter().enumerate() {
        let p: &'a [u8] = entry.path(index).as_bytes();
        while let Some(&(dir, lo)) = open.last() {
            if path_starts_with_dir(p, dir) {
                break;
            }
            open.pop();
            dirs.push((dir, lo..i));
        }
        let mut scan_from = match open.last() {
            Some(&(dir, _)) => dir.len() + 1,
            None => 0,
        };
        while let Some(rel_slash) = p[scan_from..].find_byte(b'/') {
            let slash_pos = scan_from + rel_slash;
            open.push((&p[..slash_pos], i));
            scan_from = slash_pos + 1;
        }
    }
    while let Some((dir, lo)) = open.pop() {
        dirs.push((dir, lo..entries.len()));
    }
    dirs
}

/// Scan a slice of tracked directories `(dir_rel, lo..hi)` for untracked
/// files/subdirectories and untracked `.gitattributes`, without recursing into
/// tracked subdirectories (every tracked subdirectory is already listed in
/// `tracked_dirs`) and without allocating for any tracked file or directory.
fn scan_tracked_dir_slice(
    workdir: &Path,
    index: &gix::index::State,
    dirs: &[(&[u8], std::ops::Range<usize>)],
    untracked: &mut Vec<(Vec<u8>, bool)>,
    early_stop: Option<&std::sync::atomic::AtomicBool>,
) -> CheckOutcome {
    use gix::index::entry::{Flags, Mode};
    use std::sync::atomic::Ordering as AtomicOrdering;

    let entries = index.entries();
    let mut path_buf = WorkdirPathBuf::new(workdir);

    for (dir_rel, range) in dirs {
        if let Some(stop) = early_stop
            && stop.load(AtomicOrdering::Relaxed)
        {
            return CheckOutcome::Clean;
        }
        let rd = match std::fs::read_dir(path_buf.set_rel(dir_rel)) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // A tracked directory disappeared on disk: dirty unless every
                // entry underneath it is marked ASSUME_VALID.
                if entries[range.clone()]
                    .iter()
                    .all(|e| e.flags.contains(Flags::ASSUME_VALID))
                {
                    continue;
                }
                return CheckOutcome::Dirty;
            }
            Err(_) => return CheckOutcome::Fallback,
        };
        let sub = &entries[range.clone()];
        let prefix_len = if dir_rel.is_empty() {
            0
        } else {
            dir_rel.len() + 1
        };

        for item in rd {
            let Ok(item) = item else {
                return CheckOutcome::Fallback;
            };
            let name_os = item.file_name();
            #[cfg(unix)]
            let name_bytes = {
                use std::os::unix::ffi::OsStrExt as _;
                name_os.as_bytes()
            };
            #[cfg(not(unix))]
            let Some(name_bytes) = name_os.to_str().map(str::as_bytes) else {
                return CheckOutcome::Fallback;
            };

            if name_bytes == b".git" {
                continue;
            }
            let Ok(ft) = item.file_type() else {
                return CheckOutcome::Fallback;
            };

            if ft.is_dir() {
                let exact_pos =
                    sub.partition_point(|e| e.path(index).as_bytes()[prefix_len..] < *name_bytes);
                if exact_pos < sub.len()
                    && &sub[exact_pos].path(index).as_bytes()[prefix_len..] == name_bytes
                {
                    if sub[exact_pos].mode == Mode::COMMIT {
                        continue;
                    }
                    return CheckOutcome::Dirty;
                }
                let child_rel_lo = exact_pos
                    + sub[exact_pos..].partition_point(|e| {
                        cmp_bytes_with_suffix(&e.path(index)[prefix_len..], name_bytes, b'/')
                            == Ordering::Less
                    });
                let is_tracked_dir = child_rel_lo < sub.len()
                    && cmp_bytes_with_suffix(
                        &sub[child_rel_lo].path(index)[prefix_len..],
                        name_bytes,
                        b'/',
                    ) == Ordering::Equal;
                if is_tracked_dir {
                    continue;
                }
                let mut child_rel = Vec::with_capacity(
                    dir_rel.len() + usize::from(!dir_rel.is_empty()) + name_bytes.len(),
                );
                if !dir_rel.is_empty() {
                    child_rel.extend_from_slice(dir_rel);
                    child_rel.push(b'/');
                }
                child_rel.extend_from_slice(name_bytes);
                untracked.push((child_rel, true));
            } else {
                if name_bytes == b".gitattributes" {
                    let attr_path = path_buf.set_rel_two(dir_rel, name_bytes);
                    match has_non_comment_lines(attr_path) {
                        Some(true) => return CheckOutcome::Fallback,
                        Some(false) => {}
                        None => return CheckOutcome::Fallback,
                    }
                }
                match sub
                    .binary_search_by(|e| e.path(index).as_bytes()[prefix_len..].cmp(name_bytes))
                {
                    Ok(idx) => {
                        if sub[idx].mode == Mode::COMMIT {
                            return CheckOutcome::Dirty;
                        }
                    }
                    Err(_) => {
                        let mut rel = Vec::with_capacity(
                            dir_rel.len() + usize::from(!dir_rel.is_empty()) + name_bytes.len(),
                        );
                        if !dir_rel.is_empty() {
                            rel.extend_from_slice(dir_rel);
                            rel.push(b'/');
                        }
                        rel.extend_from_slice(name_bytes);
                        untracked.push((rel, false));
                    }
                }
            }
        }
    }
    CheckOutcome::Clean
}

fn check_untracked_candidates(
    repo: &gix::Repository,
    workdir: &Path,
    index: &gix::index::State,
    mut candidates: Vec<(Vec<u8>, bool)>,
) -> Option<bool> {
    use gix::index::entry::Mode;

    if candidates.is_empty() {
        return Some(false);
    }
    candidates.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut excludes = repo
        .excludes(
            index,
            None,
            gix::worktree::stack::state::ignore::Source::WorktreeThenIdMappingIfNotSkipped,
        )
        .ok()?;
    let mut untracked_dirs: Vec<(std::path::PathBuf, Vec<u8>)> = Vec::new();
    for (rel, is_dir) in candidates {
        if is_dir {
            let excluded = excludes
                .at_path(gix::path::from_bstr(rel.as_bstr()), Some(Mode::DIR))
                .ok()?
                .is_excluded();
            if excluded {
                continue;
            }
            let dir_path = workdir.join(gix::path::from_bstr(rel.as_bstr()));
            if std::fs::symlink_metadata(dir_path.join(".git")).is_ok() {
                return Some(true);
            }
            untracked_dirs.push((dir_path, rel));
        } else {
            let excluded = excludes
                .at_path(gix::path::from_bstr(rel.as_bstr()), Some(Mode::FILE))
                .ok()?
                .is_excluded();
            if !excluded {
                return Some(true);
            }
        }
    }

    while let Some((dir_path, rel_prefix)) = untracked_dirs.pop() {
        let rd = std::fs::read_dir(&dir_path).ok()?;
        for item in rd {
            let item = item.ok()?;
            let name_os = item.file_name();
            #[cfg(unix)]
            let name_bytes = {
                use std::os::unix::ffi::OsStrExt as _;
                name_os.as_bytes()
            };
            #[cfg(not(unix))]
            let name_bytes = name_os.to_str()?.as_bytes();
            if name_bytes == b".git" {
                continue;
            }
            let mut rel = Vec::with_capacity(
                rel_prefix.len() + usize::from(!rel_prefix.is_empty()) + name_bytes.len(),
            );
            if !rel_prefix.is_empty() {
                rel.extend_from_slice(&rel_prefix);
                rel.push(b'/');
            }
            rel.extend_from_slice(name_bytes);
            let ft = item.file_type().ok()?;
            if ft.is_dir() {
                let excluded = excludes
                    .at_path(gix::path::from_bstr(rel.as_bstr()), Some(Mode::DIR))
                    .ok()?
                    .is_excluded();
                if excluded {
                    continue;
                }
                let child_path = item.path();
                if std::fs::symlink_metadata(child_path.join(".git")).is_ok() {
                    return Some(true);
                }
                untracked_dirs.push((child_path, rel));
            } else {
                if name_bytes == b".gitattributes" && has_non_comment_lines(&item.path())? {
                    return None;
                }
                let excluded = excludes
                    .at_path(gix::path::from_bstr(rel.as_bstr()), Some(Mode::FILE))
                    .ok()?
                    .is_excluded();
                if !excluded {
                    return Some(true);
                }
            }
        }
    }
    Some(false)
}

fn is_dirty_depth(root: &Utf8Path, depth: u8) -> Option<bool> {
    use gix::index::entry::{Flags, Stage};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};

    if depth > 4 {
        return None;
    }
    let repo = open_with_config(root.as_std_path())?;
    if repo.is_bare() {
        return None;
    }
    let workdir = repo.workdir()?.to_path_buf();

    // Guard against config knobs that alter clean/smudge, mode, or case semantics.
    let index_skip_hash = {
        let cfg = repo.config_snapshot();
        if let Some(autocrlf) = cfg.string("core.autocrlf")
            && !autocrlf.eq_ignore_ascii_case(b"false")
        {
            return None;
        }
        if cfg.string("core.eol").is_some() {
            return None;
        }
        if config_bool_or(&cfg, "core.ignorecase", false)? {
            return None;
        }
        if !config_bool_or(&cfg, "core.filemode", true)? {
            return None;
        }
        if !config_bool_or(&cfg, "core.symlinks", true)? {
            return None;
        }
        if config_bool_or(&cfg, "core.precomposeunicode", false)? {
            return None;
        }
        if config_bool_or(&cfg, "core.sparsecheckout", false)? {
            return None;
        }
        if config_bool_or(&cfg, "core.splitindex", false)? {
            return None;
        }
        if let Some(attr_file) = cfg.path("core.attributesfile")
            && let Ok(p) = attr_file.interpolate(gix::config::path::interpolate::Context::default())
            && has_non_comment_lines(p.as_ref())?
        {
            return None;
        }
        config_bool_or(&cfg, "index.skipHash", false).unwrap_or(false)
    };
    if has_non_comment_lines(&repo.common_dir().join("info/attributes"))?
        || has_non_comment_lines(&repo.git_dir().join("info/attributes"))?
    {
        return None;
    }

    let (index, idx_mtime_sec, idx_mtime_nsec) = load_index_fast(&repo, index_skip_hash)?;

    // Pre-scan index flags & tracked `.gitattributes`.
    let entries = index.entries();
    for entry in entries {
        if entry.flags.contains(Flags::SKIP_WORKTREE) {
            return None;
        }
        if entry.stage() != Stage::Unconflicted || entry.flags.contains(Flags::INTENT_TO_ADD) {
            return Some(true);
        }
        let p = entry.path(&index);
        if p == b".gitattributes" || p.ends_with(b"/.gitattributes") {
            let full = workdir.join(gix::path::from_bstr(p));
            if has_non_comment_lines(&full)? {
                return None;
            }
        }
    }

    // Phase 1: HEAD vs Index (never touches promisor remotes).
    let mut odb = repo.objects.clone();
    odb.refresh_never();
    {
        let mut head_buf = Vec::new();
        let head_res = resolve_head_commit_in_repo(&repo, &odb, &mut head_buf)?;
        match head_res {
            Err(()) => {
                // Unborn HEAD: any staged entry means dirty.
                if !entries.is_empty() {
                    return Some(true);
                }
            }
            Ok(head_id) => {
                head_buf.clear();
                let head_tree = match odb.try_find(&head_id, &mut head_buf) {
                    Ok(Some(d)) if d.kind == Kind::Commit => {
                        gix::objs::CommitRef::from_bytes(d.data, gix::hash::Kind::Sha1)
                            .ok()?
                            .tree()
                    }
                    _ => return None,
                };
                // O(1) fast-path: valid root `TREE` cache-tree matching HEAD.
                let cache_tree_clean = index.tree().is_some_and(|root| {
                    root.name.is_empty()
                        && root
                            .num_entries
                            .is_some_and(|n| n as usize == entries.len())
                        && root.id == head_tree
                });
                if !cache_tree_clean {
                    let mut cursor = 0usize;
                    let mut prefix = Vec::with_capacity(128);
                    let mut bufs: Vec<Vec<u8>> = Vec::new();
                    if compare_tree_to_index(
                        &odb,
                        head_tree,
                        &index,
                        index.tree(),
                        &mut cursor,
                        &mut prefix,
                        &mut bufs,
                    )? {
                        return Some(true);
                    }
                    if cursor != entries.len() {
                        return Some(true);
                    }
                }
            }
        }
    }

    // Phases 2 + 3: Index vs Worktree stat check AND flat tracked-directory
    // scan (parallelized in balanced chunks across up to 4 threads).
    let workdir_ref: &Path = &workdir;
    let tracked_dirs = collect_tracked_dirs(&index);
    let mut accum = WorkerAccum {
        need_hash: Vec::new(),
        submodules: Vec::new(),
        untracked: Vec::new(),
    };

    let threads = if entries.len() >= 64 {
        available_parallelism_cached().min(4)
    } else {
        1
    };

    if threads <= 1 {
        match check_tracked_entry_range(
            workdir_ref,
            &index,
            0..entries.len(),
            (idx_mtime_sec, idx_mtime_nsec),
            &mut accum,
            None,
        ) {
            CheckOutcome::Clean => {}
            CheckOutcome::Dirty => return Some(true),
            CheckOutcome::Fallback => return None,
        }
        match scan_tracked_dir_slice(
            workdir_ref,
            &index,
            &tracked_dirs,
            &mut accum.untracked,
            None,
        ) {
            CheckOutcome::Clean => {}
            CheckOutcome::Dirty => return Some(true),
            CheckOutcome::Fallback => return None,
        }
    } else {
        const STAT_CHUNK: usize = 32;
        const DIR_CHUNK: usize = 16;
        let num_stat_chunks = entries.len().div_ceil(STAT_CHUNK);
        let num_dir_chunks = tracked_dirs.len().div_ceil(DIR_CHUNK);
        let total_tasks = num_dir_chunks + num_stat_chunks;

        let stop = AtomicBool::new(false);
        let dirty = AtomicBool::new(false);
        let fallback = AtomicBool::new(false);
        let next_task = AtomicUsize::new(0);
        let index_ref: &gix::index::State = &index;
        let dirs_ref: &[(&[u8], std::ops::Range<usize>)] = &tracked_dirs;

        let worker_results: Vec<WorkerAccum> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(threads - 1);
            let run_worker = || {
                let mut local = WorkerAccum {
                    need_hash: Vec::new(),
                    submodules: Vec::new(),
                    untracked: Vec::new(),
                };
                loop {
                    if stop.load(AtomicOrdering::Relaxed) {
                        break;
                    }
                    let task = next_task.fetch_add(1, AtomicOrdering::Relaxed);
                    if task >= total_tasks {
                        break;
                    }
                    let outcome = if task < num_dir_chunks {
                        let start = task * DIR_CHUNK;
                        let end = (start + DIR_CHUNK).min(dirs_ref.len());
                        scan_tracked_dir_slice(
                            workdir_ref,
                            index_ref,
                            &dirs_ref[start..end],
                            &mut local.untracked,
                            Some(&stop),
                        )
                    } else {
                        let stat_idx = task - num_dir_chunks;
                        let start = stat_idx * STAT_CHUNK;
                        let end = (start + STAT_CHUNK).min(entries.len());
                        check_tracked_entry_range(
                            workdir_ref,
                            index_ref,
                            start..end,
                            (idx_mtime_sec, idx_mtime_nsec),
                            &mut local,
                            Some(&stop),
                        )
                    };
                    match outcome {
                        CheckOutcome::Clean => {}
                        CheckOutcome::Dirty => {
                            dirty.store(true, AtomicOrdering::Relaxed);
                            stop.store(true, AtomicOrdering::Relaxed);
                            break;
                        }
                        CheckOutcome::Fallback => {
                            fallback.store(true, AtomicOrdering::Relaxed);
                            stop.store(true, AtomicOrdering::Relaxed);
                            break;
                        }
                    }
                }
                local
            };

            for _ in 1..threads {
                handles.push(s.spawn(run_worker));
            }
            let main_res = run_worker();
            let mut all = Vec::with_capacity(threads);
            all.push(main_res);
            for h in handles {
                all.push(h.join().expect("is_dirty worker"));
            }
            all
        });

        if fallback.load(AtomicOrdering::Relaxed) {
            return None;
        }
        if dirty.load(AtomicOrdering::Relaxed) {
            return Some(true);
        }
        for local in worker_results {
            accum.need_hash.extend(local.need_hash);
            accum.submodules.extend(local.submodules);
            accum.untracked.extend(local.untracked);
        }
    }

    let mut need_hash = accum.need_hash;
    let submodules = accum.submodules;
    let untracked = accum.untracked;

    // Check untracked candidates BEFORE expensive file hashing so an obvious
    // untracked file exits immediately without hashing racy/copied files!
    if check_untracked_candidates(&repo, &workdir, &index, untracked)? {
        return Some(true);
    }

    // Hash racy or stat-mismatched regular files against their index OIDs
    // (LPT largest-first scheduling across up to 4 threads with hardware SHA-1).
    // Never touches ODB or promisor.
    if !need_hash.is_empty() {
        let total_bytes: u64 = need_hash.iter().map(|&(_, sz)| sz).sum();
        let hash_threads =
            if need_hash.len() > 1 && (need_hash.len() >= 8 || total_bytes >= 128 * 1024) {
                available_parallelism_cached().min(4).min(need_hash.len())
            } else {
                1
            };
        if hash_threads <= 1 {
            let mut read_buf = vec![0u8; 64 * 1024];
            let mut path_buf = WorkdirPathBuf::new(workdir_ref);
            for &(i, expected_len) in &need_hash {
                let entry = &entries[i];
                let full = path_buf.set_rel(entry.path(&index).as_ref());
                let oid = sha1_blob_file_with_buf(full, expected_len, &mut read_buf).ok()?;
                if oid != entry.id {
                    return Some(true);
                }
            }
        } else {
            if need_hash.len() >= 4 {
                need_hash.sort_unstable_by_key(|a| std::cmp::Reverse(a.1));
            }
            let dirty = AtomicBool::new(false);
            let io_err = AtomicBool::new(false);
            let next = AtomicUsize::new(0);
            let index_state: &gix::index::State = &index;
            let need_ref: &[(usize, u64)] = &need_hash;
            std::thread::scope(|s| {
                let run_hasher = || {
                    let mut read_buf = vec![0u8; 64 * 1024];
                    let mut path_buf = WorkdirPathBuf::new(workdir_ref);
                    loop {
                        if dirty.load(AtomicOrdering::Relaxed)
                            || io_err.load(AtomicOrdering::Relaxed)
                        {
                            return;
                        }
                        let pos = next.fetch_add(1, AtomicOrdering::Relaxed);
                        let Some(&(i, expected_len)) = need_ref.get(pos) else {
                            return;
                        };
                        let entry = &index_state.entries()[i];
                        let full = path_buf.set_rel(entry.path(index_state).as_ref());
                        match sha1_blob_file_with_buf(full, expected_len, &mut read_buf) {
                            Ok(oid) if oid != entry.id => {
                                dirty.store(true, AtomicOrdering::Relaxed);
                                return;
                            }
                            Ok(_) => {}
                            Err(_) => {
                                io_err.store(true, AtomicOrdering::Relaxed);
                                return;
                            }
                        }
                    }
                };
                for _ in 1..hash_threads {
                    s.spawn(run_hasher);
                }
                run_hasher();
            });
            if io_err.load(AtomicOrdering::Relaxed) {
                return None;
            }
            if dirty.load(AtomicOrdering::Relaxed) {
                return Some(true);
            }
        }
    }

    // Check submodules (`--ignore-submodules=none` semantics).
    for i in submodules {
        let entry = &entries[i];
        let full = workdir.join(gix::path::from_bstr(entry.path(&index)));
        let meta = match std::fs::symlink_metadata(&full) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(true),
            Err(_) => return None,
        };
        if !meta.file_type().is_dir() {
            return Some(true);
        }
        match std::fs::symlink_metadata(full.join(".git")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Uninitialized submodule: empty directory is clean; non-empty
                // falls back to git.
                let mut rd = std::fs::read_dir(&full).ok()?;
                if rd.next().is_some() {
                    return None;
                }
            }
            Ok(_) => {
                let sub_utf8 = Utf8PathBuf::from_path_buf(full).ok()?;
                match head_commit(&sub_utf8)? {
                    Ok(sub_head) => {
                        if entry.id.to_hex() != sub_head {
                            return Some(true);
                        }
                    }
                    Err(()) => return Some(true),
                }
                if is_dirty_depth(&sub_utf8, depth + 1)? {
                    return Some(true);
                }
            }
            Err(_) => return None,
        }
    }

    Some(false)
}

/// Set one or more `(section, subsection, key, value)` entries in the
/// repository's local `.git/config` atomically using `gix::lock::File` and
/// `gix::config::File`.
///
/// Skips writing completely when every entry already has the exact desired
/// value. Returns `None` on scrubbed git env, `GIT_CONFIG_PARAMETERS`, lock
/// contention, or parse/IO errors so the caller can fall back to `git config`.
pub(crate) fn config_set_entries(
    root: &Utf8Path,
    entries: &[(&str, Option<&str>, &str, &str)],
) -> Option<()> {
    if entries.is_empty() {
        return Some(());
    }
    if has_scrubbed_git_env() || std::env::var_os("GIT_CONFIG_PARAMETERS").is_some() {
        return None;
    }
    let common_dir = match lookup_known_common_dir_for_root(root.as_std_path()) {
        Some((c, _)) => c,
        None => open_isolated(root.as_std_path())?
            .common_dir()
            .to_path_buf(),
    };
    let config_path = common_dir.join("config");

    // Fast path: check whether all requested keys already hold exact values
    // before acquiring any lock. Prefer the already-parsed cached config repo
    // when its local file stamp matches to avoid reading `.git/config` twice
    // (once before the lock and once under the lock) on cold writes.
    let env_key = config_env_key();
    let cached_hit = {
        let target = root.as_std_path();
        ISOLATED_REPO_CACHE.with(|cell| {
            let cache = cell.borrow();
            let entry = cache.iter().rev().find(|e| e.root == target)?;
            let c = entry.config_repo.as_ref()?;
            if cached_config_valid(&entry.config_path, c, &env_key) {
                Some((
                    c.repo.clone(),
                    c.stamp,
                    c.extra_stamps.clone(),
                    c.has_includes,
                ))
            } else {
                None
            }
        })
    };
    let all_match = if let Some((ref cfg_repo, _, _, _)) = cached_hit {
        let snap = cfg_repo.config_snapshot();
        let plumbing = snap.plumbing();
        entries.iter().all(|(section, sub, key, val)| {
            let local_val = plumbing.sections_by_name(*section).and_then(|secs| {
                let mut last = None;
                for sec in secs {
                    if sec.meta().source != gix::config::Source::Local {
                        continue;
                    }
                    let sec_sub = sec.header().subsection_name().map(|s| s.as_bytes());
                    if sec_sub != sub.map(str::as_bytes) {
                        continue;
                    }
                    if let Some(v) = sec.body().values(key).last() {
                        last = Some(v.to_owned());
                    }
                }
                last
            });
            local_val.is_some_and(|v| v.as_bytes() == val.as_bytes())
        })
    } else {
        let existing_bytes = std::fs::read(&config_path).ok()?;
        let existing_cfg = gix::config::File::from_bytes_no_includes(
            &existing_bytes,
            gix::config::file::Metadata::api(),
            gix::config::file::init::Options::default(),
        )
        .ok()?;
        entries.iter().all(|(section, sub, key, val)| {
            existing_cfg
                .raw_value_by(*section, sub.map(|s| s.as_bytes().as_bstr()), *key)
                .ok()
                .is_some_and(|v| v.as_bytes() == val.as_bytes())
        })
    };
    if all_match {
        return Some(());
    }

    // Lock, re-read, mutate, and commit atomically.
    let mut lock = DotLockFile::acquire(&config_path).ok()?;
    let pre_lock_stamp = file_stamp(&config_path);
    let current_bytes = std::fs::read(&config_path).ok()?;
    let mut cfg = gix::config::File::from_bytes_no_includes(
        &current_bytes,
        gix::config::file::Metadata::api(),
        gix::config::file::init::Options::default(),
    )
    .ok()?;
    let mut mutated: Vec<(&str, Option<&str>, &str, &str)> = Vec::new();
    for &(section, sub, key, val) in entries {
        let sub_bstr = sub.map(|s| s.as_bytes().as_bstr());
        let already = cfg
            .raw_value_by(section, sub_bstr, key)
            .ok()
            .is_some_and(|v| v.as_bytes() == val.as_bytes());
        if !already {
            cfg.set_raw_value_by(section, sub_bstr, key, val).ok()?;
            mutated.push((section, sub, key, val));
        }
    }
    if mutated.is_empty() {
        drop(lock);
        return Some(());
    }
    let mut out = Vec::with_capacity(current_bytes.len() + 128);
    cfg.write_to(&mut out).ok()?;
    lock.write_all(&out).ok()?;
    lock.commit().ok()?;

    // Update the cached full-config `gix::Repository` in memory when no
    // concurrent external edit, include directive, worktree config, or
    // `GIT_CONFIG_COUNT` override can alter precedence — eliminating a third
    // `.git/config` open immediately after `add_remote` on cold fetch.
    let patched = if let Some((mut cfg_repo, cached_stamp, extra_stamps, has_includes)) = cached_hit
        && !has_includes
        && pre_lock_stamp == cached_stamp
        && std::env::var_os("GIT_CONFIG_COUNT").is_none()
        && extra_stamps
            .iter()
            .all(|(p, s)| !p.ends_with("config.worktree") || s.is_none())
        && mutated.iter().all(|(section, sub, key, val)| {
            !section.eq_ignore_ascii_case("include")
                && !section.eq_ignore_ascii_case("includeif")
                && !section
                    .bytes()
                    .any(|b| matches!(b, b'=' | b'.' | b'\n' | b'\r' | 0))
                && !key
                    .bytes()
                    .any(|b| matches!(b, b'=' | b'.' | b'\n' | b'\r' | 0))
                && sub.is_none_or(|s| !s.bytes().any(|b| matches!(b, b'=' | b'\n' | b'\r' | 0)))
                && !val.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0))
                && *val == val.trim()
        }) {
        let overrides: Vec<String> = mutated
            .iter()
            .map(|(section, sub, key, val)| match sub {
                Some(s) => format!("{section}.{s}.{key}={val}"),
                None => format!("{section}.{key}={val}"),
            })
            .collect();
        let ok = {
            let mut snap = cfg_repo.config_snapshot_mut();
            let appended = snap
                .append_config(&overrides, gix::config::Source::Local)
                .is_ok();
            appended && snap.commit().is_ok()
        };
        if ok {
            let new_stamp = file_stamp(&config_path);
            let target = root.as_std_path();
            let updated = CachedConfigRepo {
                stamp: new_stamp,
                extra_stamps,
                has_includes: false,
                env: env_key,
                repo: cfg_repo.clone(),
            };
            REPO_SCOPE.with(|cell| {
                let mut scopes = cell.borrow_mut();
                if let Some(entry) = scopes.iter_mut().find(|e| e.root == target) {
                    entry.config_repo = Some(cfg_repo);
                    entry.fast_config = None;
                    entry.local_config = None;
                }
            });
            {
                let mut cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
                for entry in cache.iter_mut().filter(|e| e.dir == common_dir) {
                    entry.local_config = None;
                }
            }
            ISOLATED_REPO_CACHE.with(|cell| {
                let mut cache = cell.borrow_mut();
                for entry in cache.iter_mut().filter(|e| e.root == target) {
                    entry.config_repo = Some(updated.clone());
                }
            });
            true
        } else {
            false
        }
    } else {
        false
    };
    if !patched {
        refresh_config_scope(root);
    }
    Some(())
}

fn default_vci_signature(when_secs: i64) -> gix::actor::Signature {
    gix::actor::Signature {
        name: "vci".into(),
        email: "vci@localhost".into(),
        time: gix::date::Time::new(when_secs, 0),
    }
}

/// Fast path for updating an existing loose ref or creating a new non-branch
/// loose ref (e.g. `refs/meta/local/main` or `refs/meta/remotes/main`) without
/// opening a full `gix::Repository`. Falls back to `None` (so callers use
/// `gix`'s full ref transaction) on deletes, symrefs, existing reflogs,
/// `core.logAllRefUpdates=always`, default-reflog prefixes on create, packed
/// or D/F conflicts, reftable repos, or scrubbed git env vars.
fn try_update_existing_loose_ref(
    root: &Utf8Path,
    common_dir: &Path,
    refname: &str,
    new_oid: &str,
    expected_old: Option<&str>,
) -> Option<Result<(), String>> {
    if has_scrubbed_git_env()
        || !refname.starts_with("refs/")
        || refname.ends_with('/')
        || refname.contains("..")
        || refname.contains('\\')
        || refname.contains('\0')
        || gix::refs::FullName::try_from(refname).is_err()
        || gix::ObjectId::from_hex(new_oid.as_bytes()).is_err()
    {
        return None;
    }
    if has_reftable_cached(common_dir) {
        return None;
    }
    if common_dir.join("logs").join(refname).exists() {
        return None;
    }
    if let Some(Some(log_all)) = config_get(root, "core.logAllRefUpdates")
        && log_all.eq_ignore_ascii_case("always")
    {
        return None;
    }

    let loose_path = common_dir.join(refname);
    let expect_absent = matches!(expected_old, Some("") | Some(ZERO_OID));
    match std::fs::symlink_metadata(&loose_path) {
        Ok(meta) => {
            if !meta.is_file() {
                return None;
            }
            let mut lock = match DotLockFile::acquire(&loose_path) {
                Ok(lock) => lock,
                Err(e) => {
                    return Some(Err(format!("cannot lock ref '{refname}': {e}")));
                }
            };

            let current_raw = read_small_ref_file(&loose_path).ok()?;
            let current = current_raw.trim();
            if current.len() != 40 || !current.bytes().all(|b| b.is_ascii_hexdigit()) {
                drop(lock);
                return None;
            }
            if expect_absent {
                drop(lock);
                return Some(Err(format!(
                    "cannot lock ref '{refname}': reference already exists"
                )));
            }
            if let Some(want_old) = expected_old
                && current != want_old
            {
                drop(lock);
                return Some(Err(format!(
                    "cannot lock ref '{refname}': is at {current} but expected {want_old}"
                )));
            }

            let mut line = [0u8; 41];
            line[..40].copy_from_slice(new_oid.as_bytes());
            line[40] = b'\n';
            if lock.write_all(&line).is_err() || lock.commit().is_err() {
                return None;
            }
            let parsed_new = gix::ObjectId::from_hex(new_oid.as_bytes()).ok();
            update_ref_cache_for_dir(common_dir, refname, parsed_new, false);
            Some(Ok(()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Only create brand-new loose refs on this fast path when creating
            // unconditionally (`expected_old == None`) or with `MustNotExist`
            // (`""` / `ZERO_OID`), and outside default-reflog prefixes
            // (`refs/heads/`, `refs/remotes/`, `refs/notes/`) so
            // `core.logAllRefUpdates=true` reflog behavior stays exact.
            if expected_old.is_some() && !expect_absent {
                return None;
            }
            if refname.starts_with("refs/heads/")
                || refname.starts_with("refs/remotes/")
                || refname.starts_with("refs/notes/")
            {
                return None;
            }
            let packed = read_packed_refs_cached(common_dir)?;
            if packed.refs.contains_key(refname) {
                return None;
            }
            let prefix_with_slash = format!("{refname}/");
            for existing in packed.refs.keys() {
                if existing.starts_with(&prefix_with_slash)
                    || (refname.len() > existing.len()
                        && refname.starts_with(existing.as_str())
                        && refname.as_bytes()[existing.len()] == b'/')
                {
                    return Some(Err(format!(
                        "cannot lock ref '{refname}': '{existing}' exists; cannot create '{refname}'"
                    )));
                }
            }
            let parent = loose_path.parent()?;
            if std::fs::create_dir_all(parent).is_err() {
                return None;
            }
            let mut lock = match DotLockFile::acquire(&loose_path) {
                Ok(lock) => lock,
                Err(e) => {
                    return Some(Err(format!("cannot lock ref '{refname}': {e}")));
                }
            };
            if std::fs::symlink_metadata(&loose_path).is_ok() {
                drop(lock);
                if expect_absent {
                    return Some(Err(format!(
                        "cannot lock ref '{refname}': reference already exists"
                    )));
                }
                return None;
            }
            let mut line = [0u8; 41];
            line[..40].copy_from_slice(new_oid.as_bytes());
            line[40] = b'\n';
            if lock.write_all(&line).is_err() || lock.commit().is_err() {
                return None;
            }
            let parsed_new = gix::ObjectId::from_hex(new_oid.as_bytes()).ok();
            update_ref_cache_for_dir(common_dir, refname, parsed_new, false);
            Some(Ok(()))
        }
        Err(_) => None,
    }
}

/// Unconditionally update `refname` to `new_oid` in-process.
/// Returns `None` if `gix` cannot perform the update (caller falls back to
/// `git update-ref`).
pub(crate) fn update_ref(root: &Utf8Path, refname: &str, new_oid: &str, why: &str) -> Option<()> {
    use gix::refs::transaction::{Change, LogChange, PreviousValue, RefEdit, RefLog};
    if let Some(common_dir) = lookup_known_common_dir_for_root(root.as_std_path())
        .map(|(c, _)| c)
        .or_else(|| {
            (!has_scrubbed_git_env())
                .then(|| resolve_common_dir_fast(root.as_std_path()))
                .flatten()
        })
        && let Some(Ok(())) =
            try_update_existing_loose_ref(root, &common_dir, refname, new_oid, None)
    {
        return Some(());
    }
    let repo = open_isolated(root.as_std_path())?;
    if let Some(Ok(())) =
        try_update_existing_loose_ref(root, repo.common_dir(), refname, new_oid, None)
    {
        return Some(());
    }
    let name = gix::refs::FullName::try_from(refname).ok()?;
    let new_id = gix::ObjectId::from_hex(new_oid.as_bytes()).ok()?;
    let edit = RefEdit {
        change: Change::Update {
            log: LogChange {
                mode: RefLog::AndReference,
                force_create_reflog: false,
                message: why.into(),
            },
            expected: PreviousValue::Any,
            new: gix::refs::Target::Object(new_id),
        },
        name,
        deref: true,
    };
    let sig = default_vci_signature(gix::date::Time::now_utc().seconds);
    let mut time_buf = gix::date::parse::TimeBuf::default();
    repo.edit_references_as([edit], Some(sig.to_ref(&mut time_buf)))
        .ok()?;
    update_ref_cache_for_dir(repo.common_dir(), refname, Some(new_id), false);
    Some(())
}

/// Unconditionally delete `refname` in-process (no-op if absent).
pub(crate) fn delete_ref(root: &Utf8Path, refname: &str) -> Option<()> {
    use gix::refs::transaction::{Change, PreviousValue, RefEdit, RefLog};
    let repo = open_isolated(root.as_std_path())?;
    let name = gix::refs::FullName::try_from(refname).ok()?;
    let edit = RefEdit {
        change: Change::Delete {
            expected: PreviousValue::Any,
            log: RefLog::AndReference,
        },
        name,
        deref: true,
    };
    let sig = default_vci_signature(gix::date::Time::now_utc().seconds);
    let mut time_buf = gix::date::parse::TimeBuf::default();
    repo.edit_references_as([edit], Some(sig.to_ref(&mut time_buf)))
        .ok()?;
    update_ref_cache_for_dir(repo.common_dir(), refname, None, true);
    Some(())
}

/// Compare-and-swap `refname` from `old` to `new` (`None` = delete).
///
/// Returns `Some(Ok(()))` on success, `Some(Err(msg))` on CAS/lock failure
/// (formatted with `"cannot lock ref"` so `is_ref_race` recognizes it), or
/// `None` if `gix` cannot perform the update (caller falls back to
/// `git update-ref`).
pub(crate) fn cas_ref(
    root: &Utf8Path,
    refname: &str,
    new: Option<&str>,
    old: &str,
    why: &str,
) -> Option<Result<(), String>> {
    use gix::refs::transaction::{Change, LogChange, PreviousValue, RefEdit, RefLog};
    if let Some(n) = new
        && let Some(common_dir) = lookup_known_common_dir_for_root(root.as_std_path())
            .map(|(c, _)| c)
            .or_else(|| {
                (!has_scrubbed_git_env())
                    .then(|| resolve_common_dir_fast(root.as_std_path()))
                    .flatten()
            })
        && let Some(res) = try_update_existing_loose_ref(root, &common_dir, refname, n, Some(old))
    {
        return Some(res);
    }
    let repo = open_isolated(root.as_std_path())?;
    if let Some(n) = new
        && let Some(res) =
            try_update_existing_loose_ref(root, repo.common_dir(), refname, n, Some(old))
    {
        return Some(res);
    }
    let name = gix::refs::FullName::try_from(refname).ok()?;
    let expected = if old.is_empty() || old == ZERO_OID {
        if new.is_some() {
            PreviousValue::MustNotExist
        } else {
            PreviousValue::Any
        }
    } else {
        let old_id = gix::ObjectId::from_hex(old.as_bytes()).ok()?;
        PreviousValue::MustExistAndMatch(gix::refs::Target::Object(old_id))
    };
    let change = match new {
        Some(n) => {
            let new_id = gix::ObjectId::from_hex(n.as_bytes()).ok()?;
            Change::Update {
                log: LogChange {
                    mode: RefLog::AndReference,
                    force_create_reflog: false,
                    message: why.into(),
                },
                expected,
                new: gix::refs::Target::Object(new_id),
            }
        }
        None => Change::Delete {
            expected,
            log: RefLog::AndReference,
        },
    };
    let edit = RefEdit {
        change,
        name,
        deref: true,
    };
    let sig = default_vci_signature(gix::date::Time::now_utc().seconds);
    let mut time_buf = gix::date::parse::TimeBuf::default();
    match repo.edit_references_as([edit], Some(sig.to_ref(&mut time_buf))) {
        Ok(_) => {
            let parsed_new = new.and_then(|n| gix::ObjectId::from_hex(n.as_bytes()).ok());
            update_ref_cache_for_dir(repo.common_dir(), refname, parsed_new, new.is_none());
            Some(Ok(()))
        }
        Err(gix::reference::edit::Error::FileTransactionPrepare(prep)) => {
            use gix::refs::file::transaction::prepare::Error as PrepErr;
            match prep {
                PrepErr::LockAcquire { .. }
                | PrepErr::PackedTransactionAcquire(_)
                | PrepErr::MustNotExist { .. }
                | PrepErr::MustExist { .. }
                | PrepErr::ReferenceOutOfDate { .. }
                | PrepErr::DeleteReferenceMustExist { .. } => {
                    Some(Err(format!("cannot lock ref '{refname}': {prep}")))
                }
                _ => None,
            }
        }
        Err(_) => None,
    }
}

/// Find every object reachable from `commit` (and not from `tip`, when given)
/// that is missing from the local ODB, matching
/// `git rev-list --objects --missing=print --no-object-names <commit> [^<tip>]`.
///
/// Handles root commits (`tip: None` with 0 parents) and linear single-parent
/// chains of up to 16 commits ending at `tip`. Returns `None` for merge
/// commits, deeper chains, or missing commits so the caller falls back to
/// `git rev-list`.
pub(crate) fn missing_objects_for_push(
    root: &Utf8Path,
    commit: &str,
    tip: Option<&str>,
) -> Option<BTreeSet<String>> {
    let commit_id = gix::ObjectId::from_hex(commit.as_bytes()).ok()?;
    let tip_id = match tip {
        Some(t) => Some(gix::ObjectId::from_hex(t.as_bytes()).ok()?),
        None => None,
    };
    let odb = FastLocalOdb::open(root.as_std_path())?;

    let mut buf = Vec::new();
    let mut missing = BTreeSet::new();
    let mut visited_trees = HashSet::new();

    match tip_id {
        None => {
            let data = match odb.try_find(&commit_id, &mut buf) {
                Ok(Some(d)) if d.kind == Kind::Commit => d,
                _ => return None,
            };
            let parsed = gix::objs::CommitRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
            if parsed.parents().next().is_some() {
                return None;
            }
            let tree = parsed.tree();
            collect_missing_subtree_objects(&odb, tree, &mut visited_trees, &mut missing)?;
            Some(missing)
        }
        Some(stop_id) => {
            if commit_id == stop_id {
                return Some(missing);
            }
            // Walk up to 16 single-parent commits from `commit_id` back to `stop_id`.
            let mut chain_trees: Vec<gix::ObjectId> = Vec::new();
            let mut cur = commit_id;
            let mut reached_stop = false;
            for _ in 0..16 {
                buf.clear();
                let data = match odb.try_find(&cur, &mut buf) {
                    Ok(Some(d)) if d.kind == Kind::Commit => d,
                    _ => return None,
                };
                let parsed =
                    gix::objs::CommitRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
                chain_trees.push(parsed.tree());
                let mut parents = parsed.parents();
                let parent = parents.next()?;
                if parents.next().is_some() {
                    return None;
                }
                if parent == stop_id {
                    reached_stop = true;
                    break;
                }
                cur = parent;
            }
            if !reached_stop {
                return None;
            }
            buf.clear();
            let stop_tree = {
                let data = match odb.try_find(&stop_id, &mut buf) {
                    Ok(Some(d)) if d.kind == Kind::Commit => d,
                    _ => return None,
                };
                gix::objs::CommitRef::from_bytes(data.data, gix::hash::Kind::Sha1)
                    .ok()?
                    .tree()
            };
            // Diff each commit in the chain against its parent's tree.
            let mut prev_tree = stop_tree;
            for tree in chain_trees.into_iter().rev() {
                collect_missing_diff_objects(
                    &odb,
                    Some(prev_tree),
                    tree,
                    &mut visited_trees,
                    &mut missing,
                )?;
                prev_tree = tree;
            }
            Some(missing)
        }
    }
}

/// Collect every object missing from the local ODB needed to push `pushed`
/// on top of `tip` in a single isolated `gix` open:
///
/// 1. Objects reachable from `pushed` (and not `tip`), matching
///    `missing_objects_for_push`.
/// 2. Old + new blob OIDs of paths added or modified between `tip` and
///    `pushed` (`changed_blobs_missing`).
/// 3. Tombstone blobs (`*/__tombstones/*`) in `pushed`'s tree under every
///    target directory touched between `tip` and `pushed`
///    (`changed_targets_blobs_missing`), pruning untouched subtrees in O(1).
///
/// Returns `None` on merge commits, chains longer than 16 commits, or any
/// unreadable tree so the caller falls back cleanly to the individual checks.
pub(crate) fn push_missing_objects(
    root: &Utf8Path,
    pushed: &str,
    tip: Option<&str>,
) -> Option<BTreeSet<String>> {
    let pushed_id = gix::ObjectId::from_hex(pushed.as_bytes()).ok()?;
    let tip_id = match tip {
        Some(t) => Some(gix::ObjectId::from_hex(t.as_bytes()).ok()?),
        None => None,
    };
    let odb = FastLocalOdb::open(root.as_std_path())?;

    let mut buf = Vec::new();
    let mut missing = BTreeSet::new();
    let mut visited_trees = HashSet::new();

    match tip_id {
        None => {
            let data = match odb.try_find(&pushed_id, &mut buf) {
                Ok(Some(d)) if d.kind == Kind::Commit => d,
                _ => return None,
            };
            let parsed = gix::objs::CommitRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
            if parsed.parents().next().is_some() {
                return None;
            }
            let tree = parsed.tree();
            collect_missing_subtree_objects(&odb, tree, &mut visited_trees, &mut missing)?;
            Some(missing)
        }
        Some(stop_id) => {
            if pushed_id == stop_id {
                return Some(missing);
            }
            let mut chain_trees: Vec<gix::ObjectId> = Vec::new();
            let mut cur = pushed_id;
            let mut reached_stop = false;
            for _ in 0..16 {
                buf.clear();
                let data = match odb.try_find(&cur, &mut buf) {
                    Ok(Some(d)) if d.kind == Kind::Commit => d,
                    _ => return None,
                };
                let parsed =
                    gix::objs::CommitRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
                chain_trees.push(parsed.tree());
                let mut parents = parsed.parents();
                let parent = parents.next()?;
                if parents.next().is_some() {
                    return None;
                }
                if parent == stop_id {
                    reached_stop = true;
                    break;
                }
                cur = parent;
            }
            if !reached_stop {
                return None;
            }
            let pushed_tree = chain_trees[0];
            buf.clear();
            let stop_tree = {
                let data = match odb.try_find(&stop_id, &mut buf) {
                    Ok(Some(d)) if d.kind == Kind::Commit => d,
                    _ => return None,
                };
                gix::objs::CommitRef::from_bytes(data.data, gix::hash::Kind::Sha1)
                    .ok()?
                    .tree()
            };
            // 1. Missing objects along the commit chain.
            let mut prev_tree = stop_tree;
            for tree in chain_trees.into_iter().rev() {
                collect_missing_diff_objects(
                    &odb,
                    Some(prev_tree),
                    tree,
                    &mut visited_trees,
                    &mut missing,
                )?;
                prev_tree = tree;
            }
            // 2 & 3. Single diff of stop_tree -> pushed_tree for changed blobs
            // (including old base blobs of modified paths) and changed target
            // directories' tombstone blobs.
            let mut raw = Vec::new();
            let mut prefix = Vec::new();
            let mut tree_cache = WalkTreeCache::default();
            diff_tree_pair(
                &odb,
                stop_tree,
                pushed_tree,
                &mut prefix,
                &mut raw,
                &mut tree_cache,
            )?;
            let mut dirs: BTreeSet<String> = BTreeSet::new();
            let mut checked_oids: HashSet<gix::ObjectId> = HashSet::new();
            let mut check_blob = |oid_str: &str, missing: &mut BTreeSet<String>| -> Option<()> {
                let Ok(id) = gix::ObjectId::from_hex(oid_str.as_bytes()) else {
                    return Some(());
                };
                if !checked_oids.insert(id) {
                    return Some(());
                }
                match odb.try_header(&id) {
                    Ok(Some(h)) if h.kind == Kind::Blob => Some(()),
                    Ok(Some(_)) | Ok(None) => {
                        missing.insert(oid_str.to_owned());
                        Some(())
                    }
                    Err(_) => None,
                }
            };
            let mut it = raw.split(|b| *b == 0);
            while let Some(head) = it.next() {
                if head.is_empty() {
                    continue;
                }
                let Some(path_bytes) = it.next() else {
                    break;
                };
                let p = String::from_utf8_lossy(path_bytes);
                let dir = match p.find("/__target__/") {
                    Some(i) => Some(p[..i + "/__target__".len()].to_owned()),
                    None => p.rsplit_once('/').map(|(d, _)| d.to_owned()),
                };
                if let Some(d) = dir {
                    dirs.insert(d);
                }
                let Some(head) = head
                    .strip_prefix(b":")
                    .and_then(|h| std::str::from_utf8(h).ok())
                else {
                    continue;
                };
                let mut f = head.split(' ');
                let (_, _, old, new, status) = (f.next(), f.next(), f.next(), f.next(), f.next());
                if matches!(status, Some("A" | "M")) {
                    if let Some(n) = new.filter(|o| o.len() == 40) {
                        check_blob(n, &mut missing)?;
                    }
                    if status == Some("M")
                        && let Some(o) = old.filter(|o| o.len() == 40)
                    {
                        check_blob(o, &mut missing)?;
                    }
                }
            }
            if !dirs.is_empty() {
                let dir_bytes: Vec<&[u8]> = dirs.iter().map(|d| d.as_bytes()).collect();
                let mut cur_path = Vec::new();
                let mut visited_tomb_trees: HashSet<gix::ObjectId> = HashSet::new();
                collect_missing_target_tombstones(
                    &odb,
                    pushed_tree,
                    &dir_bytes,
                    false,
                    false,
                    &mut cur_path,
                    &mut checked_oids,
                    &mut visited_tomb_trees,
                    &mut tree_cache,
                    &mut missing,
                )?;
            }
            Some(missing)
        }
    }
}

/// Single-pass incremental push diff (`tip..local` for a non-merge linear chain
/// of up to 16 commits): opens the ODB once, computes the raw `diff-tree`
/// listing, verifies whether every added/modified `100644` blob is present
/// locally, and collects every missing object along the chain and in changed
/// target directories' `__tombstones` subtrees.
///
/// Returns `Some((raw_diff, all_new_blobs_present, missing_objects))`, or
/// `None` on merge commits, chains > 16 commits, or unreadable trees so the
/// caller falls back cleanly to the separate checks.
pub(crate) fn incremental_push_diff_and_missing(
    root: &Utf8Path,
    tip: &str,
    local: &str,
) -> Option<(Vec<u8>, bool, BTreeSet<String>)> {
    let local_id = gix::ObjectId::from_hex(local.as_bytes()).ok()?;
    let stop_id = gix::ObjectId::from_hex(tip.as_bytes()).ok()?;
    if local_id == stop_id {
        return Some((Vec::new(), true, BTreeSet::new()));
    }
    if let Some(odb) = DirectPackOdb::open(root.as_std_path())
        && let Some(res) = incremental_push_diff_and_missing_with_odb(&odb, stop_id, local_id)
    {
        return Some(res);
    }
    let odb = FastLocalOdb::open(root.as_std_path())?;
    incremental_push_diff_and_missing_with_odb(&odb, stop_id, local_id)
}

fn incremental_push_diff_and_missing_with_odb<O: TreeReader>(
    odb: &O,
    stop_id: gix::ObjectId,
    local_id: gix::ObjectId,
) -> Option<(Vec<u8>, bool, BTreeSet<String>)> {
    let mut buf = Vec::new();
    let mut chain_trees: Vec<gix::ObjectId> = Vec::new();
    let mut cur = local_id;
    let mut reached_stop = false;
    for _ in 0..16 {
        buf.clear();
        let data = match odb.try_find(&cur, &mut buf) {
            Ok(Some(d)) if d.kind == Kind::Commit => d,
            _ => return None,
        };
        let parsed = gix::objs::CommitRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
        chain_trees.push(parsed.tree());
        let mut parents = parsed.parents();
        let parent = parents.next()?;
        if parents.next().is_some() {
            return None;
        }
        if parent == stop_id {
            reached_stop = true;
            break;
        }
        cur = parent;
    }
    if !reached_stop {
        return None;
    }
    let pushed_tree = chain_trees[0];
    buf.clear();
    let stop_tree = {
        let data = match odb.try_find(&stop_id, &mut buf) {
            Ok(Some(d)) if d.kind == Kind::Commit => d,
            _ => return None,
        };
        gix::objs::CommitRef::from_bytes(data.data, gix::hash::Kind::Sha1)
            .ok()?
            .tree()
    };

    let mut missing = BTreeSet::new();
    // For multi-commit chains, also check intermediate commits' changed trees.
    // For the common 1-commit chain (`local`'s sole parent is `tip`),
    // `diff_tree_pair(stop_tree, pushed_tree)` below visits every changed tree
    // and emits every A/M blob in one pass.
    if chain_trees.len() > 1 {
        let mut visited_trees = HashSet::new();
        let mut prev_tree = stop_tree;
        for tree in chain_trees.into_iter().rev() {
            collect_missing_diff_objects(
                odb,
                Some(prev_tree),
                tree,
                &mut visited_trees,
                &mut missing,
            )?;
            prev_tree = tree;
        }
    }

    let mut raw = Vec::new();
    let mut prefix = Vec::new();
    let mut tree_cache = WalkTreeCache::default();
    diff_tree_pair(
        odb,
        stop_tree,
        pushed_tree,
        &mut prefix,
        &mut raw,
        &mut tree_cache,
    )?;

    let mut dirs: BTreeSet<String> = BTreeSet::new();
    let mut checked_oids: HashSet<gix::ObjectId> = HashSet::new();
    let mut all_new_blobs_present = true;
    let mut check_blob = |oid_str: &str, missing: &mut BTreeSet<String>| -> Option<bool> {
        let Ok(id) = gix::ObjectId::from_hex(oid_str.as_bytes()) else {
            return Some(true);
        };
        if !checked_oids.insert(id) {
            return Some(!missing.contains(oid_str));
        }
        match odb.try_header(&id) {
            Ok(Some(h)) if h.kind == Kind::Blob => Some(true),
            Ok(Some(_)) | Ok(None) => {
                missing.insert(oid_str.to_owned());
                Some(false)
            }
            Err(_) => None,
        }
    };

    let mut it = raw.split(|b| *b == 0);
    while let Some(head) = it.next() {
        if head.is_empty() {
            continue;
        }
        let Some(path_bytes) = it.next() else {
            break;
        };
        let p = String::from_utf8_lossy(path_bytes);
        let dir = match p.find("/__target__/") {
            Some(i) => Some(p[..i + "/__target__".len()].to_owned()),
            None => p.rsplit_once('/').map(|(d, _)| d.to_owned()),
        };
        if let Some(d) = dir {
            dirs.insert(d);
        }
        let Some(head) = head
            .strip_prefix(b":")
            .and_then(|h| std::str::from_utf8(h).ok())
        else {
            continue;
        };
        let mut f = head.split(' ');
        let (_, new_mode, old, new, status) = (f.next(), f.next(), f.next(), f.next(), f.next());
        if matches!(status, Some("A" | "M")) {
            if let Some(n) = new.filter(|o| o.len() == 40) {
                let ok = check_blob(n, &mut missing)?;
                if !ok && new_mode == Some("100644") {
                    all_new_blobs_present = false;
                }
            }
            if status == Some("M")
                && let Some(o) = old.filter(|o| o.len() == 40)
            {
                let _ = check_blob(o, &mut missing)?;
            }
        }
    }
    if !dirs.is_empty() {
        let dir_bytes: Vec<&[u8]> = dirs.iter().map(|d| d.as_bytes()).collect();
        let mut cur_path = Vec::new();
        let mut visited_tomb_trees: HashSet<gix::ObjectId> = HashSet::new();
        collect_missing_target_tombstones(
            odb,
            pushed_tree,
            &dir_bytes,
            false,
            false,
            &mut cur_path,
            &mut checked_oids,
            &mut visited_tomb_trees,
            &mut tree_cache,
            &mut missing,
        )?;
    }
    Some((raw, all_new_blobs_present, missing))
}

#[allow(clippy::too_many_arguments)]
fn collect_missing_target_tombstones<O: TreeReader>(
    odb: &O,
    tree_id: gix::ObjectId,
    dirs: &[&[u8]],
    in_matched_dir: bool,
    in_tombstones: bool,
    prefix: &mut Vec<u8>,
    checked_oids: &mut HashSet<gix::ObjectId>,
    visited_tomb_trees: &mut HashSet<gix::ObjectId>,
    tree_cache: &mut WalkTreeCache,
    missing: &mut BTreeSet<String>,
) -> Option<()> {
    if in_matched_dir && in_tombstones && !visited_tomb_trees.insert(tree_id) {
        return Some(());
    }
    let entries = tree_cache.read_entries(odb, tree_id)?;
    let base_len = prefix.len();
    for entry in entries.iter() {
        prefix.truncate(base_len);
        if base_len > 0 {
            prefix.push(b'/');
        }
        prefix.extend_from_slice(&entry.filename);
        let child_matched = if in_matched_dir {
            true
        } else {
            let pos = dirs.partition_point(|d| *d <= prefix.as_slice());
            let mut matched = false;
            for &d in dirs[..pos].iter().rev() {
                if prefix.starts_with(d) {
                    matched = true;
                    break;
                }
                if !d.is_empty() && !prefix.is_empty() && d[0] != prefix[0] {
                    break;
                }
            }
            matched
        };
        if entry.mode.is_tree() {
            let child_tomb = in_tombstones || entry.filename == b"__tombstones";
            if in_matched_dir && !in_tombstones && !child_tomb {
                continue;
            }
            let sub_dirs: &[&[u8]] = if child_matched {
                dirs
            } else {
                let start = dirs.partition_point(|d| *d < prefix.as_slice());
                let mut end = start;
                while end < dirs.len() {
                    if dirs[end].starts_with(prefix.as_slice()) {
                        end += 1;
                    } else {
                        break;
                    }
                }
                let has_boundary = dirs[start..end]
                    .iter()
                    .any(|d| d.get(prefix.len()).is_none_or(|b| *b == b'/'));
                if !has_boundary {
                    continue;
                }
                &dirs[start..end]
            };
            collect_missing_target_tombstones(
                odb,
                entry.oid,
                sub_dirs,
                child_matched,
                child_tomb,
                prefix,
                checked_oids,
                visited_tomb_trees,
                tree_cache,
                missing,
            )?;
        } else if !entry.mode.is_commit()
            && child_matched
            && in_tombstones
            && checked_oids.insert(entry.oid)
        {
            match odb.try_header(&entry.oid) {
                Ok(Some(h)) if h.kind == Kind::Blob => {}
                Ok(Some(_)) | Ok(None) => {
                    missing.insert(entry.oid.to_hex().to_string());
                }
                Err(_) => return None,
            }
        }
    }
    prefix.truncate(base_len);
    Some(())
}

enum MemTreeNode {
    Unloaded(gix::ObjectId),
    Dir {
        orig: Option<gix::ObjectId>,
        dirty: bool,
        map: BTreeMap<Vec<u8>, MemTreeChild>,
    },
}

enum MemTreeChild {
    Leaf(gix::objs::tree::EntryMode, gix::ObjectId),
    Tree(MemTreeNode),
}

fn load_mem_dir<'a, O: gix::objs::Find + gix::objs::FindHeader>(
    odb: &O,
    node: &'a mut MemTreeNode,
    buf: &mut Vec<u8>,
) -> Option<(&'a mut bool, &'a mut BTreeMap<Vec<u8>, MemTreeChild>)> {
    if let MemTreeNode::Unloaded(oid) = *node {
        let mut map = BTreeMap::new();
        if oid != gix::ObjectId::empty_tree(gix::hash::Kind::Sha1) {
            buf.clear();
            let data = match odb.try_find(&oid, buf) {
                Ok(Some(d)) if d.kind == Kind::Tree => d,
                _ => return None,
            };
            let tree = gix::objs::TreeRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
            for e in tree.entries {
                let child = if e.mode.is_tree() {
                    MemTreeChild::Tree(MemTreeNode::Unloaded(e.oid.to_owned()))
                } else {
                    MemTreeChild::Leaf(e.mode, e.oid.to_owned())
                };
                map.insert(e.filename.to_vec(), child);
            }
        }
        *node = MemTreeNode::Dir {
            orig: Some(oid),
            dirty: false,
            map,
        };
    }
    match node {
        MemTreeNode::Dir { dirty, map, .. } => Some((dirty, map)),
        MemTreeNode::Unloaded(_) => unreachable!(),
    }
}

fn split_tree_path(path: &str) -> Option<Vec<&[u8]>> {
    if path.is_empty() || path.starts_with('/') || path.ends_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for seg in path.as_bytes().split(|b| *b == b'/') {
        if seg.is_empty() || seg == b"." || seg == b".." || seg.contains(&0) {
            return None;
        }
        parts.push(seg);
    }
    Some(parts)
}

fn mem_tree_upsert<O: gix::objs::Find + gix::objs::FindHeader>(
    odb: &O,
    node: &mut MemTreeNode,
    parts: &[&[u8]],
    mode: gix::objs::tree::EntryMode,
    oid: gix::ObjectId,
    buf: &mut Vec<u8>,
) -> Option<bool> {
    let (dirty, map) = load_mem_dir(odb, node, buf)?;
    if parts.len() == 1 {
        if matches!(map.get(parts[0]), Some(MemTreeChild::Leaf(m, o)) if *m == mode && *o == oid) {
            return Some(false);
        }
        map.insert(parts[0].to_vec(), MemTreeChild::Leaf(mode, oid));
        *dirty = true;
        return Some(true);
    }
    let seg = parts[0];
    let mut created_dir = false;
    if !matches!(map.get(seg), Some(MemTreeChild::Tree(_))) {
        map.insert(
            seg.to_vec(),
            MemTreeChild::Tree(MemTreeNode::Dir {
                orig: None,
                dirty: true,
                map: BTreeMap::new(),
            }),
        );
        created_dir = true;
    }
    let Some(MemTreeChild::Tree(child)) = map.get_mut(seg) else {
        unreachable!();
    };
    let changed = mem_tree_upsert(odb, child, &parts[1..], mode, oid, buf)? || created_dir;
    if changed {
        *dirty = true;
    }
    Some(changed)
}

fn mem_tree_remove<O: gix::objs::Find + gix::objs::FindHeader>(
    odb: &O,
    node: &mut MemTreeNode,
    parts: &[&[u8]],
    buf: &mut Vec<u8>,
) -> Option<(bool, bool)> {
    let (dirty, map) = load_mem_dir(odb, node, buf)?;
    if parts.len() == 1 {
        let removed = map.remove(parts[0]).is_some();
        if removed {
            *dirty = true;
        }
        return Some((removed, map.is_empty()));
    }
    let seg = parts[0];
    let (changed, became_empty) = match map.get_mut(seg) {
        Some(MemTreeChild::Tree(child)) => mem_tree_remove(odb, child, &parts[1..], buf)?,
        _ => return Some((false, map.is_empty())),
    };
    if became_empty {
        map.remove(seg);
        *dirty = true;
        return Some((true, map.is_empty()));
    }
    if changed {
        *dirty = true;
    }
    Some((changed, map.is_empty()))
}

fn hash_git_object(kind: Kind, data: &[u8]) -> Option<gix::ObjectId> {
    let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
    hasher.update(&gix::objs::encode::loose_header(kind, data.len() as u64));
    hasher.update(data);
    hasher.try_finalize().ok()
}

fn serialize_mem_tree(
    node: MemTreeNode,
    is_root: bool,
    seen: &mut HashSet<gix::ObjectId>,
    new_trees: &mut Vec<(gix::ObjectId, Vec<u8>)>,
) -> Option<gix::ObjectId> {
    match node {
        MemTreeNode::Unloaded(oid) => Some(oid),
        MemTreeNode::Dir {
            orig: Some(orig_oid),
            dirty: false,
            ..
        } => Some(orig_oid),
        MemTreeNode::Dir { orig, map, .. } => {
            let empty_tree = gix::ObjectId::empty_tree(gix::hash::Kind::Sha1);
            let mut entries: Vec<(gix::objs::tree::EntryMode, Vec<u8>, gix::ObjectId)> =
                Vec::with_capacity(map.len());
            for (name, child) in map {
                match child {
                    MemTreeChild::Leaf(mode, oid) => {
                        entries.push((mode, name, oid));
                    }
                    MemTreeChild::Tree(sub) => {
                        let sub_oid = serialize_mem_tree(sub, false, seen, new_trees)?;
                        if sub_oid != empty_tree {
                            entries.push((gix::objs::tree::EntryKind::Tree.into(), name, sub_oid));
                        }
                    }
                }
            }
            if entries.is_empty() {
                if is_root && orig != Some(empty_tree) && seen.insert(empty_tree) {
                    new_trees.push((empty_tree, Vec::new()));
                }
                return Some(empty_tree);
            }
            entries.sort_by(|a, b| {
                cmp_tree_entry(a.1.as_slice(), a.0.is_tree(), b.1.as_slice(), b.0.is_tree())
            });
            let est: usize = entries.iter().map(|(_, n, _)| n.len() + 28).sum();
            let mut raw = Vec::with_capacity(est);
            let mut mode_buf = [0u8; 6];
            for (mode, name, oid) in &entries {
                raw.extend_from_slice(mode.as_bytes(&mut mode_buf));
                raw.push(b' ');
                raw.extend_from_slice(name);
                raw.push(0);
                raw.extend_from_slice(oid.as_bytes());
            }
            let oid = hash_git_object(Kind::Tree, &raw)?;
            if orig != Some(oid) && seen.insert(oid) {
                new_trees.push((oid, raw));
            }
            Some(oid)
        }
    }
}

fn zlib_compress_into(
    compressor: &mut gix::zlib::stream::deflate::Compress,
    chunks: &[&[u8]],
    out: &mut Vec<u8>,
    scratch: &mut [u8],
) -> Option<()> {
    compressor.reset();
    let mut chunk_idx = 0usize;
    let mut chunk_off = 0usize;
    loop {
        while chunk_idx < chunks.len() && chunk_off >= chunks[chunk_idx].len() {
            chunk_idx += 1;
            chunk_off = 0;
        }
        let (input, flush) = if chunk_idx < chunks.len() {
            let slice = &chunks[chunk_idx][chunk_off..];
            let is_last_chunk = chunks[chunk_idx + 1..].iter().all(|c| c.is_empty());
            let flush = if is_last_chunk {
                gix::zlib::stream::deflate::FlushCompress::Finish
            } else {
                gix::zlib::stream::deflate::FlushCompress::None
            };
            (slice, flush)
        } else {
            (&[][..], gix::zlib::stream::deflate::FlushCompress::Finish)
        };
        let before_in = compressor.total_in() as usize;
        let before_out = compressor.total_out() as usize;
        let status = compressor.compress(input, scratch, flush).ok()?;
        let consumed = (compressor.total_in() as usize).saturating_sub(before_in);
        let produced = (compressor.total_out() as usize).saturating_sub(before_out);
        chunk_off += consumed;
        out.extend_from_slice(&scratch[..produced]);
        match status {
            gix::zlib::Status::StreamEnd => break,
            gix::zlib::Status::Ok | gix::zlib::Status::BufError => {
                if consumed == 0 && produced == 0 {
                    return None;
                }
            }
        }
    }
    Some(())
}

fn build_pack_idx_v2(
    entries: &mut [(gix::ObjectId, u32, u32)],
    pack_checksum: gix::ObjectId,
) -> Option<Vec<u8>> {
    entries.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut idx = Vec::with_capacity(8 + 256 * 4 + entries.len() * (20 + 4 + 4) + 40);
    idx.extend_from_slice(&[0xff, b't', b'O', b'c', 0, 0, 0, 2]);
    let mut fanout_count = 0u32;
    let mut pos = 0usize;
    for first_byte in 0..=255u8 {
        while pos < entries.len() && entries[pos].0.as_bytes()[0] == first_byte {
            fanout_count += 1;
            pos += 1;
        }
        idx.extend_from_slice(&fanout_count.to_be_bytes());
    }
    for (oid, _, _) in entries.iter() {
        idx.extend_from_slice(oid.as_bytes());
    }
    for (_, crc, _) in entries.iter() {
        idx.extend_from_slice(&crc.to_be_bytes());
    }
    for (_, _, off) in entries.iter() {
        idx.extend_from_slice(&off.to_be_bytes());
    }
    idx.extend_from_slice(pack_checksum.as_bytes());
    let mut idx_hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
    idx_hasher.update(&idx);
    let idx_checksum = idx_hasher.try_finalize().ok()?;
    idx.extend_from_slice(idx_checksum.as_bytes());
    Some(idx)
}

fn persist_pack_file(
    pack_dir: &Path,
    dest: std::path::PathBuf,
    bytes: &[u8],
    sync: bool,
) -> Option<()> {
    use std::io::Write as _;
    let mut builder = tempfile::Builder::new();
    builder.prefix("tmp_pack_");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        builder.permissions(std::fs::Permissions::from_mode(0o444));
    }
    let mut tmp = builder.tempfile_in(pack_dir).ok()?;
    tmp.write_all(bytes).ok()?;
    if sync {
        tmp.as_file().sync_data().ok()?;
    }
    match tmp.persist_noclobber(&dest) {
        Ok(_) => Some(()),
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => Some(()),
        Err(_) => None,
    }
}

type EncodedPackV2 = (Vec<u8>, Vec<(gix::ObjectId, u32, u32)>, gix::ObjectId);
type EncodedPackChunk = (Vec<u8>, Vec<(gix::ObjectId, u32, usize)>);

const PARALLEL_PACK_MIN_OBJECTS: usize = 64;
const PARALLEL_PACK_MIN_DEFLATE_BYTES: usize = 64 * 1024;
const PARALLEL_PACK_MAX_WORKERS: usize = 8;

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    // 5552 is the largest n such that 255*n*(n+1)/2 + (n+1)*(MOD-1) <= u32::MAX.
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= MOD;
        s2 %= MOD;
    }
    (s2 << 16) | s1
}

#[inline]
fn should_store_pack_object(kind: Kind, len: usize) -> bool {
    match kind {
        // Small Git trees are dominated by incompressible 20-byte SHA-1 OIDs;
        // RFC 1950 stored-block framing avoids per-object deflate hash-table
        // resets for ~5–10 bytes of size overhead.
        Kind::Tree => len <= 192,
        Kind::Blob | Kind::Commit | Kind::Tag => len <= 64,
    }
}

fn zlib_store_into(data: &[u8], out: &mut Vec<u8>) {
    debug_assert!(data.len() <= u16::MAX as usize);
    // RFC 1950 header: CMF=0x78 (DEFLATE, 32 KiB window), FLG=0x01
    // (FLEVEL=0, FDICT=0, FCHECK=1; 0x7801 % 31 == 0).
    out.reserve(data.len() + 11);
    out.extend_from_slice(&[0x78, 0x01, 0x01]); // zlib hdr + BFINAL=1, BTYPE=00 (stored)
    let len = data.len() as u16;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&adler32(data).to_be_bytes());
}

fn encode_pack_v2_chunk(
    objects: &[(Kind, gix::ObjectId, &[u8])],
    out: &mut Vec<u8>,
    entries: &mut Vec<(gix::ObjectId, u32, usize)>,
) -> Option<()> {
    let mut compressor: Option<gix::zlib::stream::deflate::Compress> = None;
    let mut scratch: Vec<u8> = Vec::new();

    for &(kind, oid, data) in objects {
        let offset = out.len();
        if offset >= (1usize << 31) {
            return None;
        }
        let type_code: u8 = match kind {
            Kind::Commit => 1,
            Kind::Tree => 2,
            Kind::Blob => 3,
            Kind::Tag => 4,
        };
        let mut size = data.len() as u64;
        let mut byte = (type_code << 4) | ((size & 0x0f) as u8);
        size >>= 4;
        while size > 0 {
            out.push(byte | 0x80);
            byte = (size & 0x7f) as u8;
            size >>= 7;
        }
        out.push(byte);
        if should_store_pack_object(kind, data.len()) {
            zlib_store_into(data, out);
        } else {
            let comp = compressor.get_or_insert_with(|| {
                gix::zlib::stream::deflate::Compress::new(gix::zlib::Compression::BEST_SPEED)
            });
            if scratch.is_empty() {
                scratch.resize(32 * 1024, 0);
            }
            zlib_compress_into(comp, &[data], out, &mut scratch)?;
        }
        let crc = gix::features::hash::crc32(&out[offset..]);
        entries.push((oid, crc, offset));
    }
    Some(())
}

fn encode_pack_v2_sequential(objects: &[(Kind, gix::ObjectId, &[u8])]) -> Option<EncodedPackV2> {
    let count = u32::try_from(objects.len()).ok()?;
    let est_size: usize = objects.iter().map(|(_, _, d)| d.len()).sum();
    let mut pack = Vec::with_capacity((est_size / 2).max(4096));
    pack.extend_from_slice(b"PACK");
    pack.extend_from_slice(&2u32.to_be_bytes());
    pack.extend_from_slice(&count.to_be_bytes());

    let mut raw_entries: Vec<(gix::ObjectId, u32, usize)> = Vec::with_capacity(objects.len());
    encode_pack_v2_chunk(objects, &mut pack, &mut raw_entries)?;
    let mut entries: Vec<(gix::ObjectId, u32, u32)> = Vec::with_capacity(raw_entries.len());
    for (oid, crc, offset) in raw_entries {
        if offset >= (1usize << 31) {
            return None;
        }
        entries.push((oid, crc, offset as u32));
    }

    let mut pack_hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
    pack_hasher.update(&pack);
    let pack_checksum = pack_hasher.try_finalize().ok()?;
    pack.extend_from_slice(pack_checksum.as_bytes());
    Some((pack, entries, pack_checksum))
}

fn split_pack_chunks<'a>(
    objects: &'a [(Kind, gix::ObjectId, &'a [u8])],
    workers: usize,
) -> Vec<&'a [(Kind, gix::ObjectId, &'a [u8])]> {
    if workers <= 1 || objects.len() <= 1 {
        return vec![objects];
    }
    // Weight each object by `data.len() + 64` so contiguous chunks balance
    // zlib deflation work across workers even when large blobs precede many
    // small trees, while preserving exact object order (bit-for-bit identical
    // packfile to sequential encoding).
    let obj_weight = |(kind, _, d): &(Kind, gix::ObjectId, &[u8])| -> u64 {
        if should_store_pack_object(*kind, d.len()) {
            (d.len() as u64 / 4).saturating_add(16)
        } else {
            (d.len() as u64).saturating_add(512)
        }
    };
    let total_weight: u64 = objects.iter().map(obj_weight).sum();
    let target = (total_weight / workers as u64).max(1);
    let mut chunks = Vec::with_capacity(workers);
    let mut start = 0usize;
    let mut acc = 0u64;
    for (i, item) in objects.iter().enumerate() {
        acc += obj_weight(item);
        let remaining_workers = workers - chunks.len();
        let remaining_objs = objects.len() - (i + 1);
        if remaining_workers > 1 && remaining_objs > 0 && acc >= target {
            chunks.push(&objects[start..=i]);
            start = i + 1;
            acc = 0;
        }
    }
    if start < objects.len() {
        chunks.push(&objects[start..]);
    }
    chunks
}

fn encode_pack_v2_parallel(
    objects: &[(Kind, gix::ObjectId, &[u8])],
    workers: usize,
) -> Option<EncodedPackV2> {
    let count = u32::try_from(objects.len()).ok()?;
    let chunks = split_pack_chunks(objects, workers);

    let encoded_chunks: Vec<Option<EncodedPackChunk>> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(chunks.len().saturating_sub(1));
        for &chunk in chunks.iter().skip(1) {
            handles.push(s.spawn(move || {
                let est: usize = chunk.iter().map(|(_, _, d)| d.len()).sum();
                let mut buf = Vec::with_capacity((est / 2).max(1024));
                let mut ents = Vec::with_capacity(chunk.len());
                encode_pack_v2_chunk(chunk, &mut buf, &mut ents)?;
                Some((buf, ents))
            }));
        }
        let first = chunks.first().copied().map(|chunk| {
            let est: usize = chunk.iter().map(|(_, _, d)| d.len()).sum();
            let mut buf = Vec::with_capacity((est / 2).max(1024));
            let mut ents = Vec::with_capacity(chunk.len());
            encode_pack_v2_chunk(chunk, &mut buf, &mut ents)?;
            Some((buf, ents))
        });
        let mut results = Vec::with_capacity(chunks.len());
        if let Some(f) = first {
            results.push(f);
        }
        for h in handles {
            results.push(h.join().ok().flatten());
        }
        results
    });

    let mut total_body: usize = 0;
    for chunk in &encoded_chunks {
        let (buf, _) = chunk.as_ref()?;
        total_body = total_body.checked_add(buf.len())?;
    }
    let header_len = 12usize;
    let total_len = header_len.checked_add(total_body)?.checked_add(20)?;
    if header_len + total_body >= (1usize << 31) {
        return None;
    }

    let mut pack = Vec::with_capacity(total_len);
    pack.extend_from_slice(b"PACK");
    pack.extend_from_slice(&2u32.to_be_bytes());
    pack.extend_from_slice(&count.to_be_bytes());

    let mut pack_hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
    pack_hasher.update(&pack);

    let mut entries: Vec<(gix::ObjectId, u32, u32)> = Vec::with_capacity(objects.len());
    for chunk in encoded_chunks {
        let (buf, chunk_entries) = chunk?;
        let base = pack.len();
        for (oid, crc, rel_off) in chunk_entries {
            let off = base.checked_add(rel_off)?;
            if off >= (1usize << 31) {
                return None;
            }
            entries.push((oid, crc, off as u32));
        }
        pack_hasher.update(&buf);
        pack.extend_from_slice(&buf);
    }

    let pack_checksum = pack_hasher.try_finalize().ok()?;
    pack.extend_from_slice(pack_checksum.as_bytes());
    Some((pack, entries, pack_checksum))
}

pub(crate) fn encode_pack_v2(objects: &[(Kind, gix::ObjectId, &[u8])]) -> Option<EncodedPackV2> {
    if objects.len() >= PARALLEL_PACK_MIN_OBJECTS {
        let deflate_bytes: usize = objects
            .iter()
            .filter(|(k, _, d)| !should_store_pack_object(*k, d.len()))
            .map(|(_, _, d)| d.len())
            .sum();
        if deflate_bytes >= PARALLEL_PACK_MIN_DEFLATE_BYTES {
            let workers = available_parallelism_cached()
                .min(PARALLEL_PACK_MAX_WORKERS)
                .min(objects.len() / 16)
                .max(1);
            if workers > 1 {
                return encode_pack_v2_parallel(objects, workers);
            }
        }
    }
    encode_pack_v2_sequential(objects)
}

enum MixedPackInput<'a> {
    PreEncoded {
        oid: gix::ObjectId,
        bytes: &'a [u8],
        crc: u32,
    },
    Raw {
        kind: Kind,
        oid: gix::ObjectId,
        data: &'a [u8],
    },
}

fn encode_pack_v2_mixed(inputs: &[MixedPackInput<'_>]) -> Option<EncodedPackV2> {
    let count = u32::try_from(inputs.len()).ok()?;
    let est_size: usize = inputs
        .iter()
        .map(|item| match item {
            MixedPackInput::PreEncoded { bytes, .. } => bytes.len(),
            MixedPackInput::Raw { data, .. } => (data.len() / 2).max(16),
        })
        .sum();
    let mut pack = Vec::with_capacity(est_size.saturating_add(64).max(4096));
    pack.extend_from_slice(b"PACK");
    pack.extend_from_slice(&2u32.to_be_bytes());
    pack.extend_from_slice(&count.to_be_bytes());

    let mut entries: Vec<(gix::ObjectId, u32, u32)> = Vec::with_capacity(inputs.len());
    let mut compressor: Option<gix::zlib::stream::deflate::Compress> = None;
    let mut scratch: Vec<u8> = Vec::new();

    for item in inputs {
        let offset = pack.len();
        if offset >= (1usize << 31) {
            return None;
        }
        match *item {
            MixedPackInput::PreEncoded { oid, bytes, crc } => {
                pack.extend_from_slice(bytes);
                entries.push((oid, crc, offset as u32));
            }
            MixedPackInput::Raw { kind, oid, data } => {
                let type_code: u8 = match kind {
                    Kind::Commit => 1,
                    Kind::Tree => 2,
                    Kind::Blob => 3,
                    Kind::Tag => 4,
                };
                let mut size = data.len() as u64;
                let mut byte = (type_code << 4) | ((size & 0x0f) as u8);
                size >>= 4;
                while size > 0 {
                    pack.push(byte | 0x80);
                    byte = (size & 0x7f) as u8;
                    size >>= 7;
                }
                pack.push(byte);
                if should_store_pack_object(kind, data.len()) {
                    zlib_store_into(data, &mut pack);
                } else {
                    let comp = compressor.get_or_insert_with(|| {
                        gix::zlib::stream::deflate::Compress::new(
                            gix::zlib::Compression::BEST_SPEED,
                        )
                    });
                    if scratch.is_empty() {
                        scratch.resize(32 * 1024, 0);
                    }
                    zlib_compress_into(comp, &[data], &mut pack, &mut scratch)?;
                }
                let crc = gix::features::hash::crc32(&pack[offset..]);
                entries.push((oid, crc, offset as u32));
            }
        }
    }

    let mut pack_hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
    pack_hasher.update(&pack);
    let pack_checksum = pack_hasher.try_finalize().ok()?;
    pack.extend_from_slice(pack_checksum.as_bytes());
    Some((pack, entries, pack_checksum))
}

struct WrittenPackV2 {
    pack: std::rc::Rc<Vec<u8>>,
    idx: Vec<u8>,
    pack_checksum: gix::ObjectId,
}

fn write_pack_v2(
    root: &Utf8Path,
    objects_dir: &Path,
    objects: &[(Kind, gix::ObjectId, &[u8])],
    keep_pack: bool,
) -> Option<(Option<WrittenPackV2>, std::path::PathBuf, Option<FileStamp>)> {
    if objects.is_empty() {
        return None;
    }
    let (pack, mut entries, pack_checksum) = encode_pack_v2(objects)?;
    let in_scope = has_active_repo_scope(root);
    let preencoded_entries = if in_scope && pack.len() <= RECENT_WRITTEN_MAX_PACK_BYTES {
        let pack_body_end = pack.len().checked_sub(20)?;
        let mut map = HashMap::with_capacity(entries.len());
        for (i, &(oid, crc, start)) in entries.iter().enumerate() {
            let end = entries
                .get(i + 1)
                .map(|e| e.2)
                .unwrap_or(pack_body_end as u32);
            let &(kind, _, data) = objects.get(i)?;
            map.insert(oid, (kind, data.len(), start, end, crc));
        }
        Some(map)
    } else {
        None
    };
    let idx = build_pack_idx_v2(&mut entries, pack_checksum)?;

    let pack_dir = objects_dir.join("pack");
    let pre_stamp = objects_dir
        .parent()
        .and_then(scoped_pack_dir_stamp_for_common_dir)
        .unwrap_or_else(|| file_stamp(&pack_dir));
    if pre_stamp.is_none() {
        std::fs::create_dir_all(&pack_dir).ok()?;
    }
    let hex = pack_checksum.to_hex().to_string();
    let pack_path = pack_dir.join(format!("pack-{hex}.pack"));
    let idx_path = pack_dir.join(format!("pack-{hex}.idx"));
    persist_pack_file(&pack_dir, pack_path.clone(), &pack, false)?;
    persist_pack_file(&pack_dir, idx_path.clone(), &idx, false)?;
    let pack_rc = if keep_pack || preencoded_entries.is_some() {
        Some(std::rc::Rc::new(pack))
    } else {
        None
    };
    if let (Some(map), Some(rc)) = (preencoded_entries, pack_rc.as_ref()) {
        let mut raw = HashMap::new();
        let mut raw_bytes = 0usize;
        for &(kind, oid, data) in objects {
            if matches!(kind, Kind::Commit | Kind::Tree)
                && raw.len() < RECENT_WRITTEN_MAX_RAW_OBJECTS
                && raw_bytes.saturating_add(data.len()) <= RECENT_WRITTEN_MAX_RAW_BYTES
            {
                raw_bytes += data.len();
                raw.insert(oid, (kind, std::rc::Rc::from(data)));
            }
        }
        stash_recent_preencoded_pack(
            root,
            std::rc::Rc::new(RecentPreencodedPack {
                pack_path,
                pack: std::rc::Rc::clone(rc),
                entries: map,
                raw,
            }),
        );
    }
    Some((
        keep_pack.then(|| WrittenPackV2 {
            pack: pack_rc.expect("pack_rc populated when keep_pack is true"),
            idx,
            pack_checksum,
        }),
        idx_path,
        pre_stamp,
    ))
}

/// Check whether `ancestor` is an ancestor of `descendant` in `root`'s local
/// ODB without spawning `git merge-base --is-ancestor`. Returns `None` when
/// any commit is missing or the walk exceeds `max_steps` so the caller can
/// fall back to `git`.
pub(crate) fn is_commit_ancestor(
    root: &Utf8Path,
    ancestor: &str,
    descendant: &str,
    max_steps: usize,
) -> Option<bool> {
    let anc = gix::ObjectId::from_hex(ancestor.as_bytes()).ok()?;
    let desc = gix::ObjectId::from_hex(descendant.as_bytes()).ok()?;
    if anc == desc {
        return Some(true);
    }
    if let Some(odb) = DirectPackOdb::open(root.as_std_path())
        && let Some(res) = is_commit_ancestor_with_odb(&odb, anc, desc, max_steps)
    {
        return Some(res);
    }
    let odb = open_lazy_local_odb(root.as_std_path())?;
    is_commit_ancestor_with_odb(&odb, anc, desc, max_steps)
}

fn is_commit_ancestor_with_odb<O: gix::objs::Find>(
    odb: &O,
    anc: gix::ObjectId,
    desc: gix::ObjectId,
    max_steps: usize,
) -> Option<bool> {
    let mut visited: HashSet<gix::ObjectId> = HashSet::new();
    let mut queue = std::collections::VecDeque::new();
    let mut buf = Vec::new();
    let mut parents = Vec::with_capacity(2);
    visited.insert(desc);
    queue.push_back(desc);
    while let Some(cur) = queue.pop_front() {
        if visited.len() > max_steps {
            return None;
        }
        buf.clear();
        let data = odb.try_find(&cur, &mut buf).ok()??;
        if data.kind != Kind::Commit {
            return None;
        }
        parse_commit_parents_fast(data.data, &mut parents)?;
        for &parent in &parents {
            if parent == anc {
                return Some(true);
            }
            if visited.insert(parent) {
                queue.push_back(parent);
            }
        }
    }
    Some(false)
}

/// Build an uncompressed self-contained packfile v2 containing the commits,
/// trees, and blobs needed to push `pushed` to a remote that already advertises
/// `exclude_commits` (with `advertised_old` first when updating an existing ref).
///
/// Only changed subtrees and blobs are read, so promised blobs in untouched
/// subtrees are never touched. Returns `None` if any required object is missing
/// locally or the pack exceeds `max_objects` / `max_bytes`, letting the caller
/// fall back cleanly to `git push`.
pub(crate) fn build_push_pack(
    root: &Utf8Path,
    pushed: &str,
    exclude_commits: &[&str],
    max_objects: usize,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    build_push_pack_with_commits(root, pushed, exclude_commits, max_objects, max_bytes)
        .map(|(pack, _)| pack)
}

/// Like [`build_push_pack`], additionally returning the hex OIDs of every
/// commit included in the pack so callers overlapping pack creation with
/// `receive-pack` startup can verify that no other advertised remote ref
/// intersects the packed commit chain.
pub(crate) fn build_push_pack_with_commits(
    root: &Utf8Path,
    pushed: &str,
    exclude_commits: &[&str],
    max_objects: usize,
    max_bytes: usize,
) -> Option<(Vec<u8>, Vec<String>)> {
    let pushed_id = gix::ObjectId::from_hex(pushed.as_bytes()).ok()?;
    let odb = FastLocalOdb::open(root.as_std_path())?;
    let mut exclude_set: HashSet<gix::ObjectId> = HashSet::with_capacity(exclude_commits.len());
    let mut primary_base_tree: Option<gix::ObjectId> = None;
    let mut scratch = Vec::new();
    for (idx, hex) in exclude_commits.iter().enumerate() {
        if *hex == ZERO_OID {
            continue;
        }
        let Ok(oid) = gix::ObjectId::from_hex(hex.as_bytes()) else {
            continue;
        };
        exclude_set.insert(oid);
        if idx == 0 {
            scratch.clear();
            if let Ok(Some(d)) = odb.try_find(&oid, &mut scratch)
                && d.kind == Kind::Commit
                && let Ok(c) = gix::objs::CommitRef::from_bytes(d.data, gix::hash::Kind::Sha1)
            {
                primary_base_tree = Some(c.tree());
            }
        }
    }

    if exclude_set.contains(&pushed_id) {
        return None;
    }

    let mut objects: HashMap<gix::ObjectId, (Kind, Vec<u8>)> = HashMap::new();
    let mut order: Vec<gix::ObjectId> = Vec::new();
    let mut total_bytes: usize = 0;

    let mut add_obj = |oid: gix::ObjectId, kind: Kind, data: &[u8]| -> Option<()> {
        if objects.contains_key(&oid) {
            return Some(());
        }
        if objects.len() >= max_objects || total_bytes.saturating_add(data.len()) > max_bytes {
            return None;
        }
        total_bytes += data.len();
        objects.insert(oid, (kind, data.to_vec()));
        order.push(oid);
        Some(())
    };

    // Walk new commits `pushed \ exclude_set` (bounded to avoid huge walks).
    let mut commit_tree_pairs: Vec<(gix::ObjectId, Option<gix::ObjectId>)> = Vec::new();
    let mut visited_commits: HashSet<gix::ObjectId> = HashSet::new();
    let mut queue = std::collections::VecDeque::new();
    visited_commits.insert(pushed_id);
    queue.push_back(pushed_id);
    while let Some(cid) = queue.pop_front() {
        if visited_commits.len() > 256 {
            return None;
        }
        scratch.clear();
        let data = odb.try_find(&cid, &mut scratch).ok()??;
        if data.kind != Kind::Commit {
            return None;
        }
        let raw = data.data.to_vec();
        let commit = gix::objs::CommitRef::from_bytes(&raw, gix::hash::Kind::Sha1).ok()?;
        let c_tree = commit.tree();
        let parents: Vec<gix::ObjectId> = commit.parents().collect();
        add_obj(cid, Kind::Commit, &raw)?;

        // Choose a base tree to diff `c_tree` against so unchanged subtrees
        // (which may contain promised blobs) are skipped completely.
        let mut base_tree = None;
        if let Some(&first_parent) = parents.first() {
            scratch.clear();
            if let Ok(Some(pd)) = odb.try_find(&first_parent, &mut scratch)
                && pd.kind == Kind::Commit
                && let Ok(pc) = gix::objs::CommitRef::from_bytes(pd.data, gix::hash::Kind::Sha1)
            {
                base_tree = Some(pc.tree());
            }
        } else if cid == pushed_id {
            // Orphan rewrite commit (`--rewrite-history`): diff against
            // `advertised_old`'s tree, which the remote already has.
            base_tree = primary_base_tree;
        }
        commit_tree_pairs.push((c_tree, base_tree));

        for p in parents {
            if !exclude_set.contains(&p) && visited_commits.insert(p) {
                queue.push_back(p);
            }
        }
    }

    // Collect new/changed trees and blobs via recursive tree diff.
    struct Collector<'a> {
        odb: &'a FastLocalOdb,
        objects: HashMap<gix::ObjectId, (Kind, Vec<u8>)>,
        order: Vec<gix::ObjectId>,
        total_bytes: usize,
        max_objects: usize,
        max_bytes: usize,
    }
    impl Collector<'_> {
        fn insert(&mut self, oid: gix::ObjectId, kind: Kind, data: Vec<u8>) -> Option<()> {
            if self.objects.contains_key(&oid) {
                return Some(());
            }
            if self.objects.len() >= self.max_objects
                || self.total_bytes.saturating_add(data.len()) > self.max_bytes
            {
                return None;
            }
            self.total_bytes += data.len();
            self.objects.insert(oid, (kind, data));
            self.order.push(oid);
            Some(())
        }

        fn diff_tree(
            &mut self,
            new_tree: gix::ObjectId,
            base_tree: Option<gix::ObjectId>,
        ) -> Option<()> {
            if base_tree == Some(new_tree) || self.objects.contains_key(&new_tree) {
                return Some(());
            }
            let mut new_buf = Vec::new();
            let nd = self.odb.try_find(&new_tree, &mut new_buf).ok()??;
            if nd.kind != Kind::Tree {
                return None;
            }
            let new_raw = nd.data.to_vec();
            let base_raw: Option<Vec<u8>> = match base_tree {
                Some(bt) => {
                    let mut bbuf = Vec::new();
                    let bd = self.odb.try_find(&bt, &mut bbuf).ok()??;
                    if bd.kind != Kind::Tree {
                        return None;
                    }
                    Some(bd.data.to_vec())
                }
                None => None,
            };
            self.insert(new_tree, Kind::Tree, new_raw.clone())?;

            let mut base_map: HashMap<&[u8], (bool, gix::ObjectId)> = HashMap::new();
            if let Some(ref braw) = base_raw {
                let btree = gix::objs::TreeRef::from_bytes(braw, gix::hash::Kind::Sha1).ok()?;
                base_map.reserve(btree.entries.len());
                for e in btree.entries {
                    base_map.insert(e.filename.as_bytes(), (e.mode.is_tree(), e.oid.to_owned()));
                }
            }

            let ntree = gix::objs::TreeRef::from_bytes(&new_raw, gix::hash::Kind::Sha1).ok()?;
            for entry in ntree.entries {
                let child_oid = entry.oid.to_owned();
                if let Some(&(was_tree, base_oid)) = base_map.get(entry.filename.as_bytes())
                    && base_oid == child_oid
                    && was_tree == entry.mode.is_tree()
                {
                    continue;
                }
                if entry.mode.is_tree() {
                    let base_sub = base_map
                        .get(entry.filename.as_bytes())
                        .and_then(|&(was_tree, oid)| was_tree.then_some(oid));
                    self.diff_tree(child_oid, base_sub)?;
                } else if !entry.mode.is_commit() && !self.objects.contains_key(&child_oid) {
                    let mut bbuf = Vec::new();
                    let bd = self.odb.try_find(&child_oid, &mut bbuf).ok()??;
                    if bd.kind != Kind::Blob {
                        return None;
                    }
                    self.insert(child_oid, Kind::Blob, bd.data.to_vec())?;
                }
            }
            Some(())
        }
    }

    let mut collector = Collector {
        odb: &odb,
        objects,
        order,
        total_bytes,
        max_objects,
        max_bytes,
    };
    for (new_tree, base_tree) in commit_tree_pairs {
        collector.diff_tree(new_tree, base_tree)?;
    }
    if collector.order.is_empty() {
        return None;
    }
    let slice: Vec<(Kind, gix::ObjectId, &[u8])> = collector
        .order
        .iter()
        .map(|oid| {
            let (kind, bytes) = &collector.objects[oid];
            (*kind, *oid, bytes.as_slice())
        })
        .collect();
    let (pack, _, _) = encode_pack_v2(&slice)?;
    let commits_hex: Vec<String> = visited_commits
        .into_iter()
        .map(|id| id.to_hex().to_string())
        .collect();
    Some((pack, commits_hex))
}

/// Outcome of a direct in-process local filesystem fetch from a partial-clone
/// remote (avoiding `git upload-pack` + `git pack-objects` subprocesses).
pub(crate) enum DirectLocalFetch {
    MissingRef,
    UpToDate {
        tip: String,
    },
    Fetched {
        tip: String,
        tree_listing: Option<(String, Vec<u8>)>,
        tombstone_blobs: HashMap<String, Vec<u8>>,
    },
}

/// Fast zero-`sched_yield` object existence checker over a repository's local
/// `.idx` files and loose-object fanout directory.
///
/// `gix_odb::Handle::try_header` calls `std::thread::yield_now()` (`sched_yield`)
/// on every miss even under `RefreshMode::Never` because `load_one_index` probes
/// `load_next_index` before consulting `refresh_mode`. Using mmap'd `.idx`
/// lookups plus a pre-scanned 256-bucket loose fanout bitmap eliminates both the
/// `sched_yield` storms and `statx` calls for absent fanout buckets on cold
/// fetches, direct local pushes, and bulk writes.
const LOOSE_BUCKET_SCAN_THRESHOLD: u8 = 4;

enum LooseBucket {
    Empty,
    Unscanned,
    Probed(u8),
    Loaded(Vec<[u8; 19]>),
}

fn decode_hex_19(s: &str) -> Option<[u8; 19]> {
    let b = s.as_bytes();
    if b.len() != 38 {
        return None;
    }
    let hex_val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 19];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_val(b[i * 2])?;
        let lo = hex_val(b[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

struct FastObjectLookup {
    packs: Option<std::sync::Arc<CachedPacks>>,
    objects_dir: std::path::PathBuf,
    buckets: std::cell::RefCell<[LooseBucket; 256]>,
}

impl FastObjectLookup {
    fn for_objects_dir_checked(
        objects_dir: &Path,
        alternates_already_verified: bool,
    ) -> Option<Self> {
        let common_dir = objects_dir.parent();
        if !alternates_already_verified {
            let cd = common_dir?;
            if alternates_stamp_for_common_dir(cd).is_some() {
                return None;
            }
        }
        let packs = open_cached_packs(objects_dir);
        let mut buckets: [LooseBucket; 256] = std::array::from_fn(|_| LooseBucket::Empty);
        if let Some(cd) = common_dir
            && let Some(mask) = scoped_objects_fanout_mask_get(cd)
        {
            for (b, slot) in buckets.iter_mut().enumerate() {
                if (mask[b >> 6] & (1u64 << (b & 63))) != 0 {
                    *slot = LooseBucket::Unscanned;
                }
            }
        } else if let Ok(rd) = std::fs::read_dir(objects_dir) {
            let mut mask = [0u64; 4];
            for entry in rd.flatten() {
                let name = entry.file_name();
                if let Some(s) = name.to_str()
                    && s.len() == 2
                    && let Ok(b) = u8::from_str_radix(s, 16)
                {
                    buckets[b as usize] = LooseBucket::Unscanned;
                    mask[(b >> 6) as usize] |= 1u64 << (b & 63);
                }
            }
            if let Some(cd) = common_dir {
                scoped_objects_fanout_mask_put(cd, mask);
            }
        }
        Some(Self {
            packs,
            objects_dir: objects_dir.to_path_buf(),
            buckets: std::cell::RefCell::new(buckets),
        })
    }

    fn contains_in_packs(&self, oid: gix::ObjectId) -> bool {
        self.packs.as_ref().is_some_and(|p| p.lookup(oid).is_some())
    }

    fn object_kind_in_packs(&self, oid: gix::ObjectId) -> Option<Kind> {
        let packs = self.packs.as_ref()?;
        let (slot_i, offset) = packs.lookup(oid)?;
        packs.object_kind_at(slot_i, offset, 0)
    }

    fn contains(&self, oid: &gix::hash::oid) -> bool {
        if let Some(packs) = self.packs.as_ref()
            && packs.lookup(oid.to_owned()).is_some()
        {
            return true;
        }
        let raw = oid.as_bytes();
        if raw.len() != 20 {
            return false;
        }
        let first = raw[0] as usize;
        let suffix: [u8; 19] = raw[1..20].try_into().expect("19-byte suffix");
        let mut buckets = self.buckets.borrow_mut();
        match &buckets[first] {
            LooseBucket::Empty => return false,
            LooseBucket::Loaded(entries) => return entries.binary_search(&suffix).is_ok(),
            LooseBucket::Unscanned => {
                buckets[first] = LooseBucket::Probed(1);
            }
            &LooseBucket::Probed(n) if n < LOOSE_BUCKET_SCAN_THRESHOLD => {
                buckets[first] = LooseBucket::Probed(n + 1);
            }
            LooseBucket::Probed(_) => {
                let fanout_dir = self.objects_dir.join(format!("{first:02x}"));
                if let Ok(rd) = std::fs::read_dir(&fanout_dir) {
                    let mut entries = Vec::new();
                    for entry in rd.flatten() {
                        if let Some(s) = entry.file_name().to_str()
                            && let Some(decoded) = decode_hex_19(s)
                        {
                            entries.push(decoded);
                        }
                    }
                    entries.sort_unstable();
                    let hit = entries.binary_search(&suffix).is_ok();
                    buckets[first] = LooseBucket::Loaded(entries);
                    return hit;
                }
            }
        }
        drop(buckets);
        let mut hex_buf = [0u8; 40];
        let mut cursor = &mut hex_buf[..];
        if oid.write_hex_to(&mut cursor).is_err() {
            return false;
        }
        let Ok(hex) = std::str::from_utf8(&hex_buf) else {
            return false;
        };
        let mut path = self.objects_dir.clone();
        path.push(&hex[..2]);
        path.push(&hex[2..]);
        path.exists()
    }
}

/// Fetch `remote_ref` directly from a local filesystem git repository via `gix`
/// into a single pre-indexed `.promisor` v2 pack in `root`.
///
/// Strictly enforces remote partial-clone configuration (`uploadpack.allowFilter`,
/// `uploadpackfilter.tree.allow`, no `hideRefs`/`packObjectsHook`, SHA-1, no
/// shallow/alternates) and object/byte bounds; any mismatch returns `None` so
/// the caller falls back cleanly to `git upload-pack`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn direct_local_fetch_pack(
    root: &Utf8Path,
    remote_path: &Path,
    remote_ref: &str,
    have_commits: &[&str],
    fetch_tombstones: bool,
    sync: bool,
    ensure_promisor: &mut dyn FnMut() -> Result<(), crate::GitError>,
) -> Option<DirectLocalFetch> {
    const MAX_COMMITS: usize = 4096;
    const MAX_OBJECTS: usize = 16_384;
    const MAX_BYTES: usize = 16 * 1024 * 1024;

    if has_scrubbed_git_env() {
        return None;
    }
    enum LocalFetchRemote {
        Direct {
            objects_dir: std::path::PathBuf,
            packs: Option<std::sync::Arc<CachedPacks>>,
            inflate: gix::zlib::Decompress,
        },
        Gix {
            odb: Box<gix::OdbHandle>,
            buf: Vec<u8>,
        },
    }
    impl LocalFetchRemote {
        fn find(&mut self, oid: gix::ObjectId) -> Option<(Kind, Vec<u8>)> {
            match self {
                Self::Direct {
                    objects_dir,
                    packs,
                    inflate,
                } => read_object_direct(objects_dir, packs.as_deref(), oid, inflate),
                Self::Gix { odb, buf } => {
                    buf.clear();
                    let d = odb.try_find(&oid, buf).ok()??;
                    Some((d.kind, d.data.to_vec()))
                }
            }
        }
    }

    let (tip_id, tip_hex, mut remote_reader) = if let Some((remote_common, cfg)) =
        inspect_local_repo_fast(remote_path)
    {
        if has_shallow_file_cached(&remote_common)
            || alternates_stamp_for_common_dir(&remote_common).is_some()
            || !matches!(cfg.boolean("uploadpack.allowFilter"), Ok(Some(true)))
            || !matches!(
                cfg.boolean("uploadpackfilter.tree.allow"),
                Ok(None | Some(true))
            )
            || cfg.string("uploadpack.hideRefs").is_some()
            || cfg.string("transfer.hideRefs").is_some()
            || cfg.string("uploadpack.packObjectsHook").is_some()
        {
            return None;
        }
        match read_local_repo_direct_ref(&remote_common, remote_ref) {
            Some(None) => return Some(DirectLocalFetch::MissingRef),
            Some(Some(tip_id)) => {
                let tip_hex = tip_id.to_hex().to_string();
                if have_commits.iter().any(|&h| h == tip_hex) {
                    return Some(DirectLocalFetch::UpToDate { tip: tip_hex });
                }
                let objects_dir = remote_common.join("objects");
                let packs = open_cached_packs(&objects_dir);
                (
                    tip_id,
                    tip_hex,
                    LocalFetchRemote::Direct {
                        objects_dir,
                        packs,
                        inflate: gix::zlib::Decompress::new(),
                    },
                )
            }
            None => {
                let remote_repo = gix::open_opts(remote_path, full_config_open_options()).ok()?;
                if remote_repo.object_hash() != gix::hash::Kind::Sha1 {
                    return None;
                }
                let tip_id = match remote_repo.try_find_reference(remote_ref).ok()? {
                    None => return Some(DirectLocalFetch::MissingRef),
                    Some(r) => match r.target() {
                        gix::refs::TargetRef::Object(id) => id.to_owned(),
                        gix::refs::TargetRef::Symbolic(_) => return None,
                    },
                };
                let tip_hex = tip_id.to_hex().to_string();
                if have_commits.iter().any(|&h| h == tip_hex) {
                    return Some(DirectLocalFetch::UpToDate { tip: tip_hex });
                }
                let mut odb = remote_repo.objects.clone();
                odb.refresh_never();
                (
                    tip_id,
                    tip_hex,
                    LocalFetchRemote::Gix {
                        odb: Box::new(odb),
                        buf: Vec::new(),
                    },
                )
            }
        }
    } else {
        let remote_repo = gix::open_opts(remote_path, full_config_open_options()).ok()?;
        if remote_repo.object_hash() != gix::hash::Kind::Sha1 {
            return None;
        }
        if remote_repo.common_dir().join("shallow").exists()
            || has_alternates_cached(remote_repo.common_dir())
        {
            return None;
        }
        {
            let cfg = remote_repo.config_snapshot();
            if cfg.boolean("uploadpack.allowFilter") != Some(true) {
                return None;
            }
            if cfg.boolean("uploadpackfilter.tree.allow") == Some(false) {
                return None;
            }
            if cfg.string("uploadpack.hideRefs").is_some()
                || cfg.string("transfer.hideRefs").is_some()
                || cfg.string("uploadpack.packObjectsHook").is_some()
            {
                return None;
            }
        }
        let direct_tip = if !has_reftable_cached(remote_repo.common_dir())
            && is_direct_full_refname(remote_repo.git_dir(), remote_repo.common_dir(), remote_ref)
        {
            read_local_repo_direct_ref(remote_repo.common_dir(), remote_ref)
        } else {
            None
        };
        let tip_id = match direct_tip {
            Some(None) => return Some(DirectLocalFetch::MissingRef),
            Some(Some(id)) => id,
            None => match remote_repo.try_find_reference(remote_ref).ok()? {
                None => return Some(DirectLocalFetch::MissingRef),
                Some(r) => match r.target() {
                    gix::refs::TargetRef::Object(id) => id.to_owned(),
                    gix::refs::TargetRef::Symbolic(_) => return None,
                },
            },
        };
        let tip_hex = tip_id.to_hex().to_string();
        if have_commits.iter().any(|&h| h == tip_hex) {
            return Some(DirectLocalFetch::UpToDate { tip: tip_hex });
        }
        let mut odb = remote_repo.objects.clone();
        odb.refresh_never();
        (
            tip_id,
            tip_hex,
            LocalFetchRemote::Gix {
                odb: Box::new(odb),
                buf: Vec::new(),
            },
        )
    };

    struct LocalHasChecker<'a> {
        root: &'a Path,
        common_dir: &'a Path,
        objects_dir: &'a Path,
        lookup: Option<FastObjectLookup>,
        odb: std::cell::RefCell<Option<FastLocalOdb>>,
    }
    impl LocalHasChecker<'_> {
        fn has(&self, oid: &gix::ObjectId) -> bool {
            if let Some((kind, _)) = scoped_object_get(self.common_dir, oid)
                && kind != Kind::Blob
            {
                return true;
            }
            if let Some((kind, _)) = odb_cache_get_raw_object(self.common_dir, *oid)
                && kind != Kind::Blob
            {
                return true;
            }
            if let Some(lu) = self.lookup.as_ref() {
                if lu.contains_in_packs(*oid) {
                    return true;
                }
                if scoped_is_missing_loose(self.common_dir, *oid) {
                    return false;
                }
                if !lu.contains(oid) {
                    scoped_mark_missing_loose(self.common_dir, *oid);
                    return false;
                }
                if read_loose_object_kind(self.objects_dir, *oid).is_some() {
                    return true;
                }
            }
            let mut slot = self.odb.borrow_mut();
            if slot.is_none() {
                *slot = FastLocalOdb::open(self.root);
            }
            slot.as_ref()
                .is_some_and(|odb| odb.try_header(oid).ok().flatten().is_some())
        }
    }
    let local_common = resolve_common_dir_fast(root.as_std_path())?;
    let local_objects_dir = local_common.join("objects");
    let local_lookup = FastObjectLookup::for_objects_dir_checked(&local_objects_dir, false);
    let local_checker = LocalHasChecker {
        root: root.as_std_path(),
        common_dir: &local_common,
        objects_dir: &local_objects_dir,
        lookup: local_lookup,
        odb: std::cell::RefCell::new(None),
    };
    let mut have_set: HashSet<gix::ObjectId> = HashSet::with_capacity(have_commits.len());
    for h in have_commits {
        if let Ok(oid) = gix::ObjectId::from_hex(h.as_bytes()) {
            have_set.insert(oid);
        }
    }

    let mut objects: HashMap<gix::ObjectId, (Kind, Vec<u8>)> = HashMap::new();
    let mut order: Vec<gix::ObjectId> = Vec::new();
    let mut total_bytes: usize = 0;

    let mut add_if_missing_locally =
        |oid: gix::ObjectId, kind: Kind, data: Vec<u8>| -> Option<()> {
            if objects.contains_key(&oid) {
                return Some(());
            }
            if local_checker.has(&oid) {
                return Some(());
            }
            if objects.len() >= MAX_OBJECTS || total_bytes.saturating_add(data.len()) > MAX_BYTES {
                return None;
            }
            total_bytes += data.len();
            objects.insert(oid, (kind, data));
            order.push(oid);
            Some(())
        };

    // Walk commit chain from `tip_id`, stopping at `have_set`.
    let mut hit_have = false;
    let track_inc = !have_set.is_empty();
    let mut visited_commits: HashSet<gix::ObjectId> = HashSet::new();
    let mut queue = std::collections::VecDeque::new();
    let mut tip_tree_id: Option<gix::ObjectId> = None;
    let mut inc_commit_trees: Vec<(gix::ObjectId, Option<gix::ObjectId>)> = Vec::new();

    visited_commits.insert(tip_id);
    queue.push_back(tip_id);
    while let Some(cid) = queue.pop_front() {
        if visited_commits.len() > MAX_COMMITS {
            return None;
        }
        let (kind, raw) = remote_reader.find(cid)?;
        if kind != Kind::Commit {
            return None;
        }
        let (c_tree, parents) = {
            let commit = gix::objs::CommitRef::from_bytes(&raw, gix::hash::Kind::Sha1).ok()?;
            (commit.tree(), commit.parents().collect::<Vec<_>>())
        };
        if cid == tip_id {
            tip_tree_id = Some(c_tree);
        }
        if track_inc {
            let first_parent_tree = if let Some(&p0) = parents.first() {
                remote_reader
                    .find(p0)
                    .filter(|(k, _)| *k == Kind::Commit)
                    .and_then(|(_, d)| {
                        gix::objs::CommitRef::from_bytes(&d, gix::hash::Kind::Sha1)
                            .ok()
                            .map(|c| c.tree())
                    })
            } else {
                None
            };
            inc_commit_trees.push((c_tree, first_parent_tree));
        }
        add_if_missing_locally(cid, Kind::Commit, raw)?;

        for p in parents {
            if have_set.contains(&p) {
                hit_have = true;
                continue;
            }
            if visited_commits.insert(p) {
                queue.push_back(p);
            }
        }
    }

    let tip_tree_id = tip_tree_id?;
    let mut tombstone_oids: BTreeSet<gix::ObjectId> = BTreeSet::new();

    let tree_listing: Option<(String, Vec<u8>)> = if hit_have {
        // Incremental: pack trees changed by `new_commits` that are not already
        // in `local_odb`, and collect any tombstone blobs inside those trees.
        struct IncWalker<'a> {
            remote_reader: &'a mut LocalFetchRemote,
            local_checker: &'a LocalHasChecker<'a>,
            objects: &'a mut HashMap<gix::ObjectId, (Kind, Vec<u8>)>,
            order: &'a mut Vec<gix::ObjectId>,
            total_bytes: &'a mut usize,
            tombstone_oids: &'a mut BTreeSet<gix::ObjectId>,
        }
        impl IncWalker<'_> {
            fn walk(
                &mut self,
                tree_id: gix::ObjectId,
                base_tree: Option<gix::ObjectId>,
                under_tombstones: bool,
            ) -> Option<()> {
                if base_tree == Some(tree_id)
                    || self.objects.contains_key(&tree_id)
                    || self.local_checker.has(&tree_id)
                {
                    return Some(());
                }
                let (kind, raw) = self.remote_reader.find(tree_id)?;
                if kind != Kind::Tree {
                    return None;
                }
                if self.objects.len() >= MAX_OBJECTS
                    || self.total_bytes.saturating_add(raw.len()) > MAX_BYTES
                {
                    return None;
                }
                *self.total_bytes += raw.len();
                self.objects.insert(tree_id, (Kind::Tree, raw.clone()));
                self.order.push(tree_id);

                let base_raw: Option<Vec<u8>> = match base_tree {
                    Some(bt) => self
                        .remote_reader
                        .find(bt)
                        .filter(|(k, _)| *k == Kind::Tree)
                        .map(|(_, d)| d),
                    None => None,
                };
                let mut base_map: HashMap<&[u8], (bool, gix::ObjectId)> = HashMap::new();
                if let Some(ref braw) = base_raw
                    && let Ok(btree) = gix::objs::TreeRef::from_bytes(braw, gix::hash::Kind::Sha1)
                {
                    base_map.reserve(btree.entries.len());
                    for e in btree.entries {
                        base_map
                            .insert(e.filename.as_bytes(), (e.mode.is_tree(), e.oid.to_owned()));
                    }
                }

                let tree = gix::objs::TreeRef::from_bytes(&raw, gix::hash::Kind::Sha1).ok()?;
                for entry in tree.entries {
                    let child_oid = entry.oid.to_owned();
                    if let Some(&(was_tree, base_oid)) = base_map.get(entry.filename.as_bytes())
                        && base_oid == child_oid
                        && was_tree == entry.mode.is_tree()
                    {
                        continue;
                    }
                    if entry.mode.is_tree() {
                        let next_tomb =
                            under_tombstones || entry.filename.as_bytes() == b"__tombstones";
                        let base_sub = base_map
                            .get(entry.filename.as_bytes())
                            .and_then(|&(was_tree, oid)| was_tree.then_some(oid));
                        self.walk(child_oid, base_sub, next_tomb)?;
                    } else if under_tombstones && !entry.mode.is_commit() {
                        self.tombstone_oids.insert(child_oid);
                    }
                }
                Some(())
            }
        }
        let mut walker = IncWalker {
            remote_reader: &mut remote_reader,
            local_checker: &local_checker,
            objects: &mut objects,
            order: &mut order,
            total_bytes: &mut total_bytes,
            tombstone_oids: &mut tombstone_oids,
        };
        for (c_tree, base_tree) in inc_commit_trees {
            walker.walk(c_tree, base_tree, false)?;
        }
        None
    } else {
        // Cold (or rewritten remote history): walk `tip`'s complete tree in one
        // pass, packing any trees missing locally while producing `(tip_tree_oid,
        // ls_tree_z)` and collecting every tombstone blob OID.
        struct ColdWalker<'a> {
            remote_reader: &'a mut LocalFetchRemote,
            local_checker: &'a LocalHasChecker<'a>,
            objects: &'a mut HashMap<gix::ObjectId, (Kind, Vec<u8>)>,
            order: &'a mut Vec<gix::ObjectId>,
            total_bytes: &'a mut usize,
            tombstone_oids: &'a mut BTreeSet<gix::ObjectId>,
            prefix: Vec<u8>,
            listing: Vec<u8>,
        }
        impl ColdWalker<'_> {
            fn walk(&mut self, tree_id: gix::ObjectId, under_tombstones: bool) -> Option<()> {
                let (kind, raw) = self.remote_reader.find(tree_id)?;
                if kind != Kind::Tree {
                    return None;
                }
                let need_pack =
                    !self.objects.contains_key(&tree_id) && !self.local_checker.has(&tree_id);

                let tree = gix::objs::TreeRef::from_bytes(&raw, gix::hash::Kind::Sha1).ok()?;
                let base_len = self.prefix.len();
                let mut subtrees: Vec<(Vec<u8>, gix::ObjectId, bool)> = Vec::new();
                for entry in tree.entries {
                    self.prefix.truncate(base_len);
                    if base_len > 0 {
                        self.prefix.push(b'/');
                    }
                    self.prefix.extend_from_slice(entry.filename.as_ref());
                    if entry.mode.is_tree() {
                        let next_tomb =
                            under_tombstones || entry.filename.as_bytes() == b"__tombstones";
                        subtrees.push((
                            entry.filename.as_bytes().to_vec(),
                            entry.oid.to_owned(),
                            next_tomb,
                        ));
                    } else {
                        self.listing.extend_from_slice(format_mode(entry.mode));
                        self.listing.push(b' ');
                        self.listing.extend_from_slice(format_kind(entry.mode));
                        self.listing.push(b' ');
                        let _ = entry.oid.write_hex_to(&mut self.listing);
                        self.listing.push(b'\t');
                        self.listing.extend_from_slice(&self.prefix);
                        self.listing.push(0);
                        if under_tombstones && !entry.mode.is_commit() {
                            self.tombstone_oids.insert(entry.oid.to_owned());
                        }
                    }
                }
                if need_pack {
                    if self.objects.len() >= MAX_OBJECTS
                        || self.total_bytes.saturating_add(raw.len()) > MAX_BYTES
                    {
                        return None;
                    }
                    *self.total_bytes += raw.len();
                    self.objects.insert(tree_id, (Kind::Tree, raw));
                    self.order.push(tree_id);
                } else {
                    drop(raw);
                }
                for (name, sub_id, next_tomb) in subtrees {
                    self.prefix.truncate(base_len);
                    if base_len > 0 {
                        self.prefix.push(b'/');
                    }
                    self.prefix.extend_from_slice(&name);
                    self.walk(sub_id, next_tomb)?;
                }
                self.prefix.truncate(base_len);
                Some(())
            }
        }
        let mut walker = ColdWalker {
            remote_reader: &mut remote_reader,
            local_checker: &local_checker,
            objects: &mut objects,
            order: &mut order,
            total_bytes: &mut total_bytes,
            tombstone_oids: &mut tombstone_oids,
            prefix: Vec::with_capacity(128),
            listing: Vec::with_capacity(64 * 1024),
        };
        walker.walk(tip_tree_id, false)?;
        Some((tip_tree_id.to_hex().to_string(), walker.listing))
    };

    let mut tombstone_blobs: HashMap<String, Vec<u8>> = HashMap::new();
    if fetch_tombstones && !tombstone_oids.is_empty() {
        for oid in tombstone_oids {
            if objects.contains_key(&oid) || local_checker.has(&oid) {
                continue;
            }
            let (kind, bytes) = remote_reader.find(oid)?;
            if kind != Kind::Blob {
                return None;
            }
            if objects.len() >= MAX_OBJECTS || total_bytes.saturating_add(bytes.len()) > MAX_BYTES {
                return None;
            }
            total_bytes += bytes.len();
            tombstone_blobs.insert(oid.to_hex().to_string(), bytes.clone());
            objects.insert(oid, (Kind::Blob, bytes));
            order.push(oid);
        }
    }

    ensure_promisor().ok()?;
    if !order.is_empty() {
        let slice: Vec<(Kind, gix::ObjectId, &[u8])> = order
            .iter()
            .map(|oid| {
                let (kind, bytes) = &objects[oid];
                (*kind, *oid, bytes.as_slice())
            })
            .collect();
        let (pack, mut entries, pack_checksum) = encode_pack_v2(&slice)?;
        persist_preindexed_pack(root, &pack, &mut entries, pack_checksum, true, sync)?;
    }

    Some(DirectLocalFetch::Fetched {
        tip: tip_hex,
        tree_listing,
        tombstone_blobs,
    })
}

/// Outcome of an in-process direct local push (without spawning `git receive-pack`).
pub(crate) enum DirectLocalPush {
    Pushed,
    UpToDate,
    Rejected(String),
}

fn remote_has_active_receive_hooks_cfg(
    remote_common: &Path,
    remote_git_dir: &Path,
    remote_workdir: Option<&Path>,
    cfg: &gix::config::File,
) -> bool {
    const HOOK_NAMES: &[&str] = &[
        "pre-receive",
        "update",
        "post-receive",
        "post-update",
        "proc-receive",
        "reference-transaction",
    ];
    let hooks_dir = match cfg.string("core.hooksPath") {
        Some(raw) => {
            let Ok(s) = std::str::from_utf8(raw.as_ref()) else {
                return true;
            };
            let p = Path::new(s);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                remote_workdir.unwrap_or(remote_git_dir).join(p)
            }
        }
        None => remote_common.join("hooks"),
    };
    for name in HOOK_NAMES {
        let p = hooks_dir.join(name);
        match std::fs::metadata(&p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return true,
            Ok(m) => {
                if !m.is_file() {
                    return true;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    if (m.permissions().mode() & 0o111) != 0 {
                        return true;
                    }
                }
                #[cfg(not(unix))]
                {
                    return true;
                }
            }
        }
    }
    false
}

struct LazyRemoteRepo<'a> {
    remote_path: &'a Path,
    repo: std::cell::RefCell<Option<gix::Repository>>,
    odb: std::cell::RefCell<Option<gix::OdbHandle>>,
}

impl<'a> LazyRemoteRepo<'a> {
    fn new(remote_path: &'a Path, repo: Option<gix::Repository>) -> Self {
        Self {
            remote_path,
            repo: std::cell::RefCell::new(repo),
            odb: std::cell::RefCell::new(None),
        }
    }

    fn ensure_repo(&self) -> Option<std::cell::Ref<'_, gix::Repository>> {
        if self.repo.borrow().is_none() {
            let opened = gix::open_opts(self.remote_path, full_config_open_options()).ok()?;
            *self.repo.borrow_mut() = Some(opened);
        }
        std::cell::Ref::filter_map(self.repo.borrow(), Option::as_ref).ok()
    }

    fn ensure_odb(&self) -> Option<std::cell::Ref<'_, gix::OdbHandle>> {
        if self.odb.borrow().is_none() {
            let repo = self.ensure_repo()?;
            let mut handle = repo.objects.clone();
            handle.refresh_never();
            drop(repo);
            *self.odb.borrow_mut() = Some(handle);
        }
        std::cell::Ref::filter_map(self.odb.borrow(), Option::as_ref).ok()
    }

    fn try_header(&self, oid: &gix::ObjectId) -> Option<gix::objs::Header> {
        self.ensure_odb()?.try_header(oid).ok().flatten()
    }

    fn try_find_owned(&self, oid: &gix::ObjectId, buf: &mut Vec<u8>) -> Option<(Kind, Vec<u8>)> {
        let odb = self.ensure_odb()?;
        buf.clear();
        let d = odb.try_find(oid, buf).ok()??;
        Some((d.kind, d.data.to_vec()))
    }
}

fn check_remote_push_config(cfg: &gix::config::File) -> Option<(bool, bool)> {
    if !matches!(cfg.boolean("receive.fsckObjects"), Ok(None | Some(false)))
        || !matches!(cfg.boolean("transfer.fsckObjects"), Ok(None | Some(false)))
        || !matches!(
            cfg.boolean("receive.updateServerInfo"),
            Ok(None | Some(false))
        )
        || cfg.string("receive.hideRefs").is_some()
        || cfg.string("transfer.hideRefs").is_some()
        || cfg.string("receive.procReceiveRefs").is_some()
    {
        return None;
    }
    if let Some(shared) = cfg.string("core.sharedRepository") {
        let s = std::str::from_utf8(shared.as_ref()).ok()?.trim();
        if !s.eq_ignore_ascii_case("false") && !s.eq_ignore_ascii_case("umask") && s != "0" {
            return None;
        }
    }
    let deny_non_ff = match cfg.boolean("receive.denyNonFastForwards") {
        Ok(Some(b)) => b,
        Ok(None) => false,
        Err(_) => return None,
    };
    let log_all_always = cfg
        .string("core.logAllRefUpdates")
        .and_then(|v| std::str::from_utf8(v.as_ref()).ok().map(str::to_owned))
        .is_some_and(|s| s.eq_ignore_ascii_case("always"));
    Some((deny_non_ff, log_all_always))
}

/// Fail-closed direct in-process push to a local bare or non-bare Git
/// repository, bypassing `git receive-pack` (`execve 5 -> 1`).
///
/// Writes a verified v2 packfile + `.idx` v2 directly into the remote's
/// `objects/pack/` (with `sync_data` on `.pack` when `sync` is true) and
/// performs an atomic CAS ref update under `<ref>.lock` (or `gix` ref
/// transaction for new/packed refs).
///
/// Returns `None` on any unsupported remote configuration, active receive/ref
/// hook, alternates/shallow/reftable repo, non-bare checked-out target ref,
/// large pack, missing/corrupt object, or unexpected error so the caller falls
/// back cleanly to `git receive-pack` / `git push`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn direct_local_push_pack(
    root: &Utf8Path,
    remote_path: &Path,
    pushed: &str,
    remote_ref: &str,
    expected_old: Option<&str>,
    force_with_lease: bool,
    sync: bool,
) -> Option<DirectLocalPush> {
    const MAX_COMMITS: usize = 256;
    const MAX_OBJECTS: usize = 16_384;
    const MAX_BYTES: usize = 16 * 1024 * 1024;

    if has_scrubbed_git_env()
        || pushed == ZERO_OID
        || !remote_ref.starts_with("refs/")
        || remote_ref.ends_with('/')
        || remote_ref.contains("..")
        || remote_ref.contains('\\')
        || remote_ref.contains('\0')
    {
        return None;
    }
    let pushed_id = gix::ObjectId::from_hex(pushed.as_bytes()).ok()?;
    let remote_ref_name = gix::refs::FullName::try_from(remote_ref).ok()?;

    let (remote_common_buf, deny_non_ff, log_all_always, existing_ref, lazy_remote) =
        if let Some((rc, cfg)) = inspect_local_repo_fast(remote_path) {
            if has_reftable_or_shallow_cached(&rc) || has_alternates_cached(&rc) {
                return None;
            }
            let is_bare = match cfg.boolean("core.bare") {
                Ok(Some(b)) => b,
                Ok(None) => false,
                Err(_) => return None,
            };
            if !is_bare {
                // Protect checked-out branch / `receive.denyCurrentBranch`.
                let head_raw = read_head_raw_cached(&rc)?;
                let trimmed = head_raw.trim_end_matches(['\r', '\n']);
                if let Some(target) = trimmed.strip_prefix("ref:") {
                    if target.trim() == remote_ref {
                        return None;
                    }
                } else if trimmed.len() != 40
                    || gix::ObjectId::from_hex(trimmed.as_bytes()).is_err()
                {
                    return None;
                }
            }
            let (deny_non_ff, log_all_always) = check_remote_push_config(&cfg)?;
            let workdir = (!is_bare && rc != remote_path).then_some(remote_path);
            if remote_has_active_receive_hooks_cfg(&rc, &rc, workdir, &cfg) {
                return None;
            }
            let existing_ref = read_local_repo_direct_ref(&rc, remote_ref)?;
            (
                rc,
                deny_non_ff,
                log_all_always,
                existing_ref,
                LazyRemoteRepo::new(remote_path, None),
            )
        } else {
            let remote_repo = gix::open_opts(remote_path, full_config_open_options()).ok()?;
            if remote_repo.object_hash() != gix::hash::Kind::Sha1 {
                return None;
            }
            let rc = remote_repo.common_dir().to_path_buf();
            if has_reftable_or_shallow_cached(&rc) || has_alternates_cached(&rc) {
                return None;
            }
            if !remote_repo.is_bare() {
                // Protect checked-out branch / `receive.denyCurrentBranch`.
                if let Ok(head) = remote_repo.head() {
                    let head_target = match head.kind {
                        gix::head::Kind::Symbolic(r) => Some(r.name.as_bstr().to_string()),
                        gix::head::Kind::Unborn(name) => Some(name.as_bstr().to_string()),
                        gix::head::Kind::Detached { .. } => None,
                    };
                    if head_target.as_deref() == Some(remote_ref) {
                        return None;
                    }
                } else {
                    return None;
                }
            }
            let (deny_non_ff, log_all_always) = {
                let cfg = remote_repo.config_snapshot();
                let res = check_remote_push_config(&cfg)?;
                if remote_has_active_receive_hooks_cfg(
                    &rc,
                    remote_repo.git_dir(),
                    remote_repo.workdir(),
                    &cfg,
                ) {
                    return None;
                }
                res
            };
            let existing_ref = if is_direct_full_refname(remote_repo.git_dir(), &rc, remote_ref)
                && let Some(direct) = read_local_repo_direct_ref(&rc, remote_ref)
            {
                direct
            } else {
                match remote_repo.try_find_reference(remote_ref).ok()? {
                    None => None,
                    Some(r) => match r.target() {
                        gix::refs::TargetRef::Object(id) => Some(id.to_owned()),
                        gix::refs::TargetRef::Symbolic(_) => return None,
                    },
                }
            };
            (
                rc,
                deny_non_ff,
                log_all_always,
                existing_ref,
                LazyRemoteRepo::new(remote_path, Some(remote_repo)),
            )
        };
    let remote_common = remote_common_buf.as_path();
    let advertised_old = existing_ref
        .map(|id| id.to_hex().to_string())
        .unwrap_or_else(|| ZERO_OID.to_owned());

    if advertised_old == pushed {
        return Some(DirectLocalPush::UpToDate);
    }

    if force_with_lease {
        let want_old = expected_old.filter(|s| !s.is_empty()).unwrap_or(ZERO_OID);
        if advertised_old != want_old {
            return Some(DirectLocalPush::Rejected(format!(
                "!\t{pushed}:{remote_ref}\t[rejected] (stale info)"
            )));
        }
        if advertised_old != ZERO_OID
            && deny_non_ff
            && is_commit_ancestor(root, &advertised_old, pushed, MAX_COMMITS) != Some(true)
        {
            // Fall back to `git receive-pack` so `receive.denyNonFastForwards`
            // rejects with stock git's exact message.
            return None;
        }
    } else if advertised_old != ZERO_OID {
        match is_commit_ancestor(root, &advertised_old, pushed, MAX_COMMITS) {
            Some(true) => {}
            Some(false) => {
                return Some(DirectLocalPush::Rejected(format!(
                    "!\t{pushed}:{remote_ref}\t[rejected] (non-fast-forward)"
                )));
            }
            None => return None,
        }
    }

    let remote_objects_dir = remote_common.join("objects");
    let remote_lookup = FastObjectLookup::for_objects_dir_checked(&remote_objects_dir, true);

    let remote_has = |oid: gix::ObjectId, expected_kind: Kind| -> bool {
        if expected_kind != Kind::Blob
            && let Some((kind, _)) = odb_cache_get_raw_object(remote_common, oid)
        {
            return kind == expected_kind;
        }
        if expected_kind == Kind::Commit && odb_cache_get_commit_tree(remote_common, oid).is_some()
        {
            return true;
        }
        if expected_kind == Kind::Tree && odb_cache_get_tree(remote_common, oid).is_some() {
            return true;
        }
        if let Some(lu) = remote_lookup.as_ref() {
            if let Some(kind) = lu.object_kind_in_packs(oid) {
                return kind == expected_kind;
            }
            if !lu.contains(&oid) {
                return false;
            }
            if let Some(kind) = read_loose_object_kind(&remote_objects_dir, oid) {
                return kind == expected_kind;
            }
        }
        matches!(
            lazy_remote.try_header(&oid),
            Some(hdr) if hdr.kind == expected_kind
        )
    };

    // Zero-recompression fast path: when `write_tree_and_commit_with_parent`
    // just built a self-contained v2 pack + idx for `pushed_id` on top of
    // `existing_ref` inside this same `RepoScope`, and every `by_oid` blob it
    // referenced (plus `existing_ref`, if any) is already present on the
    // remote, persist that exact pack + idx directly to the remote instead of
    // re-walking the tree, inflating every object, re-hashing, and re-deflating.
    let reused_pack = with_matching_recent_pack(root, pushed_id, existing_ref, |recent| {
        let base_ok = existing_ref.is_none_or(|base| remote_has(base, Kind::Commit));
        let refs_ok = base_ok
            && recent.object_count <= MAX_OBJECTS
            && recent.total_bytes <= MAX_BYTES
            && recent
                .referenced_by_oid
                .iter()
                .all(|&oid| remote_has(oid, Kind::Blob));
        if !refs_ok {
            return Some(false);
        }
        let pack_dir = remote_common.join("objects").join("pack");
        std::fs::create_dir_all(&pack_dir).ok()?;
        let hex = recent.pack_checksum.to_hex().to_string();
        persist_pack_file(
            &pack_dir,
            pack_dir.join(format!("pack-{hex}.pack")),
            &recent.pack,
            sync,
        )?;
        persist_pack_file(
            &pack_dir,
            pack_dir.join(format!("pack-{hex}.idx")),
            &recent.idx,
            false,
        )?;
        Some(true)
    });
    match reused_pack {
        Some(Some(true)) => {
            clear_odb_and_packed_caches_for_common_dir(remote_common);
            invalidate_ref_cache_for_dir(remote_common, remote_ref, true);
            return direct_local_push_update_ref(
                &lazy_remote,
                remote_common,
                remote_ref,
                remote_ref_name,
                existing_ref,
                &advertised_old,
                pushed,
                pushed_id,
                log_all_always,
            );
        }
        Some(None) => return None,
        Some(Some(false)) | None => {}
    }

    let local_odb = FastLocalOdb::open(root.as_std_path())?;

    enum PushPayload {
        Raw(Kind, Vec<u8>),
        PreEncoded {
            kind: Kind,
            pack_idx: usize,
            start: u32,
            end: u32,
            crc: u32,
        },
    }

    let recent_written = snapshot_recent_written(root);
    let mut objects: HashMap<gix::ObjectId, PushPayload> = HashMap::new();
    let mut order: Vec<gix::ObjectId> = Vec::new();
    let mut total_bytes: usize = 0;
    let mut preencoded_count: usize = 0;
    let mut buf = Vec::new();

    // If `advertised_old` is already present in `remote_odb`, its entire tree
    // is guaranteed present on the remote and can serve as a diff base for
    // orphan/force-with-lease commits too.
    let advertised_old_tree: Option<gix::ObjectId> = existing_ref.and_then(|old_id| {
        if let Some(lu) = remote_lookup.as_ref() {
            let mut inflate = gix::zlib::Decompress::new();
            if let Some((Kind::Commit, raw)) = read_object_direct(
                &remote_objects_dir,
                lu.packs.as_deref(),
                old_id,
                &mut inflate,
            ) {
                return gix::objs::CommitRef::from_bytes(&raw, gix::hash::Kind::Sha1)
                    .ok()
                    .map(|c| c.tree());
            }
            if !lu.contains(&old_id) {
                return None;
            }
        }
        if !remote_has(old_id, Kind::Commit) {
            return None;
        }
        let (kind, raw) = lazy_remote.try_find_owned(&old_id, &mut buf)?;
        if kind != Kind::Commit {
            return None;
        }
        gix::objs::CommitRef::from_bytes(&raw, gix::hash::Kind::Sha1)
            .ok()
            .map(|c| c.tree())
    });

    // Walk commits reachable from `pushed_id`, stopping at commits already
    // present in `remote_odb`. Every packed commit has its SHA-1 verified
    // before writing to the remote (either freshly here or when written in this
    // active `RepoScope`).
    let mut visited_commits: HashSet<gix::ObjectId> = HashSet::new();
    let mut queue = std::collections::VecDeque::new();
    let mut commit_trees: Vec<(gix::ObjectId, Option<gix::ObjectId>)> = Vec::new();

    if !remote_has(pushed_id, Kind::Commit) {
        visited_commits.insert(pushed_id);
        queue.push_back(pushed_id);
    }

    while let Some(cid) = queue.pop_front() {
        if visited_commits.len() > MAX_COMMITS {
            return None;
        }
        let pre = recent_written.find_preencoded(&cid, Kind::Commit);
        let (c_tree, parents, raw_opt, raw_len) = if let Some(cached_raw) =
            recent_written.find_raw(&cid, Kind::Commit)
        {
            let commit =
                gix::objs::CommitRef::from_bytes(cached_raw, gix::hash::Kind::Sha1).ok()?;
            let c_tree = commit.tree();
            let parents: Vec<_> = commit.parents().collect();
            let raw_opt = if pre.is_some() {
                None
            } else {
                Some(cached_raw.to_vec())
            };
            (c_tree, parents, raw_opt, cached_raw.len())
        } else {
            buf.clear();
            let data = local_odb.try_find(&cid, &mut buf).ok()??;
            if data.kind != Kind::Commit {
                return None;
            }
            let raw = data.data.to_vec();
            if hash_git_object(Kind::Commit, &raw)? != cid {
                return None;
            }
            let (c_tree, parents) = {
                let commit = gix::objs::CommitRef::from_bytes(&raw, gix::hash::Kind::Sha1).ok()?;
                (commit.tree(), commit.parents().collect::<Vec<_>>())
            };
            let len = raw.len();
            (
                c_tree,
                parents,
                if pre.is_some() { None } else { Some(raw) },
                len,
            )
        };
        if objects.len() >= MAX_OBJECTS || total_bytes.saturating_add(raw_len) > MAX_BYTES {
            return None;
        }
        total_bytes += raw_len;
        if let Some((pack_idx, _, start, end, crc)) = pre {
            objects.insert(
                cid,
                PushPayload::PreEncoded {
                    kind: Kind::Commit,
                    pack_idx,
                    start,
                    end,
                    crc,
                },
            );
            preencoded_count += 1;
        } else {
            objects.insert(
                cid,
                PushPayload::Raw(Kind::Commit, raw_opt.expect("raw bytes present")),
            );
        }
        order.push(cid);

        // Diff `c_tree` against a base tree that is proven present in `remote_odb`
        // (either first parent's tree if `p0` is on the remote, or `advertised_old`'s
        // tree if `advertised_old` is on the remote).
        let base_tree = parents
            .first()
            .copied()
            .filter(|&p0| remote_has(p0, Kind::Commit))
            .and_then(|p0| {
                if let Some(lu) = remote_lookup.as_ref() {
                    let mut inflate = gix::zlib::Decompress::new();
                    if let Some((Kind::Commit, raw)) = read_object_direct(
                        &remote_objects_dir,
                        lu.packs.as_deref(),
                        p0,
                        &mut inflate,
                    ) {
                        return gix::objs::CommitRef::from_bytes(&raw, gix::hash::Kind::Sha1)
                            .ok()
                            .map(|c| c.tree());
                    }
                }
                let (kind, raw) = lazy_remote.try_find_owned(&p0, &mut buf)?;
                if kind != Kind::Commit {
                    return None;
                }
                gix::objs::CommitRef::from_bytes(&raw, gix::hash::Kind::Sha1)
                    .ok()
                    .map(|c| c.tree())
            })
            .or(advertised_old_tree);
        commit_trees.push((c_tree, base_tree));

        for p in parents {
            if remote_has(p, Kind::Commit) {
                continue;
            }
            if visited_commits.insert(p) {
                queue.push_back(p);
            }
        }
    }

    struct PushTreeWalker<'a> {
        local_odb: &'a FastLocalOdb,
        lazy_remote: &'a LazyRemoteRepo<'a>,
        remote_objects_dir: &'a Path,
        remote_lookup: Option<&'a FastObjectLookup>,
        recent_written: &'a RecentWrittenSnapshot,
        objects: &'a mut HashMap<gix::ObjectId, PushPayload>,
        order: &'a mut Vec<gix::ObjectId>,
        total_bytes: &'a mut usize,
        preencoded_count: &'a mut usize,
        visited_trees: HashSet<gix::ObjectId>,
        inflate: gix::zlib::Decompress,
    }

    impl PushTreeWalker<'_> {
        fn remote_has(&self, oid: gix::ObjectId, kind: Kind) -> bool {
            if kind != Kind::Blob
                && let Some(rcd) = self.remote_objects_dir.parent()
                && let Some((found, _)) = odb_cache_get_raw_object(rcd, oid)
            {
                return found == kind;
            }
            if let Some(lu) = self.remote_lookup {
                if let Some(found) = lu.object_kind_in_packs(oid) {
                    return found == kind;
                }
                if !lu.contains(&oid) {
                    return false;
                }
                if let Some(found) = read_loose_object_kind(self.remote_objects_dir, oid) {
                    return found == kind;
                }
            }
            matches!(
                self.lazy_remote.try_header(&oid),
                Some(hdr) if hdr.kind == kind
            )
        }

        fn add_raw_verified(
            &mut self,
            oid: gix::ObjectId,
            kind: Kind,
            bytes: Vec<u8>,
        ) -> Option<()> {
            if self.objects.contains_key(&oid) {
                return Some(());
            }
            if self.objects.len() >= MAX_OBJECTS
                || self.total_bytes.saturating_add(bytes.len()) > MAX_BYTES
            {
                return None;
            }
            *self.total_bytes += bytes.len();
            self.objects.insert(oid, PushPayload::Raw(kind, bytes));
            self.order.push(oid);
            Some(())
        }

        fn add_object(&mut self, oid: gix::ObjectId, kind: Kind, bytes: Vec<u8>) -> Option<()> {
            if self.objects.contains_key(&oid) {
                return Some(());
            }
            if hash_git_object(kind, &bytes)? != oid {
                return None;
            }
            self.add_raw_verified(oid, kind, bytes)
        }

        fn add_preencoded(
            &mut self,
            oid: gix::ObjectId,
            kind: Kind,
            uncomp_len: usize,
            pack_idx: usize,
            start: u32,
            end: u32,
            crc: u32,
        ) -> Option<()> {
            if self.objects.contains_key(&oid) {
                return Some(());
            }
            if self.objects.len() >= MAX_OBJECTS
                || self.total_bytes.saturating_add(uncomp_len) > MAX_BYTES
            {
                return None;
            }
            *self.total_bytes += uncomp_len;
            *self.preencoded_count += 1;
            self.objects.insert(
                oid,
                PushPayload::PreEncoded {
                    kind,
                    pack_idx,
                    start,
                    end,
                    crc,
                },
            );
            self.order.push(oid);
            Some(())
        }

        fn walk(
            &mut self,
            tree_id: gix::ObjectId,
            base_tree_id: Option<gix::ObjectId>,
            tbuf: &mut Vec<u8>,
            base_raw: &mut Vec<u8>,
            bbuf: &mut Vec<u8>,
        ) -> Option<()> {
            if base_tree_id == Some(tree_id)
                || !self.visited_trees.insert(tree_id)
                || self.remote_has(tree_id, Kind::Tree)
            {
                return Some(());
            }
            let pre_tree = self.recent_written.find_preencoded(&tree_id, Kind::Tree);
            let cached_tree = self.recent_written.find_raw(&tree_id, Kind::Tree);
            let (owned_raw, verified_from_scope) = if let Some(c) = cached_tree {
                (None, Some(c))
            } else {
                tbuf.clear();
                let td = self.local_odb.try_find(&tree_id, tbuf).ok()??;
                if td.kind != Kind::Tree {
                    return None;
                }
                (Some(td.data.to_vec()), None)
            };
            let tree_slice: &[u8] = verified_from_scope
                .or(owned_raw.as_deref())
                .expect("tree bytes available");

            base_raw.clear();
            let base_map: HashMap<&[u8], (bool, gix::ObjectId)> = if let Some(bid) = base_tree_id {
                let direct_hit = if let Some(lu) = self.remote_lookup {
                    if let Some((Kind::Tree, raw)) = read_object_direct(
                        self.remote_objects_dir,
                        lu.packs.as_deref(),
                        bid,
                        &mut self.inflate,
                    ) {
                        *base_raw = raw;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                let slice: &[u8] = if direct_hit {
                    base_raw.as_slice()
                } else {
                    let (kind, raw) = self.lazy_remote.try_find_owned(&bid, base_raw)?;
                    if kind != Kind::Tree {
                        return None;
                    }
                    *base_raw = raw;
                    base_raw.as_slice()
                };
                let bt = gix::objs::TreeRef::from_bytes(slice, gix::hash::Kind::Sha1).ok()?;
                bt.entries
                    .into_iter()
                    .map(|e| (e.filename.as_bytes(), (e.mode.is_tree(), e.oid.to_owned())))
                    .collect()
            } else {
                HashMap::new()
            };

            let mut subtrees: Vec<(gix::ObjectId, Option<gix::ObjectId>)> = Vec::new();
            let mut blobs: Vec<gix::ObjectId> = Vec::new();
            {
                let tree =
                    gix::objs::TreeRef::from_bytes(tree_slice, gix::hash::Kind::Sha1).ok()?;
                for entry in tree.entries {
                    if entry.mode.is_commit() {
                        // Gitlink / submodule entry has no object in this repo.
                        continue;
                    }
                    let child_oid = entry.oid.to_owned();
                    let base_entry = base_map.get(entry.filename.as_bytes()).copied();
                    if let Some((was_tree, base_oid)) = base_entry
                        && base_oid == child_oid
                        && was_tree == entry.mode.is_tree()
                    {
                        continue;
                    }
                    if entry.mode.is_tree() {
                        let base_sub =
                            base_entry.and_then(|(was_tree, oid)| was_tree.then_some(oid));
                        subtrees.push((child_oid, base_sub));
                    } else if !self.objects.contains_key(&child_oid)
                        && !self.remote_has(child_oid, Kind::Blob)
                    {
                        blobs.push(child_oid);
                    }
                }
            }
            drop(base_map);

            if let Some((pack_idx, uncomp_len, start, end, crc)) = pre_tree {
                self.add_preencoded(tree_id, Kind::Tree, uncomp_len, pack_idx, start, end, crc)?;
            } else if let Some(cached) = verified_from_scope {
                self.add_raw_verified(tree_id, Kind::Tree, cached.to_vec())?;
            } else {
                self.add_object(tree_id, Kind::Tree, owned_raw.expect("owned tree bytes"))?;
            }

            for child_oid in blobs {
                if self.objects.contains_key(&child_oid) {
                    continue;
                }
                if let Some((pack_idx, uncomp_len, start, end, crc)) =
                    self.recent_written.find_preencoded(&child_oid, Kind::Blob)
                {
                    self.add_preencoded(
                        child_oid,
                        Kind::Blob,
                        uncomp_len,
                        pack_idx,
                        start,
                        end,
                        crc,
                    )?;
                    continue;
                }
                if let Some(cached) = self.recent_written.find_raw(&child_oid, Kind::Blob) {
                    self.add_raw_verified(child_oid, Kind::Blob, cached.to_vec())?;
                    continue;
                }
                bbuf.clear();
                let bd = self.local_odb.try_find(&child_oid, bbuf).ok()??;
                if bd.kind != Kind::Blob {
                    return None;
                }
                self.add_object(child_oid, Kind::Blob, bd.data.to_vec())?;
            }
            for (child_oid, base_sub) in subtrees {
                self.walk(child_oid, base_sub, tbuf, base_raw, bbuf)?;
            }
            Some(())
        }
    }

    let mut walker = PushTreeWalker {
        local_odb: &local_odb,
        lazy_remote: &lazy_remote,
        remote_objects_dir: &remote_objects_dir,
        remote_lookup: remote_lookup.as_ref(),
        recent_written: &recent_written,
        objects: &mut objects,
        order: &mut order,
        total_bytes: &mut total_bytes,
        preencoded_count: &mut preencoded_count,
        visited_trees: HashSet::new(),
        inflate: gix::zlib::Decompress::new(),
    };
    let mut tbuf = Vec::new();
    let mut base_raw = Vec::new();
    let mut bbuf = Vec::new();
    for (c_tree, base_tree) in commit_trees {
        walker.walk(c_tree, base_tree, &mut tbuf, &mut base_raw, &mut bbuf)?;
    }

    // Persist verified objects BEFORE updating the remote ref, matching stock
    // git's crash order. When `sync` is true, each loose object requires its
    // own `fdatasync`, so once there are more than 2 objects write a single v2
    // `.pack` + `.idx` (bounded to at most 2 `fdatasync`s instead of up to 40
    // loose-object syncs). When `sync` is false, keep the `<= 40` loose-object
    // threshold so tiny unsynced pushes avoid fragmenting `objects/pack`.
    if !order.is_empty() {
        let use_loose = if sync {
            order.len() <= 2
        } else {
            order.len() <= 40
        };
        if use_loose {
            let mut hydrated: Vec<(Kind, gix::ObjectId, Vec<u8>)> = Vec::new();
            let mut scratch = Vec::new();
            for &oid in &order {
                match &objects[&oid] {
                    PushPayload::Raw(kind, bytes) => {
                        hydrated.push((*kind, oid, bytes.clone()));
                    }
                    PushPayload::PreEncoded { kind, .. } => {
                        if let Some(cached) = recent_written.find_raw(&oid, *kind) {
                            hydrated.push((*kind, oid, cached.to_vec()));
                        } else {
                            scratch.clear();
                            let obj = local_odb.try_find(&oid, &mut scratch).ok()??;
                            if obj.kind != *kind {
                                return None;
                            }
                            hydrated.push((*kind, oid, obj.data.to_vec()));
                        }
                    }
                }
            }
            let slice: Vec<(Kind, gix::ObjectId, &[u8])> = hydrated
                .iter()
                .map(|(k, oid, b)| (*k, *oid, b.as_slice()))
                .collect();
            write_loose_objects_fast_opts_inner(
                &remote_common.join("objects"),
                &slice,
                sync,
                true,
            )?;
        } else if preencoded_count > 0 {
            let inputs: Vec<MixedPackInput<'_>> = order
                .iter()
                .map(|oid| match &objects[oid] {
                    PushPayload::Raw(kind, bytes) => MixedPackInput::Raw {
                        kind: *kind,
                        oid: *oid,
                        data: bytes.as_slice(),
                    },
                    PushPayload::PreEncoded {
                        pack_idx,
                        start,
                        end,
                        crc,
                        ..
                    } => MixedPackInput::PreEncoded {
                        oid: *oid,
                        bytes: &recent_written.packs[*pack_idx].pack
                            [*start as usize..*end as usize],
                        crc: *crc,
                    },
                })
                .collect();
            let (pack, mut entries, pack_checksum) = encode_pack_v2_mixed(&inputs)?;
            persist_preindexed_pack_in_common_dir(
                remote_common,
                &pack,
                &mut entries,
                pack_checksum,
                false,
                sync,
            )?;
        } else {
            let slice: Vec<(Kind, gix::ObjectId, &[u8])> = order
                .iter()
                .map(|oid| match &objects[oid] {
                    PushPayload::Raw(kind, bytes) => (*kind, *oid, bytes.as_slice()),
                    PushPayload::PreEncoded { .. } => unreachable!("preencoded_count == 0"),
                })
                .collect();
            let (pack, mut entries, pack_checksum) = encode_pack_v2(&slice)?;
            persist_preindexed_pack_in_common_dir(
                remote_common,
                &pack,
                &mut entries,
                pack_checksum,
                false,
                sync,
            )?;
        }
        clear_odb_and_packed_caches_for_common_dir(remote_common);
    }

    invalidate_ref_cache_for_dir(remote_common, remote_ref, true);
    direct_local_push_update_ref(
        &lazy_remote,
        remote_common,
        remote_ref,
        remote_ref_name,
        existing_ref,
        &advertised_old,
        pushed,
        pushed_id,
        log_all_always,
    )
}

#[allow(clippy::too_many_arguments)]
fn direct_local_push_update_ref(
    lazy_remote: &LazyRemoteRepo<'_>,
    remote_common: &Path,
    remote_ref: &str,
    remote_ref_name: gix::refs::FullName,
    existing_ref: Option<gix::ObjectId>,
    advertised_old: &str,
    pushed: &str,
    pushed_id: gix::ObjectId,
    log_all_always: bool,
) -> Option<DirectLocalPush> {
    // Atomic CAS ref update on the remote.
    // Fast path: existing loose ref without reflog (common incremental push).
    let loose_path = remote_common.join(remote_ref);
    let has_reflog = log_all_always || remote_common.join("logs").join(remote_ref).exists();
    if !has_reflog
        && existing_ref.is_some()
        && std::fs::symlink_metadata(&loose_path).is_ok_and(|m| m.is_file())
    {
        let mut lock = match DotLockFile::acquire(&loose_path) {
            Ok(l) => l,
            Err(_) => {
                return Some(DirectLocalPush::Rejected(format!(
                    "!\t{pushed}:{remote_ref}\t[rejected] (cannot lock ref)"
                )));
            }
        };
        let current_str = read_small_ref_file(&loose_path).ok()?;
        let current = current_str.trim();
        if current != advertised_old {
            return Some(DirectLocalPush::Rejected(format!(
                "!\t{pushed}:{remote_ref}\t[rejected] (stale info)"
            )));
        }
        let mut line = String::with_capacity(41);
        line.push_str(pushed);
        line.push('\n');
        lock.write_all(line.as_bytes()).ok()?;
        lock.commit().ok()?;
        invalidate_ref_cache_for_dir(remote_common, remote_ref, true);
        return Some(DirectLocalPush::Pushed);
    }

    // General path: new ref (first push), packed ref, or ref with reflog.
    let remote_repo = lazy_remote.ensure_repo()?;
    let expected = match existing_ref {
        None => gix::refs::transaction::PreviousValue::MustNotExist,
        Some(old_id) => gix::refs::transaction::PreviousValue::MustExistAndMatch(
            gix::refs::Target::Object(old_id),
        ),
    };
    let edit = gix::refs::transaction::RefEdit {
        change: gix::refs::transaction::Change::Update {
            log: gix::refs::transaction::LogChange {
                mode: gix::refs::transaction::RefLog::AndReference,
                force_create_reflog: false,
                message: gix::bstr::BString::from("push"),
            },
            expected,
            new: gix::refs::Target::Object(pushed_id),
        },
        name: remote_ref_name,
        deref: false,
    };
    let sig = default_vci_signature(gix::date::Time::now_utc().seconds);
    let mut time_buf = gix::date::parse::TimeBuf::default();
    match remote_repo.edit_references_as([edit], Some(sig.to_ref(&mut time_buf))) {
        Ok(_) => {
            invalidate_ref_cache_for_dir(remote_common, remote_ref, true);
            Some(DirectLocalPush::Pushed)
        }
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("already exists")
                || msg.contains("did not match")
                || msg.contains("could not be locked")
                || msg.contains("failed to acquire lock")
            {
                Some(DirectLocalPush::Rejected(format!(
                    "!\t{pushed}:{remote_ref}\t[rejected] (stale info)"
                )))
            } else {
                None
            }
        }
    }
}

/// Index and persist a self-contained packfile v2 directly in-process (writing
/// `.pack`, optional `.promisor`, and `.idx` v2 in git's exact order), avoiding
/// a `git index-pack` subprocess while preserving crash durability (`sync_data`
/// on `.pack` when `sync` is true) and full stock-git compatibility.
///
/// Persist an already-verified, pre-indexed v2 packfile alongside its `.idx`
/// (and optional `.promisor` marker) directly into `objects/pack`, skipping a
/// second decompression pass.
pub(crate) fn persist_preindexed_pack(
    root: &Utf8Path,
    pack: &[u8],
    idx_entries: &mut [(gix::ObjectId, u32, u32)],
    pack_checksum: gix::ObjectId,
    promisor: bool,
    sync: bool,
) -> Option<()> {
    persist_preindexed_pack_returning_idx(root, pack, idx_entries, pack_checksum, promisor, sync)
        .map(|_| ())
}

fn persist_preindexed_pack_returning_idx(
    root: &Utf8Path,
    pack: &[u8],
    idx_entries: &mut [(gix::ObjectId, u32, u32)],
    pack_checksum: gix::ObjectId,
    promisor: bool,
    sync: bool,
) -> Option<std::path::PathBuf> {
    let common_dir = match lookup_known_common_dir_for_root(root.as_std_path()) {
        Some((c, _)) => c,
        None => resolve_common_dir_fast(root.as_std_path()).unwrap_or_else(|| {
            open_isolated(root.as_std_path())
                .map(|r| r.common_dir().to_path_buf())
                .unwrap_or_default()
        }),
    };
    if common_dir.as_os_str().is_empty() {
        return None;
    }
    let objects_dir = common_dir.join("objects");
    let pre_stamp = scoped_pack_dir_stamp_for_common_dir(&common_dir)
        .unwrap_or_else(|| file_stamp(&objects_dir.join("pack")));
    let idx_path = persist_preindexed_pack_in_common_dir_opts(
        &common_dir,
        pack,
        idx_entries,
        pack_checksum,
        promisor,
        sync,
        pre_stamp.is_some(),
    )?;
    let probe = idx_entries.first().map(|(id, _, _)| *id);
    notify_pack_added_with_idx(root, probe, Some((&objects_dir, &idx_path, pre_stamp)));
    Some(idx_path)
}

fn persist_preindexed_pack_in_common_dir(
    common_dir: &Path,
    pack: &[u8],
    idx_entries: &mut [(gix::ObjectId, u32, u32)],
    pack_checksum: gix::ObjectId,
    promisor: bool,
    sync: bool,
) -> Option<std::path::PathBuf> {
    persist_preindexed_pack_in_common_dir_opts(
        common_dir,
        pack,
        idx_entries,
        pack_checksum,
        promisor,
        sync,
        false,
    )
}

fn persist_preindexed_pack_in_common_dir_opts(
    common_dir: &Path,
    pack: &[u8],
    idx_entries: &mut [(gix::ObjectId, u32, u32)],
    pack_checksum: gix::ObjectId,
    promisor: bool,
    sync: bool,
    pack_dir_exists: bool,
) -> Option<std::path::PathBuf> {
    let idx = build_pack_idx_v2(idx_entries, pack_checksum)?;
    let pack_dir = common_dir.join("objects").join("pack");
    if !pack_dir_exists {
        std::fs::create_dir_all(&pack_dir).ok()?;
    }
    let hex = pack_checksum.to_hex().to_string();
    // Write `.pack` (durably synced when `sync`), then `.promisor`, then `.idx`
    // so concurrent readers never observe an `.idx` without its `.pack`/`.promisor`.
    persist_pack_file(
        &pack_dir,
        pack_dir.join(format!("pack-{hex}.pack")),
        pack,
        sync,
    )?;
    if promisor {
        persist_pack_file(
            &pack_dir,
            pack_dir.join(format!("pack-{hex}.promisor")),
            &[],
            false,
        )?;
    }
    let idx_path = pack_dir.join(format!("pack-{hex}.idx"));
    persist_pack_file(&pack_dir, idx_path.clone(), &idx, false)?;
    Some(idx_path)
}

/// Returns `None` on thin packs (external delta bases), huge objects, >2 GiB
/// pack offsets, duplicate OIDs, corrupt checksums, or scrubbed git env vars so
/// the caller falls back cleanly to `git index-pack --stdin --fix-thin`.
pub(crate) fn index_self_contained_pack(
    root: &Utf8Path,
    pack: &[u8],
    promisor: bool,
    sync: bool,
) -> Option<()> {
    index_self_contained_pack_inner(root, pack, promisor, sync, false, false).map(|_| ())
}

/// Like [`index_self_contained_pack`], additionally returning the set of every
/// object ID written into the new packfile and the newly written `.idx` path
/// (if non-empty) so callers can verify landing counts and pack residency in
/// memory without re-scanning `objects/pack` or `.idx`.
pub(crate) fn index_self_contained_pack_returning_oids_and_idx(
    root: &Utf8Path,
    pack: &[u8],
    promisor: bool,
    sync: bool,
) -> Option<(HashSet<gix::ObjectId>, Option<std::path::PathBuf>)> {
    index_self_contained_pack_inner(root, pack, promisor, sync, false, true)
        .map(|(_, oids, idx_path)| (oids, idx_path))
}

#[cfg(test)]
pub(crate) fn index_self_contained_pack_returning_oids(
    root: &Utf8Path,
    pack: &[u8],
    promisor: bool,
    sync: bool,
) -> Option<HashSet<gix::ObjectId>> {
    index_self_contained_pack_returning_oids_and_idx(root, pack, promisor, sync)
        .map(|(oids, _)| oids)
}

/// Like [`index_self_contained_pack`], additionally returning every decoded
/// `Kind::Blob` payload (`oid_hex -> bytes`) captured during the single
/// verification pass so callers can parse tombstone blobs without re-reading
/// or re-decompressing the packfile from disk.
pub(crate) fn index_self_contained_pack_returning_blobs(
    root: &Utf8Path,
    pack: &[u8],
    promisor: bool,
    sync: bool,
) -> Option<HashMap<String, Vec<u8>>> {
    index_self_contained_pack_inner(root, pack, promisor, sync, true, false)
        .map(|(blobs, _, _)| blobs)
}

type IndexedPackResult = (
    HashMap<String, Vec<u8>>,
    HashSet<gix::ObjectId>,
    Option<std::path::PathBuf>,
);

fn index_self_contained_pack_inner(
    root: &Utf8Path,
    pack: &[u8],
    promisor: bool,
    sync: bool,
    collect_blobs: bool,
    collect_oids: bool,
) -> Option<IndexedPackResult> {
    const MAX_OBJ_BYTES: u64 = 16 * 1024 * 1024;
    if pack.len() < 32 || &pack[..4] != b"PACK" {
        return None;
    }
    let version = u32::from_be_bytes([pack[4], pack[5], pack[6], pack[7]]);
    if version != 2 {
        return None;
    }
    let count = u32::from_be_bytes([pack[8], pack[9], pack[10], pack[11]]) as usize;
    if count == 0 {
        return Some((HashMap::new(), HashSet::new(), None));
    }
    let body_end = pack.len().checked_sub(20)?;

    // Verify trailing 20-byte SHA-1 checksum over the pack body.
    let mut pack_hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
    pack_hasher.update(&pack[..body_end]);
    let pack_checksum = pack_hasher.try_finalize().ok()?;
    if pack_checksum.as_bytes() != &pack[body_end..] {
        return None;
    }

    let mut by_offset: HashMap<u64, gix::ObjectId> = HashMap::with_capacity(count);
    let mut by_oid: HashMap<gix::ObjectId, (Kind, Vec<u8>)> = HashMap::with_capacity(count);
    let mut idx_entries: Vec<(gix::ObjectId, u32, u32)> = Vec::with_capacity(count);
    let mut decompressor = gix::zlib::Decompress::new();
    let mut offset: usize = 12;

    for _ in 0..count {
        if offset >= body_end || offset >= (1usize << 31) {
            return None;
        }
        let pack_offset = offset as u64;
        let mut cursor = std::io::Cursor::new(&pack[offset..body_end]);
        let entry = gix::odb::pack::data::Entry::from_read(&mut cursor, pack_offset, 20).ok()?;
        let data_start = offset.checked_add(entry.header_size())?;
        if data_start > body_end || entry.decompressed_size > MAX_OBJ_BYTES {
            return None;
        }
        let expected = usize::try_from(entry.decompressed_size).ok()?;
        let (raw, consumed) = crate::fetch_v2::decompress_pack_entry(
            &mut decompressor,
            &pack[data_start..body_end],
            expected,
        )?;
        let next_offset = data_start.checked_add(consumed)?;

        use gix::odb::pack::data::entry::Header;
        let (kind, data) = match entry.header {
            Header::Commit => (Kind::Commit, raw),
            Header::Tree => (Kind::Tree, raw),
            Header::Blob => (Kind::Blob, raw),
            Header::Tag => (Kind::Tag, raw),
            Header::OfsDelta { base_distance } => {
                let base_offset = pack_offset.checked_sub(base_distance)?;
                let base_oid = by_offset.get(&base_offset)?;
                let (base_kind, base_data) = by_oid.get(base_oid)?;
                let applied = crate::fetch_v2::apply_pack_delta(base_data, &raw)?;
                (*base_kind, applied)
            }
            Header::RefDelta { base_id } => {
                let (base_kind, base_data) = by_oid.get(&base_id)?;
                let applied = crate::fetch_v2::apply_pack_delta(base_data, &raw)?;
                (*base_kind, applied)
            }
        };

        let oid = gix::objs::compute_hash(gix::hash::Kind::Sha1, kind, &data).ok()?;
        if by_oid.contains_key(&oid) {
            return None;
        }
        let crc = gix::features::hash::crc32(&pack[offset..next_offset]);
        idx_entries.push((oid, crc, offset as u32));
        by_offset.insert(pack_offset, oid);
        by_oid.insert(oid, (kind, data));
        offset = next_offset;
    }

    if offset != body_end {
        return None;
    }

    let idx_path = persist_preindexed_pack_returning_idx(
        root,
        pack,
        &mut idx_entries,
        pack_checksum,
        promisor,
        sync,
    )?;
    let oids = if collect_oids {
        idx_entries.into_iter().map(|(oid, _, _)| oid).collect()
    } else {
        HashSet::new()
    };
    let blobs = if collect_blobs {
        by_oid
            .into_iter()
            .filter_map(|(oid, (kind, data))| {
                (kind == Kind::Blob).then(|| (oid.to_hex().to_string(), data))
            })
            .collect()
    } else {
        HashMap::new()
    };
    Some((blobs, oids, Some(idx_path)))
}

fn write_loose_objects_fast(
    objects_dir: &Path,
    objects: &[(Kind, gix::ObjectId, &[u8])],
) -> Option<()> {
    write_loose_objects_fast_opts(objects_dir, objects, false)
}

fn write_loose_objects_fast_opts(
    objects_dir: &Path,
    objects: &[(Kind, gix::ObjectId, &[u8])],
    sync: bool,
) -> Option<()> {
    write_loose_objects_fast_opts_inner(objects_dir, objects, sync, false)
}

fn scan_objects_fanout_mask(objects_dir: &Path) -> Option<[u64; 4]> {
    let rd = std::fs::read_dir(objects_dir).ok()?;
    let mut mask = [0u64; 4];
    for entry in rd.flatten() {
        let name = entry.file_name();
        if let Some(s) = name.to_str()
            && s.len() == 2
            && let Ok(b) = u8::from_str_radix(s, 16)
        {
            mask[(b >> 6) as usize] |= 1u64 << (b & 63);
        }
    }
    Some(mask)
}

fn write_loose_objects_fast_opts_inner(
    objects_dir: &Path,
    objects: &[(Kind, gix::ObjectId, &[u8])],
    sync: bool,
    known_absent: bool,
) -> Option<()> {
    use std::io::Write as _;
    if objects.is_empty() {
        return Some(());
    }
    let mut compressor =
        gix::zlib::stream::deflate::Compress::new(gix::zlib::Compression::BEST_SPEED);
    let mut scratch = vec![0u8; 32 * 1024];
    let mut compressed = Vec::with_capacity(8192);
    let common_dir = objects_dir.parent();
    let mut fanout_mask = common_dir.and_then(scoped_objects_fanout_mask_get);
    if fanout_mask.is_none()
        && objects.len() >= 6
        && let Some(mask) = scan_objects_fanout_mask(objects_dir)
    {
        if let Some(cd) = common_dir {
            scoped_objects_fanout_mask_put(cd, mask);
        }
        fanout_mask = Some(mask);
    }
    for &(kind, oid, data) in objects {
        let mut hex_buf = [0u8; 40];
        let mut cursor = &mut hex_buf[..];
        oid.write_hex_to(&mut cursor).ok()?;
        let hex = std::str::from_utf8(&hex_buf).ok()?;
        let fanout_dir = objects_dir.join(&hex[..2]);
        let dest = fanout_dir.join(&hex[2..]);
        let first_byte = oid.as_bytes()[0];
        let fanout_absent = fanout_mask
            .is_some_and(|m| (m[(first_byte >> 6) as usize] & (1u64 << (first_byte & 63))) == 0);
        if !fanout_absent
            && !known_absent
            && !common_dir.is_some_and(|cd| scoped_is_missing_loose(cd, oid))
            && dest.exists()
        {
            continue;
        }
        let header = gix::objs::encode::loose_header(kind, data.len() as u64);
        compressed.clear();
        zlib_compress_into(
            &mut compressor,
            &[&header, data],
            &mut compressed,
            &mut scratch,
        )?;
        let mut builder = tempfile::Builder::new();
        builder.prefix("tmp_obj_");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            builder.permissions(std::fs::Permissions::from_mode(0o444));
        }
        if fanout_absent {
            let _ = std::fs::create_dir(&fanout_dir);
            if let Some(m) = fanout_mask.as_mut() {
                m[(first_byte >> 6) as usize] |= 1u64 << (first_byte & 63);
            }
            if let Some(cd) = common_dir {
                scoped_objects_fanout_mask_mark(cd, first_byte);
            }
        }
        let mut tmp = match builder.tempfile_in(&fanout_dir) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let _ = std::fs::create_dir(&fanout_dir);
                if let Some(m) = fanout_mask.as_mut() {
                    m[(first_byte >> 6) as usize] |= 1u64 << (first_byte & 63);
                }
                if let Some(cd) = common_dir {
                    scoped_objects_fanout_mask_mark(cd, first_byte);
                }
                builder.tempfile_in(&fanout_dir).ok()?
            }
            Err(_) => return None,
        };
        tmp.write_all(&compressed).ok()?;
        if sync {
            tmp.as_file().sync_data().ok()?;
        }
        match tmp.persist_noclobber(&dest) {
            Ok(_) => {}
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return None,
        }
    }
    if let Some(cd) = objects_dir.parent() {
        scoped_clear_missing_loose_oids(cd, objects);
        for &(kind, oid, data) in objects {
            if matches!(kind, Kind::Commit | Kind::Tree) {
                scoped_object_put(cd, oid, kind, data);
            }
        }
    }
    Some(())
}

/// Write blobs, edit `prev`'s tree (or the empty tree when `prev` is `None`),
/// and write a commit object directly in-process (no `git fast-import` or
/// `git commit-tree` subprocess).
///
/// Builds the modified subtrees in memory and writes all genuinely new objects
/// in one packfile v2 (+ `.idx` v2) when there are more than 40 new objects
/// and fewer than 20 packs already exist, or as fast loose objects reusing one
/// deflate compressor otherwise.
///
/// Returns `Some(Some(commit_hex))` if a new commit was written, `Some(None)`
/// if `prev.is_some()` and the resulting tree equals `prev`'s tree, or `None`
/// on any `gix` error so the caller can fall back.
pub(crate) fn write_tree_and_commit(
    root: &Utf8Path,
    prev: Option<&str>,
    by_oid: &[(String, String)],
    by_bytes: &[(String, Vec<u8>)],
    removed: &[String],
    message: &str,
    when_secs: i64,
) -> Option<Option<String>> {
    write_tree_and_commit_with_parent(
        root, prev, None, by_oid, by_bytes, removed, message, when_secs,
    )
}

#[derive(Default)]
struct OidHasher(u64);

impl std::hash::Hasher for OidHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        if bytes.len() >= 8 {
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&bytes[..8]);
            self.0 = self.0.rotate_left(7) ^ u64::from_ne_bytes(arr);
        } else {
            let mut v = 0u64;
            for &b in bytes {
                v = (v << 8) | u64::from(b);
            }
            self.0 = self.0.rotate_left(7) ^ v;
        }
    }
}

type OidSet = HashSet<gix::ObjectId, std::hash::BuildHasherDefault<OidHasher>>;

type TreeBatchResult = Option<(Vec<(usize, gix::ObjectId)>, Vec<TreeArena>)>;

struct TreeArena {
    bytes: Vec<u8>,
    trees: Vec<(gix::ObjectId, usize, usize)>,
}

impl TreeArena {
    fn with_capacity(est_trees: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(est_trees.saturating_mul(80)),
            trees: Vec::with_capacity(est_trees),
        }
    }
}

#[derive(Clone, Copy)]
struct FlatTreeOp<'a> {
    path: &'a [u8],
    seq: u32,
    action: Option<(gix::objs::tree::EntryMode, gix::ObjectId)>,
}

struct OpGroup<'a> {
    seg: &'a [u8],
    is_dir: bool,
    ops: &'a [FlatTreeOp<'a>],
}

struct DirTask<'a> {
    slot_idx: usize,
    base_tree: Option<gix::ObjectId>,
    ops: &'a [FlatTreeOp<'a>],
    child_prefix_len: usize,
}

enum MergedSlot<'a> {
    Fixed(gix::objs::tree::EntryMode, &'a [u8], gix::ObjectId),
    PendingDir(&'a [u8], gix::ObjectId),
}

fn validate_tree_path_bytes(path: &[u8]) -> bool {
    if path.is_empty() || path[0] == b'/' || path[path.len() - 1] == b'/' {
        return false;
    }
    for seg in path.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." || seg == b".." || seg.contains(&0) {
            return false;
        }
    }
    true
}

#[inline]
fn split_next_segment(rem: &[u8]) -> (&[u8], bool) {
    match rem.iter().position(|&b| b == b'/') {
        Some(pos) => (&rem[..pos], true),
        None => (rem, false),
    }
}

#[inline]
fn push_tree_entry(
    buf: &mut Vec<u8>,
    mode: gix::objs::tree::EntryMode,
    name: &[u8],
    oid: &gix::ObjectId,
) {
    match mode.kind() {
        gix::objs::tree::EntryKind::Tree => buf.extend_from_slice(b"40000 "),
        gix::objs::tree::EntryKind::Blob => buf.extend_from_slice(b"100644 "),
        _ => {
            let mut mode_buf = [0u8; 6];
            buf.extend_from_slice(mode.as_bytes(&mut mode_buf));
            buf.push(b' ');
        }
    }
    buf.extend_from_slice(name);
    buf.push(0);
    buf.extend_from_slice(oid.as_bytes());
}

fn hash_blobs_parallel(
    by_bytes: &[(String, Vec<u8>)],
    workers: usize,
) -> Option<Vec<gix::ObjectId>> {
    if by_bytes.is_empty() {
        return Some(Vec::new());
    }
    if workers <= 1 || by_bytes.len() < 64 {
        let mut ids = Vec::with_capacity(by_bytes.len());
        for (_, bytes) in by_bytes {
            ids.push(hash_git_object(Kind::Blob, bytes)?);
        }
        return Some(ids);
    }
    let chunk_size = by_bytes.len().div_ceil(workers);
    let chunks: Vec<&[(String, Vec<u8>)]> = by_bytes.chunks(chunk_size).collect();
    let results: Vec<Option<Vec<gix::ObjectId>>> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(chunks.len().saturating_sub(1));
        for &chunk in chunks.iter().skip(1) {
            handles.push(s.spawn(move || {
                let mut out = Vec::with_capacity(chunk.len());
                for (_, bytes) in chunk {
                    out.push(hash_git_object(Kind::Blob, bytes)?);
                }
                Some(out)
            }));
        }
        let first = chunks.first().copied().map(|chunk| {
            let mut out = Vec::with_capacity(chunk.len());
            for (_, bytes) in chunk {
                out.push(hash_git_object(Kind::Blob, bytes)?);
            }
            Some(out)
        });
        let mut all = Vec::with_capacity(chunks.len());
        if let Some(f) = first {
            all.push(f);
        }
        for h in handles {
            all.push(h.join().ok().flatten());
        }
        all
    });
    let mut ids = Vec::with_capacity(by_bytes.len());
    for part in results {
        ids.extend(part?);
    }
    Some(ids)
}

fn group_flat_ops<'a>(ops: &'a [FlatTreeOp<'a>], prefix_len: usize) -> Vec<OpGroup<'a>> {
    let mut groups = Vec::new();
    let mut i = 0usize;
    while i < ops.len() {
        let (seg, is_dir) = split_next_segment(&ops[i].path[prefix_len..]);
        let start = i;
        i += 1;
        if is_dir {
            let seg_end = prefix_len + seg.len();
            while i < ops.len() {
                let p = ops[i].path;
                if p.len() > seg_end && p[seg_end] == b'/' && &p[prefix_len..seg_end] == seg {
                    i += 1;
                } else {
                    break;
                }
            }
        }
        groups.push(OpGroup {
            seg,
            is_dir,
            ops: &ops[start..i],
        });
    }
    groups
}

/// Partition `tasks` into up to `workers` weight-balanced contiguous batches.
fn split_dir_task_batches<'a>(
    tasks: &'a [DirTask<'a>],
    workers: usize,
) -> Vec<(usize, &'a [DirTask<'a>])> {
    if workers <= 1 || tasks.len() <= 1 {
        return vec![(0, tasks)];
    }
    let total_weight: usize = tasks.iter().map(|t| t.ops.len()).sum();
    let target = (total_weight / workers).max(1);
    let mut batches = Vec::with_capacity(workers);
    let mut start = 0usize;
    let mut acc = 0usize;
    for (i, task) in tasks.iter().enumerate() {
        acc += task.ops.len();
        let remaining_workers = workers - batches.len();
        let remaining_tasks = tasks.len() - (i + 1);
        if remaining_workers > 1 && remaining_tasks > 0 && acc >= target {
            batches.push((start, &tasks[start..=i]));
            start = i + 1;
            acc = 0;
        }
    }
    if start < tasks.len() {
        batches.push((start, &tasks[start..]));
    }
    batches
}

fn allocate_workers_for_tasks(tasks: &[DirTask<'_>], workers: usize) -> Vec<usize> {
    let n = tasks.len();
    if n == 0 {
        return Vec::new();
    }
    let total: usize = tasks.iter().map(|t| t.ops.len()).sum::<usize>().max(1);
    let mut alloc = vec![1usize; n];
    let mut remaining = workers.saturating_sub(n);
    if remaining > 0 {
        // Assign proportional extra workers to the heaviest subtrees.
        let mut remainders: Vec<(usize, usize)> = Vec::with_capacity(n);
        for (i, task) in tasks.iter().enumerate() {
            let extra = (remaining * task.ops.len()) / total;
            alloc[i] += extra;
            remainders.push((i, (remaining * task.ops.len()) % total));
        }
        let used: usize = alloc.iter().sum();
        remaining = workers.saturating_sub(used);
        remainders.sort_by_key(|a| std::cmp::Reverse(a.1));
        for &(idx, _) in remainders.iter().take(remaining) {
            alloc[idx] += 1;
        }
    }
    alloc
}

fn build_single_leaf_chain(
    rem: &[u8],
    mode: gix::objs::tree::EntryMode,
    oid: gix::ObjectId,
    arena: &mut TreeArena,
) -> Option<gix::ObjectId> {
    let tree_mode: gix::objs::tree::EntryMode = gix::objs::tree::EntryKind::Tree.into();
    let mut cur_mode = mode;
    let mut cur_oid = oid;
    for seg in rem.rsplit(|&b| b == b'/') {
        let start = arena.bytes.len();
        push_tree_entry(&mut arena.bytes, cur_mode, seg, &cur_oid);
        let len = arena.bytes.len() - start;
        let tree_oid = hash_git_object(Kind::Tree, &arena.bytes[start..start + len])?;
        arena.trees.push((tree_oid, start, len));
        cur_mode = tree_mode;
        cur_oid = tree_oid;
    }
    Some(cur_oid)
}

const PARALLEL_TREE_MIN_OPS: usize = 64;

fn build_sorted_tree_into(
    ops: &[FlatTreeOp<'_>],
    prefix_len: usize,
    is_root: bool,
    orig_empty_oid: Option<gix::ObjectId>,
    workers: usize,
    arenas: &mut Vec<TreeArena>,
) -> Option<gix::ObjectId> {
    let empty_tree = gix::ObjectId::empty_tree(gix::hash::Kind::Sha1);
    if ops.is_empty() {
        if is_root && orig_empty_oid != Some(empty_tree) {
            arenas[0].trees.push((empty_tree, 0, 0));
        }
        return Some(empty_tree);
    }
    if ops.len() == 1 {
        let Some((mode, oid)) = ops[0].action else {
            if is_root && orig_empty_oid != Some(empty_tree) {
                arenas[0].trees.push((empty_tree, 0, 0));
            }
            return Some(empty_tree);
        };
        return build_single_leaf_chain(&ops[0].path[prefix_len..], mode, oid, &mut arenas[0]);
    }

    // Fast path: because `ops` is sorted, if the first and last ops share the
    // same directory segment at `prefix_len`, every op in `ops` descends into
    // that single directory. Skip all grouping/slot/task allocations and
    // preserve `workers` down to the first branching level.
    let (first_seg, first_is_dir) = split_next_segment(&ops[0].path[prefix_len..]);
    if first_is_dir {
        let seg_end = prefix_len + first_seg.len();
        let last_path = ops[ops.len() - 1].path;
        if last_path.len() > seg_end
            && last_path[seg_end] == b'/'
            && &last_path[prefix_len..seg_end] == first_seg
        {
            let sub_oid = build_sorted_tree_into(ops, seg_end + 1, false, None, workers, arenas)?;
            if sub_oid == empty_tree {
                if is_root && orig_empty_oid != Some(empty_tree) {
                    arenas[0].trees.push((empty_tree, 0, 0));
                }
                return Some(empty_tree);
            }
            let tree_mode: gix::objs::tree::EntryMode = gix::objs::tree::EntryKind::Tree.into();
            let arena = &mut arenas[0];
            let start = arena.bytes.len();
            push_tree_entry(&mut arena.bytes, tree_mode, first_seg, &sub_oid);
            let len = arena.bytes.len() - start;
            let oid = hash_git_object(Kind::Tree, &arena.bytes[start..start + len])?;
            if orig_empty_oid != Some(oid) {
                arena.trees.push((oid, start, len));
            } else {
                arena.bytes.truncate(start);
            }
            return Some(oid);
        }
    }

    let groups = group_flat_ops(ops, prefix_len);
    let mut slots: Vec<MergedSlot<'_>> = Vec::with_capacity(groups.len());
    let mut dir_tasks: Vec<DirTask<'_>> = Vec::new();
    for g in &groups {
        if g.is_dir {
            if g.ops.iter().any(|op| op.action.is_some()) {
                let slot_idx = slots.len();
                slots.push(MergedSlot::PendingDir(g.seg, empty_tree));
                dir_tasks.push(DirTask {
                    slot_idx,
                    base_tree: None,
                    ops: g.ops,
                    child_prefix_len: prefix_len + g.seg.len() + 1,
                });
            }
        } else if let Some((mode, oid)) = g.ops[0].action {
            slots.push(MergedSlot::Fixed(mode, g.seg, oid));
        }
    }

    if dir_tasks.len() == 1 && slots.len() == 1 {
        let t = &dir_tasks[0];
        let sub_oid =
            build_sorted_tree_into(t.ops, t.child_prefix_len, false, None, workers, arenas)?;
        if sub_oid == empty_tree {
            if is_root && orig_empty_oid != Some(empty_tree) {
                arenas[0].trees.push((empty_tree, 0, 0));
            }
            return Some(empty_tree);
        }
        let tree_mode: gix::objs::tree::EntryMode = gix::objs::tree::EntryKind::Tree.into();
        let seg = match slots[0] {
            MergedSlot::PendingDir(seg, _) => seg,
            MergedSlot::Fixed(_, _, _) => unreachable!(),
        };
        let arena = &mut arenas[0];
        let start = arena.bytes.len();
        push_tree_entry(&mut arena.bytes, tree_mode, seg, &sub_oid);
        let len = arena.bytes.len() - start;
        let oid = hash_git_object(Kind::Tree, &arena.bytes[start..start + len])?;
        if orig_empty_oid != Some(oid) {
            arena.trees.push((oid, start, len));
        } else {
            arena.bytes.truncate(start);
        }
        return Some(oid);
    }

    let total_dir_ops: usize = dir_tasks.iter().map(|t| t.ops.len()).sum();
    if dir_tasks.len() == 1 {
        let t = &dir_tasks[0];
        let sub_oid =
            build_sorted_tree_into(t.ops, t.child_prefix_len, false, None, workers, arenas)?;
        if let MergedSlot::PendingDir(_, ref mut oid) = slots[t.slot_idx] {
            *oid = sub_oid;
        }
    } else if workers > 1 && dir_tasks.len() >= 2 && total_dir_ops >= PARALLEL_TREE_MIN_OPS {
        if dir_tasks.len() < workers {
            let alloc = allocate_workers_for_tasks(&dir_tasks, workers);
            let mut results: Vec<Option<(usize, gix::ObjectId, Vec<TreeArena>)>> =
                std::thread::scope(|s| {
                    let mut handles = Vec::with_capacity(dir_tasks.len().saturating_sub(1));
                    for (t, &w) in dir_tasks.iter().zip(alloc.iter()).skip(1) {
                        handles.push(s.spawn(move || {
                            let mut local = vec![TreeArena::with_capacity(t.ops.len() * 6)];
                            let oid = build_sorted_tree_into(
                                t.ops,
                                t.child_prefix_len,
                                false,
                                None,
                                w,
                                &mut local,
                            )?;
                            Some((t.slot_idx, oid, local))
                        }));
                    }
                    let first = {
                        let t = &dir_tasks[0];
                        let w = alloc[0];
                        let mut local = vec![TreeArena::with_capacity(t.ops.len() * 6)];
                        build_sorted_tree_into(
                            t.ops,
                            t.child_prefix_len,
                            false,
                            None,
                            w,
                            &mut local,
                        )
                        .map(|oid| (t.slot_idx, oid, local))
                    };
                    let mut out = Vec::with_capacity(dir_tasks.len());
                    out.push(first);
                    for h in handles {
                        out.push(h.join().ok().flatten());
                    }
                    out
                });
            for item in results.drain(..) {
                let (slot_idx, sub_oid, mut local_arenas) = item?;
                if let MergedSlot::PendingDir(_, ref mut oid) = slots[slot_idx] {
                    *oid = sub_oid;
                }
                arenas.append(&mut local_arenas);
            }
        } else {
            let batches = split_dir_task_batches(&dir_tasks, workers);
            let mut results: Vec<TreeBatchResult> = std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(batches.len().saturating_sub(1));
                for &(_, batch) in batches.iter().skip(1) {
                    handles.push(s.spawn(move || {
                        let est: usize = batch.iter().map(|t| t.ops.len()).sum();
                        let mut local = vec![TreeArena::with_capacity(est * 6)];
                        let mut oids = Vec::with_capacity(batch.len());
                        for t in batch {
                            let oid = build_sorted_tree_into(
                                t.ops,
                                t.child_prefix_len,
                                false,
                                None,
                                1,
                                &mut local,
                            )?;
                            oids.push((t.slot_idx, oid));
                        }
                        Some((oids, local))
                    }));
                }
                let first = batches.first().copied().map(|(_, batch)| {
                    let est: usize = batch.iter().map(|t| t.ops.len()).sum();
                    let mut local = vec![TreeArena::with_capacity(est * 6)];
                    let mut oids = Vec::with_capacity(batch.len());
                    for t in batch {
                        let oid = build_sorted_tree_into(
                            t.ops,
                            t.child_prefix_len,
                            false,
                            None,
                            1,
                            &mut local,
                        )?;
                        oids.push((t.slot_idx, oid));
                    }
                    Some((oids, local))
                });
                let mut out = Vec::with_capacity(batches.len());
                if let Some(f) = first {
                    out.push(f);
                }
                for h in handles {
                    out.push(h.join().ok().flatten());
                }
                out
            });
            for item in results.drain(..) {
                let (oids, mut local_arenas) = item?;
                for (slot_idx, sub_oid) in oids {
                    if let MergedSlot::PendingDir(_, ref mut oid) = slots[slot_idx] {
                        *oid = sub_oid;
                    }
                }
                arenas.append(&mut local_arenas);
            }
        }
    } else {
        for t in &dir_tasks {
            let sub_oid =
                build_sorted_tree_into(t.ops, t.child_prefix_len, false, None, 1, arenas)?;
            if let MergedSlot::PendingDir(_, ref mut oid) = slots[t.slot_idx] {
                *oid = sub_oid;
            }
        }
    }

    finalize_tree_slots(&slots, is_root, orig_empty_oid, &mut arenas[0])
}

fn finalize_tree_slots(
    slots: &[MergedSlot<'_>],
    is_root: bool,
    orig_oid: Option<gix::ObjectId>,
    arena: &mut TreeArena,
) -> Option<gix::ObjectId> {
    let empty_tree = gix::ObjectId::empty_tree(gix::hash::Kind::Sha1);
    let tree_mode: gix::objs::tree::EntryMode = gix::objs::tree::EntryKind::Tree.into();
    let start = arena.bytes.len();
    #[cfg(debug_assertions)]
    let mut prev_entry: Option<(&[u8], bool)> = None;
    for slot in slots {
        match *slot {
            MergedSlot::Fixed(mode, name, oid) => {
                #[cfg(debug_assertions)]
                {
                    if let Some((pn, pt)) = prev_entry {
                        debug_assert_eq!(
                            cmp_tree_entry(pn, pt, name, mode.is_tree()),
                            Ordering::Less
                        );
                    }
                    prev_entry = Some((name, mode.is_tree()));
                }
                push_tree_entry(&mut arena.bytes, mode, name, &oid);
            }
            MergedSlot::PendingDir(name, oid) => {
                if oid == empty_tree {
                    continue;
                }
                #[cfg(debug_assertions)]
                {
                    if let Some((pn, pt)) = prev_entry {
                        debug_assert_eq!(cmp_tree_entry(pn, pt, name, true), Ordering::Less);
                    }
                    prev_entry = Some((name, true));
                }
                push_tree_entry(&mut arena.bytes, tree_mode, name, &oid);
            }
        }
    }
    let len = arena.bytes.len() - start;
    if len == 0 {
        if is_root && orig_oid != Some(empty_tree) {
            arena.trees.push((empty_tree, 0, 0));
        }
        return Some(empty_tree);
    }
    let oid = hash_git_object(Kind::Tree, &arena.bytes[start..start + len])?;
    if orig_oid == Some(oid) {
        arena.bytes.truncate(start);
    } else {
        arena.trees.push((oid, start, len));
    }
    Some(oid)
}

#[allow(clippy::too_many_arguments)]
fn apply_sorted_ops_to_tree<O: gix::objs::Find + Clone + Send>(
    odb: &O,
    base_tree: Option<gix::ObjectId>,
    ops: &[FlatTreeOp<'_>],
    prefix_len: usize,
    is_root: bool,
    workers: usize,
    arenas: &mut Vec<TreeArena>,
    buf_pool: &mut Vec<Vec<u8>>,
) -> Option<gix::ObjectId> {
    let empty_tree = gix::ObjectId::empty_tree(gix::hash::Kind::Sha1);
    let Some(orig_oid) = base_tree else {
        return build_sorted_tree_into(ops, prefix_len, is_root, None, workers, arenas);
    };
    if ops.is_empty() {
        return Some(orig_oid);
    }
    if orig_oid == empty_tree {
        return build_sorted_tree_into(ops, prefix_len, is_root, Some(empty_tree), workers, arenas);
    }

    let mut base_raw = buf_pool.pop().unwrap_or_default();
    base_raw.clear();
    let data = match odb.try_find(&orig_oid, &mut base_raw) {
        Ok(Some(d)) if d.kind == Kind::Tree => d,
        _ => {
            buf_pool.push(base_raw);
            return None;
        }
    };
    let tree_ref = match gix::objs::TreeRef::from_bytes(data.data, gix::hash::Kind::Sha1) {
        Ok(t) => t,
        Err(_) => {
            buf_pool.push(base_raw);
            return None;
        }
    };

    let mut has_trees = false;
    let mut has_leaves = false;
    let mut base_entries: Vec<(gix::objs::tree::EntryMode, &[u8], gix::ObjectId)> =
        Vec::with_capacity(tree_ref.entries.len());
    for e in tree_ref.entries {
        if e.mode.is_tree() {
            has_trees = true;
        } else {
            has_leaves = true;
        }
        base_entries.push((e.mode, e.filename.as_ref(), e.oid.to_owned()));
    }

    let groups = group_flat_ops(ops, prefix_len);
    let mut slots: Vec<MergedSlot<'_>> =
        Vec::with_capacity(base_entries.len().saturating_add(groups.len()));
    let mut dir_tasks: Vec<DirTask<'_>> = Vec::with_capacity(groups.len());

    let mut bi = 0usize;
    let mut oi = 0usize;
    let mut collision = false;
    while bi < base_entries.len() && oi < groups.len() {
        let (b_mode, b_name, b_oid) = base_entries[bi];
        let g = &groups[oi];
        match cmp_tree_entry(b_name, b_mode.is_tree(), g.seg, g.is_dir) {
            Ordering::Less => {
                slots.push(MergedSlot::Fixed(b_mode, b_name, b_oid));
                bi += 1;
            }
            Ordering::Equal => {
                if g.is_dir {
                    let slot_idx = slots.len();
                    slots.push(MergedSlot::PendingDir(g.seg, empty_tree));
                    dir_tasks.push(DirTask {
                        slot_idx,
                        base_tree: Some(b_oid),
                        ops: g.ops,
                        child_prefix_len: prefix_len + g.seg.len() + 1,
                    });
                } else if let Some((mode, oid)) = g.ops[0].action {
                    slots.push(MergedSlot::Fixed(mode, g.seg, oid));
                }
                bi += 1;
                oi += 1;
            }
            Ordering::Greater => {
                if (g.is_dir
                    && has_leaves
                    && base_entries
                        .binary_search_by(|e| cmp_tree_entry(e.1, e.0.is_tree(), g.seg, false))
                        .is_ok())
                    || (!g.is_dir
                        && has_trees
                        && base_entries
                            .binary_search_by(|e| cmp_tree_entry(e.1, e.0.is_tree(), g.seg, true))
                            .is_ok())
                {
                    collision = true;
                    break;
                }
                if g.is_dir {
                    if g.ops.iter().any(|op| op.action.is_some()) {
                        let slot_idx = slots.len();
                        slots.push(MergedSlot::PendingDir(g.seg, empty_tree));
                        dir_tasks.push(DirTask {
                            slot_idx,
                            base_tree: None,
                            ops: g.ops,
                            child_prefix_len: prefix_len + g.seg.len() + 1,
                        });
                    }
                } else if let Some((mode, oid)) = g.ops[0].action {
                    slots.push(MergedSlot::Fixed(mode, g.seg, oid));
                }
                oi += 1;
            }
        }
    }
    if !collision {
        while bi < base_entries.len() {
            let (b_mode, b_name, b_oid) = base_entries[bi];
            slots.push(MergedSlot::Fixed(b_mode, b_name, b_oid));
            bi += 1;
        }
        while oi < groups.len() {
            let g = &groups[oi];
            if (g.is_dir
                && has_leaves
                && base_entries
                    .binary_search_by(|e| cmp_tree_entry(e.1, e.0.is_tree(), g.seg, false))
                    .is_ok())
                || (!g.is_dir
                    && has_trees
                    && base_entries
                        .binary_search_by(|e| cmp_tree_entry(e.1, e.0.is_tree(), g.seg, true))
                        .is_ok())
            {
                collision = true;
                break;
            }
            if g.is_dir {
                if g.ops.iter().any(|op| op.action.is_some()) {
                    let slot_idx = slots.len();
                    slots.push(MergedSlot::PendingDir(g.seg, empty_tree));
                    dir_tasks.push(DirTask {
                        slot_idx,
                        base_tree: None,
                        ops: g.ops,
                        child_prefix_len: prefix_len + g.seg.len() + 1,
                    });
                }
            } else if let Some((mode, oid)) = g.ops[0].action {
                slots.push(MergedSlot::Fixed(mode, g.seg, oid));
            }
            oi += 1;
        }
    }

    if collision {
        drop(slots);
        drop(base_entries);
        buf_pool.push(base_raw);
        return None;
    }

    let total_dir_ops: usize = dir_tasks.iter().map(|t| t.ops.len()).sum();
    let child_ok = if dir_tasks.len() == 1 {
        let t = &dir_tasks[0];
        if let Some(sub_oid) = apply_sorted_ops_to_tree(
            odb,
            t.base_tree,
            t.ops,
            t.child_prefix_len,
            false,
            workers,
            arenas,
            buf_pool,
        ) {
            if let MergedSlot::PendingDir(_, ref mut oid) = slots[t.slot_idx] {
                *oid = sub_oid;
            }
            true
        } else {
            false
        }
    } else if workers > 1 && dir_tasks.len() >= 2 && total_dir_ops >= PARALLEL_TREE_MIN_OPS {
        if dir_tasks.len() < workers {
            let alloc = allocate_workers_for_tasks(&dir_tasks, workers);
            let mut results: Vec<Option<(usize, gix::ObjectId, Vec<TreeArena>)>> =
                std::thread::scope(|s| {
                    let mut handles = Vec::with_capacity(dir_tasks.len().saturating_sub(1));
                    for (t, &w) in dir_tasks.iter().zip(alloc.iter()).skip(1) {
                        let odb_clone = odb.clone();
                        handles.push(s.spawn(move || {
                            let mut local = vec![TreeArena::with_capacity(t.ops.len() * 6)];
                            let mut local_pool = Vec::with_capacity(12);
                            let oid = apply_sorted_ops_to_tree(
                                &odb_clone,
                                t.base_tree,
                                t.ops,
                                t.child_prefix_len,
                                false,
                                w,
                                &mut local,
                                &mut local_pool,
                            )?;
                            Some((t.slot_idx, oid, local))
                        }));
                    }
                    let first = {
                        let t = &dir_tasks[0];
                        let w = alloc[0];
                        let mut local = vec![TreeArena::with_capacity(t.ops.len() * 6)];
                        apply_sorted_ops_to_tree(
                            odb,
                            t.base_tree,
                            t.ops,
                            t.child_prefix_len,
                            false,
                            w,
                            &mut local,
                            buf_pool,
                        )
                        .map(|oid| (t.slot_idx, oid, local))
                    };
                    let mut out = Vec::with_capacity(dir_tasks.len());
                    out.push(first);
                    for h in handles {
                        out.push(h.join().ok().flatten());
                    }
                    out
                });
            let mut ok = true;
            for item in results.drain(..) {
                let Some((slot_idx, sub_oid, mut local_arenas)) = item else {
                    ok = false;
                    break;
                };
                if let MergedSlot::PendingDir(_, ref mut oid) = slots[slot_idx] {
                    *oid = sub_oid;
                }
                arenas.append(&mut local_arenas);
            }
            ok
        } else {
            let batches = split_dir_task_batches(&dir_tasks, workers);
            let mut results: Vec<TreeBatchResult> = std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(batches.len().saturating_sub(1));
                for &(_, batch) in batches.iter().skip(1) {
                    let odb_clone = odb.clone();
                    handles.push(s.spawn(move || {
                        let est: usize = batch.iter().map(|t| t.ops.len()).sum();
                        let mut local = vec![TreeArena::with_capacity(est * 6)];
                        let mut local_pool = Vec::with_capacity(12);
                        let mut oids = Vec::with_capacity(batch.len());
                        for t in batch {
                            let oid = apply_sorted_ops_to_tree(
                                &odb_clone,
                                t.base_tree,
                                t.ops,
                                t.child_prefix_len,
                                false,
                                1,
                                &mut local,
                                &mut local_pool,
                            )?;
                            oids.push((t.slot_idx, oid));
                        }
                        Some((oids, local))
                    }));
                }
                let first = batches.first().copied().map(|(_, batch)| {
                    let est: usize = batch.iter().map(|t| t.ops.len()).sum();
                    let mut local = vec![TreeArena::with_capacity(est * 6)];
                    let mut oids = Vec::with_capacity(batch.len());
                    for t in batch {
                        let oid = apply_sorted_ops_to_tree(
                            odb,
                            t.base_tree,
                            t.ops,
                            t.child_prefix_len,
                            false,
                            1,
                            &mut local,
                            buf_pool,
                        )?;
                        oids.push((t.slot_idx, oid));
                    }
                    Some((oids, local))
                });
                let mut out = Vec::with_capacity(batches.len());
                if let Some(f) = first {
                    out.push(f);
                }
                for h in handles {
                    out.push(h.join().ok().flatten());
                }
                out
            });
            let mut ok = true;
            for item in results.drain(..) {
                let Some((oids, mut local_arenas)) = item else {
                    ok = false;
                    break;
                };
                for (slot_idx, sub_oid) in oids {
                    if let MergedSlot::PendingDir(_, ref mut oid) = slots[slot_idx] {
                        *oid = sub_oid;
                    }
                }
                arenas.append(&mut local_arenas);
            }
            ok
        }
    } else {
        let mut ok = true;
        for t in &dir_tasks {
            let Some(sub_oid) = apply_sorted_ops_to_tree(
                odb,
                t.base_tree,
                t.ops,
                t.child_prefix_len,
                false,
                1,
                arenas,
                buf_pool,
            ) else {
                ok = false;
                break;
            };
            if let MergedSlot::PendingDir(_, ref mut oid) = slots[t.slot_idx] {
                *oid = sub_oid;
            }
        }
        ok
    };

    let result = if child_ok {
        finalize_tree_slots(&slots, is_root, Some(orig_oid), &mut arenas[0])
    } else {
        None
    };
    drop(slots);
    drop(base_entries);
    buf_pool.push(base_raw);
    result
}

/// Prepare sorted, deduplicated flat tree operations. Returns `Some((ops, has_collision))`
/// when all paths are valid, or `None` on any invalid path.
fn prepare_flat_tree_ops<'a>(
    removed: &'a [String],
    by_oid: &'a [(String, String)],
    by_oid_ids: &[gix::ObjectId],
    by_bytes: &'a [(String, Vec<u8>)],
    by_bytes_ids: &[gix::ObjectId],
) -> Option<(Vec<FlatTreeOp<'a>>, bool)> {
    let blob_mode: gix::objs::tree::EntryMode = gix::objs::tree::EntryKind::Blob.into();
    let total = removed.len() + by_oid.len() + by_bytes.len();
    let mut ops: Vec<FlatTreeOp<'a>> = Vec::with_capacity(total);
    let mut seq = 0u32;
    for path in removed {
        let bytes = path.as_bytes();
        if !validate_tree_path_bytes(bytes) {
            return None;
        }
        ops.push(FlatTreeOp {
            path: bytes,
            seq,
            action: None,
        });
        seq = seq.checked_add(1)?;
    }
    for ((path, _), &id) in by_oid.iter().zip(by_oid_ids.iter()) {
        let bytes = path.as_bytes();
        if !validate_tree_path_bytes(bytes) {
            return None;
        }
        ops.push(FlatTreeOp {
            path: bytes,
            seq,
            action: Some((blob_mode, id)),
        });
        seq = seq.checked_add(1)?;
    }
    for ((path, _), &id) in by_bytes.iter().zip(by_bytes_ids.iter()) {
        let bytes = path.as_bytes();
        if !validate_tree_path_bytes(bytes) {
            return None;
        }
        ops.push(FlatTreeOp {
            path: bytes,
            seq,
            action: Some((blob_mode, id)),
        });
        seq = seq.checked_add(1)?;
    }

    ops.sort_unstable_by(|a, b| a.path.cmp(b.path).then_with(|| a.seq.cmp(&b.seq)));

    // Keep only the last operation (highest `seq`) for each identical path.
    let mut write = 0usize;
    for read in 0..ops.len() {
        if read + 1 < ops.len() && ops[read].path == ops[read + 1].path {
            continue;
        }
        ops[write] = ops[read];
        write += 1;
    }
    ops.truncate(write);

    // Detect any file/dir prefix collision (`a/b` vs `a/b/c`, even with `a/b-x`
    // between them) in O(N) using a monotone prefix stack.
    let mut prefix_stack: Vec<&[u8]> = Vec::with_capacity(16);
    let mut has_collision = false;
    for op in &ops {
        while let Some(&top) = prefix_stack.last() {
            if op.path.starts_with(top) {
                break;
            }
            prefix_stack.pop();
        }
        if let Some(&top) = prefix_stack.last()
            && op.path.len() > top.len()
            && op.path[top.len()] == b'/'
        {
            has_collision = true;
            break;
        }
        prefix_stack.push(op.path);
    }
    Some((ops, has_collision))
}

/// Like [`write_tree_and_commit`], but allows specifying an explicit commit
/// parent (`parent_override`) distinct from the base tree commit (`prev`) so
/// `serialize_checked` during a push can commit directly onto the remote tip
/// without a follow-up `rebase_onto` rewrite.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_tree_and_commit_with_parent(
    root: &Utf8Path,
    prev: Option<&str>,
    parent_override: Option<&str>,
    by_oid: &[(String, String)],
    by_bytes: &[(String, Vec<u8>)],
    removed: &[String],
    message: &str,
    when_secs: i64,
) -> Option<Option<String>> {
    if let Some(odb) = DirectPackOdb::open(root.as_std_path())
        && let Some(res) = write_tree_and_commit_with_parent_with_odb(
            root,
            &odb,
            || Some(odb.to_sync()),
            odb.objects_dir(),
            || odb.known_packs_count(),
            prev,
            parent_override,
            by_oid,
            by_bytes,
            removed,
            message,
            when_secs,
        )
    {
        return Some(res);
    }
    let odb = open_lazy_local_odb(root.as_std_path())?;
    write_tree_and_commit_with_parent_with_odb(
        root,
        &odb,
        || odb.odb.borrow().clone().into_arc().ok(),
        odb.store_ref().path(),
        || odb.known_packs_if_loaded(),
        prev,
        parent_override,
        by_oid,
        by_bytes,
        removed,
        message,
        when_secs,
    )
}

#[allow(clippy::too_many_arguments)]
fn write_tree_and_commit_with_parent_with_odb<
    O: gix::objs::Find + gix::objs::FindHeader,
    S: gix::objs::Find + Clone + Send,
>(
    root: &Utf8Path,
    odb: &O,
    make_sync: impl FnOnce() -> Option<S>,
    objects_dir: &Path,
    known_packs_fn: impl FnOnce() -> Option<usize>,
    prev: Option<&str>,
    parent_override: Option<&str>,
    by_oid: &[(String, String)],
    by_bytes: &[(String, Vec<u8>)],
    removed: &[String],
    message: &str,
    when_secs: i64,
) -> Option<Option<String>> {
    use gix::objs::WriteTo as _;
    let (prev_commit_id, base_tree_id) = match prev {
        Some(p) => {
            let cid = gix::ObjectId::from_hex(p.as_bytes()).ok()?;
            let mut buf = Vec::new();
            let tree_id = match odb.try_find(&cid, &mut buf) {
                Ok(Some(d)) if d.kind == Kind::Commit => {
                    gix::objs::CommitRef::from_bytes(d.data, gix::hash::Kind::Sha1)
                        .ok()?
                        .tree()
                }
                _ => return None,
            };
            (Some(cid), tree_id)
        }
        None => (None, gix::ObjectId::empty_tree(gix::hash::Kind::Sha1)),
    };
    let parent_commit_id = match parent_override {
        Some(p) => {
            let cid = gix::ObjectId::from_hex(p.as_bytes()).ok()?;
            match odb.try_header(&cid) {
                Ok(Some(h)) if h.kind == Kind::Commit => Some(cid),
                _ => return None,
            }
        }
        None => prev_commit_id,
    };

    let total_ops = by_oid
        .len()
        .saturating_add(by_bytes.len())
        .saturating_add(removed.len());
    let workers = if by_bytes.len() >= 64 || total_ops >= PARALLEL_TREE_MIN_OPS {
        available_parallelism_cached().clamp(1, PARALLEL_PACK_MAX_WORKERS)
    } else {
        1
    };

    let mut by_oid_ids: Vec<gix::ObjectId> = Vec::with_capacity(by_oid.len());
    let mut referenced_by_oid: Vec<gix::ObjectId> = Vec::with_capacity(by_oid.len());
    let mut seen_by_oid: OidSet =
        OidSet::with_capacity_and_hasher(by_oid.len(), Default::default());
    for (_, oid) in by_oid {
        let id = gix::ObjectId::from_hex(oid.as_bytes()).ok()?;
        by_oid_ids.push(id);
        if seen_by_oid.insert(id) {
            referenced_by_oid.push(id);
        }
    }

    let by_bytes_ids = hash_blobs_parallel(by_bytes, workers)?;
    let (flat_ops, has_collision) =
        prepare_flat_tree_ops(removed, by_oid, &by_oid_ids, by_bytes, &by_bytes_ids)?;

    let mut seen_objects: OidSet = OidSet::with_capacity_and_hasher(
        by_bytes
            .len()
            .saturating_add(flat_ops.len().saturating_mul(6)),
        Default::default(),
    );
    let mut new_blobs: Vec<(gix::ObjectId, &[u8])> = Vec::with_capacity(by_bytes.len());
    for ((_, bytes), &id) in by_bytes.iter().zip(by_bytes_ids.iter()) {
        if seen_objects.insert(id) {
            new_blobs.push((id, bytes.as_slice()));
        }
    }

    let mut flat_arenas: Vec<TreeArena> = Vec::new();
    let mut fallback_trees: Vec<(gix::ObjectId, Vec<u8>)> = Vec::new();
    let flat_result = if !has_collision {
        if prev_commit_id.is_none() {
            let mut arenas = vec![TreeArena::with_capacity(flat_ops.len().saturating_mul(6))];
            build_sorted_tree_into(&flat_ops, 0, true, None, workers, &mut arenas)
                .map(|tid| (tid, arenas))
        } else {
            // Ensure `base_tree_id` is visible in `odb` (consolidating any
            // pending newly-added pack once) before converting to a worker
            // handle for parallel threads.
            if base_tree_id != gix::ObjectId::empty_tree(gix::hash::Kind::Sha1)
                && !matches!(odb.try_header(&base_tree_id), Ok(Some(h)) if h.kind == Kind::Tree)
            {
                return None;
            }
            make_sync().and_then(|handle| {
                let mut arenas = vec![TreeArena::with_capacity(flat_ops.len().saturating_mul(6))];
                let mut buf_pool = Vec::with_capacity(12);
                apply_sorted_ops_to_tree(
                    &handle,
                    Some(base_tree_id),
                    &flat_ops,
                    0,
                    true,
                    workers,
                    &mut arenas,
                    &mut buf_pool,
                )
                .map(|tid| (tid, arenas))
            })
        }
    } else {
        None
    };

    let new_tree_id = match flat_result {
        Some((tid, arenas)) => {
            flat_arenas = arenas;
            tid
        }
        None => {
            let mut root_node = if prev_commit_id.is_some() {
                MemTreeNode::Unloaded(base_tree_id)
            } else {
                MemTreeNode::Dir {
                    orig: None,
                    dirty: true,
                    map: BTreeMap::new(),
                }
            };
            let blob_mode: gix::objs::tree::EntryMode = gix::objs::tree::EntryKind::Blob.into();
            let mut tree_buf = Vec::new();
            for path in removed {
                let parts = split_tree_path(path)?;
                mem_tree_remove(odb, &mut root_node, &parts, &mut tree_buf)?;
            }
            for ((path, _), &id) in by_oid.iter().zip(by_oid_ids.iter()) {
                let parts = split_tree_path(path)?;
                mem_tree_upsert(odb, &mut root_node, &parts, blob_mode, id, &mut tree_buf)?;
            }
            for ((path, _), &id) in by_bytes.iter().zip(by_bytes_ids.iter()) {
                let parts = split_tree_path(path)?;
                mem_tree_upsert(odb, &mut root_node, &parts, blob_mode, id, &mut tree_buf)?;
            }
            let mut fallback_seen: HashSet<gix::ObjectId> = seen_objects.iter().copied().collect();
            let tid = serialize_mem_tree(root_node, true, &mut fallback_seen, &mut fallback_trees)?;
            seen_objects.extend(fallback_seen);
            tid
        }
    };

    if prev_commit_id.is_some() && parent_commit_id == prev_commit_id && new_tree_id == base_tree_id
    {
        return Some(None);
    }

    let sig = default_vci_signature(when_secs);
    let commit = gix::objs::Commit {
        tree: new_tree_id,
        parents: parent_commit_id.into_iter().collect(),
        author: sig.clone(),
        committer: sig,
        encoding: None,
        message: message.into(),
        extra_headers: Vec::new(),
    };
    let mut commit_raw = Vec::new();
    commit.write_to(&mut commit_raw).ok()?;
    let commit_id = hash_git_object(Kind::Commit, &commit_raw)?;

    let arena_tree_count: usize = flat_arenas.iter().map(|a| a.trees.len()).sum();
    let mut objects: Vec<(Kind, gix::ObjectId, &[u8])> =
        Vec::with_capacity(new_blobs.len() + arena_tree_count + fallback_trees.len() + 1);
    for &(oid, bytes) in &new_blobs {
        objects.push((Kind::Blob, oid, bytes));
    }
    for arena in &flat_arenas {
        for &(oid, start, len) in &arena.trees {
            if seen_objects.insert(oid) {
                objects.push((Kind::Tree, oid, &arena.bytes[start..start + len]));
            }
        }
    }
    for (oid, raw) in &fallback_trees {
        objects.push((Kind::Tree, *oid, raw.as_slice()));
    }
    if seen_objects.insert(commit_id) {
        objects.push((Kind::Commit, commit_id, commit_raw.as_slice()));
    }

    let keep_pack = prev_commit_id == parent_commit_id && has_active_repo_scope(root);
    let written_pack = write_objects_auto_opts_with(
        root,
        objects_dir,
        known_packs_fn(),
        odb,
        &objects,
        keep_pack,
    )?;
    if let Some(written) = written_pack {
        let total_bytes: usize = objects.iter().map(|(_, _, b)| b.len()).sum();
        stash_recent_serialized_pack(
            root,
            RecentSerializedPack {
                commit_id,
                base_commit_id: prev_commit_id,
                referenced_by_oid,
                pack: written.pack,
                idx: written.idx,
                pack_checksum: written.pack_checksum,
                object_count: objects.len(),
                total_bytes,
            },
        );
    }
    Some(Some(commit_id.to_hex().to_string()))
}

fn write_objects_auto(
    root: &Utf8Path,
    odb: &FastLocalOdb,
    objects: &[(Kind, gix::ObjectId, &[u8])],
) -> Option<()> {
    write_objects_auto_opts_with(
        root,
        odb.objects_dir(),
        odb.known_packs_count(),
        odb,
        objects,
        false,
    )
    .map(|_| ())
}

fn write_objects_auto_opts_with<O: gix::objs::FindHeader>(
    root: &Utf8Path,
    objects_dir: &Path,
    known_packs: Option<usize>,
    odb: &O,
    objects: &[(Kind, gix::ObjectId, &[u8])],
    keep_pack: bool,
) -> Option<Option<WrittenPackV2>> {
    if objects.is_empty() {
        return Some(None);
    }
    const MIN_OBJECTS_FOR_PACK: usize = 40;
    const MAX_PACKS_BEFORE_LOOSE: usize = 20;
    if objects.len() > MIN_OBJECTS_FOR_PACK {
        let existing_packs = known_packs.unwrap_or_else(|| {
            std::fs::read_dir(objects_dir.join("pack"))
                .ok()
                .map(|rd| {
                    rd.flatten()
                        .filter(|e| e.file_name().to_str().is_some_and(|n| n.ends_with(".idx")))
                        .count()
                })
                .unwrap_or(0)
        });
        if existing_packs < MAX_PACKS_BEFORE_LOOSE {
            let (written, idx_path, pre_stamp) =
                write_pack_v2(root, objects_dir, objects, keep_pack)?;
            let probe = objects.first().map(|(_, id, _)| *id);
            notify_pack_added_with_idx(root, probe, Some((objects_dir, &idx_path, pre_stamp)));
            return Some(written);
        }
    }
    if known_packs == Some(0) {
        let common_dir = objects_dir.parent();
        let missing: Vec<(Kind, gix::ObjectId, &[u8])> = objects
            .iter()
            .copied()
            .filter(|(_, oid, _)| {
                !common_dir.is_some_and(|cd| scoped_object_get(cd, oid).is_some())
            })
            .collect();
        write_loose_objects_fast(objects_dir, &missing)?;
        stash_recent_loose_objects(root, common_dir, objects);
        return Some(None);
    }
    let common_dir = objects_dir.parent();
    let no_alternates = common_dir.is_some_and(|cd| alternates_stamp_for_common_dir(cd).is_none());
    let packs = if no_alternates {
        open_cached_packs(objects_dir)
    } else {
        None
    };
    let missing: Vec<(Kind, gix::ObjectId, &[u8])> = objects
        .iter()
        .copied()
        .filter(|(_, oid, _)| {
            if common_dir.is_some_and(|cd| scoped_object_get(cd, oid).is_some()) {
                return false;
            }
            if no_alternates {
                !packs.as_ref().is_some_and(|p| p.lookup(*oid).is_some())
            } else {
                !matches!(odb.try_header(oid), Ok(Some(_)))
            }
        })
        .collect();
    write_loose_objects_fast(objects_dir, &missing)?;
    stash_recent_loose_objects(root, common_dir, objects);
    Some(None)
}

fn parse_tree_mode(mode: &str) -> Option<gix::objs::tree::EntryMode> {
    match mode {
        "100644" => Some(gix::objs::tree::EntryKind::Blob.into()),
        "100755" => Some(gix::objs::tree::EntryKind::BlobExecutable.into()),
        "120000" => Some(gix::objs::tree::EntryKind::Link.into()),
        _ => None,
    }
}

fn split_tree_path_bytes(path: &[u8]) -> Option<Vec<&[u8]>> {
    if path.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for part in path.split(|&b| b == b'/') {
        if part.is_empty() || part == b"." || part == b".." {
            return None;
        }
        parts.push(part);
    }
    Some(parts)
}

enum StrictTreeErr {
    MissingObject,
    Conflict,
}

fn mem_tree_upsert_strict<O: gix::objs::Find + gix::objs::FindHeader>(
    odb: &O,
    node: &mut MemTreeNode,
    parts: &[&[u8]],
    mode: gix::objs::tree::EntryMode,
    oid: gix::ObjectId,
    buf: &mut Vec<u8>,
) -> Result<bool, StrictTreeErr> {
    let (dirty, map) = load_mem_dir(odb, node, buf).ok_or(StrictTreeErr::MissingObject)?;
    let name = parts[0];
    if parts.len() == 1 {
        if matches!(map.get(name), Some(MemTreeChild::Tree(_))) {
            return Err(StrictTreeErr::Conflict);
        }
        if matches!(map.get(name), Some(MemTreeChild::Leaf(m, o)) if *m == mode && *o == oid) {
            return Ok(false);
        }
        map.insert(name.to_vec(), MemTreeChild::Leaf(mode, oid));
        *dirty = true;
        return Ok(true);
    }
    if matches!(map.get(name), Some(MemTreeChild::Leaf(_, _))) {
        return Err(StrictTreeErr::Conflict);
    }
    let mut created_dir = false;
    let child = map.entry(name.to_vec()).or_insert_with(|| {
        created_dir = true;
        MemTreeChild::Tree(MemTreeNode::Dir {
            orig: None,
            dirty: true,
            map: BTreeMap::new(),
        })
    });
    let MemTreeChild::Tree(child_node) = child else {
        return Err(StrictTreeErr::Conflict);
    };
    let changed =
        mem_tree_upsert_strict(odb, child_node, &parts[1..], mode, oid, buf)? || created_dir;
    if changed {
        *dirty = true;
    }
    Ok(changed)
}

fn mem_tree_remove_strict<O: gix::objs::Find + gix::objs::FindHeader>(
    odb: &O,
    node: &mut MemTreeNode,
    parts: &[&[u8]],
    buf: &mut Vec<u8>,
) -> Result<(bool, bool), StrictTreeErr> {
    let (dirty, map) = load_mem_dir(odb, node, buf).ok_or(StrictTreeErr::MissingObject)?;
    let name = parts[0];
    if parts.len() == 1 {
        if matches!(map.get(name), Some(MemTreeChild::Tree(_))) {
            return Err(StrictTreeErr::Conflict);
        }
        let removed = map.remove(name).is_some();
        if removed {
            *dirty = true;
        }
        return Ok((removed, map.is_empty()));
    }
    if matches!(map.get(name), Some(MemTreeChild::Leaf(_, _))) {
        return Err(StrictTreeErr::Conflict);
    }
    let (changed, remove_child) = match map.get_mut(name) {
        Some(MemTreeChild::Tree(child_node)) => {
            mem_tree_remove_strict(odb, child_node, &parts[1..], buf)?
        }
        Some(MemTreeChild::Leaf(_, _)) => return Err(StrictTreeErr::Conflict),
        None => (false, false),
    };
    if remove_child {
        map.remove(name);
        *dirty = true;
        return Ok((true, map.is_empty()));
    }
    if changed {
        *dirty = true;
    }
    Ok((changed, map.is_empty()))
}

/// Apply `(path, mode, oid)` upserts and `removed` paths to an optional base
/// commit/tree OID (empty tree when `None`) directly in-process via `gix` and
/// persist only the newly created tree objects. Never requires target blob OIDs
/// to exist locally (matches `update-index --index-info` + `write-tree --missing-ok`).
pub(crate) fn write_tree_entries(
    root: &Utf8Path,
    base_commit_or_tree: Option<&str>,
    upserts: &[(&[u8], &str, &str)],
    removed: &[&[u8]],
) -> Option<String> {
    let odb = FastLocalOdb::open(root.as_std_path())?;
    let mut root_node = match base_commit_or_tree {
        Some(spec) => {
            let tree_hex = resolve_to_tree(&odb, spec)?;
            let tree_id = gix::ObjectId::from_hex(tree_hex.as_bytes()).ok()?;
            MemTreeNode::Unloaded(tree_id)
        }
        None => MemTreeNode::Dir {
            orig: None,
            dirty: true,
            map: BTreeMap::new(),
        },
    };
    let mut tree_buf = Vec::new();
    for path in removed {
        let parts = split_tree_path_bytes(path)?;
        mem_tree_remove_strict(&odb, &mut root_node, &parts, &mut tree_buf).ok()?;
    }
    for &(path, mode_str, oid_hex) in upserts {
        let parts = split_tree_path_bytes(path)?;
        let mode = parse_tree_mode(mode_str)?;
        let oid = gix::ObjectId::from_hex(oid_hex.as_bytes()).ok()?;
        mem_tree_upsert_strict(&odb, &mut root_node, &parts, mode, oid, &mut tree_buf).ok()?;
    }
    let mut seen_objects: HashSet<gix::ObjectId> = HashSet::new();
    let mut new_trees: Vec<(gix::ObjectId, Vec<u8>)> = Vec::new();
    let new_tree_id = serialize_mem_tree(root_node, true, &mut seen_objects, &mut new_trees)?;
    let objects: Vec<(Kind, gix::ObjectId, &[u8])> = new_trees
        .iter()
        .map(|(oid, raw)| (Kind::Tree, *oid, raw.as_slice()))
        .collect();
    write_objects_auto(root, &odb, &objects)?;
    Some(new_tree_id.to_hex().to_string())
}

/// Write one or more blobs directly into the local ODB (loose or packed) and
/// return their SHA-1 hex OIDs in input order.
pub(crate) fn write_blobs(root: &Utf8Path, payloads: &[&[u8]]) -> Option<Vec<String>> {
    let odb = FastLocalOdb::open(root.as_std_path())?;
    let mut seen: HashSet<gix::ObjectId> = HashSet::new();
    let mut new_blobs: Vec<(Kind, gix::ObjectId, &[u8])> = Vec::new();
    let mut out = Vec::with_capacity(payloads.len());
    for &bytes in payloads {
        let id = hash_git_object(Kind::Blob, bytes)?;
        if seen.insert(id) {
            new_blobs.push((Kind::Blob, id, bytes));
        }
        out.push(id.to_hex().to_string());
    }
    write_objects_auto(root, &odb, &new_blobs)?;
    Some(out)
}

/// Rewrite an existing commit object's `tree <oid>` header to `new_tree_oid`
/// while preserving parents, author, committer, extra headers, and message
/// verbatim, writing the new commit directly into the local ODB.
pub(crate) fn write_commit_with_tree(
    root: &Utf8Path,
    commit_oid: &str,
    new_tree_oid: &str,
) -> Option<String> {
    let cid = gix::ObjectId::from_hex(commit_oid.as_bytes()).ok()?;
    let new_tree = gix::ObjectId::from_hex(new_tree_oid.as_bytes()).ok()?;
    let odb = FastLocalOdb::open(root.as_std_path())?;
    let mut buf = Vec::new();
    let data = match odb.try_find(&cid, &mut buf) {
        Ok(Some(d)) if d.kind == Kind::Commit => d,
        _ => return None,
    };
    let rest = data.data.strip_prefix(b"tree ")?;
    let nl = rest.iter().position(|&b| b == b'\n')?;
    let mut rewritten = Vec::with_capacity(data.data.len());
    rewritten.extend_from_slice(b"tree ");
    rewritten.extend_from_slice(new_tree.to_hex().to_string().as_bytes());
    rewritten.extend_from_slice(&rest[nl..]);
    let new_id = hash_git_object(Kind::Commit, &rewritten)?;
    let objs = [(Kind::Commit, new_id, rewritten.as_slice())];
    if !matches!(odb.try_header(&new_id), Ok(Some(_))) {
        let objects_dir = odb.objects_dir();
        write_loose_objects_fast(objects_dir, &objs)?;
    }
    stash_recent_loose_objects(root, odb.objects_dir().parent(), &objs);
    Some(new_id.to_hex().to_string())
}

/// One path change in a disjoint merge delta (`(path, Some((mode, oid_hex)))`
/// for adds/modifications, or `(path, None)` for deletions).
pub(crate) type TreeDeltaEntry = (Vec<u8>, Option<(u32, String)>);

pub(crate) enum DisjointMergeResult {
    Merged {
        commit_oid: String,
        tree_oid: String,
        tree_eq_local: bool,
        tree_listing: Option<Vec<u8>>,
        /// Paths changed by `local` relative to `base`: `(path, Some((mode, oid_hex)))`
        /// for adds/modifications or `(path, None)` for deletions. Since every disjoint
        /// merge satisfies `merged_tree == apply(tip_tree, ours)`, callers can overlay
        /// this delta onto `tip_snap` without re-walking `merged_tree`.
        ours_delta: Vec<TreeDeltaEntry>,
        /// Raw `diff-tree -r -z --no-renames --no-commit-id` bytes for `local -> merged`
        /// (`theirs \ ours`), avoiding a redundant `diff_commits_raw` walk.
        local_to_merged_diff: Vec<u8>,
        both_count: usize,
        differing_records: usize,
    },
    Conflict {
        differing: usize,
    },
}

fn ls_tree_walk_overlay<O: gix::objs::Find + gix::objs::FindHeader>(
    odb: &O,
    overlay: &HashMap<gix::ObjectId, &[u8]>,
    tree_id: gix::ObjectId,
    prefix: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Option<()> {
    let mut buf = Vec::new();
    let tree_bytes: &[u8] = if let Some(&raw) = overlay.get(&tree_id) {
        raw
    } else {
        let data = match odb.try_find(&tree_id, &mut buf) {
            Ok(Some(d)) if d.kind == Kind::Tree => d,
            _ => return None,
        };
        data.data
    };
    let tree = gix::objs::TreeRef::from_bytes(tree_bytes, gix::hash::Kind::Sha1).ok()?;
    let base_len = prefix.len();
    for entry in tree.entries {
        prefix.truncate(base_len);
        if base_len > 0 {
            prefix.push(b'/');
        }
        prefix.extend_from_slice(entry.filename.as_ref());
        if entry.mode.is_tree() {
            ls_tree_walk_overlay(odb, overlay, entry.oid.to_owned(), prefix, out)?;
        } else {
            let oid = entry.oid.to_owned();
            out.extend_from_slice(format_mode(entry.mode));
            out.push(b' ');
            out.extend_from_slice(format_kind(entry.mode));
            out.push(b' ');
            out.extend_from_slice(oid.to_hex().to_string().as_bytes());
            out.push(b'\t');
            out.extend_from_slice(prefix);
            out.push(0);
        }
    }
    prefix.truncate(base_len);
    Some(())
}

/// Perform `merge_disjoint` entirely in-process via `gix` without spawning
/// `read-tree`, `update-index`, `write-tree`, `merge-tree`, or `commit-tree`.
/// Never reads blobs (safe on blobless partial clones). Returns `None` on
/// missing tree objects, non-file modes (e.g. gitlinks), or D/F conflicts so
/// the caller can fall back to stock `git` / `git-meta`.
pub(crate) fn merge_disjoint_and_commit(
    root: &Utf8Path,
    base: &str,
    local: &str,
    tip: &str,
    parents: &[&str],
    message: &str,
    when_secs: i64,
) -> Option<DisjointMergeResult> {
    let odb = FastLocalOdb::open(root.as_std_path())?;

    let base_tree_hex = resolve_to_tree(&odb, base)?;
    let local_tree_hex = resolve_to_tree(&odb, local)?;
    let tip_tree_hex = resolve_to_tree(&odb, tip)?;
    let base_tree_id = gix::ObjectId::from_hex(base_tree_hex.as_bytes()).ok()?;
    let local_tree_id = gix::ObjectId::from_hex(local_tree_hex.as_bytes()).ok()?;
    let tip_tree_id = gix::ObjectId::from_hex(tip_tree_hex.as_bytes()).ok()?;
    let parent_ids = parents
        .iter()
        .map(|p| gix::ObjectId::from_hex(p.as_bytes()).ok())
        .collect::<Option<_>>()?;

    type TreeSlot = Option<(gix::objs::tree::EntryMode, gix::ObjectId)>;
    type DiffEntry = (TreeSlot, TreeSlot);
    fn emit_all_entries<O: TreeReader>(
        odb: &O,
        tree_id: gix::ObjectId,
        added: bool,
        prefix: &mut Vec<u8>,
        out: &mut BTreeMap<Vec<u8>, DiffEntry>,
    ) -> Option<()> {
        let entries = read_tree_entries(odb, tree_id)?;
        let base_len = prefix.len();
        for e in entries.iter() {
            prefix.truncate(base_len);
            if base_len > 0 {
                prefix.push(b'/');
            }
            prefix.extend_from_slice(&e.filename);
            if e.mode.is_tree() {
                emit_all_entries(odb, e.oid, added, prefix, out)?;
            } else if added {
                if !matches!(
                    e.mode.kind(),
                    gix::objs::tree::EntryKind::Blob
                        | gix::objs::tree::EntryKind::BlobExecutable
                        | gix::objs::tree::EntryKind::Link
                ) {
                    return None;
                }
                out.insert(prefix.clone(), (None, Some((e.mode, e.oid))));
            } else {
                out.insert(prefix.clone(), (Some((e.mode, e.oid)), None));
            }
        }
        prefix.truncate(base_len);
        Some(())
    }

    fn diff_tree_pair_entries<O: TreeReader>(
        odb: &O,
        old_id: gix::ObjectId,
        new_id: gix::ObjectId,
        prefix: &mut Vec<u8>,
        out: &mut BTreeMap<Vec<u8>, DiffEntry>,
    ) -> Option<()> {
        if old_id == new_id {
            return Some(());
        }
        let old_entries = read_tree_entries(odb, old_id)?;
        let new_entries = read_tree_entries(odb, new_id)?;
        let base_len = prefix.len();
        let (mut i, mut j) = (0, 0);
        while i < old_entries.len() || j < new_entries.len() {
            let ord = match (old_entries.get(i), new_entries.get(j)) {
                (Some(a), Some(b)) => {
                    cmp_tree_entry(&a.filename, a.mode.is_tree(), &b.filename, b.mode.is_tree())
                }
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => break,
            };
            prefix.truncate(base_len);
            match ord {
                Ordering::Less => {
                    let a = &old_entries[i];
                    if base_len > 0 {
                        prefix.push(b'/');
                    }
                    prefix.extend_from_slice(&a.filename);
                    if a.mode.is_tree() {
                        emit_all_entries(odb, a.oid, false, prefix, out)?;
                    } else {
                        out.insert(prefix.clone(), (Some((a.mode, a.oid)), None));
                    }
                    i += 1;
                }
                Ordering::Greater => {
                    let b = &new_entries[j];
                    if base_len > 0 {
                        prefix.push(b'/');
                    }
                    prefix.extend_from_slice(&b.filename);
                    if b.mode.is_tree() {
                        emit_all_entries(odb, b.oid, true, prefix, out)?;
                    } else {
                        if !matches!(
                            b.mode.kind(),
                            gix::objs::tree::EntryKind::Blob
                                | gix::objs::tree::EntryKind::BlobExecutable
                                | gix::objs::tree::EntryKind::Link
                        ) {
                            return None;
                        }
                        out.insert(prefix.clone(), (None, Some((b.mode, b.oid))));
                    }
                    j += 1;
                }
                Ordering::Equal => {
                    let a = &old_entries[i];
                    let b = &new_entries[j];
                    if a.mode == b.mode && a.oid == b.oid {
                        i += 1;
                        j += 1;
                        continue;
                    }
                    if base_len > 0 {
                        prefix.push(b'/');
                    }
                    prefix.extend_from_slice(&a.filename);
                    match (a.mode.is_tree(), b.mode.is_tree()) {
                        (true, true) => {
                            diff_tree_pair_entries(odb, a.oid, b.oid, prefix, out)?;
                        }
                        (true, false) => {
                            emit_all_entries(odb, a.oid, false, prefix, out)?;
                            if !matches!(
                                b.mode.kind(),
                                gix::objs::tree::EntryKind::Blob
                                    | gix::objs::tree::EntryKind::BlobExecutable
                                    | gix::objs::tree::EntryKind::Link
                            ) {
                                return None;
                            }
                            out.insert(prefix.clone(), (None, Some((b.mode, b.oid))));
                        }
                        (false, true) => {
                            out.insert(prefix.clone(), (Some((a.mode, a.oid)), None));
                            emit_all_entries(odb, b.oid, true, prefix, out)?;
                        }
                        (false, false) => {
                            if !matches!(
                                b.mode.kind(),
                                gix::objs::tree::EntryKind::Blob
                                    | gix::objs::tree::EntryKind::BlobExecutable
                                    | gix::objs::tree::EntryKind::Link
                            ) {
                                return None;
                            }
                            out.insert(
                                prefix.clone(),
                                (Some((a.mode, a.oid)), Some((b.mode, b.oid))),
                            );
                        }
                    }
                    i += 1;
                    j += 1;
                }
            }
        }
        prefix.truncate(base_len);
        Some(())
    }

    let parse_diff = |to_tree_id: gix::ObjectId| -> Option<BTreeMap<Vec<u8>, DiffEntry>> {
        let mut m = BTreeMap::new();
        let mut prefix = Vec::new();
        diff_tree_pair_entries(&odb, base_tree_id, to_tree_id, &mut prefix, &mut m)?;
        Some(m)
    };

    let ours = parse_diff(local_tree_id)?;
    let theirs = parse_diff(tip_tree_id)?;

    let is_record =
        |p: &[u8]| p.ends_with(b"/__deleted") && p.windows(14).any(|w| w == b"/__tombstones/");

    let mut both_count = 0usize;
    let mut differing = 0usize;
    let mut conflict = false;
    for (p, (_, o_new)) in &ours {
        if let Some((_, t_new)) = theirs.get(p) {
            both_count += 1;
            if t_new != o_new {
                differing += 1;
                if !is_record(p) {
                    conflict = true;
                }
            }
        }
    }
    if conflict {
        return Some(DisjointMergeResult::Conflict { differing });
    }

    let theirs_only_count = theirs.keys().filter(|p| !ours.contains_key(*p)).count();

    let mut seen_objects: HashSet<gix::ObjectId> = HashSet::new();
    let mut new_trees: Vec<(gix::ObjectId, Vec<u8>)> = Vec::new();
    let merged_tree_id = if theirs_only_count == 0 {
        // Every path `theirs` touched was also touched by `ours` (either identically
        // or as a deletion record where `ours` wins), so the merged tree is
        // literally `local`'s tree with zero tree-building work.
        local_tree_id
    } else if ours.len() < theirs_only_count {
        // Apply `ours` onto `tip_tree_id` (deletions first so file/dir swaps work).
        let mut root_node = MemTreeNode::Unloaded(tip_tree_id);
        let mut tree_buf = Vec::new();
        for (path, (_, entry)) in &ours {
            if entry.is_none() {
                let parts = split_tree_path_bytes(path)?;
                mem_tree_remove_strict(&odb, &mut root_node, &parts, &mut tree_buf).ok()?;
            }
        }
        for (path, (_, entry)) in &ours {
            if let Some((mode, oid)) = *entry {
                let parts = split_tree_path_bytes(path)?;
                mem_tree_upsert_strict(&odb, &mut root_node, &parts, mode, oid, &mut tree_buf)
                    .ok()?;
            }
        }
        serialize_mem_tree(root_node, true, &mut seen_objects, &mut new_trees)?
    } else {
        // Apply `theirs \ ours` onto `local_tree_id` (deletions first).
        let mut root_node = MemTreeNode::Unloaded(local_tree_id);
        let mut tree_buf = Vec::new();
        for (path, (_, entry)) in &theirs {
            if !ours.contains_key(path) && entry.is_none() {
                let parts = split_tree_path_bytes(path)?;
                mem_tree_remove_strict(&odb, &mut root_node, &parts, &mut tree_buf).ok()?;
            }
        }
        for (path, (_, entry)) in &theirs {
            if !ours.contains_key(path)
                && let Some((mode, oid)) = *entry
            {
                let parts = split_tree_path_bytes(path)?;
                mem_tree_upsert_strict(&odb, &mut root_node, &parts, mode, oid, &mut tree_buf)
                    .ok()?;
            }
        }
        serialize_mem_tree(root_node, true, &mut seen_objects, &mut new_trees)?
    };

    use gix::objs::WriteTo as _;
    let sig = default_vci_signature(when_secs);
    let commit = gix::objs::Commit {
        tree: merged_tree_id,
        parents: parent_ids,
        author: sig.clone(),
        committer: sig,
        encoding: None,
        message: message.into(),
        extra_headers: Vec::new(),
    };
    let mut commit_raw = Vec::new();
    commit.write_to(&mut commit_raw).ok()?;
    let commit_id = hash_git_object(Kind::Commit, &commit_raw)?;

    let mut objects: Vec<(Kind, gix::ObjectId, &[u8])> = Vec::with_capacity(new_trees.len() + 1);
    for (oid, raw) in &new_trees {
        objects.push((Kind::Tree, *oid, raw.as_slice()));
    }
    if seen_objects.insert(commit_id) {
        objects.push((Kind::Commit, commit_id, commit_raw.as_slice()));
    }
    write_objects_auto(root, &odb, &objects)?;

    let tree_eq_local = merged_tree_id == local_tree_id;
    let tree_listing = if tree_eq_local {
        let mut prefix = Vec::with_capacity(128);
        let mut listing = Vec::new();
        let ok = if new_trees.is_empty() {
            ls_tree_walk(&odb, merged_tree_id, &mut prefix, &mut listing).is_some()
        } else {
            let overlay: HashMap<gix::ObjectId, &[u8]> = new_trees
                .iter()
                .map(|(oid, raw)| (*oid, raw.as_slice()))
                .collect();
            ls_tree_walk_overlay(&odb, &overlay, merged_tree_id, &mut prefix, &mut listing)
                .is_some()
        };
        ok.then_some(listing)
    } else {
        None
    };

    let mut ours_delta = Vec::new();
    let mut local_to_merged_diff = Vec::new();
    if !tree_eq_local {
        ours_delta.reserve(ours.len());
        for (path, (_, new_slot)) in &ours {
            let mapped =
                new_slot.map(|(mode, oid)| (u32::from(mode.value()), oid.to_hex().to_string()));
            ours_delta.push((path.clone(), mapped));
        }
        local_to_merged_diff.reserve(theirs_only_count.saturating_mul(160));
        for (path, (old_slot, new_slot)) in &theirs {
            if ours.contains_key(path) {
                continue;
            }
            match (old_slot, new_slot) {
                (None, Some((nm, no))) => {
                    let n_hex = no.to_hex().to_string();
                    push_diff_record(
                        &mut local_to_merged_diff,
                        b"000000",
                        format_mode(*nm),
                        ZERO_OID,
                        &n_hex,
                        b'A',
                        path,
                    );
                }
                (Some((om, oo)), None) => {
                    let o_hex = oo.to_hex().to_string();
                    push_diff_record(
                        &mut local_to_merged_diff,
                        format_mode(*om),
                        b"000000",
                        &o_hex,
                        ZERO_OID,
                        b'D',
                        path,
                    );
                }
                (Some((om, oo)), Some((nm, no))) => {
                    let o_hex = oo.to_hex().to_string();
                    let n_hex = no.to_hex().to_string();
                    push_diff_record(
                        &mut local_to_merged_diff,
                        format_mode(*om),
                        format_mode(*nm),
                        &o_hex,
                        &n_hex,
                        b'M',
                        path,
                    );
                }
                (None, None) => {}
            }
        }
    }

    Some(DisjointMergeResult::Merged {
        commit_oid: commit_id.to_hex().to_string(),
        tree_oid: merged_tree_id.to_hex().to_string(),
        tree_eq_local,
        tree_listing,
        ours_delta,
        local_to_merged_diff,
        both_count,
        differing_records: differing,
    })
}

/// Write a commit object pointing to `tree_oid` with `parents` and `message`
/// directly in-process via `gix` (no `git commit-tree` subprocess).
pub(crate) fn write_commit(
    root: &Utf8Path,
    tree_oid: &str,
    parents: &[&str],
    message: &str,
    when_secs: i64,
) -> Option<String> {
    use gix::objs::WriteTo as _;
    let tree = gix::ObjectId::from_hex(tree_oid.as_bytes()).ok()?;
    let parent_ids = parents
        .iter()
        .map(|p| gix::ObjectId::from_hex(p.as_bytes()).ok())
        .collect::<Option<_>>()?;
    let sig = default_vci_signature(when_secs);
    let commit = gix::objs::Commit {
        tree,
        parents: parent_ids,
        author: sig.clone(),
        committer: sig,
        encoding: None,
        message: message.into(),
        extra_headers: Vec::new(),
    };
    let mut commit_raw = Vec::new();
    commit.write_to(&mut commit_raw).ok()?;
    let commit_id = hash_git_object(Kind::Commit, &commit_raw)?;
    if let Some(odb) = FastLocalOdb::open(root.as_std_path()) {
        let objs = [(Kind::Commit, commit_id, commit_raw.as_slice())];
        if !matches!(odb.try_header(&commit_id), Ok(Some(_))) {
            write_loose_objects_fast(odb.objects_dir(), &objs)?;
        }
        stash_recent_loose_objects(root, odb.objects_dir().parent(), &objs);
        return Some(commit_id.to_hex().to_string());
    }
    let repo = open_isolated(root.as_std_path())?;
    let written = repo.write_object(&commit).ok()?.detach();
    Some(written.to_hex().to_string())
}

/// Check which `paths` (slash-separated tree paths) exist in `commit`'s tree,
/// opening the local ODB once and caching decoded intermediate trees across
/// lookups. Returns `None` if the commit or any traversed tree cannot be read
/// locally so the caller falls back fail-closed.
pub(crate) fn tree_entries_exist(
    root: &Utf8Path,
    commit: &str,
    paths: &[String],
) -> Option<HashSet<usize>> {
    let mut found = HashSet::new();
    if paths.is_empty() {
        return Some(found);
    }
    let commit_id = gix::ObjectId::from_hex(commit.as_bytes()).ok()?;
    let odb = FastLocalOdb::open(root.as_std_path())?;
    let mut buf = Vec::new();
    let root_tree = {
        let data = match odb.try_find(&commit_id, &mut buf) {
            Ok(Some(d)) if d.kind == Kind::Commit => d,
            _ => return None,
        };
        gix::objs::CommitRef::from_bytes(data.data, gix::hash::Kind::Sha1)
            .ok()?
            .tree()
    };
    // Cached sorted directory entries: (name, oid, is_tree).
    type TreeCache = HashMap<gix::ObjectId, Vec<(Vec<u8>, gix::ObjectId, bool)>>;
    let mut cache: TreeCache = HashMap::new();
    for (idx, path) in paths.iter().enumerate() {
        let parts: Vec<&[u8]> = path.as_bytes().split(|&b| b == b'/').collect();
        if parts.is_empty() || parts.iter().any(|p| p.is_empty()) {
            continue;
        }
        let mut cur_tree = root_tree;
        let mut exists = true;
        for (depth, &seg) in parts.iter().enumerate() {
            if let std::collections::hash_map::Entry::Vacant(slot) = cache.entry(cur_tree) {
                let entries = read_tree_entries(&odb, cur_tree)?;
                let mut list: Vec<(Vec<u8>, gix::ObjectId, bool)> = entries
                    .iter()
                    .map(|e| (e.filename.clone(), e.oid, e.mode.is_tree()))
                    .collect();
                list.sort_by(|a, b| a.0.cmp(&b.0));
                slot.insert(list);
            }
            let entries = cache.get(&cur_tree)?;
            let Ok(pos) = entries.binary_search_by(|e| e.0.as_slice().cmp(seg)) else {
                exists = false;
                break;
            };
            let (_, oid, is_tree) = entries[pos];
            let is_last = depth + 1 == parts.len();
            if is_last {
                exists = !is_tree;
            } else if is_tree {
                cur_tree = oid;
            } else {
                exists = false;
                break;
            }
        }
        if exists {
            found.insert(idx);
        }
    }
    Some(found)
}

/// Walk `commit`'s entire tree in one local ODB open and verify that every
/// reachable tree and blob object exists locally.
///
/// Returns `Some((all_present, is_root_commit))`, or `None` if the commit
/// cannot be read or contains an unsupported entry mode (e.g. gitlink) so the
/// caller falls back fail-closed.
pub(crate) fn all_commit_tree_objects_present(
    root: &Utf8Path,
    commit: &str,
) -> Option<(bool, bool)> {
    let commit_id = gix::ObjectId::from_hex(commit.as_bytes()).ok()?;
    let odb = FastLocalOdb::open(root.as_std_path())?;
    let mut buf = Vec::new();
    let (root_tree, is_root) = {
        let data = match odb.try_find(&commit_id, &mut buf) {
            Ok(Some(d)) if d.kind == Kind::Commit => d,
            _ => return None,
        };
        let parsed = gix::objs::CommitRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
        (parsed.tree(), parsed.parents().next().is_none())
    };
    let mut seen_trees: HashSet<gix::ObjectId> = HashSet::new();
    let mut seen_blobs: HashSet<gix::ObjectId> = HashSet::new();
    let mut stack: Vec<gix::ObjectId> = Vec::new();
    seen_trees.insert(root_tree);
    stack.push(root_tree);
    while let Some(tree_id) = stack.pop() {
        buf.clear();
        let data = match odb.try_find(&tree_id, &mut buf) {
            Ok(Some(d)) if d.kind == Kind::Tree => d,
            Ok(Some(_)) | Ok(None) => return Some((false, is_root)),
            Err(_) => return None,
        };
        let tree_ref = gix::objs::TreeRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
        for entry in tree_ref.entries {
            let oid = entry.oid.to_owned();
            if entry.mode.is_tree() {
                if seen_trees.insert(oid) {
                    stack.push(oid);
                }
            } else if entry.mode.is_blob() {
                if seen_blobs.insert(oid) {
                    match odb.try_header(&oid) {
                        Ok(Some(h)) if h.kind == Kind::Blob => {}
                        Ok(Some(_)) | Ok(None) => return Some((false, is_root)),
                        Err(_) => return None,
                    }
                }
            } else {
                return None;
            }
        }
    }
    Some((true, is_root))
}

fn is_scp_like_url(url: &str) -> bool {
    if let Some(colon) = url.find(':') {
        let before = &url[..colon];
        !before.is_empty() && !before.contains('/')
    } else {
        false
    }
}

fn percent_decode_file_url(input: &str) -> String {
    let from_hex = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Inspect a standard local bare or non-bare SHA-1 files-backend repository
/// without `gix::open_opts` (avoiding `HEAD` and `commondir` open probes when
/// checking remote refs or up-to-date status). Returns `None` on linked
/// worktrees, reftables, unknown repositoryformatversion>=1 extensions, config
/// includes, or non-SHA-1 repos so callers fall back to `gix::open_opts`.
fn inspect_local_repo_fast(
    repo_path: &Path,
) -> Option<(std::path::PathBuf, std::rc::Rc<gix::config::File>)> {
    let scoped_common = REPO_SCOPE.with(|cell| {
        cell.borrow().iter().rev().find_map(|e| {
            e.inspected_local_remotes
                .iter()
                .rev()
                .find(|(p, _)| p == repo_path)
                .map(|(_, c)| c.clone())
        })
    });
    let common_dir = if let Some(cd) = scoped_common {
        cd
    } else {
        let cd = if repo_path.join("config").is_file()
            && repo_path.join("objects").is_dir()
            && repo_path.join("HEAD").is_file()
        {
            repo_path.to_path_buf()
        } else {
            let dot_git = repo_path.join(".git");
            if dot_git.is_dir()
                && dot_git.join("config").is_file()
                && dot_git.join("HEAD").is_file()
            {
                dot_git
            } else {
                return None;
            }
        };
        if cd.join("commondir").exists() || cd.join("reftable").exists() {
            return None;
        }
        scoped_has_reftable_set(&cd, false);
        cd
    };
    let cfg = load_config_fast_for_common_dir(&common_dir)?;
    match cfg.integer("core.repositoryformatversion") {
        Ok(Some(ver)) if ver >= 1 => {
            if let Some(sections) = cfg.sections_by_name("extensions") {
                for section in sections {
                    for key in section.body().value_names() {
                        let k: &str = key.as_ref();
                        let allowed = k.eq_ignore_ascii_case("noop")
                            || k.eq_ignore_ascii_case("objectformat")
                            || k.eq_ignore_ascii_case("refstorage")
                            || k.eq_ignore_ascii_case("partialclone")
                            || k.eq_ignore_ascii_case("preciousobjects")
                            || k.eq_ignore_ascii_case("relativeworktrees");
                        if !allowed {
                            return None;
                        }
                    }
                }
            }
        }
        Ok(_) => {}
        Err(_) => return None,
    }
    if cfg
        .string("extensions.objectformat")
        .is_some_and(|v| !v.eq_ignore_ascii_case(b"sha1"))
        || cfg
            .string("extensions.refstorage")
            .is_some_and(|v| &*v != b"files")
    {
        return None;
    }
    REPO_SCOPE.with(|cell| {
        if let Ok(mut scopes) = cell.try_borrow_mut()
            && let Some(entry) = scopes.last_mut()
            && !entry
                .inspected_local_remotes
                .iter()
                .any(|(p, _)| p == repo_path)
        {
            if entry.inspected_local_remotes.len() >= 8 {
                entry.inspected_local_remotes.remove(0);
            }
            entry
                .inspected_local_remotes
                .push((repo_path.to_path_buf(), common_dir.clone()));
        }
    });
    Some((common_dir, cfg))
}

/// Resolve a direct (non-symbolic) `refs/...` ref from `<common_dir>`'s loose
/// files or `packed-refs`. Returns `Some(Some(id))` on a direct 40-hex OID,
/// `Some(None)` if absent, or `None` on symrefs / malformed refs / I/O error.
fn read_local_repo_direct_ref(common_dir: &Path, refname: &str) -> Option<Option<gix::ObjectId>> {
    if refname.starts_with("refs/") {
        return match read_loose_ref_oid_cached(common_dir, refname)? {
            Ok(oid) => Some(Some(oid)),
            Err(std::io::ErrorKind::NotFound) => {
                let packed = read_packed_refs_cached(common_dir)?;
                Some(packed.refs.get(refname).copied())
            }
            Err(_) => None,
        };
    }
    match read_small_ref_file(&common_dir.join(refname)) {
        Ok(s) => {
            let t = s.trim_end_matches(['\r', '\n']);
            if t.len() == 40 {
                gix::ObjectId::from_hex(t.as_bytes()).ok().map(Some)
            } else {
                None
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let packed = read_packed_refs_cached(common_dir)?;
            Some(packed.refs.get(refname).copied())
        }
        Err(_) => None,
    }
}

fn local_repo_has_object_fast(common_dir: &Path, id: gix::ObjectId) -> bool {
    let objects_dir = common_dir.join("objects");
    let mut checked_fresh = false;
    let mut prev_packs = None;
    if let Some(peeked) = peek_cached_packs(&objects_dir) {
        if peeked.lookup(id).is_some() {
            return true;
        }
        prev_packs = Some(peeked);
    } else {
        checked_fresh = true;
        if let Some(packs) = open_cached_packs(&objects_dir)
            && packs.lookup(id).is_some()
        {
            return true;
        }
    }
    let hex_s = id.to_hex().to_string();
    if objects_dir.join(&hex_s[..2]).join(&hex_s[2..]).is_file() {
        return true;
    }
    if !checked_fresh
        && let Some(packs) = refresh_cached_packs(&objects_dir, prev_packs.as_ref())
        && packs.lookup(id).is_some()
    {
        return true;
    }
    false
}

/// Resolve one exact `refs/...` ref against a local-path remote in-process via
/// `gix`, avoiding `git ls-remote -> sh -> git-upload-pack` subprocesses.
///
/// Returns:
/// - `Some(Some(oid))` when the remote is a standard local SHA-1 repository
///   and `remote_ref` resolves directly to an existing object.
/// - `Some(None)` when the remote is a standard local SHA-1 repository and
///   `remote_ref` does not exist there.
/// - `None` (fail-closed) for non-local remotes, custom `uploadpack`,
///   `url.<base>.insteadOf`, `hideRefs`, symbolic refs, non-SHA-1/non-files
///   repositories, dangling refs, or scrubbed git environments, so the caller
///   falls back to `git ls-remote`.
pub(crate) fn ls_remote_local_ref(
    root: &Utf8Path,
    remote: &str,
    remote_ref: &str,
) -> Option<Option<String>> {
    if has_scrubbed_git_env() {
        return None;
    }
    if !remote_ref.starts_with("refs/")
        || remote_ref.contains('*')
        || remote_ref.contains('?')
        || remote_ref.contains('[')
        || remote_ref.contains("..")
        || remote_ref.bytes().any(|b| b.is_ascii_whitespace())
    {
        return None;
    }
    let url = if let Some(cfg) = load_config_fast(root.as_std_path()) {
        if cfg
            .string("extensions.objectformat")
            .is_some_and(|v| !v.eq_ignore_ascii_case(b"sha1"))
        {
            return None;
        }
        let url_key = format!("remote.{remote}.url");
        if let Some(u) = cfg.string(url_key.as_str()) {
            let up_key = format!("remote.{remote}.uploadpack");
            if cfg.string(up_key.as_str()).is_some() {
                return None;
            }
            std::str::from_utf8(u.as_ref()).ok()?.to_owned()
        } else {
            remote.to_owned()
        }
    } else {
        let local_repo = gix::open_opts(root.as_std_path(), full_config_open_options()).ok()?;
        if local_repo.object_hash() != gix::hash::Kind::Sha1 {
            return None;
        }
        let cfg = local_repo.config_snapshot();
        let url_key = format!("remote.{remote}.url");
        if let Some(u) = cfg.string(url_key.as_str()) {
            let up_key = format!("remote.{remote}.uploadpack");
            if cfg.string(up_key.as_str()).is_some() {
                return None;
            }
            u.to_str().ok()?.to_owned()
        } else {
            remote.to_owned()
        }
    };
    if has_url_instead_of(root, &url)? {
        return None;
    }
    let remote_path = if let Some(rest) = url.strip_prefix("file://") {
        let raw_path = if let Some(stripped) = rest.strip_prefix("localhost/") {
            format!("/{stripped}")
        } else if rest.starts_with('/') {
            rest.to_owned()
        } else {
            return None;
        };
        std::path::PathBuf::from(percent_decode_file_url(&raw_path))
    } else if !url.contains("://") && !is_scp_like_url(&url) {
        let p = Path::new(&url);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            root.as_std_path().join(p)
        }
    } else {
        return None;
    };
    if !remote_path.is_dir() {
        return None;
    }
    if let Some((remote_common, cfg)) = inspect_local_repo_fast(&remote_path) {
        if cfg.string("uploadpack.hideRefs").is_some() || cfg.string("transfer.hideRefs").is_some()
        {
            return None;
        }
        match read_local_repo_direct_ref(&remote_common, remote_ref) {
            Some(None) => return Some(None),
            Some(Some(id)) if local_repo_has_object_fast(&remote_common, id) => {
                return Some(Some(id.to_hex().to_string()));
            }
            _ => {}
        }
    }
    let remote_repo = gix::open_opts(&remote_path, full_config_open_options()).ok()?;
    if remote_repo.object_hash() != gix::hash::Kind::Sha1 {
        return None;
    }
    {
        let cfg = remote_repo.config_snapshot();
        if cfg.string("uploadpack.hideRefs").is_some()
            || cfg.string("transfer.hideRefs").is_some()
            || cfg
                .string("extensions.refstorage")
                .is_some_and(|v| &*v != b"files")
        {
            return None;
        }
    }
    if !has_reftable_cached(remote_repo.common_dir())
        && is_direct_full_refname(remote_repo.git_dir(), remote_repo.common_dir(), remote_ref)
        && let Some(direct) = read_local_repo_direct_ref(remote_repo.common_dir(), remote_ref)
    {
        return match direct {
            None => Some(None),
            Some(id) => {
                if local_repo_has_object_fast(remote_repo.common_dir(), id)
                    || remote_repo.objects.try_header(&id).ok().flatten().is_some()
                {
                    Some(Some(id.to_hex().to_string()))
                } else {
                    None
                }
            }
        };
    }
    let Some(r) = remote_repo.try_find_reference(remote_ref).ok()? else {
        return Some(None);
    };
    match r.target() {
        gix::refs::TargetRef::Object(id) => {
            remote_repo.objects.try_header(id).ok()??;
            Some(Some(id.to_hex().to_string()))
        }
        gix::refs::TargetRef::Symbolic(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn run_git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .expect("git spawn");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn run_git_bytes(dir: &Path, args: &[&str]) -> Vec<u8> {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("git spawn");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    #[test]
    fn worktree_commondir_and_worktree_config_precedence() {
        let tmp = tempfile::tempdir().unwrap();
        let main = tmp.path().join("main");
        let wt = tmp.path().join("wt");
        std::fs::create_dir_all(&main).unwrap();
        run_git(&main, &["init", "-q", "-b", "main"]);
        std::fs::write(main.join("a.txt"), "hello\n").unwrap();
        run_git(&main, &["add", "."]);
        run_git(&main, &["commit", "-q", "-m", "init"]);
        run_git(
            &main,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "wt-branch",
                wt.to_str().unwrap(),
            ],
        );
        run_git(&main, &["config", "extensions.worktreeConfig", "true"]);
        run_git(&main, &["config", "meta.namespace", "repo-ns"]);
        run_git(&wt, &["config", "--worktree", "meta.namespace", "wt-ns"]);

        let main_u = Utf8PathBuf::from_path_buf(main.clone()).unwrap();
        let wt_u = Utf8PathBuf::from_path_buf(wt.clone()).unwrap();

        let (m_gd, m_cd) = git_dirs(&main_u).unwrap();
        assert_eq!(m_gd, m_cd);

        let (w_gd, w_cd) = git_dirs(&wt_u).unwrap();
        assert_ne!(w_gd, w_cd);
        assert_eq!(w_cd, m_cd);
        assert_eq!(pack_dir(&wt_u).unwrap(), pack_dir(&main_u).unwrap());

        assert_eq!(
            config_get(&main_u, "meta.namespace"),
            Some(Some("repo-ns".to_owned()))
        );
        assert_eq!(
            config_get(&wt_u, "meta.namespace"),
            Some(Some("wt-ns".to_owned()))
        );
    }

    #[test]
    fn packed_refs_symrefs_tags_and_unreadable_refs() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("a.txt"), "v1\n").unwrap();
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-q", "-m", "c1"]);
        let c1 = run_git(dir, &["rev-parse", "HEAD"]);
        std::fs::write(dir.join("a.txt"), "v2\n").unwrap();
        run_git(dir, &["commit", "-q", "-am", "c2"]);
        let c2 = run_git(dir, &["rev-parse", "HEAD"]);

        run_git(dir, &["update-ref", "refs/meta/packed-a", &c1]);
        run_git(dir, &["update-ref", "refs/meta/packed-b", &c2]);
        run_git(dir, &["tag", "-a", "refs-tag-test", "-m", "annotated", &c1]);
        run_git(dir, &["pack-refs", "--all"]);
        // Loose ref overriding packed ref:
        run_git(dir, &["update-ref", "refs/meta/packed-a", &c2]);
        // Symbolic ref pointing to packed ref:
        run_git(
            dir,
            &["symbolic-ref", "refs/meta/sym", "refs/meta/packed-b"],
        );
        // Ref pointing to a blob (non-commit):
        let blob = run_git(dir, &["rev-parse", "HEAD:a.txt"]);
        run_git(dir, &["update-ref", "refs/meta/blob-ref", &blob]);

        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        assert_eq!(
            read_ref_commit(&root, "refs/meta/packed-a"),
            Some(Some(c2.clone()))
        );
        assert_eq!(
            read_ref_commit(&root, "refs/meta/packed-b"),
            Some(Some(c2.clone()))
        );
        assert_eq!(
            read_ref_commit(&root, "refs/meta/sym"),
            Some(Some(c2.clone()))
        );
        assert_eq!(
            read_ref_commit(&root, "refs/tags/refs-tag-test"),
            Some(Some(c1.clone()))
        );
        assert_eq!(read_ref_commit(&root, "refs/meta/blob-ref"), Some(None));
        assert_eq!(
            read_ref_commit(&root, "refs/meta/does-not-exist"),
            Some(None)
        );

        let listed = refs_under(&root, "refs/meta/").unwrap();
        assert_eq!(listed.get("refs/meta/packed-a"), Some(&c2));
        assert_eq!(listed.get("refs/meta/packed-b"), Some(&c2));
        assert_eq!(listed.get("refs/meta/sym"), Some(&c2));
        assert_eq!(listed.get("refs/meta/blob-ref"), Some(&blob));

        let bad = unreadable_refs(
            &root,
            &[
                "refs/meta/packed-a",
                "refs/meta/blob-ref",
                "refs/meta/does-not-exist",
            ],
        )
        .unwrap();
        assert_eq!(bad, vec![("refs/meta/blob-ref".to_owned(), blob)]);

        assert_eq!(is_ancestor(&root, &c1, &c2), Some(true));
        assert_eq!(is_ancestor(&root, &c2, &c1), Some(false));
        assert_eq!(merge_base(&root, &c1, &c2), Some(Some(c1.clone())));
        assert_eq!(rev_list_count_range(&root, &c1, &c2, 10), Some(1));
    }

    #[test]
    fn config_includes_remotes_and_instead_of() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        let inc = tmp.path().join("extra.gitconfig");
        std::fs::write(
            &inc,
            "[meta]\n\tnamespace = included-ns\n[remote \"origin\"]\n\turl = https://example.com/a.git\n\tmeta = true\n[url \"https://tok@example.com/\"]\n\tinsteadOf = https://example.com/\n",
        )
        .unwrap();
        run_git(dir, &["config", "include.path", inc.to_str().unwrap()]);
        run_git(
            dir,
            &["config", "remote.side.url", "https://side.example/b.git"],
        );
        run_git(dir, &["config", "remote.side.metaside", "true"]);

        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        assert_eq!(
            config_get(&root, "meta.namespace"),
            Some(Some("included-ns".to_owned()))
        );
        let remotes = remotes_config(&root).unwrap();
        assert_eq!(
            remotes,
            vec![
                (
                    "origin".to_owned(),
                    "https://example.com/a.git".to_owned(),
                    true,
                    false
                ),
                (
                    "side".to_owned(),
                    "https://side.example/b.git".to_owned(),
                    false,
                    true
                ),
            ]
        );
        assert_eq!(
            has_url_instead_of(&root, "https://example.com/a.git"),
            Some(true)
        );
        assert_eq!(
            rewrite_url_instead_of(&root, "https://example.com/a.git"),
            Some("https://tok@example.com/a.git".to_owned())
        );
    }

    #[test]
    fn ls_tree_and_diff_trees_match_git_on_tricky_names() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        std::fs::create_dir_all(dir.join("foo")).unwrap();
        std::fs::write(dir.join("foo/a"), "1\n").unwrap();
        std::fs::write(dir.join("foo-bar"), "2\n").unwrap();
        std::fs::write(dir.join("foo.txt"), "3\n").unwrap();
        std::fs::write(dir.join("keep"), "same\n").unwrap();
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-q", "-m", "c1"]);
        let c1 = run_git(dir, &["rev-parse", "HEAD"]);
        let t1 = run_git(dir, &["rev-parse", "HEAD^{tree}"]);

        std::fs::remove_file(dir.join("foo-bar")).unwrap();
        std::fs::create_dir_all(dir.join("foo-bar")).unwrap();
        std::fs::write(dir.join("foo-bar/nested"), "dir-now\n").unwrap();
        std::fs::write(dir.join("foo/a"), "1-changed\n").unwrap();
        std::fs::remove_file(dir.join("foo.txt")).unwrap();
        std::fs::write(dir.join("zzz"), "new\n").unwrap();
        run_git(dir, &["add", "-A"]);
        run_git(dir, &["commit", "-q", "-m", "c2"]);
        let c2 = run_git(dir, &["rev-parse", "HEAD"]);
        let t2 = run_git(dir, &["rev-parse", "HEAD^{tree}"]);

        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        assert_eq!(
            ls_tree_recursive(&root, &t1).unwrap(),
            run_git_bytes(dir, &["ls-tree", "-r", "-z", "--full-tree", &t1])
        );
        assert_eq!(
            ls_tree_recursive(&root, &t2).unwrap(),
            run_git_bytes(dir, &["ls-tree", "-r", "-z", "--full-tree", &t2])
        );
        assert_eq!(
            diff_trees_raw(&root, Some(&t1), &t2).unwrap(),
            run_git_bytes(
                dir,
                &[
                    "diff-tree",
                    "-r",
                    "-z",
                    "--raw",
                    "--no-renames",
                    "--no-commit-id",
                    &t1,
                    &t2
                ]
            )
        );
        assert_eq!(
            diff_commits_raw(&root, Some(&c1), &c2).unwrap(),
            run_git_bytes(
                dir,
                &[
                    "diff-tree",
                    "-r",
                    "-z",
                    "--raw",
                    "--no-renames",
                    "--no-commit-id",
                    &c1,
                    &c2
                ]
            )
        );
        let empty = run_git(dir, &["hash-object", "-t", "tree", "/dev/null"]);
        assert_eq!(
            diff_trees_raw(&root, None, &t2).unwrap(),
            run_git_bytes(
                dir,
                &[
                    "diff-tree",
                    "-r",
                    "-z",
                    "--raw",
                    "--no-renames",
                    "--no-commit-id",
                    &empty,
                    &t2
                ]
            )
        );
    }

    #[test]
    fn sha256_repo_falls_back_to_none() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let st = Command::new("git")
            .current_dir(dir)
            .args(["init", "-q", "--object-format=sha256", "-b", "main"])
            .status()
            .expect("git spawn");
        if !st.success() {
            return;
        }
        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        assert!(discover(&root).is_none());
        assert!(git_dirs(&root).is_none());
        assert!(config_get(&root, "core.bare").is_none());
        assert!(read_ref_commit(&root, "HEAD").is_none());
        assert!(head_commit(&root).is_none());
        assert!(head_tree(&root).is_none());
        assert!(repo_id(&root).is_none());
        assert!(resolve_commit(&root, "HEAD").is_none());
        assert!(resolve_tree(&root, "HEAD").is_none());
        assert!(show_files(&root, "HEAD", &["a.txt"]).is_none());
        assert!(branch_namesakes(&root).is_none());
        assert!(live_trees(&root, &[]).is_none());
        assert!(top_file_at_ref_tips(&root, "a.txt").is_none());
        assert!(index_gitlinks(&root).is_none());
        assert!(is_shallow(&root).is_none());
        assert!(sha1_object_format(&root).is_none());
    }

    #[test]
    fn reftable_repo_falls_back_to_none() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let out = Command::new("git")
            .current_dir(dir)
            .args(["init", "-q", "--ref-format=reftable", "-b", "main"])
            .output()
            .expect("git spawn");
        if !out.status.success() {
            return;
        }
        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        assert!(discover(&root).is_none());
        assert!(head_commit(&root).is_none());
        assert!(repo_id(&root).is_none());
    }

    #[test]
    fn discover_bare_worktree_symlink_and_inside_git_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let main = tmp.path().join("main");
        let wt = tmp.path().join("wt");
        let bare = tmp.path().join("bare.git");
        std::fs::create_dir_all(&main).unwrap();
        run_git(&main, &["init", "-q", "-b", "main"]);
        std::fs::create_dir_all(main.join("sub")).unwrap();
        std::fs::write(main.join("sub/a.txt"), "hello\n").unwrap();
        run_git(&main, &["add", "."]);
        run_git(&main, &["commit", "-q", "-m", "c1"]);
        run_git(
            &main,
            &["worktree", "add", "-q", "-b", "wt-br", wt.to_str().unwrap()],
        );
        run_git(
            tmp.path(),
            &[
                "clone",
                "-q",
                "--bare",
                main.to_str().unwrap(),
                bare.to_str().unwrap(),
            ],
        );

        let main_canon = Utf8PathBuf::from_path_buf(std::fs::canonicalize(&main).unwrap()).unwrap();
        let wt_canon = Utf8PathBuf::from_path_buf(std::fs::canonicalize(&wt).unwrap()).unwrap();
        let bare_canon = Utf8PathBuf::from_path_buf(std::fs::canonicalize(&bare).unwrap()).unwrap();

        // Main worktree + subdir
        let d_sub = discover(&main_canon.join("sub")).unwrap();
        assert_eq!(d_sub.root, main_canon);
        assert_eq!(d_sub.git_dir, main_canon.join(".git"));
        assert!(d_sub.linked_common.is_none());
        assert!(!d_sub.bare);

        // Inside `.git` of non-bare repo -> None (falls back to git, which fails NotARepo)
        assert!(discover(&main_canon.join(".git")).is_none());
        assert!(discover(&main_canon.join(".git/objects")).is_none());

        // Linked worktree
        let d_wt = discover(&wt_canon).unwrap();
        assert_eq!(d_wt.root, wt_canon);
        assert_eq!(d_wt.linked_common, Some(main_canon.join(".git")));
        assert_ne!(d_wt.git_dir, main_canon.join(".git"));
        assert!(!d_wt.bare);

        // Bare repo + subdir inside bare repo
        let d_bare = discover(&bare_canon).unwrap();
        assert_eq!(d_bare.root, bare_canon);
        assert_eq!(d_bare.git_dir, bare_canon);
        assert!(d_bare.linked_common.is_none());
        assert!(d_bare.bare);
        let d_bare_sub = discover(&bare_canon.join("objects")).unwrap();
        assert_eq!(d_bare_sub.root, bare_canon);
        assert!(d_bare_sub.bare);

        // Symlinked directory into repo
        #[cfg(unix)]
        {
            let sym = tmp.path().join("sym_main");
            std::os::unix::fs::symlink(&main, &sym).unwrap();
            let sym_u = Utf8PathBuf::from_path_buf(sym).unwrap();
            let d_sym = discover(&sym_u.join("sub")).unwrap();
            assert_eq!(d_sym.root, main_canon);
            assert_eq!(d_sym.git_dir, main_canon.join(".git"));
        }
    }

    #[test]
    fn repo_queries_match_git_across_refs_tags_and_commit_graph() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        std::fs::create_dir_all(dir.join("dir")).unwrap();
        std::fs::write(dir.join("vci.toml"), "v1\n").unwrap();
        std::fs::write(dir.join("dir/b.txt"), "beta\n").unwrap();
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-q", "-m", "c1"]);
        let c1 = run_git(dir, &["rev-parse", "HEAD"]);
        let t1 = run_git(dir, &["rev-parse", "HEAD^{tree}"]);
        let b1 = run_git(dir, &["rev-parse", "HEAD:vci.toml"]);

        run_git(dir, &["tag", "-a", "tag-c1", "-m", "annotated", &c1]);
        let tag_oid = run_git(dir, &["rev-parse", "refs/tags/tag-c1"]);
        run_git(dir, &["tag", "-a", "tag-tree", "-m", "tree tag", &t1]);
        run_git(dir, &["update-ref", "refs/tags/direct-tree", &t1]);
        run_git(dir, &["update-ref", "refs/tags/direct-blob", &b1]);

        std::fs::write(dir.join("vci.toml"), "v2\n").unwrap();
        run_git(dir, &["commit", "-q", "-am", "c2"]);
        let c2 = run_git(dir, &["rev-parse", "HEAD"]);
        let t2 = run_git(dir, &["rev-parse", "HEAD^{tree}"]);

        // Remote + namesake ref
        run_git(
            dir,
            &["remote", "add", "origin", "https://example.com/r.git"],
        );
        run_git(dir, &["update-ref", "refs/remotes/origin/main", &c1]);
        run_git(
            dir,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ],
        );
        // Branch without vci.toml
        run_git(dir, &["checkout", "-q", "-b", "no-cfg", &c1]);
        run_git(dir, &["rm", "-q", "vci.toml"]);
        run_git(dir, &["commit", "-q", "-m", "remove cfg"]);
        let t3 = run_git(dir, &["rev-parse", "HEAD^{tree}"]);
        run_git(dir, &["checkout", "-q", "main"]);

        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();

        // head_commit, head_tree, resolve_commit, resolve_tree
        assert_eq!(head_commit(&root), Some(Ok(c2.clone())));
        assert_eq!(head_tree(&root), Some(t2.clone()));
        assert_eq!(resolve_commit(&root, "HEAD^1"), Some(Ok(c1.clone())));
        assert_eq!(resolve_commit(&root, "tag-c1"), Some(Ok(c1.clone())));
        assert_eq!(resolve_tree(&root, "HEAD^1"), Some(t1.clone()));
        assert_eq!(resolve_tree(&root, &c2), Some(t2.clone()));
        assert_eq!(resolve_tree(&root, "tag-c1"), Some(t1.clone()));

        // has_commit_object: true only for commits, false for trees/blobs/tags/missing
        assert_eq!(has_commit_object(&root, &c1), Some(true));
        assert_eq!(has_commit_object(&root, &t1), Some(false));
        assert_eq!(has_commit_object(&root, &b1), Some(false));
        assert_eq!(has_commit_object(&root, &tag_oid), Some(false));
        assert_eq!(has_commit_object(&root, &"0".repeat(40)), Some(false));

        // repo_id without and with commit-graph
        assert_eq!(repo_id(&root), Some(Ok(c1.clone())));
        run_git(dir, &["commit-graph", "write", "--reachable"]);
        assert_eq!(repo_id(&root), Some(Ok(c1.clone())));

        // branch_namesakes
        let namesakes = branch_namesakes(&root).unwrap();
        assert_eq!(namesakes, vec!["refs/remotes/origin/main".to_owned()]);

        // live_trees: origin/main excluded (namesake), origin/HEAD excluded, tag-c1 -> t1, main -> t2, no-cfg -> t3
        let live = live_trees(&root, &namesakes).unwrap();
        assert_eq!(live, BTreeSet::from([t1.clone(), t2.clone(), t3.clone()]));

        // top_file_at_ref_tips: None (no-cfg) + v1 + v2
        let mut tops = top_file_at_ref_tips(&root, "vci.toml").unwrap().unwrap();
        tops.sort();
        let mut expected = vec![None, Some(b"v1\n".to_vec()), Some(b"v2\n".to_vec())];
        expected.sort();
        assert_eq!(tops, expected);

        // show_files
        let slots = show_files(&root, "HEAD", &["vci.toml", "dir/b.txt", "missing", "dir"])
            .unwrap()
            .unwrap();
        assert_eq!(slots[0], Ok(Some(b"v2\n".to_vec())));
        assert_eq!(slots[1], Ok(Some(b"beta\n".to_vec())));
        assert_eq!(slots[2], Ok(None));
        assert_eq!(slots[3], Err("tree"));

        // only_on and moved_on_refs
        let only = only_on(&root, &c2, &namesakes).unwrap();
        assert_eq!(only, BTreeSet::from([c2.clone()]));
        assert_eq!(
            moved_on_refs(&root, &c1, &c2, true, &namesakes),
            Some(false)
        );
        assert_eq!(is_shallow(&root), Some(false));
    }

    #[test]
    fn index_gitlinks_reads_submodules_without_git() {
        let tmp = tempfile::tempdir().unwrap();
        let sub = tmp.path().join("sub_src");
        let main = tmp.path().join("main");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(&main).unwrap();
        run_git(&sub, &["init", "-q", "-b", "main"]);
        std::fs::write(sub.join("f.txt"), "sub\n").unwrap();
        run_git(&sub, &["add", "."]);
        run_git(&sub, &["commit", "-q", "-m", "sub"]);

        run_git(&main, &["init", "-q", "-b", "main"]);
        std::fs::write(main.join("a.txt"), "main\n").unwrap();
        run_git(&main, &["add", "."]);
        run_git(&main, &["commit", "-q", "-m", "main"]);
        let main_u = Utf8PathBuf::from_path_buf(main.clone()).unwrap();
        assert_eq!(index_gitlinks(&main_u), Some(Vec::new()));

        run_git(
            &main,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                sub.to_str().unwrap(),
                "vendor/sub",
            ],
        );
        assert_eq!(index_gitlinks(&main_u), Some(vec!["vendor/sub".to_owned()]));
        assert_eq!(
            show_files(&main_u, "HEAD", &["a.txt"]).unwrap().unwrap(),
            vec![Ok(Some(b"main\n".to_vec()))]
        );
        run_git(&main, &["commit", "-q", "-m", "add sub"]);
        assert_eq!(
            show_files(&main_u, "HEAD", &["vendor/sub"])
                .unwrap()
                .unwrap(),
            vec![Err("commit")]
        );
    }

    fn git_status_dirty(dir: &Path) -> bool {
        let out = Command::new("git")
            .current_dir(dir)
            .args([
                "status",
                "--porcelain=v1",
                "-z",
                "--untracked-files=normal",
                "--ignore-submodules=none",
            ])
            .env("GIT_OPTIONAL_LOCKS", "0")
            .output()
            .unwrap();
        assert!(out.status.success());
        !out.stdout.is_empty()
    }

    fn assert_is_dirty_parity(dir: &Path, label: &str) {
        let u = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        let want = git_status_dirty(dir);
        let got = is_dirty(&u);
        assert_eq!(got, Some(want), "is_dirty parity mismatch at: {label}");
    }

    #[test]
    fn is_dirty_matches_git_status_across_states() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("repo");
        std::fs::create_dir_all(&dir).unwrap();
        run_git(&dir, &["init", "-q", "-b", "main"]);
        let u = Utf8PathBuf::from_path_buf(dir.clone()).unwrap();

        // Unborn HEAD: empty -> clean; untracked -> dirty; staged -> dirty.
        assert_is_dirty_parity(&dir, "unborn empty");
        std::fs::write(dir.join("a.txt"), "hello\n").unwrap();
        assert_is_dirty_parity(&dir, "unborn untracked");
        run_git(&dir, &["add", "a.txt"]);
        assert_is_dirty_parity(&dir, "unborn staged");

        // Initial commit -> clean (even immediately in the same second!).
        std::fs::write(dir.join(".gitignore"), "*.log\nignored_dir/\n").unwrap();
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/b.txt"), "beta\n").unwrap();
        run_git(&dir, &["add", "."]);
        run_git(&dir, &["commit", "-q", "-m", "init"]);
        assert_is_dirty_parity(&dir, "clean after commit");

        // Same-second, same-size racy modification MUST be detected as dirty.
        std::fs::write(dir.join("a.txt"), "world\n").unwrap();
        assert_is_dirty_parity(&dir, "racy same-size edit");
        std::fs::write(dir.join("a.txt"), "hello\n").unwrap();
        assert_is_dirty_parity(&dir, "reverted edit");

        // Deleted tracked file.
        std::fs::remove_file(dir.join("sub/b.txt")).unwrap();
        assert_is_dirty_parity(&dir, "deleted tracked file");
        std::fs::write(dir.join("sub/b.txt"), "beta\n").unwrap();
        assert_is_dirty_parity(&dir, "restored tracked file");

        // Staged addition and staged modification.
        std::fs::write(dir.join("staged.txt"), "new\n").unwrap();
        run_git(&dir, &["add", "staged.txt"]);
        assert_is_dirty_parity(&dir, "staged addition");
        run_git(&dir, &["rm", "-q", "-f", "staged.txt"]);
        assert_is_dirty_parity(&dir, "after unstaging addition");

        // Executable mode bit flip on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let p = dir.join("a.txt");
            let orig = std::fs::metadata(&p).unwrap().permissions();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_is_dirty_parity(&dir, "chmod +x");
            std::fs::set_permissions(&p, orig).unwrap();
            assert_is_dirty_parity(&dir, "chmod restored");
        }

        // Symlink tracking and target change.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("a.txt", dir.join("link")).unwrap();
            assert_is_dirty_parity(&dir, "untracked symlink");
            run_git(&dir, &["add", "link"]);
            run_git(&dir, &["commit", "-q", "-m", "add symlink"]);
            assert_is_dirty_parity(&dir, "clean symlink");
            std::fs::remove_file(dir.join("link")).unwrap();
            std::os::unix::fs::symlink("sub/b.txt", dir.join("link")).unwrap();
            assert_is_dirty_parity(&dir, "modified symlink target");
            std::fs::remove_file(dir.join("link")).unwrap();
            std::os::unix::fs::symlink("a.txt", dir.join("link")).unwrap();
            assert_is_dirty_parity(&dir, "restored symlink");
        }

        // Ignored file, ignored dir, empty dir, untracked file, nested git repo.
        std::fs::write(dir.join("debug.log"), "ignored\n").unwrap();
        std::fs::create_dir_all(dir.join("ignored_dir/nested")).unwrap();
        std::fs::write(dir.join("ignored_dir/nested/x.txt"), "ignored\n").unwrap();
        std::fs::create_dir_all(dir.join("empty_dir")).unwrap();
        assert_is_dirty_parity(&dir, "ignored files and empty dir");

        std::fs::write(dir.join("empty_dir/only.log"), "ignored inside dir\n").unwrap();
        assert_is_dirty_parity(&dir, "dir with only ignored file");

        std::fs::write(dir.join("empty_dir/real.txt"), "untracked\n").unwrap();
        assert_is_dirty_parity(&dir, "untracked file inside dir");
        std::fs::remove_file(dir.join("empty_dir/real.txt")).unwrap();
        assert_is_dirty_parity(&dir, "removed untracked file");

        // Nested git repo (untracked) -> dirty.
        let nested = dir.join("nested_repo");
        std::fs::create_dir_all(&nested).unwrap();
        run_git(&nested, &["init", "-q", "-b", "main"]);
        assert_is_dirty_parity(&dir, "untracked nested git repo");
        std::fs::remove_dir_all(&nested).unwrap();
        assert_is_dirty_parity(&dir, "removed nested git repo");

        // Intent-to-add (`git add -N`) -> dirty.
        std::fs::write(dir.join("ita.txt"), "ita\n").unwrap();
        run_git(&dir, &["add", "-N", "ita.txt"]);
        assert_is_dirty_parity(&dir, "intent-to-add");
        run_git(&dir, &["reset", "-q", "ita.txt"]);
        std::fs::remove_file(dir.join("ita.txt")).unwrap();
        assert_is_dirty_parity(&dir, "after intent-to-add cleanup");

        // `.gitattributes` with a real rule falls back to `None`.
        std::fs::write(dir.join(".gitattributes"), "*.txt text\n").unwrap();
        assert_eq!(is_dirty(&u), None, ".gitattributes rule must fall back");
        std::fs::remove_file(dir.join(".gitattributes")).unwrap();
        assert_is_dirty_parity(&dir, "after removing .gitattributes");

        // `core.autocrlf = true` falls back to `None`.
        run_git(&dir, &["config", "core.autocrlf", "true"]);
        assert_eq!(is_dirty(&u), None, "core.autocrlf=true must fall back");
        run_git(&dir, &["config", "--unset", "core.autocrlf"]);
        assert_is_dirty_parity(&dir, "after unsetting core.autocrlf");
    }

    #[test]
    fn is_dirty_handles_submodules_and_partial_clones_without_fetching() {
        let tmp = tempfile::tempdir().unwrap();
        // 1. Submodule parity (`--ignore-submodules=none`).
        let sub = tmp.path().join("sub_src");
        let main = tmp.path().join("main");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(&main).unwrap();
        run_git(&sub, &["init", "-q", "-b", "main"]);
        std::fs::write(sub.join("f.txt"), "sub1\n").unwrap();
        run_git(&sub, &["add", "."]);
        run_git(&sub, &["commit", "-q", "-m", "sub1"]);

        run_git(&main, &["init", "-q", "-b", "main"]);
        std::fs::write(main.join("a.txt"), "main\n").unwrap();
        run_git(&main, &["add", "."]);
        run_git(&main, &["commit", "-q", "-m", "main"]);
        run_git(
            &main,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                sub.to_str().unwrap(),
                "vendor/sub",
            ],
        );
        run_git(&main, &["commit", "-q", "-m", "add sub"]);
        assert_is_dirty_parity(&main, "clean submodule");

        // Untracked file inside submodule -> dirty.
        std::fs::write(main.join("vendor/sub/untracked.txt"), "x\n").unwrap();
        assert_is_dirty_parity(&main, "submodule untracked file");
        std::fs::remove_file(main.join("vendor/sub/untracked.txt")).unwrap();
        assert_is_dirty_parity(&main, "submodule cleaned");

        // New commit inside submodule -> dirty.
        std::fs::write(main.join("vendor/sub/f.txt"), "sub2\n").unwrap();
        run_git(&main.join("vendor/sub"), &["commit", "-q", "-am", "sub2"]);
        assert_is_dirty_parity(&main, "submodule moved HEAD");

        // 2. Partial clone (`--filter=blob:none`): remove origin after cloning
        // so any promisor fetch would fail; `is_dirty` must succeed without
        // touching the remote!
        let bare = tmp.path().join("origin.git");
        run_git(
            tmp.path(),
            &["init", "-q", "--bare", bare.to_str().unwrap()],
        );
        run_git(&bare, &["config", "uploadpack.allowFilter", "true"]);
        let seed = tmp.path().join("seed");
        std::fs::create_dir_all(&seed).unwrap();
        run_git(&seed, &["init", "-q", "-b", "main"]);
        std::fs::write(seed.join("f.txt"), "v1\n").unwrap();
        run_git(&seed, &["add", "."]);
        run_git(&seed, &["commit", "-q", "-m", "v1"]);
        std::fs::write(seed.join("f.txt"), "v2\n").unwrap();
        run_git(&seed, &["commit", "-q", "-am", "v2"]);
        run_git(&seed, &["push", "-q", bare.to_str().unwrap(), "main"]);

        let partial = tmp.path().join("partial");
        run_git(
            tmp.path(),
            &[
                "clone",
                "-q",
                "--filter=blob:none",
                &format!("file://{}", bare.display()),
                partial.to_str().unwrap(),
            ],
        );
        // Break remote so any lazy fetch would fail.
        std::fs::remove_dir_all(&bare).unwrap();
        let pu = Utf8PathBuf::from_path_buf(partial.clone()).unwrap();
        assert_eq!(is_dirty(&pu), Some(false));
        std::fs::write(partial.join("f.txt"), "v3\n").unwrap();
        assert_eq!(is_dirty(&pu), Some(true));
    }

    #[test]
    fn config_set_entries_is_atomic_and_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("repo");
        std::fs::create_dir_all(&dir).unwrap();
        run_git(&dir, &["init", "-q", "-b", "main"]);
        let u = Utf8PathBuf::from_path_buf(dir.clone()).unwrap();

        let entries = [
            (
                "remote",
                Some("vci-meta.test"),
                "url",
                "https://example.com/r.git",
            ),
            (
                "remote",
                Some("vci-meta.test"),
                "fetch",
                "+refs/meta/main:refs/meta/remotes/main",
            ),
            ("remote", Some("vci-meta.test"), "meta", "true"),
        ];
        assert_eq!(config_set_entries(&u, &entries), Some(()));
        assert_eq!(
            run_git(&dir, &["config", "--get", "remote.vci-meta.test.url"]),
            "https://example.com/r.git"
        );
        assert_eq!(
            run_git(&dir, &["config", "--get", "remote.vci-meta.test.meta"]),
            "true"
        );

        // Second call with identical values must be a no-op (does not rewrite file).
        let cfg_path = dir.join(".git/config");
        let before = std::fs::read(&cfg_path).unwrap();
        assert_eq!(config_set_entries(&u, &entries), Some(()));
        assert_eq!(std::fs::read(&cfg_path).unwrap(), before);
    }

    #[test]
    fn ref_updates_cas_and_write_tree_and_commit_work_in_process() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("repo");
        std::fs::create_dir_all(&dir).unwrap();
        run_git(&dir, &["init", "-q", "-b", "main"]);
        let u = Utf8PathBuf::from_path_buf(dir.clone()).unwrap();

        // Root commit via `write_tree_and_commit`.
        let c1 = write_tree_and_commit(
            &u,
            None,
            &[],
            &[("project/a/__value".to_owned(), b"\"v1\"".to_vec())],
            &[],
            "vci: root\n",
            1_700_000_000,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            missing_objects_for_push(&u, &c1, None),
            Some(BTreeSet::new())
        );

        // Incremental commit + unchanged no-op.
        let unchanged = write_tree_and_commit(
            &u,
            Some(&c1),
            &[],
            &[("project/a/__value".to_owned(), b"\"v1\"".to_vec())],
            &[],
            "vci: noop\n",
            1_700_000_001,
        )
        .unwrap();
        assert_eq!(unchanged, None);

        let c2 = write_tree_and_commit(
            &u,
            Some(&c1),
            &[],
            &[("project/b/__value".to_owned(), b"\"v2\"".to_vec())],
            &[],
            "vci: inc\n",
            1_700_000_002,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            missing_objects_for_push(&u, &c2, Some(&c1)),
            Some(BTreeSet::new())
        );

        // CAS create, CAS mismatch, CAS update, pack-refs, CAS delete.
        let r = "refs/meta/local/main";
        assert_eq!(cas_ref(&u, r, Some(&c1), "", "create"), Some(Ok(())));
        assert_eq!(read_ref_commit(&u, r), Some(Some(c1.clone())));

        let race = cas_ref(&u, r, Some(&c2), "", "race").unwrap();
        assert!(race.is_err());
        assert!(race.unwrap_err().contains("cannot lock ref"));

        assert_eq!(cas_ref(&u, r, Some(&c2), &c1, "advance"), Some(Ok(())));
        assert_eq!(read_ref_commit(&u, r), Some(Some(c2.clone())));

        run_git(&dir, &["pack-refs", "--all"]);
        assert!(cas_ref(&u, r, None, &c1, "stale delete").unwrap().is_err());
        assert_eq!(cas_ref(&u, r, None, &c2, "delete"), Some(Ok(())));
        assert_eq!(read_ref_commit(&u, r), Some(None));

        assert_eq!(update_ref(&u, r, &c2, "unconditional"), Some(()));
        assert_eq!(read_ref_commit(&u, r), Some(Some(c2)));
        assert_eq!(delete_ref(&u, r), Some(()));
        assert_eq!(read_ref_commit(&u, r), Some(None));
    }

    #[test]
    fn write_tree_and_commit_minipack_fsck_and_tree_sort_parity() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        let u = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();

        // > 16 objects triggers the in-process pack v2 + idx v2 path; also exercises
        // Git's tricky directory-vs-file sort order (`a-b` < `a/` < `a.c`), empty
        // blobs, and blobs larger than the 32 KiB compression scratch buffer.
        let mut by_bytes: Vec<(String, Vec<u8>)> = vec![
            ("a-b".to_owned(), b"dash".to_vec()),
            ("a/nested/leaf".to_owned(), vec![b'x'; 70_000]),
            ("a.c".to_owned(), Vec::new()),
        ];
        for i in 0..30 {
            by_bytes.push((
                format!("path/demo/unit-{i:02}/__target__/vci/k{i}/__value"),
                format!("{{\"unit\":{i},\"payload\":\"{}\"}}", "abc".repeat(50)).into_bytes(),
            ));
        }

        let c1 = write_tree_and_commit(
            &u,
            None,
            &[],
            &by_bytes,
            &[],
            "vci: pack root",
            1_700_000_010,
        )
        .unwrap()
        .unwrap();
        run_git(dir, &["update-ref", "refs/meta/local/main", &c1]);

        // Verify packfile was created and passes git fsck + git verify-pack.
        let pack_dir = dir.join(".git/objects/pack");
        let idx_files: Vec<_> = std::fs::read_dir(&pack_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "idx"))
            .collect();
        assert_eq!(
            idx_files.len(),
            1,
            "expected 1 mini-pack, got {idx_files:?}"
        );
        run_git(dir, &["verify-pack", "-v", idx_files[0].to_str().unwrap()]);
        run_git(dir, &["fsck", "--full", "--strict"]);

        // Verify commit_ls_tree_recursive matches git ls-tree byte-for-byte.
        let (tree_oid, listing) = commit_ls_tree_recursive(&u, &c1).unwrap();
        let git_tree = run_git(dir, &["rev-parse", &format!("{c1}^{{tree}}")]);
        assert_eq!(tree_oid, git_tree);
        let git_listing = run_git_bytes(dir, &["ls-tree", "-r", "-z", "--full-tree", &tree_oid]);
        assert_eq!(listing, git_listing);

        // Verify all blobs are in packs and pack_dir_signature changes when pack changes.
        let blob_oid = run_git(dir, &["rev-parse", &format!("{c1}:a/nested/leaf")]);
        let set: BTreeSet<String> = [blob_oid.clone()].into_iter().collect();
        assert_eq!(all_objects_in_packs(&u, &set), Some(true));
        let sig1 = pack_dir_signature(&u).unwrap();

        // Remove entries and verify empty subtrees are pruned and git fsck still passes.
        let removed: Vec<String> = (0..25)
            .map(|i| format!("path/demo/unit-{i:02}/__target__/vci/k{i}/__value"))
            .chain(std::iter::once("a/nested/leaf".to_owned()))
            .collect();
        let c2 = write_tree_and_commit(
            &u,
            Some(&c1),
            &[],
            &[],
            &removed,
            "vci: prune",
            1_700_000_020,
        )
        .unwrap()
        .unwrap();
        run_git(dir, &["update-ref", "refs/meta/local/main", &c2]);
        run_git(dir, &["fsck", "--full", "--strict"]);

        let (_, listing2) = commit_ls_tree_recursive(&u, &c2).unwrap();
        let git_listing2 = run_git_bytes(dir, &["ls-tree", "-r", "-z", "--full-tree", &c2]);
        assert_eq!(listing2, git_listing2);
        assert_eq!(
            push_missing_objects(&u, &c2, Some(&c1)),
            Some(BTreeSet::new())
        );
        assert_eq!(push_missing_objects(&u, &c1, None), Some(BTreeSet::new()));

        // A loose-only object must return Some(false) for all_objects_in_packs.
        std::fs::write(dir.join("loose-only.txt"), b"only loose bytes").unwrap();
        let loose_oid = run_git(dir, &["hash-object", "-w", "loose-only.txt"]);
        let loose_set: BTreeSet<String> = [loose_oid].into_iter().collect();
        assert_eq!(all_objects_in_packs(&u, &loose_set), Some(false));

        // Signature must change after adding a new pack (repack).
        run_git(dir, &["repack", "-adq"]);
        let sig2 = pack_dir_signature(&u).unwrap();
        assert_ne!(sig1, sig2);
    }

    #[test]
    fn blob_reader_tree_lookup_present_sizes_small_and_rev_list_count_match_git() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let u = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        run_git(dir, &["init", "-q", "-b", "main"]);
        run_git(dir, &["config", "user.name", "t"]);
        run_git(dir, &["config", "user.email", "t@e"]);

        std::fs::create_dir_all(dir.join("a/b/c")).unwrap();
        std::fs::write(dir.join("a/b/c/small.txt"), b"tiny").unwrap();
        std::fs::write(dir.join("a/b/c/big.txt"), vec![b'x'; 256]).unwrap();
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-q", "-m", "c1"]);
        let c1 = run_git(dir, &["rev-parse", "HEAD"]);

        // Create a branch + merge commit to verify DAG dedup in rev_list_count.
        run_git(dir, &["checkout", "-q", "-b", "side"]);
        std::fs::write(dir.join("side.txt"), b"side").unwrap();
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-q", "-m", "side1"]);
        run_git(dir, &["checkout", "-q", "main"]);
        std::fs::write(dir.join("main2.txt"), b"main2").unwrap();
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-q", "-m", "main2"]);
        run_git(dir, &["merge", "-q", "--no-ff", "-m", "merge", "side"]);
        let head = run_git(dir, &["rev-parse", "HEAD"]);

        let git_count: u64 = run_git(dir, &["rev-list", "--count", &head])
            .parse()
            .unwrap();
        assert_eq!(rev_list_count(&u, &head), Some(git_count));
        assert_eq!(rev_list_count(&u, &c1), Some(1));

        let small_oid = run_git(dir, &["rev-parse", &format!("{head}:a/b/c/small.txt")]);
        let big_oid = run_git(dir, &["rev-parse", &format!("{head}:a/b/c/big.txt")]);
        let missing_oid = "0".repeat(40);

        let mut reader = BlobReader::open(&u).expect("open BlobReader");
        let root_tree = reader.commit_tree_id(&head).expect("commit_tree_id");
        assert_eq!(
            reader.lookup_blob_in_tree(root_tree, "a/b/c/small.txt"),
            Some(Some(small_oid.clone()))
        );
        assert_eq!(
            reader.lookup_blob_in_tree(root_tree, "a/b/c/big.txt"),
            Some(Some(big_oid.clone()))
        );
        assert_eq!(
            reader.lookup_blob_in_tree(root_tree, "a/b/c/nope.txt"),
            Some(None)
        );
        assert_eq!(reader.lookup_blob_in_tree(root_tree, "a/b"), Some(None));
        assert_eq!(reader.has_blob(&small_oid), Some(true));
        assert_eq!(reader.has_blob(&missing_oid), Some(false));

        let want: BTreeSet<String> = [small_oid.clone(), big_oid.clone(), missing_oid.clone()]
            .into_iter()
            .collect();
        let blobs = reader.read_blobs(&want).expect("read_blobs");
        assert_eq!(blobs.get(&small_oid).map(Vec::as_slice), Some(&b"tiny"[..]));
        assert_eq!(blobs.get(&big_oid).map(Vec::len), Some(256));
        assert!(!blobs.contains_key(&missing_oid));

        let PresentAndSmall {
            sizes,
            small: small_read,
        } = present_sizes_and_read_small(&u, &want, 16).expect("present_sizes_and_read_small");
        assert_eq!(sizes.get(&small_oid), Some(&4));
        assert_eq!(sizes.get(&big_oid), Some(&256));
        assert!(!sizes.contains_key(&missing_oid));
        assert_eq!(
            small_read.get(&small_oid).map(Vec::as_slice),
            Some(&b"tiny"[..])
        );
        assert!(!small_read.contains_key(&big_oid));
    }

    #[test]
    fn repo_id_cache_hit_short_circuit_merges_and_bounds() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("f.txt"), "0\n").unwrap();
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-q", "-m", "c0"]);
        let root1 = run_git(dir, &["rev-parse", "HEAD"]);
        for i in 1..=10 {
            std::fs::write(dir.join("f.txt"), format!("{i}\n")).unwrap();
            run_git(dir, &["commit", "-q", "-am", &format!("c{i}")]);
        }
        let c10 = run_git(dir, &["rev-parse", "HEAD"]);
        let u = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        let cache_path = dir.join(".git/vci/repo-id");

        // Cold walk reads all 11 commits and populates the on-disk cache.
        assert!(!cache_path.exists());
        assert_eq!(repo_id(&u), Some(Ok(root1.clone())));
        assert!(cache_path.exists());
        let entries = read_repo_id_cache(&cache_path);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.to_hex().to_string(), c10);
        assert_eq!(entries[0].1.to_hex().to_string(), root1);

        // Direct hit: same HEAD returns cached root without rewriting.
        assert_eq!(repo_id(&u), Some(Ok(root1.clone())));

        // New commit on top of cached HEAD short-circuits after reading only 1 commit.
        std::fs::write(dir.join("f.txt"), "11\n").unwrap();
        run_git(dir, &["commit", "-q", "-am", "c11"]);
        let c11 = run_git(dir, &["rev-parse", "HEAD"]);
        {
            let gix_r = open_isolated(dir).unwrap();
            let cache_map: HashMap<_, _> = read_repo_id_cache(&cache_path).into_iter().collect();
            let head_id = gix::ObjectId::from_hex(c11.as_bytes()).unwrap();
            let mut buf = Vec::new();
            let (got_root, commits_read) =
                walk_min_root_counted(&gix_r, &gix_r.objects, head_id, &cache_map, &mut buf)
                    .unwrap();
            assert_eq!(got_root.to_hex().to_string(), root1);
            assert_eq!(
                commits_read, 1,
                "new commit above cached parent must read only 1 commit"
            );
        }
        assert_eq!(repo_id(&u), Some(Ok(root1.clone())));

        // Merge with an uncached unrelated history (disjoint root):
        // must still walk the uncached side to its root and return min(root1, root2),
        // without re-walking the cached 12-commit main history.
        run_git(dir, &["checkout", "-q", "--orphan", "other"]);
        run_git(dir, &["rm", "-rfq", "."]);
        std::fs::write(dir.join("o.txt"), "o0\n").unwrap();
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-q", "-m", "other-root"]);
        let root2 = run_git(dir, &["rev-parse", "HEAD"]);
        std::fs::write(dir.join("o.txt"), "o1\n").unwrap();
        run_git(dir, &["commit", "-q", "-am", "other-1"]);
        run_git(dir, &["checkout", "-q", "main"]);
        run_git(
            dir,
            &[
                "merge",
                "-q",
                "--allow-unrelated-histories",
                "-m",
                "join-two",
                "other",
            ],
        );
        let merge_head = run_git(dir, &["rev-parse", "HEAD"]);
        let expected_min = std::cmp::min(root1.clone(), root2.clone());
        {
            let gix_r = open_isolated(dir).unwrap();
            let cache_map: HashMap<_, _> = read_repo_id_cache(&cache_path).into_iter().collect();
            let head_id = gix::ObjectId::from_hex(merge_head.as_bytes()).unwrap();
            let mut buf = Vec::new();
            let (got_root, commits_read) =
                walk_min_root_counted(&gix_r, &gix_r.objects, head_id, &cache_map, &mut buf)
                    .unwrap();
            assert_eq!(got_root.to_hex().to_string(), expected_min);
            assert_eq!(
                commits_read, 3,
                "merge commit + 2 uncached orphan commits = 3 reads (cached main side skipped)"
            );
        }
        assert_eq!(repo_id(&u), Some(Ok(expected_min.clone())));

        // Octopus merge with a third unrelated history: still computes min across all 3 roots.
        run_git(dir, &["checkout", "-q", "--orphan", "third"]);
        run_git(dir, &["rm", "-rfq", "."]);
        std::fs::write(dir.join("t.txt"), "t0\n").unwrap();
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-q", "-m", "third-root"]);
        let root3 = run_git(dir, &["rev-parse", "HEAD"]);
        run_git(dir, &["checkout", "-q", "main"]);
        run_git(
            dir,
            &[
                "merge",
                "-q",
                "--allow-unrelated-histories",
                "-m",
                "join-three",
                "third",
            ],
        );
        let expected_min3 = std::cmp::min(expected_min, root3);
        let git_expected = run_git(dir, &["rev-list", "--max-parents=0", "HEAD"])
            .lines()
            .min()
            .unwrap()
            .to_owned();
        assert_eq!(expected_min3, git_expected);
        assert_eq!(repo_id(&u), Some(Ok(expected_min3.clone())));

        // Cache size stays bounded at REPO_ID_CACHE_MAX_ENTRIES.
        for i in 0..(REPO_ID_CACHE_MAX_ENTRIES + 5) {
            std::fs::write(dir.join("f.txt"), format!("cap-{i}\n")).unwrap();
            run_git(dir, &["commit", "-q", "-am", &format!("cap-{i}")]);
            assert_eq!(repo_id(&u), Some(Ok(expected_min3.clone())));
        }
        let bounded = read_repo_id_cache(&cache_path);
        assert_eq!(bounded.len(), REPO_ID_CACHE_MAX_ENTRIES);
        assert_eq!(
            bounded[0].0.to_hex().to_string(),
            run_git(dir, &["rev-parse", "HEAD"])
        );
    }

    #[test]
    fn repo_id_cache_corrupted_file_and_bypass_conditions() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("a.txt"), "v1\n").unwrap();
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-q", "-m", "root"]);
        let root_oid = run_git(dir, &["rev-parse", "HEAD"]);
        std::fs::write(dir.join("a.txt"), "v2\n").unwrap();
        run_git(dir, &["commit", "-q", "-am", "second"]);
        let head_oid = run_git(dir, &["rev-parse", "HEAD"]);
        let u = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        let cache_path = dir.join(".git/vci/repo-id");
        std::fs::create_dir_all(cache_path.parent().unwrap()).unwrap();

        // Corrupted cache variants: binary garbage, bad version, truncated hex, conflicting key.
        let bad_cases: &[&[u8]] = &[
            b"\xff\xfe\x00not-utf8",
            b"v99\n",
            b"v1\nnot-a-hex-line\n",
            &format!("v1\n{} {}\n", head_oid.to_uppercase(), root_oid).into_bytes(),
            &format!("v1\n{head_oid} {root_oid}\n{head_oid} {}\n", "a".repeat(40)).into_bytes(),
        ];
        for &payload in bad_cases {
            std::fs::write(&cache_path, payload).unwrap();
            assert_eq!(read_repo_id_cache(&cache_path), Vec::new());
            assert_eq!(repo_id(&u), Some(Ok(root_oid.clone())));
            let repaired = read_repo_id_cache(&cache_path);
            assert_eq!(repaired.len(), 1);
            assert_eq!(repaired[0].0.to_hex().to_string(), head_oid);
            assert_eq!(repaired[0].1.to_hex().to_string(), root_oid);
        }

        // Grafts bypass cache and return None (git fallback).
        let grafts = dir.join(".git/info/grafts");
        std::fs::write(&grafts, format!("{head_oid}\n")).unwrap();
        assert_eq!(repo_id(&u), None);
        std::fs::remove_file(&grafts).unwrap();
        assert_eq!(repo_id(&u), Some(Ok(root_oid.clone())));

        // Replace refs (loose and packed) bypass cache and return None (git fallback).
        run_git(dir, &["replace", &head_oid, &root_oid]);
        assert_eq!(repo_id(&u), None);
        run_git(dir, &["pack-refs", "--all"]);
        assert_eq!(repo_id(&u), None);
        run_git(dir, &["replace", "-d", &head_oid]);
        assert_eq!(repo_id(&u), Some(Ok(root_oid.clone())));

        // Shallow file bypasses cache when non-empty, works when empty or absent.
        let shallow = dir.join(".git/shallow");
        std::fs::write(&shallow, format!("{head_oid}\n")).unwrap();
        assert_eq!(repo_id(&u), None);
        std::fs::write(&shallow, b"").unwrap();
        assert_eq!(repo_id(&u), Some(Ok(root_oid)));
        std::fs::remove_file(&shallow).unwrap();
    }

    #[test]
    fn repo_id_fast_cache_hit_cases_and_bypasses() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("f.txt"), "root\n").unwrap();
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-q", "-m", "root"]);
        let root_oid = run_git(dir, &["rev-parse", "HEAD"]);
        std::fs::write(dir.join("f.txt"), "child\n").unwrap();
        run_git(dir, &["commit", "-q", "-am", "child"]);
        let head_oid = run_git(dir, &["rev-parse", "HEAD"]);
        let git_dir = dir.join(".git");
        let u = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        let mem = std::sync::Mutex::new(None);

        // Cold cache: fast path misses and falls through.
        assert_eq!(repo_id_fast_cache_hit(&git_dir, &git_dir, &mem), None);

        // Populate on-disk cache via repo_id().
        assert_eq!(repo_id(&u), Some(Ok(root_oid.clone())));

        // Loose branch ref hits on-disk cache and populates mem_cache.
        assert_eq!(
            repo_id_fast_cache_hit(&git_dir, &git_dir, &mem),
            Some(root_oid.clone())
        );
        assert!(mem.lock().unwrap().is_some());

        // Packed branch ref (no loose ref file) hits after clearing mem_cache.
        run_git(dir, &["pack-refs", "--all"]);
        *mem.lock().unwrap() = None;
        assert_eq!(
            repo_id_fast_cache_hit(&git_dir, &git_dir, &mem),
            Some(root_oid.clone())
        );

        // Detached HEAD hits after clearing mem_cache.
        run_git(dir, &["checkout", "-q", "--detach", &head_oid]);
        *mem.lock().unwrap() = None;
        assert_eq!(
            repo_id_fast_cache_hit(&git_dir, &git_dir, &mem),
            Some(root_oid.clone())
        );
        run_git(dir, &["checkout", "-q", "main"]);

        // Shallow, grafts, loose/packed replace refs, and reftable all bypass fast path.
        let shallow = git_dir.join("shallow");
        std::fs::write(&shallow, format!("{head_oid}\n")).unwrap();
        assert_eq!(repo_id_fast_cache_hit(&git_dir, &git_dir, &mem), None);
        std::fs::remove_file(&shallow).unwrap();

        let grafts = git_dir.join("info/grafts");
        std::fs::write(&grafts, format!("{head_oid}\n")).unwrap();
        assert_eq!(repo_id_fast_cache_hit(&git_dir, &git_dir, &mem), None);
        std::fs::remove_file(&grafts).unwrap();

        run_git(dir, &["replace", &head_oid, &root_oid]);
        assert_eq!(repo_id_fast_cache_hit(&git_dir, &git_dir, &mem), None);
        run_git(dir, &["pack-refs", "--all"]);
        assert_eq!(repo_id_fast_cache_hit(&git_dir, &git_dir, &mem), None);
        run_git(dir, &["replace", "-d", &head_oid]);
        assert_eq!(
            repo_id_fast_cache_hit(&git_dir, &git_dir, &mem),
            Some(root_oid.clone())
        );

        let reftable = git_dir.join("reftable");
        std::fs::create_dir(&reftable).unwrap();
        assert_eq!(repo_id_fast_cache_hit(&git_dir, &git_dir, &mem), None);
        std::fs::remove_dir(&reftable).unwrap();
        assert_eq!(
            repo_id_fast_cache_hit(&git_dir, &git_dir, &mem),
            Some(root_oid)
        );
    }

    #[test]
    fn fast_sha1_matches_gix_across_vectors_lengths_and_chunks() {
        let gix_sha1 = |data: &[u8]| {
            let mut h = gix::hash::hasher(gix::hash::Kind::Sha1);
            h.update(data);
            h.try_finalize().unwrap()
        };

        // NIST FIPS 180-4 test vectors + empty git blob.
        let vectors: &[(&[u8], &str)] = &[
            (b"", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            (b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
            ),
            (b"blob 0\0", "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"),
        ];
        assert_eq!(
            sha1_blob_bytes(b"").unwrap(),
            EMPTY_BLOB_ID,
            "EMPTY_BLOB_ID constant must match git empty blob"
        );
        for &(input, expected_hex) in vectors {
            let got = sha1_bytes(input).unwrap();
            assert_eq!(got.to_hex().to_string(), expected_hex);
            assert_eq!(got, gix_sha1(input));
        }

        // Every length 0..=260 covers all padding boundaries (55, 56, 63, 64, 65, 119, 120, 128).
        let mut pattern = vec![0u8; 260];
        for (i, b) in pattern.iter_mut().enumerate() {
            *b = ((i * 131 + 17) & 0xff) as u8;
        }
        for len in 0..=260 {
            let slice = &pattern[..len];
            assert_eq!(sha1_bytes(slice).unwrap(), gix_sha1(slice), "len={len}");
            assert_eq!(
                sha1_blob_bytes(slice).unwrap(),
                {
                    let mut h = gix::hash::hasher(gix::hash::Kind::Sha1);
                    h.update(format!("blob {len}\0").as_bytes());
                    h.update(slice);
                    h.try_finalize().unwrap()
                },
                "blob len={len}"
            );
        }

        // Chunked streaming across odd chunk sizes on a 200 KiB payload.
        let mut big = vec![0u8; 200 * 1024 + 13];
        for (i, b) in big.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(37) ^ (i >> 8)) & 0xff) as u8;
        }
        let want_big = gix_sha1(&big);
        assert_eq!(sha1_bytes(&big).unwrap(), want_big);
        for chunk_size in [1usize, 7, 63, 64, 65, 4093, 65536] {
            let mut h = FastSha1::new();
            for chunk in big.chunks(chunk_size) {
                h.update(chunk);
            }
            assert_eq!(h.finalize().unwrap(), want_big, "chunk_size={chunk_size}");
        }
    }

    #[test]
    fn is_dirty_edge_cases_staged_touch_empty_racy_and_parallel_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("large");
        std::fs::create_dir_all(&dir).unwrap();
        run_git(&dir, &["init", "-q", "-b", "main"]);
        let u = Utf8PathBuf::from_path_buf(dir.clone()).unwrap();

        // Build > 80 tracked files across nested dirs (including hyphen/underscore
        // sibling names around directory prefixes, empty files, and executables)
        // so parallel Phase 2 + Phase 3 + parallel SHA-1 paths are all exercised.
        std::fs::write(dir.join(".gitignore"), "*.tmp\nignored_sub/\n").unwrap();
        std::fs::write(dir.join("pkg-extra.txt"), "hyphen before slash\n").unwrap();
        std::fs::write(dir.join("pkg_after.txt"), "underscore after slash\n").unwrap();
        std::fs::write(dir.join("empty.txt"), "").unwrap();
        for g in 0..8 {
            let sub = dir.join(format!("pkg/g{g}/nested"));
            std::fs::create_dir_all(&sub).unwrap();
            for f in 0..10 {
                let name = format!("file_{f:02}.txt");
                let body = if f == 0 {
                    String::new() // 0-byte tracked file in each dir
                } else {
                    format!("group={g} file={f} {}\n", "x".repeat(f * 500))
                };
                std::fs::write(sub.join(name), body).unwrap();
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let script = dir.join("pkg/run.sh");
            std::fs::write(&script, "#!/bin/sh\necho ok\n").unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::os::unix::fs::symlink("pkg-extra.txt", dir.join("pkg/link.txt")).unwrap();
        }
        run_git(&dir, &["add", "."]);
        run_git(&dir, &["commit", "-q", "-m", "seed large tree"]);

        // Wait >15ms and refresh index so entries become non-racy.
        std::thread::sleep(std::time::Duration::from_millis(20));
        run_git(&dir, &["status", "--porcelain"]);
        assert_is_dirty_parity(&dir, "large tree clean");

        // 1. Touching tracked files (changing mtime/ctime without changing content)
        // must NOT false-positive as dirty!
        #[cfg(unix)]
        {
            for path in [
                dir.join("pkg-extra.txt"),
                dir.join("empty.txt"),
                dir.join("pkg/g3/nested/file_05.txt"),
            ] {
                let st = Command::new("touch").arg(&path).status().unwrap();
                assert!(st.success());
            }
            assert_is_dirty_parity(&dir, "touched clean files");
        }

        // 2. Empty file edited to non-empty -> dirty; restored to empty -> clean.
        std::fs::write(dir.join("empty.txt"), "now-non-empty").unwrap();
        assert_is_dirty_parity(&dir, "empty file made non-empty");
        std::fs::write(dir.join("empty.txt"), "").unwrap();
        assert_is_dirty_parity(&dir, "empty file restored");

        // 3. Non-empty file truncated to 0 bytes -> dirty; restored -> clean.
        std::fs::write(dir.join("pkg-extra.txt"), "").unwrap();
        assert_is_dirty_parity(&dir, "non-empty file truncated to 0");
        std::fs::write(dir.join("pkg-extra.txt"), "hyphen before slash\n").unwrap();
        assert_is_dirty_parity(&dir, "truncated file restored");

        // 4. Staged modification, staged deletion, staged rename (`git mv`),
        // and invalidated root cache-tree with clean index (`git reset HEAD`).
        std::fs::write(dir.join("pkg/g1/nested/file_02.txt"), "staged-mod\n").unwrap();
        run_git(&dir, &["add", "pkg/g1/nested/file_02.txt"]);
        assert_is_dirty_parity(&dir, "staged modification");
        run_git(
            &dir,
            &["checkout", "-q", "HEAD", "--", "pkg/g1/nested/file_02.txt"],
        );
        // Root cache-tree is now invalidated while sibling subtrees remain cached.
        assert_is_dirty_parity(&dir, "clean with invalidated root cache-tree");

        run_git(&dir, &["mv", "pkg-extra.txt", "pkg-renamed.txt"]);
        assert_is_dirty_parity(&dir, "staged rename");
        run_git(&dir, &["mv", "pkg-renamed.txt", "pkg-extra.txt"]);
        assert_is_dirty_parity(&dir, "after reverting rename");

        run_git(&dir, &["rm", "-q", "pkg_after.txt"]);
        assert_is_dirty_parity(&dir, "staged deletion");
        run_git(&dir, &["checkout", "-q", "HEAD", "--", "pkg_after.txt"]);
        assert_is_dirty_parity(&dir, "after restoring staged deletion");

        // 5. Staged executable-bit change (`git update-index --chmod=+x`).
        run_git(&dir, &["update-index", "--chmod=+x", "pkg-extra.txt"]);
        assert_is_dirty_parity(&dir, "staged chmod +x");
        run_git(&dir, &["update-index", "--chmod=-x", "pkg-extra.txt"]);
        assert_is_dirty_parity(&dir, "after reverting staged chmod");

        // 6. Ignored dir + untracked file inside nested tracked dir.
        std::fs::create_dir_all(dir.join("ignored_sub/deep")).unwrap();
        std::fs::write(dir.join("ignored_sub/deep/a.txt"), "ignored\n").unwrap();
        std::fs::write(dir.join("pkg/g4/nested/scratch.tmp"), "ignored\n").unwrap();
        assert_is_dirty_parity(&dir, "ignored files in large tree");
        std::fs::write(dir.join("pkg/g4/nested/untracked.txt"), "u\n").unwrap();
        assert_is_dirty_parity(&dir, "untracked file deep in large tree");
        std::fs::remove_file(dir.join("pkg/g4/nested/untracked.txt")).unwrap();
        assert_is_dirty_parity(&dir, "removed deep untracked file");

        // 7. Tracked directory replaced with deleted subdir -> dirty.
        std::fs::remove_dir_all(dir.join("pkg/g7")).unwrap();
        assert_is_dirty_parity(&dir, "deleted tracked directory");
        run_git(&dir, &["checkout", "-q", "HEAD", "--", "pkg/g7"]);
        assert_is_dirty_parity(&dir, "restored tracked directory");

        // 8. `core.filemode = false` falls back to `None`.
        run_git(&dir, &["config", "core.filemode", "false"]);
        assert_eq!(is_dirty(&u), None, "core.filemode=false must fall back");
        run_git(&dir, &["config", "--unset", "core.filemode"]);
        assert_is_dirty_parity(&dir, "after unsetting core.filemode");

        // 9. Fresh clone (racy-git entries) clean & dirty.
        let clone_dir = tmp.path().join("fresh_clone");
        run_git(
            tmp.path(),
            &[
                "clone",
                "-q",
                dir.to_str().unwrap(),
                clone_dir.to_str().unwrap(),
            ],
        );
        assert_is_dirty_parity(&clone_dir, "fresh clone clean");
        // Same-second, same-size racy edit on fresh clone must be detected!
        std::fs::write(clone_dir.join("pkg-extra.txt"), "HYPHEN before slash\n").unwrap();
        assert_is_dirty_parity(&clone_dir, "fresh clone racy same-size edit");
        std::fs::write(clone_dir.join("pkg-extra.txt"), "hyphen before slash\n").unwrap();
        assert_is_dirty_parity(&clone_dir, "fresh clone reverted edit");

        // 10. `cp -a` copy (every inode & ctime differs from `.git/index`,
        // forcing parallel SHA-1 hash of every tracked regular file).
        #[cfg(unix)]
        {
            let copy_dir = tmp.path().join("cp_a_copy");
            let st = Command::new("cp")
                .args([
                    "-a",
                    clone_dir.to_str().unwrap(),
                    copy_dir.to_str().unwrap(),
                ])
                .status()
                .unwrap();
            assert!(st.success());
            assert_is_dirty_parity(&copy_dir, "cp -a copy clean");
            std::fs::write(copy_dir.join("pkg/g5/nested/file_09.txt"), "dirty\n").unwrap();
            assert_is_dirty_parity(&copy_dir, "cp -a copy dirty");
            run_git(
                &copy_dir,
                &["checkout", "-q", "--", "pkg/g5/nested/file_09.txt"],
            );
            assert_is_dirty_parity(&copy_dir, "cp -a copy restored");

            // 11. Corrupted `.git/index` trailing SHA-1 checksum falls back to `None`.
            let idx_path = copy_dir.join(".git/index");
            let mut idx_bytes = std::fs::read(&idx_path).unwrap();
            let last = idx_bytes.len() - 1;
            idx_bytes[last] ^= 0xff;
            std::fs::write(&idx_path, &idx_bytes).unwrap();
            let copy_u = Utf8PathBuf::from_path_buf(copy_dir).unwrap();
            assert_eq!(
                is_dirty(&copy_u),
                None,
                "corrupted index checksum must fall back to git"
            );
        }
    }

    #[test]
    fn xdg_repo_id_cache_hits_mirrors_recovers_and_rejects_unsafe_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let xdg_dir = tmp.path().join("xdg-cache");
        let xdg_file = xdg_dir.join("vci").join("repo-id");

        // 1. Path resolution safety: rejects relative, in-worktree, in-git-dir.
        let repo_a = tmp.path().join("repo-a");
        std::fs::create_dir_all(&repo_a).unwrap();
        run_git(&repo_a, &["init", "-q", "-b", "main"]);
        run_git(&repo_a, &["config", "user.email", "t@e"]);
        run_git(&repo_a, &["config", "user.name", "T"]);
        std::fs::write(repo_a.join("f.txt"), "root\n").unwrap();
        run_git(&repo_a, &["add", "."]);
        run_git(&repo_a, &["commit", "-q", "-m", "root"]);
        let root_oid = run_git(&repo_a, &["rev-parse", "HEAD"]);
        std::fs::write(repo_a.join("f.txt"), "second\n").unwrap();
        run_git(&repo_a, &["commit", "-q", "-am", "second"]);
        let head_oid = run_git(&repo_a, &["rev-parse", "HEAD"]);

        let common_a = repo_a.join(".git");
        assert_eq!(
            xdg_repo_id_cache_path_from(
                Some(std::ffi::OsStr::new("relative/cache")),
                None,
                &common_a,
                Some(&common_a),
            ),
            None,
            "relative XDG_CACHE_HOME must be rejected"
        );
        assert_eq!(
            xdg_repo_id_cache_path_from(Some(repo_a.as_os_str()), None, &common_a, Some(&common_a),),
            None,
            "XDG_CACHE_HOME inside worktree must be rejected"
        );
        assert_eq!(
            xdg_repo_id_cache_path_from(
                Some(common_a.as_os_str()),
                None,
                &common_a,
                Some(&common_a),
            ),
            None,
            "XDG_CACHE_HOME inside .git must be rejected"
        );
        assert_eq!(
            xdg_repo_id_cache_path_from(
                Some(xdg_dir.as_os_str()),
                None,
                &common_a,
                Some(&common_a),
            ),
            Some(xdg_file.clone())
        );

        // 2. Miss on repo A populates both local and XDG caches.
        let gix_a = open_isolated(&repo_a).unwrap();
        let mem_a = std::sync::Mutex::new(None);
        assert_eq!(
            repo_id_in_repo_with_xdg(&gix_a, Some(&mem_a), Some(&xdg_file)),
            Some(Ok(root_oid.clone()))
        );
        assert!(common_a.join("vci/repo-id").exists());
        assert!(xdg_file.exists());

        // 3. Fresh clone B hits XDG directly with ZERO writes to B's `.git/vci/repo-id`.
        let repo_b = tmp.path().join("repo-b");
        run_git(
            tmp.path(),
            &[
                "clone",
                "-q",
                repo_a.to_str().unwrap(),
                repo_b.to_str().unwrap(),
            ],
        );
        let common_b = repo_b.join(".git");
        let mem_b = std::sync::Mutex::new(None);
        assert!(!common_b.join("vci/repo-id").exists());
        assert_eq!(
            repo_id_fast_cache_hit_with_xdg(&common_b, &common_b, &mem_b, Some(&xdg_file)),
            Some(root_oid.clone())
        );
        assert!(
            !common_b.join("vci/repo-id").exists(),
            "XDG fast hit on fresh clone must not create local .git/vci/repo-id"
        );
        // Full path also hits XDG with zero writes to B's local cache.
        let gix_b = open_isolated(&repo_b).unwrap();
        *mem_b.lock().unwrap() = None;
        assert_eq!(
            repo_id_in_repo_with_xdg(&gix_b, Some(&mem_b), Some(&xdg_file)),
            Some(Ok(root_oid.clone()))
        );
        assert!(!common_b.join("vci/repo-id").exists());

        // 4. Corrupt XDG fails closed, falls back to local on A, and heals XDG.
        std::fs::write(&xdg_file, b"corrupt-header\nnot-an-oid\n").unwrap();
        *mem_a.lock().unwrap() = None;
        assert_eq!(
            repo_id_fast_cache_hit_with_xdg(&common_a, &common_a, &mem_a, Some(&xdg_file)),
            Some(root_oid.clone())
        );
        let healed = read_repo_id_cache_bounded(&xdg_file, XDG_REPO_ID_CACHE_MAX_ENTRIES);
        assert_eq!(healed.len(), 1);
        assert_eq!(healed[0].0.to_hex().to_string(), head_oid);
        assert_eq!(healed[0].1.to_hex().to_string(), root_oid);

        // 5. Shallow clone bypasses XDG even when its HEAD OID is present in XDG!
        let shallow_c = tmp.path().join("shallow-c");
        run_git(
            tmp.path(),
            &[
                "clone",
                "-q",
                "--depth=1",
                &format!("file://{}", repo_a.display()),
                shallow_c.to_str().unwrap(),
            ],
        );
        let common_c = shallow_c.join(".git");
        let mem_c = std::sync::Mutex::new(None);
        assert_eq!(
            repo_id_fast_cache_hit_with_xdg(&common_c, &common_c, &mem_c, Some(&xdg_file)),
            None,
            "shallow clone must bypass XDG fast cache hit"
        );
        let gix_c = open_isolated(&shallow_c).unwrap();
        assert_eq!(
            repo_id_in_repo_with_xdg(&gix_c, Some(&mem_c), Some(&xdg_file)),
            None,
            "shallow clone must bypass XDG and fall back to git rev-list"
        );
        // XDG must remain unpolluted by the shallow clone's shallow root.
        let after_shallow = read_repo_id_cache_bounded(&xdg_file, XDG_REPO_ID_CACHE_MAX_ENTRIES);
        assert_eq!(after_shallow[0].1.to_hex().to_string(), root_oid);

        // 6. Bounded eviction at XDG_REPO_ID_CACHE_MAX_ENTRIES (256).
        let mut seed = Vec::new();
        for i in 0..(XDG_REPO_ID_CACHE_MAX_ENTRIES + 20) {
            let h = gix::ObjectId::from_hex(format!("{i:040x}").as_bytes()).unwrap();
            let r = gix::ObjectId::from_hex(format!("{:040x}", i + 1000).as_bytes()).unwrap();
            seed.push((h, r));
        }
        let newest_h =
            gix::ObjectId::from_hex(b"ffffffffffffffffffffffffffffffffffffffff").unwrap();
        let newest_r =
            gix::ObjectId::from_hex(b"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee").unwrap();
        write_repo_id_cache_bounded(
            &xdg_file,
            newest_h,
            newest_r,
            &seed,
            XDG_REPO_ID_CACHE_MAX_ENTRIES,
        );
        let bounded = read_repo_id_cache_bounded(&xdg_file, XDG_REPO_ID_CACHE_MAX_ENTRIES);
        assert_eq!(bounded.len(), XDG_REPO_ID_CACHE_MAX_ENTRIES);
        assert_eq!(bounded[0], (newest_h, newest_r));
    }

    #[test]
    fn incremental_push_diff_and_write_tree_with_parent_override() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("repo");
        std::fs::create_dir_all(&dir).unwrap();
        run_git(&dir, &["init", "-q", "-b", "main"]);
        run_git(&dir, &["config", "user.email", "t@e"]);
        run_git(&dir, &["config", "user.name", "T"]);
        std::fs::write(dir.join("seed.txt"), "seed\n").unwrap();
        run_git(&dir, &["add", "."]);
        run_git(&dir, &["commit", "-q", "-m", "seed"]);
        let u = Utf8PathBuf::from_path_buf(dir.clone()).unwrap();

        let c1 = write_tree_and_commit(
            &u,
            None,
            &[],
            &[
                ("project/a/__value".to_owned(), b"\"v1\"".to_vec()),
                ("project/b/__value".to_owned(), b"\"v2\"".to_vec()),
            ],
            &[],
            "c1",
            1_700_000_001,
        )
        .unwrap()
        .unwrap();
        let c2 = write_tree_and_commit(
            &u,
            Some(&c1),
            &[],
            &[("project/c/__value".to_owned(), b"\"v3\"".to_vec())],
            &[],
            "c2",
            1_700_000_002,
        )
        .unwrap()
        .unwrap();
        // Write c3 starting from c2's tree, but parented directly on c1!
        let c3 = write_tree_and_commit_with_parent(
            &u,
            Some(&c2),
            Some(&c1),
            &[],
            &[(
                "project/__tombstones/b/__deleted".to_owned(),
                b"{\"timestamp\":1,\"email\":\"t@e\"}".to_vec(),
            )],
            &["project/b/__value".to_owned()],
            "c3",
            1_700_000_003,
        )
        .unwrap()
        .unwrap();
        let info = commit_info(&u, &c3).unwrap().unwrap();
        assert_eq!(info.parents, vec![c1.clone()]);

        // Single-pass incremental_push_diff_and_missing matches diff_commits_raw + push_missing_objects.
        let (raw, all_present, missing) = incremental_push_diff_and_missing(&u, &c1, &c3).unwrap();
        assert!(all_present);
        assert!(missing.is_empty());
        assert_eq!(raw, diff_commits_raw(&u, Some(&c1), &c3).unwrap());
        assert_eq!(missing, push_missing_objects(&u, &c3, Some(&c1)).unwrap());

        // Merge commits return None (caller falls back cleanly).
        let merge = write_commit(&u, &info.tree, &[&c1, &c2], "merge", 1_700_000_004).unwrap();
        assert!(incremental_push_diff_and_missing(&u, &c1, &merge).is_none());
    }

    #[test]
    fn write_tree_entries_and_commit_with_tree_match_stock_git() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("repo");
        std::fs::create_dir_all(&dir).unwrap();
        run_git(&dir, &["init", "-q", "-b", "main"]);
        run_git(&dir, &["config", "user.email", "t@e"]);
        run_git(&dir, &["config", "user.name", "T"]);
        let u = Utf8PathBuf::from_path_buf(dir.clone()).unwrap();

        let blobs = write_blobs(&u, &[b"hello", b"world", b"exec"]).unwrap();
        let missing_oid = "1111111111111111111111111111111111111111";

        // Build a tree from empty (including a missing blob OID, like blobless clones).
        let t_inproc = write_tree_entries(
            &u,
            None,
            &[
                (b"a/b/__value", "100644", blobs[0].as_str()),
                (b"a/c/bin", "100755", blobs[2].as_str()),
                (b"z/missing/__value", "100644", missing_oid),
            ],
            &[],
        )
        .unwrap();

        // Compare byte-for-byte with stock `git update-index` + `git write-tree --missing-ok`.
        let idx = tmp.path().join("idx1");
        let mut info = Vec::new();
        for (mode, oid, path) in [
            ("100644", blobs[0].as_str(), "a/b/__value"),
            ("100755", blobs[2].as_str(), "a/c/bin"),
            ("100644", missing_oid, "z/missing/__value"),
        ] {
            info.extend_from_slice(format!("{mode} blob {oid}\t{path}\0").as_bytes());
        }
        let mut child = Command::new("git")
            .current_dir(&dir)
            .args(["update-index", "-z", "--index-info"])
            .env("GIT_INDEX_FILE", &idx)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write as _;
        child.stdin.take().unwrap().write_all(&info).unwrap();
        assert!(child.wait().unwrap().success());
        let out = Command::new("git")
            .current_dir(&dir)
            .args(["write-tree", "--missing-ok"])
            .env("GIT_INDEX_FILE", &idx)
            .output()
            .unwrap();
        assert!(out.status.success());
        let t_git = String::from_utf8(out.stdout).unwrap().trim().to_owned();
        assert_eq!(t_inproc, t_git);

        // Update from existing tree: remove `z/missing/__value` (pruning `z/`) and replace `a/b/__value`.
        let t2_inproc = write_tree_entries(
            &u,
            Some(&t_inproc),
            &[(b"a/b/__value", "100644", blobs[1].as_str())],
            &[b"z/missing/__value"],
        )
        .unwrap();
        let c1 = write_commit(&u, &t_inproc, &[], "base\n", 1_700_000_010).unwrap();
        let c2_inproc = write_commit_with_tree(&u, &c1, &t2_inproc).unwrap();

        // Compare `write_commit_with_tree` with stock `git cat-file commit` + `git hash-object`.
        let raw = Command::new("git")
            .current_dir(&dir)
            .args(["cat-file", "commit", &c1])
            .output()
            .unwrap()
            .stdout;
        let rest = raw.splitn(2, |&b| b == b'\n').nth(1).unwrap();
        let mut expected_raw = format!("tree {t2_inproc}\n").into_bytes();
        expected_raw.extend_from_slice(rest);
        let mut ho = Command::new("git")
            .current_dir(&dir)
            .args(["hash-object", "-t", "commit", "--stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        ho.stdin.take().unwrap().write_all(&expected_raw).unwrap();
        let c2_git = String::from_utf8(ho.wait_with_output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_owned();
        assert_eq!(c2_inproc, c2_git);

        // Verify `git fsck --full` passes on reachable commit with present blobs.
        run_git(&dir, &["update-ref", "refs/meta/test", &c2_inproc]);
        let fsck = Command::new("git")
            .current_dir(&dir)
            .args(["fsck", "--full", "--no-progress"])
            .output()
            .unwrap();
        assert!(
            fsck.status.success(),
            "fsck failed: {}",
            String::from_utf8_lossy(&fsck.stderr)
        );
    }

    #[test]
    fn merge_disjoint_and_commit_matches_stock_git_and_detects_conflicts() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("repo");
        std::fs::create_dir_all(&dir).unwrap();
        run_git(&dir, &["init", "-q", "-b", "main"]);
        let u = Utf8PathBuf::from_path_buf(dir.clone()).unwrap();

        // 1. Base with keys a, b, c; local deletes b + writes tombstone + adds d; tip deletes b + writes differing tombstone + adds e.
        let base = write_tree_and_commit(
            &u,
            None,
            &[],
            &[
                ("project/a/__value".to_owned(), b"\"a\"".to_vec()),
                ("project/b/__value".to_owned(), b"\"b\"".to_vec()),
                ("project/c/__value".to_owned(), b"\"c\"".to_vec()),
            ],
            &[],
            "base\n",
            1_700_000_000,
        )
        .unwrap()
        .unwrap();
        let local = write_tree_and_commit(
            &u,
            Some(&base),
            &[],
            &[
                (
                    "project/__tombstones/b/__deleted".to_owned(),
                    b"{\"timestamp\":10,\"email\":\"a@e\"}".to_vec(),
                ),
                ("project/d/__value".to_owned(), b"\"d\"".to_vec()),
            ],
            &["project/b/__value".to_owned()],
            "local\n",
            1_700_000_001,
        )
        .unwrap()
        .unwrap();
        let tip = write_tree_and_commit(
            &u,
            Some(&base),
            &[],
            &[
                (
                    "project/__tombstones/b/__deleted".to_owned(),
                    b"{\"timestamp\":20,\"email\":\"b@e\"}".to_vec(),
                ),
                ("project/e/__value".to_owned(), b"\"e\"".to_vec()),
            ],
            &["project/b/__value".to_owned()],
            "tip\n",
            1_700_000_002,
        )
        .unwrap()
        .unwrap();

        // Merge with linear parent `[tip]` (`for_push` path) -> takes `ours` for tombstone + `e` from `tip` + `d` from `local`.
        let merged_commit = match merge_disjoint_and_commit(
            &u,
            &base,
            &local,
            &tip,
            &[&tip],
            "materialize\n",
            1_700_000_003,
        )
        .unwrap()
        {
            DisjointMergeResult::Merged {
                commit_oid,
                tree_oid,
                tree_eq_local,
                tree_listing,
                ours_delta,
                local_to_merged_diff,
                both_count,
                differing_records,
            } => {
                assert_eq!(both_count, 2);
                assert_eq!(differing_records, 1);
                assert!(!tree_eq_local);
                assert_eq!(commit_tree(&u, &commit_oid).unwrap().unwrap(), tree_oid);
                assert!(
                    tree_listing.is_none(),
                    "non-zero-change disjoint merge should skip full ls-tree walk"
                );
                assert!(!ours_delta.is_empty());
                assert_eq!(
                    local_to_merged_diff,
                    diff_commits_raw(&u, Some(&local), &commit_oid).unwrap()
                );
                commit_oid
            }
            DisjointMergeResult::Conflict { .. } => panic!("expected disjoint merge"),
        };
        let info = commit_info(&u, &merged_commit).unwrap().unwrap();
        assert_eq!(info.parents, vec![tip.clone()]);

        // Verify expected tree matches `write_tree_and_commit` of the exact merged entries.
        let expected_commit = write_tree_and_commit(
            &u,
            Some(&local),
            &[],
            &[("project/e/__value".to_owned(), b"\"e\"".to_vec())],
            &[],
            "expected\n",
            1_700_000_004,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            info.tree,
            commit_tree(&u, &expected_commit).unwrap().unwrap()
        );

        // 2. When `theirs \ ours` is empty, merged tree is literally `local`'s tree.
        let tip_subset = write_tree_and_commit(
            &u,
            Some(&base),
            &[],
            &[(
                "project/__tombstones/b/__deleted".to_owned(),
                b"{\"timestamp\":30,\"email\":\"c@e\"}".to_vec(),
            )],
            &["project/b/__value".to_owned()],
            "tip_subset\n",
            1_700_000_005,
        )
        .unwrap()
        .unwrap();
        let subset_merged = match merge_disjoint_and_commit(
            &u,
            &base,
            &local,
            &tip_subset,
            &[&local, &tip_subset],
            "materialize\n",
            1_700_000_006,
        )
        .unwrap()
        {
            DisjointMergeResult::Merged {
                commit_oid,
                tree_oid,
                tree_eq_local,
                tree_listing,
                ..
            } => {
                assert!(tree_eq_local);
                assert_eq!(
                    tree_listing.as_deref(),
                    ls_tree_recursive(&u, &tree_oid).as_deref()
                );
                commit_oid
            }
            DisjointMergeResult::Conflict { .. } => panic!("expected subset disjoint merge"),
        };
        assert_eq!(
            commit_tree(&u, &subset_merged).unwrap().unwrap(),
            commit_tree(&u, &local).unwrap().unwrap()
        );

        // 3. Conflicting non-tombstone value returns Conflict { differing: 1 }.
        let tip_conflict = write_tree_and_commit(
            &u,
            Some(&base),
            &[],
            &[("project/d/__value".to_owned(), b"\"d-other\"".to_vec())],
            &[],
            "conflict\n",
            1_700_000_007,
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            merge_disjoint_and_commit(
                &u,
                &base,
                &local,
                &tip_conflict,
                &[&local, &tip_conflict],
                "materialize\n",
                1_700_000_008,
            ),
            Some(DisjointMergeResult::Conflict { differing: 1 })
        ));

        // 4. D/F conflict (`x` file vs `x/y` file) returns `None` cleanly for fallback.
        let local_df = write_tree_and_commit(
            &u,
            Some(&base),
            &[],
            &[("x".to_owned(), b"file".to_vec())],
            &[],
            "df1\n",
            1_700_000_009,
        )
        .unwrap()
        .unwrap();
        let tip_df = write_tree_and_commit(
            &u,
            Some(&base),
            &[],
            &[("x/y".to_owned(), b"nested".to_vec())],
            &[],
            "df2\n",
            1_700_000_010,
        )
        .unwrap()
        .unwrap();
        assert!(
            merge_disjoint_and_commit(
                &u,
                &base,
                &local_df,
                &tip_df,
                &[&local_df, &tip_df],
                "materialize\n",
                1_700_000_011,
            )
            .is_none()
        );

        run_git(&dir, &["update-ref", "refs/meta/m1", &merged_commit]);
        run_git(&dir, &["update-ref", "refs/meta/m2", &subset_merged]);
        let fsck = Command::new("git")
            .current_dir(&dir)
            .args(["fsck", "--full", "--no-progress"])
            .output()
            .unwrap();
        assert!(
            fsck.status.success(),
            "fsck failed: {}",
            String::from_utf8_lossy(&fsck.stderr)
        );
    }

    #[test]
    fn index_self_contained_pack_passes_git_verify_pack_and_rejects_corrupt() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        run_git(&src, &["init", "-q", "-b", "main"]);
        run_git(&src, &["config", "user.email", "t@e"]);
        run_git(&src, &["config", "user.name", "T"]);
        run_git(&dst, &["init", "-q", "-b", "main"]);

        // Create two similar blobs so pack-objects emits an OFS_DELTA inside the pack.
        let mut big = "line of metadata content for delta compression\n".repeat(40);
        std::fs::write(src.join("a.txt"), &big).unwrap();
        run_git(&src, &["add", "."]);
        run_git(&src, &["commit", "-q", "-m", "c1"]);
        big.push_str("appended line\n");
        std::fs::write(src.join("a.txt"), &big).unwrap();
        run_git(&src, &["add", "."]);
        run_git(&src, &["commit", "-q", "-m", "c2"]);
        let head = run_git(&src, &["rev-parse", "HEAD"]);

        let mut po = Command::new("git")
            .current_dir(&src)
            .args([
                "pack-objects",
                "--revs",
                "--stdout",
                "--delta-base-offset",
                "-q",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write as _;
        po.stdin
            .take()
            .unwrap()
            .write_all(format!("{head}\n").as_bytes())
            .unwrap();
        let pack = po.wait_with_output().unwrap().stdout;
        assert!(pack.starts_with(b"PACK"));

        let dst_u = Utf8PathBuf::from_path_buf(dst.clone()).unwrap();
        // Corrupt checksum must be rejected cleanly.
        let mut bad = pack.clone();
        *bad.last_mut().unwrap() ^= 0xff;
        assert!(index_self_contained_pack(&dst_u, &bad, true, false).is_none());

        // Valid self-contained pack indexes in-process with `.pack`, `.promisor`, `.idx`.
        index_self_contained_pack(&dst_u, &pack, true, true).unwrap();
        run_git(&dst, &["update-ref", "refs/heads/main", &head]);

        let pack_dir = dst.join(".git/objects/pack");
        let idxs: Vec<_> = std::fs::read_dir(&pack_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".idx"))
            .collect();
        assert_eq!(idxs.len(), 1);
        let idx_path = idxs[0].path();
        assert!(idx_path.with_extension("pack").exists());
        assert!(idx_path.with_extension("promisor").exists());

        let vp = Command::new("git")
            .current_dir(&dst)
            .args(["verify-pack", "-v", idx_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            vp.status.success(),
            "verify-pack failed: {}",
            String::from_utf8_lossy(&vp.stderr)
        );
        let fsck = Command::new("git")
            .current_dir(&dst)
            .args(["fsck", "--full", "--no-progress"])
            .output()
            .unwrap();
        assert!(
            fsck.status.success(),
            "fsck failed: {}",
            String::from_utf8_lossy(&fsck.stderr)
        );
    }

    #[test]
    fn config_set_entries_updates_scoped_cache_coherently() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("repo");
        std::fs::create_dir_all(&dir).unwrap();
        run_git(&dir, &["init", "-q", "-b", "main"]);
        let u = Utf8PathBuf::from_path_buf(dir.clone()).unwrap();

        {
            let _scope = repo_scope(&u);
            // Prime cached config repo inside scope.
            assert_eq!(config_get(&u, "remote.meta.url"), Some(None));
            assert_eq!(
                config_set_entries(
                    &u,
                    &[
                        ("remote", Some("meta"), "url", "/tmp/local-bare.git"),
                        ("remote", Some("meta"), "meta", "true"),
                        (
                            "remote",
                            Some("meta"),
                            "fetch",
                            "+refs/meta/main:refs/meta/remotes/main",
                        ),
                    ],
                ),
                Some(())
            );
            // In-memory patched cache must immediately expose the new entries.
            assert_eq!(
                config_get(&u, "remote.meta.url"),
                Some(Some("/tmp/local-bare.git".to_owned()))
            );
            assert_eq!(
                config_get(&u, "remote.meta.meta"),
                Some(Some("true".to_owned()))
            );
            let remotes = remotes_config(&u).unwrap();
            assert!(
                remotes
                    .iter()
                    .any(|(n, url, meta, _)| n == "meta" && url == "/tmp/local-bare.git" && *meta)
            );
        }

        // External edit outside the scope must invalidate the cache via file stamp.
        run_git(&dir, &["config", "remote.meta.url", "/tmp/other-bare.git"]);
        assert_eq!(
            config_get(&u, "remote.meta.url"),
            Some(Some("/tmp/other-bare.git".to_owned()))
        );
    }

    #[test]
    fn loose_ref_fast_path_handles_cas_mismatch_and_symref_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("repo");
        std::fs::create_dir_all(&dir).unwrap();
        run_git(&dir, &["init", "-q", "-b", "main"]);
        let u = Utf8PathBuf::from_path_buf(dir.clone()).unwrap();

        let c1 = write_tree_and_commit(
            &u,
            None,
            &[],
            &[("project/a/__value".to_owned(), b"\"v1\"".to_vec())],
            &[],
            "c1\n",
            1_700_000_000,
        )
        .unwrap()
        .unwrap();
        let c2 = write_tree_and_commit(
            &u,
            Some(&c1),
            &[],
            &[("project/b/__value".to_owned(), b"\"v2\"".to_vec())],
            &[],
            "c2\n",
            1_700_000_001,
        )
        .unwrap()
        .unwrap();

        // Create loose ref, then exercise fast-path CAS match & mismatch.
        assert_eq!(
            update_ref(&u, "refs/meta/local/main", &c1, "init"),
            Some(())
        );
        assert!(
            cas_ref(&u, "refs/meta/local/main", Some(&c2), &c2, "bad-cas")
                .unwrap()
                .is_err()
        );
        assert_eq!(run_git(&dir, &["rev-parse", "refs/meta/local/main"]), c1);
        assert!(
            cas_ref(&u, "refs/meta/local/main", Some(&c2), &c1, "good-cas")
                .unwrap()
                .is_ok()
        );
        assert_eq!(run_git(&dir, &["rev-parse", "refs/meta/local/main"]), c2);
        assert_eq!(
            update_ref(&u, "refs/meta/local/main", &c1, "rewind"),
            Some(())
        );
        assert_eq!(run_git(&dir, &["rev-parse", "refs/meta/local/main"]), c1);

        // Symref must fall back to full gix ref transaction rather than overwriting the symref.
        run_git(
            &dir,
            &[
                "symbolic-ref",
                "refs/meta/local/alias",
                "refs/meta/local/main",
            ],
        );
        assert_eq!(
            update_ref(&u, "refs/meta/local/alias", &c2, "via-symref"),
            Some(())
        );
        assert_eq!(run_git(&dir, &["rev-parse", "refs/meta/local/main"]), c2);
    }

    #[test]
    fn index_pack_returning_oids_and_build_push_pack_with_commits_match() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        run_git(&src, &["init", "-q", "-b", "main"]);
        run_git(&dst, &["init", "-q", "-b", "main"]);
        let src_u = Utf8PathBuf::from_path_buf(src.clone()).unwrap();
        let dst_u = Utf8PathBuf::from_path_buf(dst.clone()).unwrap();

        let c1 = write_tree_and_commit(
            &src_u,
            None,
            &[],
            &[("project/a/__value".to_owned(), b"\"v1\"".to_vec())],
            &[],
            "c1\n",
            1_700_000_000,
        )
        .unwrap()
        .unwrap();
        let c2 = write_tree_and_commit(
            &src_u,
            Some(&c1),
            &[],
            &[("project/b/__value".to_owned(), b"\"v2\"".to_vec())],
            &[],
            "c2\n",
            1_700_000_001,
        )
        .unwrap()
        .unwrap();

        // Full push pack from root -> c2 must report both commits.
        let (pack, commits) =
            build_push_pack_with_commits(&src_u, &c2, &[], 1024, 1024 * 1024).unwrap();
        assert_eq!(commits.len(), 2);
        assert!(commits.contains(&c1));
        assert!(commits.contains(&c2));

        // Incremental push pack from c1 -> c2 must report only c2.
        let (_inc_pack, inc_commits) =
            build_push_pack_with_commits(&src_u, &c2, &[c1.as_str()], 1024, 1024 * 1024).unwrap();
        assert_eq!(inc_commits.len(), 1);
        assert!(inc_commits.contains(&c2));

        // Indexing the self-contained pack in `dst` returns all landed OIDs and updates pack count.
        let oids = index_self_contained_pack_returning_oids(&dst_u, &pack, true, false).unwrap();
        assert!(oids.contains(&gix::ObjectId::from_hex(c1.as_bytes()).unwrap()));
        assert!(oids.contains(&gix::ObjectId::from_hex(c2.as_bytes()).unwrap()));
        let (_, count) = pack_dir_signature_and_count_for_common_dir(&dst.join(".git")).unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn repo_id_pack_partial_inflate_handles_multiroot_octopus_deltas_and_worktrees() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("repo");
        std::fs::create_dir_all(&dir).unwrap();
        run_git(&dir, &["init", "-q", "-b", "main"]);
        run_git(&dir, &["config", "user.name", "t"]);
        run_git(&dir, &["config", "user.email", "t@example.com"]);

        // Create 12 independent orphan root commits and merge them in a single
        // 12-parent octopus merge (> 128 B initial partial inflate buffer!).
        let mut roots = Vec::new();
        for i in 0..12 {
            let branch = format!("root_{i:02}");
            run_git(&dir, &["checkout", "-q", "--orphan", &branch]);
            let _ = std::process::Command::new("git")
                .current_dir(&dir)
                .args(["rm", "-rf", "--quiet", "."])
                .status();
            std::fs::write(
                dir.join(format!("f_{i:02}.txt")),
                format!("root content {i}\n"),
            )
            .unwrap();
            run_git(&dir, &["add", "."]);
            run_git(
                &dir,
                &[
                    "commit",
                    "-q",
                    "-m",
                    &format!(
                        "root commit {i}\n\n{}\n",
                        "long commit message padding ".repeat(40)
                    ),
                ],
            );
            roots.push(run_git(&dir, &["rev-parse", "HEAD"]));
        }

        // Build an octopus merge commit with all 12 roots as parents.
        let tree = run_git(&dir, &["rev-parse", "HEAD^{tree}"]);
        let mut commit_tree_args: Vec<String> = vec!["commit-tree".to_owned(), tree];
        for r in &roots {
            commit_tree_args.push("-p".to_owned());
            commit_tree_args.push(r.clone());
        }
        commit_tree_args.push("-m".to_owned());
        commit_tree_args.push("octopus 12-parent merge".to_owned());
        let arg_refs: Vec<&str> = commit_tree_args.iter().map(String::as_str).collect();
        let octopus = run_git(&dir, &arg_refs);
        run_git(&dir, &["checkout", "-q", "-B", "main", &octopus]);

        // Add several linear commits on top, then pack without a commit-graph
        // so `PackCommitHeaderReader` exercises partial-inflate + buffer growth.
        for i in 0..6 {
            std::fs::write(dir.join("seq.txt"), format!("step {i}\n")).unwrap();
            run_git(&dir, &["add", "seq.txt"]);
            run_git(&dir, &["commit", "-q", "-m", &format!("seq {i}")]);
        }
        run_git(&dir, &["repack", "-a", "-d", "-q"]);
        let cg = dir.join(".git/objects/info/commit-graph");
        let _ = std::fs::remove_file(&cg);

        // Add one loose commit on top of the packed commits so both pack fast
        // path and ODB fallback run in the same walk.
        std::fs::write(dir.join("loose.txt"), "loose\n").unwrap();
        run_git(&dir, &["add", "loose.txt"]);
        run_git(&dir, &["commit", "-q", "-m", "loose tip"]);

        let mut git_roots: Vec<String> = run_git(&dir, &["rev-list", "--max-parents=0", "HEAD"])
            .lines()
            .map(str::to_owned)
            .collect();
        git_roots.sort();
        let expected = git_roots[0].clone();

        let xdg = tmp.path().join("xdg-repo-id");
        let repo = open_isolated(&dir).unwrap();
        let got = repo_id_in_repo_with_xdg(&repo, None, Some(&xdg))
            .unwrap()
            .unwrap();
        assert_eq!(got, expected);

        // Linked worktree must resolve the exact same repo_id from shared pack.
        let wt = tmp.path().join("wt");
        run_git(
            &dir,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "wt-branch",
                wt.to_str().unwrap(),
            ],
        );
        let xdg_wt = tmp.path().join("xdg-wt");
        let wt_repo = open_isolated(&wt).unwrap();
        let got_wt = repo_id_in_repo_with_xdg(&wt_repo, None, Some(&xdg_wt))
            .unwrap()
            .unwrap();
        assert_eq!(got_wt, expected);
    }

    #[test]
    fn direct_local_push_pack_and_fail_closed_guards() {
        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("bare.git");
        let src = tmp.path().join("src");
        std::fs::create_dir_all(&bare).unwrap();
        std::fs::create_dir_all(&src).unwrap();
        run_git(&bare, &["init", "--bare", "-q"]);
        run_git(&src, &["init", "-q", "-b", "main"]);
        let src_u = Utf8PathBuf::from_path_buf(src.clone()).unwrap();

        // 1. Small initial push (<= 40 objects, loose path) + UpToDate.
        let c1 = write_tree_and_commit(
            &src_u,
            None,
            &[],
            &[("project/a/__value".to_owned(), b"\"v1\"".to_vec())],
            &[],
            "c1\n",
            1_700_000_000,
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            direct_local_push_pack(&src_u, &bare, &c1, "refs/meta/main", None, false, true),
            Some(DirectLocalPush::Pushed)
        ));
        assert_eq!(run_git(&bare, &["rev-parse", "refs/meta/main"]), c1);
        assert!(matches!(
            direct_local_push_pack(
                &src_u,
                &bare,
                &c1,
                "refs/meta/main",
                Some(&c1),
                false,
                false
            ),
            Some(DirectLocalPush::UpToDate)
        ));

        // 2. Large incremental push (> 40 objects, pack+idx path).
        let bulk: Vec<(String, Vec<u8>)> = (0..55)
            .map(|i| {
                (
                    format!("project/k{i:03}/__value"),
                    format!("\"v{i}\"").into_bytes(),
                )
            })
            .collect();
        let c2 = write_tree_and_commit(&src_u, Some(&c1), &[], &bulk, &[], "c2\n", 1_700_000_001)
            .unwrap()
            .unwrap();
        assert!(matches!(
            direct_local_push_pack(&src_u, &bare, &c2, "refs/meta/main", Some(&c1), false, true),
            Some(DirectLocalPush::Pushed)
        ));
        assert_eq!(run_git(&bare, &["rev-parse", "refs/meta/main"]), c2);

        // 3. Orphan non-FF push: rejected without force-with-lease, rejected with
        // stale lease, succeeds with exact lease.
        let c_orphan = write_tree_and_commit(
            &src_u,
            None,
            &[],
            &[("project/o/__value".to_owned(), b"\"orphan\"".to_vec())],
            &[],
            "orphan\n",
            1_700_000_002,
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            direct_local_push_pack(
                &src_u,
                &bare,
                &c_orphan,
                "refs/meta/main",
                Some(&c2),
                false,
                false
            ),
            Some(DirectLocalPush::Rejected(_))
        ));
        assert!(matches!(
            direct_local_push_pack(
                &src_u,
                &bare,
                &c_orphan,
                "refs/meta/main",
                Some(&c1),
                true,
                false
            ),
            Some(DirectLocalPush::Rejected(_))
        ));
        assert!(matches!(
            direct_local_push_pack(
                &src_u,
                &bare,
                &c_orphan,
                "refs/meta/main",
                Some(&c2),
                true,
                true
            ),
            Some(DirectLocalPush::Pushed)
        ));
        assert_eq!(run_git(&bare, &["rev-parse", "refs/meta/main"]), c_orphan);

        // Both client and bare remote must pass strict fsck.
        run_git(&src, &["fsck", "--full", "--no-dangling"]);
        run_git(&bare, &["fsck", "--full", "--no-dangling"]);

        // 4. Fail-closed guards must return `None` so caller falls back to receive-pack.
        let c3 = write_tree_and_commit(
            &src_u,
            Some(&c_orphan),
            &[],
            &[("project/z/__value".to_owned(), b"\"z\"".to_vec())],
            &[],
            "c3\n",
            1_700_000_003,
        )
        .unwrap()
        .unwrap();

        run_git(&bare, &["config", "receive.fsckObjects", "true"]);
        assert!(
            direct_local_push_pack(
                &src_u,
                &bare,
                &c3,
                "refs/meta/main",
                Some(&c_orphan),
                false,
                false
            )
            .is_none()
        );
        run_git(&bare, &["config", "--unset", "receive.fsckObjects"]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let hook = bare.join("hooks/pre-receive");
            std::fs::write(&hook, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                direct_local_push_pack(
                    &src_u,
                    &bare,
                    &c3,
                    "refs/meta/main",
                    Some(&c_orphan),
                    false,
                    false
                )
                .is_none()
            );
            std::fs::remove_file(&hook).unwrap();

            // Custom `core.hooksPath` with executable hook also falls back.
            let custom_hooks = tmp.path().join("custom-hooks");
            std::fs::create_dir_all(&custom_hooks).unwrap();
            let ch = custom_hooks.join("update");
            std::fs::write(&ch, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&ch, std::fs::Permissions::from_mode(0o755)).unwrap();
            run_git(
                &bare,
                &["config", "core.hooksPath", custom_hooks.to_str().unwrap()],
            );
            assert!(
                direct_local_push_pack(
                    &src_u,
                    &bare,
                    &c3,
                    "refs/meta/main",
                    Some(&c_orphan),
                    false,
                    false
                )
                .is_none()
            );
            run_git(&bare, &["config", "--unset", "core.hooksPath"]);
        }

        // Non-bare remote with checked-out target ref must fall back to None.
        let nonbare = tmp.path().join("nonbare");
        std::fs::create_dir_all(&nonbare).unwrap();
        run_git(&nonbare, &["init", "-q", "-b", "main"]);
        assert!(
            direct_local_push_pack(&src_u, &nonbare, &c3, "refs/heads/main", None, false, false)
                .is_none()
        );
    }

    #[test]
    fn encode_pack_v2_parallel_matches_sequential_determinism() {
        for count in [64usize, 200, 1200] {
            let payloads: Vec<(Kind, gix::ObjectId, Vec<u8>)> = (0..count)
                .map(|i| {
                    let kind = match i % 3 {
                        0 => Kind::Blob,
                        1 => Kind::Tree,
                        _ => Kind::Blob,
                    };
                    let bytes = if i == 0 {
                        Vec::new()
                    } else if i % 5 == 0 {
                        format!("compressible payload {i:06} ")
                            .repeat(16)
                            .into_bytes()
                    } else {
                        format!("{{\"idx\":{i},\"tag\":\"vci-pack-test-{i:04}\"}}").into_bytes()
                    };
                    let oid = hash_git_object(kind, &bytes).unwrap();
                    (kind, oid, bytes)
                })
                .collect();
            let slice: Vec<(Kind, gix::ObjectId, &[u8])> = payloads
                .iter()
                .map(|(k, oid, b)| (*k, *oid, b.as_slice()))
                .collect();

            let seq = encode_pack_v2_sequential(&slice).unwrap();
            let par2 = encode_pack_v2_parallel(&slice, 2).unwrap();
            let par4 = encode_pack_v2_parallel(&slice, 4).unwrap();
            let auto = encode_pack_v2(&slice).unwrap();

            assert_eq!(seq.0, par2.0, "pack bytes mismatch (workers=2, n={count})");
            assert_eq!(
                seq.1, par2.1,
                "pack entries mismatch (workers=2, n={count})"
            );
            assert_eq!(
                seq.2, par2.2,
                "pack checksum mismatch (workers=2, n={count})"
            );
            assert_eq!(seq.0, par4.0, "pack bytes mismatch (workers=4, n={count})");
            assert_eq!(
                seq.1, par4.1,
                "pack entries mismatch (workers=4, n={count})"
            );
            assert_eq!(
                seq.2, par4.2,
                "pack checksum mismatch (workers=4, n={count})"
            );
            assert_eq!(seq.0, auto.0, "pack bytes mismatch (auto, n={count})");
            assert_eq!(seq.1, auto.1, "pack entries mismatch (auto, n={count})");
            assert_eq!(seq.2, auto.2, "pack checksum mismatch (auto, n={count})");
        }

        // Persist a parallel-encoded pack into a fresh bare repo and verify `git fsck`.
        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("bare.git");
        std::fs::create_dir_all(&bare).unwrap();
        run_git(&bare, &["init", "--bare", "-q"]);
        let payloads: Vec<(gix::ObjectId, Vec<u8>)> = (0..128usize)
            .map(|i| {
                let bytes = format!("blob-body-{i:04}-{}", "x".repeat(i % 64)).into_bytes();
                let oid = hash_git_object(Kind::Blob, &bytes).unwrap();
                (oid, bytes)
            })
            .collect();
        let slice: Vec<(Kind, gix::ObjectId, &[u8])> = payloads
            .iter()
            .map(|(oid, b)| (Kind::Blob, *oid, b.as_slice()))
            .collect();
        let (pack, mut entries, checksum) = encode_pack_v2(&slice).unwrap();
        persist_preindexed_pack_in_common_dir(&bare, &pack, &mut entries, checksum, false, true)
            .unwrap();
        let fsck = std::process::Command::new("git")
            .current_dir(&bare)
            .args(["fsck", "--full", "--no-dangling"])
            .output()
            .unwrap();
        assert!(
            fsck.status.success(),
            "git fsck failed: {}",
            String::from_utf8_lossy(&fsck.stderr)
        );
    }

    #[test]
    fn direct_local_push_pack_sync_threshold_and_fsck() {
        let count_packs = |bare: &Path| -> usize {
            std::fs::read_dir(bare.join("objects/pack"))
                .ok()
                .map(|rd| {
                    rd.flatten()
                        .filter(|e| e.file_name().to_str().is_some_and(|n| n.ends_with(".idx")))
                        .count()
                })
                .unwrap_or(0)
        };
        let count_loose = |bare: &Path| -> usize {
            let mut n = 0usize;
            if let Ok(rd) = std::fs::read_dir(bare.join("objects")) {
                for dir in rd.flatten() {
                    let name = dir.file_name();
                    let s = name.to_string_lossy();
                    if s.len() == 2
                        && s.bytes().all(|b| b.is_ascii_hexdigit())
                        && let Ok(sub) = std::fs::read_dir(dir.path())
                    {
                        n += sub.flatten().count();
                    }
                }
            }
            n
        };

        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("bare.git");
        let src = tmp.path().join("src");
        std::fs::create_dir_all(&bare).unwrap();
        std::fs::create_dir_all(&src).unwrap();
        run_git(&bare, &["init", "--bare", "-q"]);
        run_git(&src, &["init", "-q", "-b", "main"]);
        let src_u = Utf8PathBuf::from_path_buf(src.clone()).unwrap();

        // 1. Small synced push with > 2 objects (19 objects) writes ONE `.pack` + `.idx`
        //    and ZERO loose objects (consolidating up to 40 loose-object `fdatasync`s).
        let small: Vec<(String, Vec<u8>)> = (0..8)
            .map(|i| {
                (
                    format!("project/s{i:02}/__value"),
                    format!("\"small-{i}\"").into_bytes(),
                )
            })
            .collect();
        let c1 = write_tree_and_commit(&src_u, None, &[], &small, &[], "c1\n", 1_700_000_010)
            .unwrap()
            .unwrap();
        assert!(matches!(
            direct_local_push_pack(&src_u, &bare, &c1, "refs/meta/main", None, false, true),
            Some(DirectLocalPush::Pushed)
        ));
        assert_eq!(count_packs(&bare), 1, "synced >2-object push must pack");
        assert_eq!(
            count_loose(&bare),
            0,
            "synced >2-object push avoids loose fdatasync storm"
        );

        // 2. Tiny synced push with <= 2 objects (1 commit object reusing same tree) stays loose.
        let c2 = write_tree_and_commit_with_parent(
            &src_u,
            Some(&c1),
            Some(&c1),
            &[],
            &[],
            &[],
            "c2\n",
            1_700_000_011,
        )
        .unwrap();
        assert!(c2.is_none());
        let c_empty_child = run_git(
            &src,
            &[
                "-c",
                "user.name=vci",
                "-c",
                "user.email=vci@example.com",
                "commit-tree",
                &format!("{c1}^{{tree}}"),
                "-p",
                &c1,
                "-m",
                "tiny",
            ],
        );
        assert!(matches!(
            direct_local_push_pack(
                &src_u,
                &bare,
                &c_empty_child,
                "refs/meta/main",
                Some(&c1),
                false,
                true
            ),
            Some(DirectLocalPush::Pushed)
        ));
        assert_eq!(count_packs(&bare), 1, "synced <=2-object push stays loose");
        assert_eq!(count_loose(&bare), 1);

        // 3. Unsynced small push (sync = false, <= 40 objects) preserves loose threshold.
        let unsynced_bare = tmp.path().join("bare-unsynced.git");
        std::fs::create_dir_all(&unsynced_bare).unwrap();
        run_git(&unsynced_bare, &["init", "--bare", "-q"]);
        assert!(matches!(
            direct_local_push_pack(
                &src_u,
                &unsynced_bare,
                &c1,
                "refs/meta/main",
                None,
                false,
                false
            ),
            Some(DirectLocalPush::Pushed)
        ));
        assert_eq!(
            count_packs(&unsynced_bare),
            0,
            "unsynced <=40-object push stays loose"
        );
        assert!(count_loose(&unsynced_bare) > 2);

        for repo_dir in [&bare, &unsynced_bare] {
            let fsck = std::process::Command::new("git")
                .current_dir(repo_dir)
                .args(["fsck", "--full", "--no-dangling"])
                .output()
                .unwrap();
            assert!(
                fsck.status.success(),
                "git fsck failed on {}: {}",
                repo_dir.display(),
                String::from_utf8_lossy(&fsck.stderr)
            );
        }
    }

    #[test]
    fn ls_remote_local_ref_resolves_local_and_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("remote.git");
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&bare).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        run_git(&bare, &["init", "--bare", "-q", "-b", "main"]);
        run_git(&work, &["init", "-q", "-b", "main"]);
        std::fs::write(work.join("a.txt"), "hello\n").unwrap();
        run_git(&work, &["add", "a.txt"]);
        run_git(&work, &["commit", "-q", "-m", "init"]);
        run_git(&work, &["remote", "add", "origin", bare.to_str().unwrap()]);
        run_git(&work, &["push", "-q", "origin", "HEAD:refs/meta/main"]);
        let tip = run_git(&bare, &["rev-parse", "refs/meta/main"]);
        let work_u = Utf8PathBuf::from_path_buf(work.clone()).unwrap();

        // Direct remote name, absolute path, relative path, file://, file://localhost/
        assert_eq!(
            ls_remote_local_ref(&work_u, "origin", "refs/meta/main"),
            Some(Some(tip.clone()))
        );
        assert_eq!(
            ls_remote_local_ref(&work_u, bare.to_str().unwrap(), "refs/meta/main"),
            Some(Some(tip.clone()))
        );
        assert_eq!(
            ls_remote_local_ref(&work_u, "../remote.git", "refs/meta/main"),
            Some(Some(tip.clone()))
        );
        let file_url = format!("file://{}", bare.display());
        assert_eq!(
            ls_remote_local_ref(&work_u, &file_url, "refs/meta/main"),
            Some(Some(tip.clone()))
        );
        let localhost_url = format!("file://localhost{}", bare.display());
        assert_eq!(
            ls_remote_local_ref(&work_u, &localhost_url, "refs/meta/main"),
            Some(Some(tip.clone()))
        );
        // Non-bare worktree remote also resolves cleanly.
        assert_eq!(
            ls_remote_local_ref(&work_u, work.to_str().unwrap(), "refs/heads/main"),
            Some(Some(tip.clone()))
        );
        // Absent ref returns Some(None).
        assert_eq!(
            ls_remote_local_ref(&work_u, "origin", "refs/meta/absent"),
            Some(None)
        );
        // Non-refs / wildcards / non-local URLs fail closed (None).
        assert_eq!(ls_remote_local_ref(&work_u, "origin", "HEAD"), None);
        assert_eq!(ls_remote_local_ref(&work_u, "origin", "refs/meta/*"), None);
        assert_eq!(
            ls_remote_local_ref(&work_u, "https://example.com/repo.git", "refs/meta/main"),
            None
        );
        assert_eq!(
            ls_remote_local_ref(&work_u, "git@example.com:o/r.git", "refs/meta/main"),
            None
        );

        // Symbolic ref fails closed.
        run_git(&bare, &["symbolic-ref", "refs/meta/sym", "refs/meta/main"]);
        assert_eq!(
            ls_remote_local_ref(&work_u, "origin", "refs/meta/sym"),
            None
        );

        // `uploadpack.hideRefs` / `transfer.hideRefs` fail closed.
        run_git(&bare, &["config", "uploadpack.hideRefs", "refs/meta"]);
        assert_eq!(
            ls_remote_local_ref(&work_u, "origin", "refs/meta/main"),
            None
        );
        run_git(&bare, &["config", "--unset", "uploadpack.hideRefs"]);
        run_git(&bare, &["config", "transfer.hideRefs", "refs/meta"]);
        assert_eq!(
            ls_remote_local_ref(&work_u, "origin", "refs/meta/main"),
            None
        );
        run_git(&bare, &["config", "--unset", "transfer.hideRefs"]);
        assert_eq!(
            ls_remote_local_ref(&work_u, "origin", "refs/meta/main"),
            Some(Some(tip.clone()))
        );

        // Custom `remote.origin.uploadpack` fails closed.
        run_git(&work, &["config", "remote.origin.uploadpack", "/custom/up"]);
        assert_eq!(
            ls_remote_local_ref(&work_u, "origin", "refs/meta/main"),
            None
        );
        run_git(&work, &["config", "--unset", "remote.origin.uploadpack"]);

        // `url.<base>.insteadOf` fails closed.
        let alias = format!("alias-remote:{}/", tmp.path().display());
        run_git(
            &work,
            &[
                "config",
                &format!("url.{}/.insteadOf", tmp.path().display()),
                "alias-remote:",
            ],
        );
        assert_eq!(
            ls_remote_local_ref(&work_u, &format!("{alias}remote.git"), "refs/meta/main"),
            None
        );
        let _ = tip;
    }

    #[test]
    fn tree_entries_exist_and_all_commit_tree_objects_present() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        run_git(&repo, &["init", "-q", "-b", "main"]);
        std::fs::create_dir_all(repo.join("a/b")).unwrap();
        std::fs::write(repo.join("a/b/c.txt"), "one\n").unwrap();
        std::fs::write(repo.join("top.txt"), "two\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-q", "-m", "root"]);
        let c1 = run_git(&repo, &["rev-parse", "HEAD"]);
        let repo_u = Utf8PathBuf::from_path_buf(repo.clone()).unwrap();

        let paths = vec![
            "a/b/c.txt".to_owned(),
            "top.txt".to_owned(),
            "a/b".to_owned(),
            "a/b/missing.txt".to_owned(),
            "nope/x".to_owned(),
        ];
        let found = tree_entries_exist(&repo_u, &c1, &paths).unwrap();
        assert!(found.contains(&0));
        assert!(found.contains(&1));
        assert!(!found.contains(&2), "directory path must not count as blob");
        assert!(!found.contains(&3));
        assert!(!found.contains(&4));

        assert_eq!(
            all_commit_tree_objects_present(&repo_u, &c1),
            Some((true, true)),
            "root commit with all objects present"
        );

        std::fs::write(repo.join("a/b/d.txt"), "three\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-q", "-m", "child"]);
        let c2 = run_git(&repo, &["rev-parse", "HEAD"]);
        assert_eq!(
            all_commit_tree_objects_present(&repo_u, &c2),
            Some((true, false)),
            "child commit is not a root commit"
        );

        // Remove the loose blob for `d.txt` and verify `all_commit_tree_objects_present` returns `false`.
        let d_oid = run_git(&repo, &["rev-parse", "HEAD:a/b/d.txt"]);
        let loose = repo
            .join(".git/objects")
            .join(&d_oid[..2])
            .join(&d_oid[2..]);
        std::fs::remove_file(&loose).unwrap();
        assert_eq!(
            all_commit_tree_objects_present(&repo_u, &c2),
            Some((false, false)),
            "missing blob must be detected"
        );
    }

    #[test]
    fn encode_pack_v2_byte_balanced_chunks_match_sequential_under_skewed_sizes() {
        // Reproduce the exact size skew of large pushes: 200 larger blobs
        // followed by 200 tiny trees.
        let mut payloads: Vec<(Kind, gix::ObjectId, Vec<u8>)> = Vec::with_capacity(400);
        for i in 0..200usize {
            let bytes = format!("large attestation blob payload #{i:04} ")
                .repeat(64)
                .into_bytes();
            let oid = hash_git_object(Kind::Blob, &bytes).unwrap();
            payloads.push((Kind::Blob, oid, bytes));
        }
        for i in 0..200usize {
            let bytes = format!("tiny tree {i:04}").into_bytes();
            let oid = hash_git_object(Kind::Tree, &bytes).unwrap();
            payloads.push((Kind::Tree, oid, bytes));
        }
        let slice: Vec<(Kind, gix::ObjectId, &[u8])> = payloads
            .iter()
            .map(|(k, oid, b)| (*k, *oid, b.as_slice()))
            .collect();

        let seq = encode_pack_v2_sequential(&slice).unwrap();
        for workers in [2usize, 4, 8] {
            let chunks = split_pack_chunks(&slice, workers);
            assert!(chunks.len() > 1 && chunks.len() <= workers);
            let par = encode_pack_v2_parallel(&slice, workers).unwrap();
            assert_eq!(seq.0, par.0, "pack bytes mismatch for workers={workers}");
            assert_eq!(seq.1, par.1, "pack entries mismatch for workers={workers}");
            assert_eq!(seq.2, par.2, "pack checksum mismatch for workers={workers}");
        }
    }

    #[test]
    fn scoped_recent_pack_reuse_matches_fresh_push_and_fails_closed_when_by_oid_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let bare_reused = tmp.path().join("bare-reused.git");
        let bare_fresh = tmp.path().join("bare-fresh.git");
        for p in [&src, &bare_reused, &bare_fresh] {
            std::fs::create_dir_all(p).unwrap();
        }
        run_git(&src, &["init", "-q", "-b", "main"]);
        run_git(&bare_reused, &["init", "--bare", "-q"]);
        run_git(&bare_fresh, &["init", "--bare", "-q"]);
        let src_u = Utf8PathBuf::from_path_buf(src.clone()).unwrap();

        // Build >40 blobs so `write_tree_and_commit_with_parent` writes a v2 pack.
        let root_blobs: Vec<(String, Vec<u8>)> = (0..60usize)
            .map(|i| {
                (
                    format!("path/pkg{i:03}/src/lib.rs/__target__/k{i}"),
                    format!("payload-{i:04}-{}", "x".repeat(120)).into_bytes(),
                )
            })
            .collect();

        // Root push inside a RepoScope (exercises zero-recompression pack reuse).
        let c1 = {
            let _scope = repo_scope(&src_u);
            let c1 = write_tree_and_commit_with_parent(
                &src_u,
                None,
                None,
                &[],
                &root_blobs,
                &[],
                "root",
                1_700_000_001,
            )
            .unwrap()
            .unwrap();
            assert!(
                with_matching_recent_pack(
                    &src_u,
                    gix::ObjectId::from_hex(c1.as_bytes()).unwrap(),
                    None,
                    |p| p.object_count > 40,
                )
                .unwrap_or(false),
                "expected RecentSerializedPack to be stashed inside RepoScope"
            );
            assert!(matches!(
                direct_local_push_pack(
                    &src_u,
                    &bare_reused,
                    &c1,
                    "refs/meta/main",
                    None,
                    false,
                    true,
                ),
                Some(DirectLocalPush::Pushed)
            ));
            c1
        };

        // Outside the scope, RecentSerializedPack is cleared; push same commit to
        // `bare_fresh` via the standard walker and verify tree OID + fsck parity.
        assert!(
            with_matching_recent_pack(
                &src_u,
                gix::ObjectId::from_hex(c1.as_bytes()).unwrap(),
                None,
                |_| true,
            )
            .is_none(),
            "RecentSerializedPack must drop when RepoScopeGuard exits"
        );
        assert!(matches!(
            direct_local_push_pack(
                &src_u,
                &bare_fresh,
                &c1,
                "refs/meta/main",
                None,
                false,
                true,
            ),
            Some(DirectLocalPush::Pushed)
        ));
        assert_eq!(
            run_git(&bare_reused, &["rev-parse", "refs/meta/main^{tree}"]),
            run_git(&bare_fresh, &["rev-parse", "refs/meta/main^{tree}"]),
        );
        run_git(&bare_reused, &["fsck", "--full", "--no-dangling"]);
        run_git(&bare_fresh, &["fsck", "--full", "--no-dangling"]);

        // Incremental push inside a RepoScope referencing a local-only `by_oid`
        // blob that is NOT on `bare_reused`: reuse MUST fail closed to the walker
        // so the missing blob is still packed and `git fsck` passes.
        let orphan_file = tmp.path().join("orphan.txt");
        std::fs::write(&orphan_file, "local-only-blob-content\n").unwrap();
        let orphan_oid = run_git(&src, &["hash-object", "-w", orphan_file.to_str().unwrap()]);
        let inc_blobs: Vec<(String, Vec<u8>)> = (60..120usize)
            .map(|i| {
                (
                    format!("path/pkg{i:03}/src/lib.rs/__target__/k{i}"),
                    format!("inc-payload-{i:04}-{}", "y".repeat(120)).into_bytes(),
                )
            })
            .collect();
        let by_oid = vec![("project/external_ref".to_owned(), orphan_oid.clone())];
        let _scope = repo_scope(&src_u);
        let c2 = write_tree_and_commit_with_parent(
            &src_u,
            Some(&c1),
            None,
            &by_oid,
            &inc_blobs,
            &[],
            "inc-with-by-oid",
            1_700_000_002,
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            direct_local_push_pack(
                &src_u,
                &bare_reused,
                &c2,
                "refs/meta/main",
                None,
                false,
                true,
            ),
            Some(DirectLocalPush::Pushed)
        ));
        run_git(&bare_reused, &["fsck", "--full", "--no-dangling"]);
        assert_eq!(
            run_git(&bare_reused, &["cat-file", "-p", &orphan_oid]),
            "local-only-blob-content"
        );
    }

    /// Reference tree OID computed via the legacy `MemTreeNode` path so unit
    /// tests can verify 100% 40-hex parity against the flat-sorted arena builder.
    fn reference_mem_tree_oid(
        odb: &LazyLocalOdb,
        base_tree: gix::ObjectId,
        by_bytes: &[(String, Vec<u8>)],
        removed: &[String],
    ) -> gix::ObjectId {
        let blob_mode: gix::objs::tree::EntryMode = gix::objs::tree::EntryKind::Blob.into();
        let mut root_node = if base_tree == gix::ObjectId::empty_tree(gix::hash::Kind::Sha1) {
            MemTreeNode::Dir {
                orig: Some(base_tree),
                map: BTreeMap::new(),
                dirty: false,
            }
        } else {
            MemTreeNode::Unloaded(base_tree)
        };
        let mut buf = Vec::new();
        for path in removed {
            let parts = split_tree_path_bytes(path.as_bytes()).unwrap();
            mem_tree_remove(odb, &mut root_node, &parts, &mut buf).unwrap();
        }
        for (path, bytes) in by_bytes {
            let parts = split_tree_path_bytes(path.as_bytes()).unwrap();
            let oid = hash_git_object(Kind::Blob, bytes).unwrap();
            mem_tree_upsert(odb, &mut root_node, &parts, blob_mode, oid, &mut buf).unwrap();
        }
        let mut seen = HashSet::new();
        let mut trees = Vec::new();
        serialize_mem_tree(root_node, true, &mut seen, &mut trees).unwrap()
    }

    #[test]
    fn flat_sorted_tree_matches_mem_tree_tricky_git_sort_order() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        run_git(&repo, &["init", "-q", "-b", "main"]);
        let root_u = Utf8PathBuf::from_path_buf(repo.clone()).unwrap();

        // Exercise Git's trailing-'/' directory comparison rule around '-', '.', '/', '0'.
        let entries: Vec<(String, Vec<u8>)> = vec![
            ("a-b".into(), b"file a-b".to_vec()),
            ("a-b-c/leaf".into(), b"dir a-b-c".to_vec()),
            ("a.txt".into(), b"file a.txt".to_vec()),
            ("a/x".into(), b"dir a/x".to_vec()),
            ("a/y-1".into(), b"dir a/y-1".to_vec()),
            ("a/y.bin".into(), b"dir a/y.bin".to_vec()),
            ("a/y/nested/deep".into(), b"dir a/y/nested".to_vec()),
            ("a/y0".into(), b"dir a/y0".to_vec()),
            ("a0".into(), b"file a0".to_vec()),
            ("foo-bar/z".into(), b"dir foo-bar".to_vec()),
            ("foo/z".into(), b"dir foo".to_vec()),
            ("foo0".into(), b"file foo0".to_vec()),
            // Add >64 deep entries under a shared single-child prefix to exercise
            // both the O(1) shared-segment fast path and parallel worker splitting.
        ]
        .into_iter()
        .chain((0..80usize).map(|i| {
            (
                format!("path/tests/unit_{i:03}.py/__target__/vci/attestation/k{i:03}/__value"),
                format!("attestation-payload-{i:03}-{}", "z".repeat(80)).into_bytes(),
            )
        }))
        .collect();

        let commit = write_tree_and_commit_with_parent(
            &root_u,
            None,
            None,
            &[],
            &entries,
            &[],
            "tricky-sort",
            1_700_000_010,
        )
        .unwrap()
        .unwrap();

        let odb = open_lazy_local_odb(&repo).unwrap();
        let expected_tree = reference_mem_tree_oid(
            &odb,
            gix::ObjectId::empty_tree(gix::hash::Kind::Sha1),
            &entries,
            &[],
        );
        let actual_tree = run_git(&repo, &["rev-parse", &format!("{commit}^{{tree}}")]);
        assert_eq!(actual_tree, expected_tree.to_hex().to_string());
        run_git(&repo, &["fsck", "--full", "--no-dangling"]);
    }

    #[test]
    fn flat_sorted_tree_incremental_edits_removals_empty_subtrees_and_dups() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        run_git(&repo, &["init", "-q", "-b", "main"]);
        let root_u = Utf8PathBuf::from_path_buf(repo.clone()).unwrap();

        let initial: Vec<(String, Vec<u8>)> = (0..90usize)
            .map(|i| {
                (
                    format!("meta/g{}/u{i:03}/__target__/k/__value", i % 5),
                    format!("v1-{i:03}").into_bytes(),
                )
            })
            .chain([
                ("a-b/file".into(), b"keep-me".to_vec()),
                ("a/only_child/deep".into(), b"to-be-emptied".to_vec()),
                ("a0".into(), b"replace-me".to_vec()),
            ])
            .collect();

        let c1 = write_tree_and_commit_with_parent(
            &root_u,
            None,
            None,
            &[],
            &initial,
            &[],
            "initial",
            1_700_000_020,
        )
        .unwrap()
        .unwrap();
        let base_tree_oid = gix::ObjectId::from_hex(
            run_git(&repo, &["rev-parse", &format!("{c1}^{{tree}}")]).as_bytes(),
        )
        .unwrap();

        // Incremental edits: remove an entire subtree (`a/only_child/deep`), remove +
        // re-add the same path (`a0`), duplicate upsert (`meta/g0/u000/...`), and
        // remove many entries across parallel directory groups.
        let mut removed: Vec<String> = (0..45usize)
            .map(|i| format!("meta/g{}/u{i:03}/__target__/k/__value", i % 5))
            .collect();
        removed.push("a/only_child/deep".into());
        removed.push("a0".into());

        let mut upserts: Vec<(String, Vec<u8>)> = (45..90usize)
            .map(|i| {
                (
                    format!("meta/g{}/u{i:03}/__target__/k/__value", i % 5),
                    format!("v2-{i:03}-{}", "m".repeat(100)).into_bytes(),
                )
            })
            .collect();
        // Last writer wins on duplicate paths in `by_bytes`, and `by_bytes` wins over `removed`.
        upserts.push(("a0".into(), b"readded-v1".to_vec()));
        upserts.push(("a0".into(), b"readded-v2".to_vec()));
        upserts.push(("a.new".into(), b"between a-b and a0".to_vec()));

        let odb = open_lazy_local_odb(&repo).unwrap();
        let expected_tree = reference_mem_tree_oid(&odb, base_tree_oid, &upserts, &removed);

        let c2 = write_tree_and_commit_with_parent(
            &root_u,
            Some(&c1),
            None,
            &[],
            &upserts,
            &removed,
            "inc",
            1_700_000_021,
        )
        .unwrap()
        .unwrap();
        let actual_tree = run_git(&repo, &["rev-parse", &format!("{c2}^{{tree}}")]);
        assert_eq!(actual_tree, expected_tree.to_hex().to_string());
        run_git(&repo, &["fsck", "--full", "--no-dangling"]);
    }

    #[test]
    fn flat_sorted_tree_file_dir_collision_falls_back_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        run_git(&repo, &["init", "-q", "-b", "main"]);
        let root_u = Utf8PathBuf::from_path_buf(repo.clone()).unwrap();

        // Within-batch collision with an unrelated `a/b-x` entry sitting between
        // `a/b` and `a/b/c` in sorted order: monotone prefix stack must detect it
        // and fall back cleanly to `mem_tree`.
        let batch_collision: Vec<(String, Vec<u8>)> = vec![
            ("a/b".into(), b"file".to_vec()),
            ("a/b-x".into(), b"middle".to_vec()),
            ("a/b/c".into(), b"dir-child".to_vec()),
        ];
        let c1 = write_tree_and_commit_with_parent(
            &root_u,
            None,
            None,
            &[],
            &batch_collision,
            &[],
            "batch-collision",
            1_700_000_030,
        )
        .unwrap()
        .unwrap();
        let odb = open_lazy_local_odb(&repo).unwrap();
        let expected_c1 = reference_mem_tree_oid(
            &odb,
            gix::ObjectId::empty_tree(gix::hash::Kind::Sha1),
            &batch_collision,
            &[],
        );
        assert_eq!(
            run_git(&repo, &["rev-parse", &format!("{c1}^{{tree}}")]),
            expected_c1.to_hex().to_string()
        );

        // Cross-base collision: `a/b` is now a directory in `c1`; replacing it
        // with a file `a/b` against `base_tree` must also match `mem_tree`.
        let replace_dir_with_file = vec![("a/b".into(), b"file-again".to_vec())];
        let expected_c2 = reference_mem_tree_oid(&odb, expected_c1, &replace_dir_with_file, &[]);
        let c2 = write_tree_and_commit_with_parent(
            &root_u,
            Some(&c1),
            None,
            &[],
            &replace_dir_with_file,
            &[],
            "base-collision",
            1_700_000_031,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            run_git(&repo, &["rev-parse", &format!("{c2}^{{tree}}")]),
            expected_c2.to_hex().to_string()
        );
        run_git(&repo, &["fsck", "--full", "--no-dangling"]);
    }

    #[test]
    fn zlib_store_and_deflate_pack_roundtrip_and_git_fsck() {
        // Known RFC 1950 Adler-32 test vectors, plus a >5552-byte payload covering
        // chunked modulo reduction.
        assert_eq!(adler32(b""), 1);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
        let big = vec![0xABu8; 20_000];
        let mut expected_s1 = 1u32;
        let mut expected_s2 = 0u32;
        for &b in &big {
            expected_s1 = (expected_s1 + b as u32) % 65521;
            expected_s2 = (expected_s2 + expected_s1) % 65521;
        }
        assert_eq!(adler32(&big), (expected_s2 << 16) | expected_s1);

        // Mix stored-block objects (tiny trees <= 192 B, tiny blobs <= 64 B) with
        // deflated objects (larger trees > 192 B, larger blobs > 64 B) and verify
        // sequential/parallel bit-for-bit parity + stock `git fsck --full`.
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        run_git(&repo, &["init", "-q", "-b", "main"]);
        let root_u = Utf8PathBuf::from_path_buf(repo.clone()).unwrap();

        let mut payloads: Vec<(Kind, gix::ObjectId, Vec<u8>)> = Vec::new();
        let tiny_blob = b"tiny".to_vec();
        let tiny_blob_oid = hash_git_object(Kind::Blob, &tiny_blob).unwrap();
        payloads.push((Kind::Blob, tiny_blob_oid, tiny_blob));

        let large_blob = format!("large-blob-{}", "hello-world-".repeat(60)).into_bytes();
        let large_blob_oid = hash_git_object(Kind::Blob, &large_blob).unwrap();
        payloads.push((Kind::Blob, large_blob_oid, large_blob));

        // 80 tiny single-entry trees (<= 192 B -> RFC 1950 stored block).
        let blob_mode: gix::objs::tree::EntryMode = gix::objs::tree::EntryKind::Blob.into();
        for i in 0..80usize {
            let mut raw = Vec::new();
            let name = format!("f{i:03}");
            push_tree_entry(&mut raw, blob_mode, name.as_bytes(), &tiny_blob_oid);
            assert!(should_store_pack_object(Kind::Tree, raw.len()));
            let oid = hash_git_object(Kind::Tree, &raw).unwrap();
            payloads.push((Kind::Tree, oid, raw));
        }

        // 1 large tree (> 192 B -> BEST_SPEED deflate).
        let mut big_tree = Vec::new();
        for i in 0..20usize {
            let name = format!("entry_{i:02}_with_longer_name");
            push_tree_entry(&mut big_tree, blob_mode, name.as_bytes(), &large_blob_oid);
        }
        assert!(!should_store_pack_object(Kind::Tree, big_tree.len()));
        let big_tree_oid = hash_git_object(Kind::Tree, &big_tree).unwrap();
        payloads.push((Kind::Tree, big_tree_oid, big_tree));

        let slice: Vec<(Kind, gix::ObjectId, &[u8])> = payloads
            .iter()
            .map(|(k, oid, b)| (*k, *oid, b.as_slice()))
            .collect();
        let seq = encode_pack_v2_sequential(&slice).unwrap();
        let par = encode_pack_v2_parallel(&slice, 4).unwrap();
        assert_eq!(seq.0, par.0);
        assert_eq!(seq.1, par.1);
        assert_eq!(seq.2, par.2);

        let (pack, mut entries, checksum) = par;
        persist_preindexed_pack(&root_u, &pack, &mut entries, checksum, false, false).unwrap();
        run_git(&repo, &["fsck", "--full"]);
        for (_, oid, expected) in &payloads {
            let hex = oid.to_hex().to_string();
            let out = std::process::Command::new("git")
                .args(["cat-file", "-p", &hex])
                .current_dir(&repo)
                .output()
                .unwrap();
            assert!(out.status.success(), "git cat-file failed for {hex}");
            assert!(!out.stdout.is_empty() || expected.is_empty());
        }
    }

    #[test]
    fn parse_git_config_env_overrides_handles_sections_and_fails_closed() {
        let get = |pairs: &[(&str, &str)]| {
            let map: std::collections::HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            move |k: &str| map.get(k).map(std::ffi::OsString::from)
        };
        assert_eq!(parse_git_config_env_overrides_from(get(&[])), Some(None));
        assert_eq!(
            parse_git_config_env_overrides_from(get(&[("GIT_CONFIG_COUNT", "0")])),
            Some(None)
        );
        let parsed = parse_git_config_env_overrides_from(get(&[
            ("GIT_CONFIG_COUNT", "2"),
            ("GIT_CONFIG_KEY_0", "core.quotePath"),
            ("GIT_CONFIG_VALUE_0", "false"),
            ("GIT_CONFIG_KEY_1", "remote.my\"sub\\r.url"),
            ("GIT_CONFIG_VALUE_1", "https://example.com/a\"b\\c"),
        ]))
        .unwrap()
        .unwrap();
        let cfg = gix::config::File::try_from(std::str::from_utf8(&parsed).unwrap()).unwrap();
        assert_eq!(cfg.boolean("core.quotePath").unwrap(), Some(false));
        assert_eq!(
            cfg.string("remote.my\"sub\\r.url").map(|v| v.to_string()),
            Some("https://example.com/a\"b\\c".to_owned())
        );
        // Fail closed on include / includeIf / malformed key / missing value.
        assert_eq!(
            parse_git_config_env_overrides_from(get(&[
                ("GIT_CONFIG_COUNT", "1"),
                ("GIT_CONFIG_KEY_0", "include.path"),
                ("GIT_CONFIG_VALUE_0", "/tmp/x"),
            ])),
            None
        );
        assert_eq!(
            parse_git_config_env_overrides_from(get(&[
                ("GIT_CONFIG_COUNT", "1"),
                ("GIT_CONFIG_KEY_0", "includeIf.gitdir:/tmp/.path"),
                ("GIT_CONFIG_VALUE_0", "/tmp/x"),
            ])),
            None
        );
        assert_eq!(
            parse_git_config_env_overrides_from(get(&[
                ("GIT_CONFIG_COUNT", "1"),
                ("GIT_CONFIG_KEY_0", "badkey"),
                ("GIT_CONFIG_VALUE_0", "x"),
            ])),
            None
        );
    }

    #[test]
    fn commondir_probe_cache_caches_and_invalidates_on_create_and_remove() {
        let tmp = tempfile::tempdir().unwrap();
        let git_dir = tmp.path().join(".git");
        std::fs::create_dir_all(&git_dir).unwrap();
        // Let directory mtime settle past `DIR_STAMP_SETTLE_WINDOW` so the cache
        // actually stores the entry.
        std::thread::sleep(std::time::Duration::from_millis(30));

        assert!(!has_commondir_cached(&git_dir));
        let meta0 = std::fs::metadata(&git_dir).unwrap();
        assert!(!has_commondir_with_meta(&git_dir, &meta0));

        // Verify the entry is cached in `GIT_DIR_INFO_CACHE`.
        {
            let cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
            let cached = cache
                .iter()
                .find(|e| e.dir == git_dir)
                .and_then(|e| e.has_commondir);
            assert_eq!(cached, Some(false));
        }

        // Creating `commondir` updates directory mtime and must invalidate immediately.
        std::thread::sleep(std::time::Duration::from_millis(30));
        let commondir_path = git_dir.join("commondir");
        std::fs::write(&commondir_path, "../..\n").unwrap();
        assert!(has_commondir_cached(&git_dir));
        let meta1 = std::fs::metadata(&git_dir).unwrap();
        assert!(has_commondir_with_meta(&git_dir, &meta1));

        // Removing `commondir` updates directory mtime and must invalidate back to false.
        std::thread::sleep(std::time::Duration::from_millis(30));
        std::fs::remove_file(&commondir_path).unwrap();
        assert!(!has_commondir_cached(&git_dir));
        let meta2 = std::fs::metadata(&git_dir).unwrap();
        assert!(!has_commondir_with_meta(&git_dir, &meta2));
    }

    #[test]
    fn encode_pack_v2_mixed_matches_encode_pack_v2_bit_for_bit() {
        let payloads: Vec<Vec<u8>> = (0..80usize)
            .map(|i| {
                if i % 3 == 0 {
                    format!("small-obj-{i}").into_bytes()
                } else {
                    format!("larger-payload-{i}-{}", "abcdef0123456789".repeat(12)).into_bytes()
                }
            })
            .collect();
        let objs: Vec<(Kind, gix::ObjectId, &[u8])> = payloads
            .iter()
            .enumerate()
            .map(|(i, b)| {
                let kind = if i % 4 == 0 { Kind::Tree } else { Kind::Blob };
                let oid = hash_git_object(kind, b).unwrap();
                (kind, oid, b.as_slice())
            })
            .collect();

        let (full_pack, full_entries, full_checksum) = encode_pack_v2(&objs).unwrap();
        let body_end = full_pack.len() - 20;

        let mut inputs = Vec::with_capacity(objs.len());
        for (i, &(kind, oid, data)) in objs.iter().enumerate() {
            if i % 2 == 0 {
                let (_, crc, start) = full_entries[i];
                let end = full_entries
                    .get(i + 1)
                    .map(|e| e.2 as usize)
                    .unwrap_or(body_end);
                inputs.push(MixedPackInput::PreEncoded {
                    oid,
                    bytes: &full_pack[start as usize..end],
                    crc,
                });
            } else {
                inputs.push(MixedPackInput::Raw { kind, oid, data });
            }
        }
        let (mixed_pack, mixed_entries, mixed_checksum) = encode_pack_v2_mixed(&inputs).unwrap();
        assert_eq!(mixed_pack, full_pack);
        assert_eq!(mixed_entries, full_entries);
        assert_eq!(mixed_checksum, full_checksum);
    }

    #[test]
    fn blob_reader_and_batch_reads_observe_same_tick_alternates() {
        let tmp = tempfile::TempDir::new().unwrap();
        let base = camino::Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let run_git = |dir: &Utf8Path, args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(dir.as_std_path())
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "T")
                .env("GIT_AUTHOR_EMAIL", "t@example.com")
                .env("GIT_COMMITTER_NAME", "T")
                .env("GIT_COMMITTER_EMAIL", "t@example.com")
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };

        let main_dir = base.join("main");
        let alt_a = base.join("alt-a");
        let alt_b = base.join("alt-b");
        for d in [&main_dir, &alt_a, &alt_b] {
            std::fs::create_dir_all(d).unwrap();
            run_git(d, &["init", "-q", "-b", "main"]);
        }
        std::fs::write(main_dir.join("l.txt"), "local\n").unwrap();
        run_git(&main_dir, &["add", "l.txt"]);
        run_git(&main_dir, &["commit", "-q", "-m", "l"]);
        let local_blob = run_git(&main_dir, &["rev-parse", "HEAD:l.txt"]);

        std::fs::write(alt_a.join("a.txt"), "alt-a\n").unwrap();
        run_git(&alt_a, &["add", "a.txt"]);
        run_git(&alt_a, &["commit", "-q", "-m", "a"]);
        let blob_a = run_git(&alt_a, &["rev-parse", "HEAD:a.txt"]);

        std::fs::write(alt_b.join("b.txt"), "alt-b\n").unwrap();
        run_git(&alt_b, &["add", "b.txt"]);
        run_git(&alt_b, &["commit", "-q", "-m", "b"]);
        let blob_b = run_git(&alt_b, &["rev-parse", "HEAD:b.txt"]);

        // Warm caches via discover before alternates exist.
        assert!(discover(&main_dir).is_some());
        let set_all: BTreeSet<String> = [local_blob.clone(), blob_a.clone(), blob_b.clone()].into();
        let slice_all = [local_blob.as_str(), blob_a.as_str(), blob_b.as_str()];

        assert_eq!(
            present_objects(&main_dir, slice_all).unwrap(),
            BTreeSet::from([local_blob.clone()])
        );
        assert_eq!(read_blobs(&main_dir, &set_all).unwrap().len(), 1);
        let (parsed, missing) =
            read_blobs_parallel_map(&main_dir, &slice_all, &|b| Some(b.to_vec())).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(missing.len(), 2);

        let alt_file = main_dir.join(".git/objects/info/alternates");
        std::fs::create_dir_all(alt_file.parent().unwrap()).unwrap();
        std::fs::write(&alt_file, format!("{}\n", alt_a.join(".git/objects"))).unwrap();

        let mut reader = BlobReader::open(&main_dir).unwrap();
        assert_eq!(reader.has_blob(&local_blob), Some(true));
        assert_eq!(reader.has_blob(&blob_a), Some(true));
        assert_eq!(reader.has_blob(&blob_b), Some(false));
        assert_eq!(
            reader.blob(&blob_a).unwrap().unwrap().as_slice(),
            &b"alt-a\n"[..]
        );
        assert_eq!(
            present_objects(&main_dir, slice_all).unwrap(),
            BTreeSet::from([local_blob.clone(), blob_a.clone()])
        );
        let blobs = read_blobs(&main_dir, &set_all).unwrap();
        assert_eq!(blobs.get(&blob_a).map(Vec::as_slice), Some(&b"alt-a\n"[..]));
        assert!(!blobs.contains_key(&blob_b));
        let (parsed_a, missing_a) =
            read_blobs_parallel_map(&main_dir, &slice_all, &|b| Some(b.to_vec())).unwrap();
        assert_eq!(
            parsed_a.get(&blob_a).map(Vec::as_slice),
            Some(&b"alt-a\n"[..])
        );
        assert_eq!(missing_a, vec![blob_b.clone()]);

        // Atomic swap to alt_b on same tick.
        let tmp_alt = main_dir.join(".git/objects/info/alternates.tmp");
        std::fs::write(&tmp_alt, format!("{}\n", alt_b.join(".git/objects"))).unwrap();
        std::fs::rename(&tmp_alt, &alt_file).unwrap();

        let mut reader_b = BlobReader::open(&main_dir).unwrap();
        assert_eq!(reader_b.has_blob(&blob_a), Some(false));
        assert_eq!(reader_b.has_blob(&blob_b), Some(true));
        assert_eq!(
            present_objects(&main_dir, slice_all).unwrap(),
            BTreeSet::from([local_blob.clone(), blob_b.clone()])
        );
        let (parsed_b, missing_b) =
            read_blobs_parallel_map(&main_dir, &slice_all, &|b| Some(b.to_vec())).unwrap();
        assert_eq!(
            parsed_b.get(&blob_b).map(Vec::as_slice),
            Some(&b"alt-b\n"[..])
        );
        assert_eq!(missing_b, vec![blob_a.clone()]);

        // Remove alternates on same tick.
        std::fs::remove_file(&alt_file).unwrap();
        assert_eq!(
            present_objects(&main_dir, slice_all).unwrap(),
            BTreeSet::from([local_blob.clone()])
        );
    }

    #[test]
    fn cas_ref_direct_loose_create_df_packed_and_refs_under_guards() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let run_git = |args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(root.as_std_path())
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "T")
                .env("GIT_AUTHOR_EMAIL", "t@example.com")
                .env("GIT_COMMITTER_NAME", "T")
                .env("GIT_COMMITTER_EMAIL", "t@example.com")
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        run_git(&["init", "-q", "-b", "main"]);
        std::fs::write(root.join("a.txt"), "1\n").unwrap();
        run_git(&["add", "a.txt"]);
        run_git(&["commit", "-q", "-m", "c1"]);
        let c1 = run_git(&["rev-parse", "HEAD"]);
        std::fs::write(root.join("a.txt"), "2\n").unwrap();
        run_git(&["add", "a.txt"]);
        run_git(&["commit", "-q", "-m", "c2"]);
        let c2 = run_git(&["rev-parse", "HEAD"]);

        // 1. Create new refs/meta/test1 with old="" and old=ZERO_OID.
        assert_eq!(
            cas_ref(&root, "refs/meta/test1", Some(&c1), "", "test"),
            Some(Ok(()))
        );
        assert_eq!(
            cas_ref(&root, "refs/meta/test2", Some(&c2), ZERO_OID, "test"),
            Some(Ok(()))
        );
        // MustNotExist fails when ref already exists.
        assert!(matches!(
            cas_ref(&root, "refs/meta/test1", Some(&c2), "", "test"),
            Some(Err(_))
        ));
        assert!(matches!(
            cas_ref(&root, "refs/meta/test1", Some(&c2), ZERO_OID, "test"),
            Some(Err(_))
        ));
        // Exact CAS update succeeds.
        assert_eq!(
            cas_ref(&root, "refs/meta/test1", Some(&c2), &c1, "test"),
            Some(Ok(()))
        );

        // 2. Pack refs, then verify MustNotExist detects packed-refs collision
        //    and D/F conflict, and refs_under merges loose overriding packed.
        run_git(&["pack-refs", "--all"]);
        assert!(matches!(
            cas_ref(&root, "refs/meta/test1", Some(&c1), "", "test"),
            Some(Err(_))
        ));
        assert!(matches!(
            cas_ref(&root, "refs/meta/test1/child", Some(&c1), "", "test"),
            Some(Err(_)) | None
        ));
        // Write a loose ref overriding packed refs/meta/test2.
        assert_eq!(
            cas_ref(&root, "refs/meta/test2", Some(&c1), &c2, "test"),
            Some(Ok(()))
        );
        let under = refs_under(&root, "refs/meta/").unwrap();
        assert_eq!(
            under,
            BTreeMap::from([
                ("refs/meta/test1".to_owned(), c2.clone()),
                ("refs/meta/test2".to_owned(), c1.clone()),
            ])
        );

        // 3. `local_config_get` reads local user.email and returns None when
        //    include.path is present.
        run_git(&["config", "user.email", "fast@example.com"]);
        assert_eq!(
            local_config_get(&root, "user.email"),
            Some(Some("fast@example.com".to_owned()))
        );
        run_git(&["config", "include.path", "/nonexistent"]);
        assert_eq!(local_config_get(&root, "user.email"), None);
    }

    #[test]
    fn direct_dag_safe_and_settled_cache_invalidation() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("a.txt"), "1\n").unwrap();
        run_git(dir, &["add", "a.txt"]);
        run_git(dir, &["commit", "-q", "-m", "c1"]);
        let c1 = run_git(dir, &["rev-parse", "HEAD"]);
        std::fs::write(dir.join("a.txt"), "2\n").unwrap();
        run_git(dir, &["commit", "-q", "-am", "c2"]);
        let c2 = run_git(dir, &["rev-parse", "HEAD"]);
        let gd = dir.join(".git");

        // Backdate `.git`, `.git/info`, `.git/refs` so `settled_dir_stamp`
        // actually caches absence in `GIT_DIR_INFO_CACHE`.
        let _ = std::process::Command::new("touch")
            .args([
                "-d",
                "10 seconds ago",
                gd.to_str().unwrap(),
                gd.join("info").to_str().unwrap(),
                gd.join("refs").to_str().unwrap(),
            ])
            .status();

        assert!(direct_dag_safe(&gd, &gd).is_some());
        assert_eq!(is_ancestor_direct(&gd, &gd, &c1, &c2), Some(true));
        assert_eq!(is_ancestor_direct(&gd, &gd, &c2, &c1), Some(false));

        // Creating `info/grafts` invalidates cached `has_info_grafts = false`.
        let grafts = gd.join("info/grafts");
        std::fs::write(&grafts, format!("{c2}\n")).unwrap();
        assert!(direct_dag_safe(&gd, &gd).is_none());
        std::fs::remove_file(&grafts).unwrap();
        assert!(direct_dag_safe(&gd, &gd).is_some());

        // Creating `refs/replace/<oid>` invalidates cached `has_replace_dir = false`.
        let replace_dir = gd.join("refs/replace");
        std::fs::create_dir_all(&replace_dir).unwrap();
        std::fs::write(replace_dir.join(&c2), format!("{c1}\n")).unwrap();
        assert!(direct_dag_safe(&gd, &gd).is_none());
        std::fs::remove_file(replace_dir.join(&c2)).unwrap();
        std::fs::remove_dir(&replace_dir).unwrap();
        assert!(direct_dag_safe(&gd, &gd).is_some());
    }

    #[test]
    fn scoped_pack_cache_refreshes_after_cross_thread_pack_append() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("a.txt"), "one\n").unwrap();
        run_git(dir, &["add", "a.txt"]);
        run_git(dir, &["commit", "-q", "-m", "c1"]);
        run_git(dir, &["repack", "-adq"]);

        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        let gd = dir.join(".git");
        let a_oid = run_git(dir, &["rev-parse", "HEAD:a.txt"]);

        // Thread 1 holds an active `RepoScope` and warms `REPO_SCOPE.packs`.
        let _scope = repo_scope(&root);
        let initial = read_blobs(&root, &BTreeSet::from([a_oid.clone()])).unwrap();
        assert_eq!(initial.get(&a_oid).map(Vec::as_slice), Some(&b"one\n"[..]));

        // Thread 2 appends a brand-new packed blob (deleted as loose) while
        // Thread 1's `RepoScope` is still live.
        let dir_t2 = dir.to_path_buf();
        let gd_t2 = gd.clone();
        let new_oid = std::thread::spawn(move || {
            std::fs::write(dir_t2.join("b.txt"), "two-packed\n").unwrap();
            run_git(&dir_t2, &["add", "b.txt"]);
            run_git(&dir_t2, &["commit", "-q", "-m", "c2"]);
            let b_oid = run_git(&dir_t2, &["rev-parse", "HEAD:b.txt"]);
            run_git(&dir_t2, &["repack", "-adq"]);
            clear_odb_and_packed_caches_for_common_dir(&gd_t2);
            b_oid
        })
        .join()
        .unwrap();

        // Thread 1 must see the new packed blob immediately on miss-refresh.
        let refreshed = read_blobs(&root, &BTreeSet::from([new_oid.clone()])).unwrap();
        assert_eq!(
            refreshed.get(&new_oid).map(Vec::as_slice),
            Some(&b"two-packed\n"[..])
        );
    }

    #[test]
    fn bounded_lru_promotes_hot_entries_and_respects_count_and_byte_caps() {
        let mut lru: BoundedLru<u32, String> = BoundedLru::new(4, 100);
        lru.insert(1, "hot".to_owned(), 10);
        lru.insert(2, "a".to_owned(), 10);
        lru.insert(3, "b".to_owned(), 10);
        lru.insert(4, "c".to_owned(), 10);
        assert_eq!(lru.len(), 4);

        // Touching key 1 promotes it to MRU so subsequent inserts evict 2, 3, 4 first.
        assert_eq!(lru.get_mut(&1).map(|s| s.as_str()), Some("hot"));
        lru.insert(5, "d".to_owned(), 10);
        assert!(lru.get_mut(&2).is_none());
        assert_eq!(lru.get_mut(&1).map(|s| s.as_str()), Some("hot"));

        // Byte cap evicts tail entries while keeping the newest item.
        lru.insert(6, "big".to_owned(), 80);
        assert!(lru.bytes <= 100);
        assert_eq!(lru.get_mut(&6).map(|s| s.as_str()), Some("big"));

        // Oversized single entry is ignored without corrupting existing entries.
        lru.insert(7, "too-large".to_owned(), 101);
        assert!(lru.get_mut(&7).is_none());
        assert_eq!(lru.get_mut(&6).map(|s| s.as_str()), Some("big"));

        // Overwriting an existing key updates byte accounting cleanly.
        lru.insert(6, "small".to_owned(), 5);
        assert_eq!(lru.get_mut(&6).map(|s| s.as_str()), Some("small"));
        lru.clear();
        assert_eq!(lru.len(), 0);
        assert_eq!(lru.bytes, 0);
    }

    #[test]
    fn direct_pack_odb_caches_more_than_64_loose_trees_across_sync_clones() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        for i in 0..80 {
            let sub = dir.join(format!("d{i:03}"));
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join("f.txt"), format!("val-{i}\n")).unwrap();
        }
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-q", "-m", "80-trees"]);

        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        let _scope = repo_scope(&root);
        let root_tree_hex = run_git(dir, &["rev-parse", "HEAD^{tree}"]);
        let root_tree_id = gix::ObjectId::from_hex(root_tree_hex.as_bytes()).unwrap();

        let odb = DirectPackOdb::open(dir).expect("direct pack odb");
        let root_entries = read_tree_entries(&odb, root_tree_id).expect("root tree");
        assert_eq!(root_entries.len(), 80);

        // Read all 80 loose subtrees (> old 64 cap) through `read_tree_entries` and
        // `DirectPackOdbSync` to verify zero thrashing and shared raw_cache hits.
        let sync = odb.to_sync();
        let mut buf = Vec::new();
        for e in root_entries.iter() {
            let sub_entries = read_tree_entries(&odb, e.oid).expect("subtree");
            assert_eq!(sub_entries.len(), 1);
            let found = gix::objs::Find::try_find(&sync, &e.oid, &mut buf)
                .unwrap()
                .expect("sync hit");
            assert_eq!(found.kind, Kind::Tree);
        }
        // Every one of the 80 subtrees plus root tree stays resident in the 512-entry LRU.
        assert_eq!(odb.tree_cache.borrow().len(), 81);
        assert!(odb_cache_get_tree(&dir.join(".git"), root_entries[0].oid).is_some());
        assert!(odb_cache_get_tree(&dir.join(".git"), root_entries[79].oid).is_some());
    }

    #[test]
    fn read_loose_object_full_streaming_and_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        let objects_dir = dir.join(".git").join("objects");

        // 1. Small loose object (<8 KiB compressed & uncompressed).
        let small = b"small loose blob payload\n".to_vec();
        // 2. Highly compressible >24 KiB payload (<8 KiB compressed -> single
        //    8 KiB read chunk with multiple inflate output drains).
        let compressible = vec![b'Z'; 32 * 1024];
        // 3. Incompressible >40 KiB payload (>24 KiB compressed -> multiple
        //    8 KiB read chunks).
        let mut s: u64 = 0x1234_5678_9abc_def0;
        let mut incompressible = Vec::with_capacity(48 * 1024);
        for _ in 0..(48 * 1024 / 8) {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            incompressible.extend_from_slice(&s.to_le_bytes());
        }

        let mut inflate = gix::zlib::Decompress::new();
        let mut last_oid_hex = String::new();
        for (idx, payload) in [small, compressible, incompressible]
            .into_iter()
            .enumerate()
        {
            let p = dir.join(format!("blob_{idx}.bin"));
            std::fs::write(&p, &payload).unwrap();
            let oid_hex = run_git(dir, &["hash-object", "-w", p.to_str().unwrap()]);
            let oid = gix::ObjectId::from_hex(oid_hex.as_bytes()).unwrap();
            let (kind, body) = read_loose_object_full(&objects_dir, oid, &mut inflate)
                .unwrap_or_else(|| panic!("expected loose object {idx} ({oid_hex})"));
            assert_eq!(kind, Kind::Blob);
            assert_eq!(body, payload);
            last_oid_hex = oid_hex;
        }

        // 4. Truncated loose object must fail closed (`None`), never returning
        //    partial bytes.
        let loose_path = objects_dir
            .join(&last_oid_hex[..2])
            .join(&last_oid_hex[2..]);
        let orig = std::fs::read(&loose_path).unwrap();
        let mut perms = std::fs::metadata(&loose_path).unwrap().permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o644);
        }
        std::fs::set_permissions(&loose_path, perms).unwrap();
        std::fs::write(&loose_path, &orig[..orig.len() / 2]).unwrap();
        let oid = gix::ObjectId::from_hex(last_oid_hex.as_bytes()).unwrap();
        assert!(read_loose_object_full(&objects_dir, oid, &mut inflate).is_none());

        // 5. Corrupt zlib stream must fail closed (`None`).
        std::fs::write(&loose_path, b"not-a-valid-zlib-stream").unwrap();
        assert!(read_loose_object_full(&objects_dir, oid, &mut inflate).is_none());
    }

    #[test]
    fn open_isolated_clears_stale_scoped_odb_when_refreshing_dirty_scope() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        run_git(dir, &["config", "user.name", "Test"]);
        run_git(dir, &["config", "user.email", "test@example.com"]);
        std::fs::write(dir.join("seed.txt"), "seed\n").unwrap();
        run_git(dir, &["add", "seed.txt"]);
        run_git(dir, &["commit", "-q", "-m", "seed"]);
        run_git(dir, &["repack", "-adq"]);

        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        let _scope = repo_scope(&root);
        // Simulate `lock_file` after `waited_for_lock == true`: clears `REPO_SCOPE`.
        refresh_repo_scope(&root);

        // Populate `REPO_SCOPE.odb` while `REPO_SCOPE.repo` remains `None`
        // (the exact sequence during `ensure_blobs` -> `present_blob_sizes`).
        let odb_before = open_lazy_local_odb(dir).expect("lazy odb before pack");
        let payload = b"newly fetched pack blob payload after waited_for_lock\n";
        let blob_oid = hash_git_object(Kind::Blob, payload).expect("hash blob");
        let blob_hex = blob_oid.to_hex().to_string();
        assert!(odb_before.try_header(&blob_oid).unwrap().is_none());

        // Persist a new packfile containing `blob_oid` (sets `odb_dirty = true`).
        let (pack, mut entries, checksum) =
            encode_pack_v2(&[(Kind::Blob, blob_oid, payload.as_slice())]).expect("encode pack");
        persist_preindexed_pack(&root, &pack, &mut entries, checksum, true, false)
            .expect("persist pack");

        // `open_isolated` previously set `entry.odb_dirty = false` while leaving
        // the stale `entry.odb` (`refresh_never()`) in place.
        let _repo = open_isolated(dir).expect("open_isolated");

        let odb_after = open_lazy_local_odb(dir).expect("lazy odb after open_isolated");
        let hdr = odb_after
            .try_header(&blob_oid)
            .unwrap()
            .expect("new pack blob must be visible through open_lazy_local_odb");
        assert_eq!(hdr.kind, Kind::Blob);
        assert_eq!(hdr.size, payload.len() as u64);

        let wanted = BTreeSet::from([blob_hex.clone()]);
        let sizes = present_blob_sizes(&root, &wanted).expect("present_blob_sizes");
        assert_eq!(sizes.get(&blob_hex).copied(), Some(payload.len() as u64));
        let present = present_objects(&root, [blob_hex.as_str()]).expect("present_objects");
        assert!(present.contains(&blob_hex));
    }

    #[test]
    fn scoped_pack_dir_stamp_and_missing_loose_invalidate_on_writes_and_repack() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        run_git(dir, &["config", "user.name", "Test"]);
        run_git(dir, &["config", "user.email", "test@example.com"]);
        std::fs::write(
            dir.join("base.txt"),
            "base-line-0123456789abcdef\n".repeat(32),
        )
        .unwrap();
        run_git(dir, &["add", "base.txt"]);
        run_git(dir, &["commit", "-q", "-m", "base"]);
        run_git(dir, &["repack", "-adq"]);

        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        let common_dir = dir.join(".git");
        let objects_dir = common_dir.join("objects");
        let _scope = repo_scope(&root);

        let loose_payload = b"eventual loose blob payload\n";
        let loose_oid = hash_git_object(Kind::Blob, loose_payload).expect("hash loose");
        let loose_hex = loose_oid.to_hex().to_string();

        let pack_payload = b"eventual packed blob payload\n";
        let pack_oid = hash_git_object(Kind::Blob, pack_payload).expect("hash packed");
        let pack_hex = pack_oid.to_hex().to_string();

        let probe_set = BTreeSet::from([loose_hex.clone(), pack_hex.clone()]);
        assert!(present_blob_sizes(&root, &probe_set).unwrap().is_empty());
        assert!(scoped_is_missing_loose(&common_dir, loose_oid));
        assert!(scoped_is_missing_loose(&common_dir, pack_oid));
        assert!(scoped_pack_dir_stamp_for_common_dir(&common_dir).is_some());

        // 1. Loose write invalidates `missing_loose` for the written OID.
        write_loose_objects_fast(&objects_dir, &[(Kind::Blob, loose_oid, loose_payload)])
            .expect("write loose");
        assert!(!scoped_is_missing_loose(&common_dir, loose_oid));
        let sizes = present_blob_sizes(&root, &probe_set).unwrap();
        assert_eq!(
            sizes.get(&loose_hex).copied(),
            Some(loose_payload.len() as u64)
        );
        assert!(!sizes.contains_key(&pack_hex));

        // 2. Pack write updates `pack_dir_stamp` and clears `missing_loose`.
        let (pack, mut entries, checksum) =
            encode_pack_v2(&[(Kind::Blob, pack_oid, pack_payload.as_slice())])
                .expect("encode pack");
        persist_preindexed_pack(&root, &pack, &mut entries, checksum, false, false)
            .expect("persist pack");
        assert!(!scoped_is_missing_loose(&common_dir, pack_oid));
        let sizes = present_blob_sizes(&root, &probe_set).unwrap();
        assert_eq!(
            sizes.get(&pack_hex).copied(),
            Some(pack_payload.len() as u64)
        );

        // 3. External deltified repack: verify `CachedPacks::object_header_at`
        //    reads exact uncompressed size of deltified blobs.
        let mut delta_payload = "base-line-0123456789abcdef\n".repeat(32);
        delta_payload.push_str("delta-tail-only\n");
        std::fs::write(dir.join("base.txt"), &delta_payload).unwrap();
        run_git(dir, &["add", "base.txt"]);
        run_git(dir, &["commit", "-q", "-m", "delta"]);
        run_git(dir, &["repack", "-adfq"]);
        let delta_blob_hex = run_git(dir, &["rev-parse", "HEAD:base.txt"]);
        let wanted_delta = BTreeSet::from([delta_blob_hex.clone()]);
        let delta_sizes = present_blob_sizes(&root, &wanted_delta).unwrap();
        assert_eq!(
            delta_sizes.get(&delta_blob_hex).copied(),
            Some(delta_payload.len() as u64)
        );
    }

    #[test]
    fn scoped_decoded_blob_cache_is_bounded_and_cleared_on_scope_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        let common_dir = dir.join(".git");

        let small = vec![b'a'; 1024];
        let small_oid = hash_git_object(Kind::Blob, &small).unwrap();
        let oversized = vec![b'b'; SCOPED_OBJECT_MAX_SINGLE_BYTES + 1];
        let oversized_oid = hash_git_object(Kind::Blob, &oversized).unwrap();

        {
            let _scope = repo_scope(&root);
            scoped_object_put(&common_dir, small_oid, Kind::Blob, &small);
            scoped_object_put(&common_dir, oversized_oid, Kind::Blob, &oversized);

            let (kind, bytes) =
                scoped_object_get(&common_dir, &small_oid).expect("small blob cached");
            assert_eq!(kind, Kind::Blob);
            assert_eq!(bytes.as_ref(), small.as_slice());
            assert!(
                scoped_object_get(&common_dir, &oversized_oid).is_none(),
                "blobs > SCOPED_OBJECT_MAX_SINGLE_BYTES must not enter scoped_objects"
            );

            // Insert > SCOPED_OBJECTS_MAX_BYTES of 64 KiB blobs and verify LRU
            // keeps memory strictly bounded (early entries are evicted).
            let mut inserted = Vec::new();
            let count = (SCOPED_OBJECTS_MAX_BYTES / SCOPED_OBJECT_MAX_SINGLE_BYTES) + 16;
            for i in 0..count {
                let mut buf = vec![0u8; SCOPED_OBJECT_MAX_SINGLE_BYTES];
                buf[..8].copy_from_slice(&(i as u64).to_le_bytes());
                let oid = hash_git_object(Kind::Blob, &buf).unwrap();
                scoped_object_put(&common_dir, oid, Kind::Blob, &buf);
                inserted.push(oid);
            }
            assert!(
                scoped_object_get(&common_dir, &small_oid).is_none(),
                "oldest entry must be evicted once SCOPED_OBJECTS_MAX_BYTES is exceeded"
            );
            assert!(
                scoped_object_get(&common_dir, inserted.last().unwrap()).is_some(),
                "newest entry must remain resident"
            );
        }

        // Scope dropped: cache is completely empty.
        assert!(scoped_object_get(&common_dir, &small_oid).is_none());
    }

    #[test]
    fn ref_dir_cache_scoped_negative_lookup_symref_and_invalidation() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        run_git(dir, &["config", "user.name", "Test"]);
        run_git(dir, &["config", "user.email", "test@example.com"]);
        std::fs::write(dir.join("a.txt"), "v1\n").unwrap();
        run_git(dir, &["add", "a.txt"]);
        run_git(dir, &["commit", "-q", "-m", "c1"]);
        let c1_hex = run_git(dir, &["rev-parse", "HEAD"]);
        let c1 = gix::ObjectId::from_hex(c1_hex.as_bytes()).unwrap();

        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        let common_dir = dir.join(".git");

        // Wait past `DIR_STAMP_SETTLE_WINDOW` (20 ms) so both `mtime` and `ctime`
        // settle and `GIT_DIR_INFO_CACHE.ref_dirs` genuinely caches the dirs.
        std::thread::sleep(std::time::Duration::from_millis(30));

        // Outside REPO_SCOPE: direct misses return `Some(Err(()))` directly
        // (avoiding `gix::open_opts`) and lazily populate `GIT_DIR_INFO_CACHE.ref_dirs`
        // for `refs` and `refs/{tags,heads}` once probed 3×.
        assert_eq!(
            resolve_commit_direct(&common_dir, &common_dir, "origin/HEAD"),
            Some(Err(()))
        );
        assert_eq!(
            resolve_commit_direct(&common_dir, &common_dir, "origin/master"),
            Some(Err(()))
        );
        assert_eq!(
            resolve_commit_direct(&common_dir, &common_dir, "origin/main"),
            Some(Err(()))
        );
        let has_cached_dirs = {
            let cache = GIT_DIR_INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
            cache
                .iter()
                .rev()
                .find(|e| e.dir == common_dir)
                .is_some_and(|e| {
                    e.ref_dirs.contains_key("refs")
                        && e.ref_dirs.contains_key("refs/tags")
                        && e.ref_dirs.contains_key("refs/heads")
                })
        };
        assert!(
            has_cached_dirs,
            "expected refs/ subdirs to be cached in GIT_DIR_INFO_CACHE"
        );
        let gix_repo = open_isolated(dir).expect("open_isolated");
        assert_eq!(
            resolve_commit_in_repo(&gix_repo, "origin/main"),
            Some(Err(()))
        );

        // Inside REPO_SCOPE: verify scoped negative + positive caching and strict
        // invalidation on `update_ref_cache_for_dir` / `refresh_repo_scope_refs`.
        {
            let _scope = repo_scope(&root);
            assert_eq!(
                resolve_simple_ref_direct(&common_dir, &common_dir, "origin/main"),
                Some(Err(()))
            );
            assert_eq!(
                resolve_simple_ref_direct(&common_dir, &common_dir, "main"),
                Some(Ok(c1))
            );
            let cached_neg = REPO_SCOPE.with(|cell| {
                cell.borrow()
                    .iter()
                    .find(|e| e.root == dir)
                    .and_then(|e| e.resolved_simple_refs.get("origin/main").copied())
            });
            assert_eq!(cached_neg, Some(None));

            // Create `refs/remotes/origin/main` + symref `refs/remotes/origin/HEAD`
            // and invoke write invalidation hook.
            run_git(dir, &["update-ref", "refs/remotes/origin/main", &c1_hex]);
            run_git(
                dir,
                &[
                    "symbolic-ref",
                    "refs/remotes/origin/HEAD",
                    "refs/remotes/origin/main",
                ],
            );
            invalidate_ref_cache_for_dir(&common_dir, "refs/remotes/origin/main", false);
            assert_eq!(
                resolve_simple_ref_direct(&common_dir, &common_dir, "origin/main"),
                Some(Ok(c1))
            );
            assert_eq!(
                resolve_simple_ref_direct(&common_dir, &common_dir, "origin/HEAD"),
                Some(Ok(c1))
            );
            assert!(matches!(
                read_loose_ref_cached(&common_dir, "refs/remotes/origin/HEAD"),
                Some(CachedLooseRef::Symref(ref t)) if t == "refs/remotes/origin/main"
            ));

            // Advance `origin/main` to c2 and refresh scoped refs -> must observe c2.
            std::fs::write(dir.join("a.txt"), "v2\n").unwrap();
            run_git(dir, &["commit", "-q", "-am", "c2"]);
            let c2_hex = run_git(dir, &["rev-parse", "HEAD"]);
            let c2 = gix::ObjectId::from_hex(c2_hex.as_bytes()).unwrap();
            run_git(dir, &["update-ref", "refs/remotes/origin/main", &c2_hex]);
            refresh_repo_scope_refs(&root);
            assert_eq!(
                resolve_simple_ref_direct(&common_dir, &common_dir, "origin/HEAD"),
                Some(Ok(c2))
            );

            // Delete `refs/remotes/origin/main` and invalidate -> must return missing.
            run_git(dir, &["update-ref", "-d", "refs/remotes/origin/main"]);
            update_ref_cache_for_dir(&common_dir, "refs/remotes/origin/main", None, true);
            assert_eq!(
                resolve_simple_ref_direct(&common_dir, &common_dir, "origin/main"),
                Some(Err(()))
            );
        }
    }

    #[test]
    fn odb_loose_object_memoization_is_bounded_and_isolated_across_repos_and_open_isolated() {
        let tmp = tempfile::tempdir().unwrap();
        let dir_a = tmp.path().join("repo-a");
        let dir_b = tmp.path().join("repo-b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        for d in [&dir_a, &dir_b] {
            run_git(d, &["init", "-q", "-b", "main"]);
            run_git(d, &["config", "user.name", "Test"]);
            run_git(d, &["config", "user.email", "test@example.com"]);
            std::fs::write(d.join("f.txt"), format!("hello-{}\n", d.display())).unwrap();
            run_git(d, &["add", "f.txt"]);
            run_git(d, &["commit", "-q", "-m", "init"]);
        }
        let cd_a = dir_a.join(".git");
        let cd_b = dir_b.join(".git");
        let obj_a = cd_a.join("objects");
        let obj_b = cd_b.join("objects");
        let head_a =
            gix::ObjectId::from_hex(run_git(&dir_a, &["rev-parse", "HEAD"]).as_bytes()).unwrap();
        let head_b =
            gix::ObjectId::from_hex(run_git(&dir_b, &["rev-parse", "HEAD"]).as_bytes()).unwrap();

        let mut inflate = gix::zlib::Decompress::new();
        let (ka, ba) =
            read_object_direct(&obj_a, None, head_a, &mut inflate).expect("read loose commit A");
        let (kb, bb) =
            read_object_direct(&obj_b, None, head_b, &mut inflate).expect("read loose commit B");
        assert_eq!(ka, Kind::Commit);
        assert_eq!(kb, Kind::Commit);

        // Both commits are memoized in `ODB_OBJ_CACHE` and strictly isolated per `common_dir`.
        assert!(odb_cache_get_raw_object(&cd_a, head_a).is_some());
        assert!(odb_cache_get_raw_object(&cd_a, head_b).is_none());
        assert!(odb_cache_get_raw_object(&cd_b, head_b).is_some());
        assert!(odb_cache_get_raw_object(&cd_b, head_a).is_none());
        assert_eq!(
            read_object_direct(&obj_a, None, head_a, &mut inflate),
            Some((Kind::Commit, ba.clone()))
        );
        assert_eq!(
            read_object_direct(&obj_b, None, head_b, &mut inflate),
            Some((Kind::Commit, bb))
        );

        // Oversized objects are rejected and LRU stays strictly bounded by byte cap.
        let oversized = vec![b'x'; ODB_OBJ_CACHE_MAX_LOOSE_SINGLE_BYTES + 1];
        let over_oid = hash_git_object(Kind::Blob, &oversized).unwrap();
        odb_cache_put_raw_object(&cd_a, over_oid, Kind::Blob, std::sync::Arc::from(oversized));
        assert!(odb_cache_get_raw_object(&cd_a, over_oid).is_none());

        let count = (ODB_OBJ_CACHE_MAX_LOOSE_BYTES / ODB_OBJ_CACHE_MAX_LOOSE_SINGLE_BYTES) + 12;
        let mut last_oid = head_a;
        for i in 0..count {
            let mut payload = vec![0u8; ODB_OBJ_CACHE_MAX_LOOSE_SINGLE_BYTES];
            payload[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let oid = hash_git_object(Kind::Blob, &payload).unwrap();
            odb_cache_put_raw_object(&cd_a, oid, Kind::Blob, std::sync::Arc::from(payload));
            last_oid = oid;
        }
        assert!(
            odb_cache_get_raw_object(&cd_a, head_a).is_none(),
            "oldest loose object must be evicted when byte budget is exceeded"
        );
        assert!(odb_cache_get_raw_object(&cd_a, last_oid).is_some());
        // Repo B remained untouched.
        assert!(odb_cache_get_raw_object(&cd_b, head_b).is_some());

        // `open_isolated` after external repack clears stale caches for repo A
        // while keeping repo B isolated (via `Repo::discover` registering `LIVE_SHARED_REPOS`).
        let root_a = Utf8PathBuf::from_path_buf(dir_a.clone()).unwrap();
        let _repo_a = crate::Repo::discover(&root_a).expect("discover repo A");
        let _r1 = open_isolated(&dir_a).expect("initial open_isolated");
        odb_cache_put_raw_object(
            &cd_a,
            head_a,
            Kind::Commit,
            std::sync::Arc::from(ba.as_slice()),
        );
        assert!(odb_cache_get_raw_object(&cd_a, head_a).is_some());
        std::thread::sleep(std::time::Duration::from_millis(25));
        run_git(&dir_a, &["repack", "-adq"]);
        let _r2 = open_isolated(&dir_a).expect("post-repack open_isolated");
        assert!(
            odb_cache_get_raw_object(&cd_a, head_a).is_none(),
            "open_isolated pack change must clear repo A ODB_OBJ_CACHE"
        );
        assert!(
            odb_cache_get_raw_object(&cd_b, head_b).is_some(),
            "repo B cache must remain unaffected"
        );
    }

    #[test]
    fn fast_object_lookup_threshold_and_scoped_fanout_mask_coherence() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        let common_dir = dir.join(".git");
        let objects_dir = common_dir.join("objects");

        let _scope = repo_scope(&root);
        // Prime empty `objects_fanout_mask` inside active `REPO_SCOPE`.
        let lu0 = FastObjectLookup::for_objects_dir_checked(&objects_dir, false)
            .expect("lookup on empty repo");
        let payload = b"newly-written loose blob in fresh fanout dir\n";
        let oid = hash_git_object(Kind::Blob, payload).unwrap();
        assert!(!lu0.contains(&oid));

        // Write loose object into a previously absent fanout subdir; verify
        // `objects_fanout_mask` is updated so a new `FastObjectLookup` finds it.
        write_loose_objects_fast(&objects_dir, &[(Kind::Blob, oid, payload)])
            .expect("write loose object");
        let lu1 = FastObjectLookup::for_objects_dir_checked(&objects_dir, false)
            .expect("lookup after write");
        assert!(lu1.contains(&oid));

        // Probe the same bucket `LOOSE_BUCKET_SCAN_THRESHOLD + 2` times with
        // missing OIDs to verify transition to `LooseBucket::Loaded` stays exact.
        let first = oid.as_bytes()[0];
        for i in 1u8..=(LOOSE_BUCKET_SCAN_THRESHOLD + 2) {
            let mut raw = [0u8; 20];
            raw[0] = first;
            raw[19] = i;
            let probe = gix::ObjectId::from_bytes_or_panic(&raw);
            if probe != oid {
                assert!(!lu1.contains(&probe));
            }
        }
        assert!(lu1.contains(&oid));
    }

    #[test]
    fn find_ref_target_cached_and_direct_push_invalidate_on_writes() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        let bare = base.join("bare.git");
        let work = base.join("work");
        std::fs::create_dir_all(&bare).unwrap();
        std::fs::create_dir_all(&work).unwrap();

        run_git(&bare, &["init", "--bare", "-q", "-b", "main"]);
        run_git(&work, &["init", "-q", "-b", "main"]);
        run_git(&work, &["config", "user.name", "Test"]);
        run_git(&work, &["config", "user.email", "test@example.com"]);
        std::fs::write(work.join("a.txt"), "v1\n").unwrap();
        run_git(&work, &["add", "a.txt"]);
        run_git(&work, &["commit", "-q", "-m", "c1"]);
        let c1 = run_git(&work, &["rev-parse", "HEAD"]);

        std::fs::write(work.join("a.txt"), "v2\n").unwrap();
        run_git(&work, &["commit", "-q", "-am", "c2"]);
        let c2 = run_git(&work, &["rev-parse", "HEAD"]);
        assert_ne!(c1, c2);

        run_git(&work, &["remote", "add", "origin", bare.to_str().unwrap()]);
        run_git(&work, &["update-ref", "refs/meta/local/main", &c1]);
        run_git(
            &bare,
            &["fetch", work.to_str().unwrap(), "HEAD:refs/heads/main"],
        );

        let work_root = Utf8PathBuf::from_path_buf(work.clone()).unwrap();
        let bare_root = Utf8PathBuf::from_path_buf(bare.clone()).unwrap();

        let _scope = repo_scope(&work_root);
        // Missing remote ref is cached as None; push c1 and verify immediate invalidation.
        assert_eq!(
            read_local_repo_direct_ref(&bare, "refs/meta/main"),
            Some(None)
        );
        assert!(matches!(
            direct_local_push_pack(&work_root, &bare, &c1, "refs/meta/main", None, false, false),
            Some(DirectLocalPush::Pushed)
        ));
        assert_eq!(
            read_local_repo_direct_ref(&bare, "refs/meta/main")
                .flatten()
                .map(|id| id.to_hex().to_string()),
            Some(c1.clone())
        );
        assert_eq!(
            read_ref_commit(&bare_root, "refs/meta/main"),
            Some(Some(c1.clone()))
        );
        {
            let bare_gix = open_isolated(&bare).expect("open bare");
            let mut packed = None;
            assert_eq!(
                find_ref_target_cached(&bare_gix, "refs/meta/main", &mut packed)
                    .unwrap()
                    .map(|id| id.to_hex().to_string()),
                Some(c1.clone())
            );
        }

        // Advance local ref to c2 and push via CAS fast path; cache must observe c2 immediately.
        run_git(&work, &["update-ref", "refs/meta/local/main", &c2]);
        invalidate_ref_cache_for_dir(&work.join(".git"), "refs/meta/local/main", false);
        assert_eq!(
            read_refs_commits(&work_root, &["refs/meta/local/main", "refs/meta/missing"]),
            Some(vec![Some(c2.clone()), None])
        );
        assert!(matches!(
            direct_local_push_pack(
                &work_root,
                &bare,
                &c2,
                "refs/meta/main",
                Some(c1.as_str()),
                true,
                false,
            ),
            Some(DirectLocalPush::Pushed)
        ));
        assert_eq!(
            read_local_repo_direct_ref(&bare, "refs/meta/main")
                .flatten()
                .map(|id| id.to_hex().to_string()),
            Some(c2.clone())
        );

        // Pack refs on remote, update back to c1 via force-with-lease, and verify packed-refs invalidation.
        run_git(&bare, &["pack-refs", "--all"]);
        assert_eq!(
            read_ref_commit(&bare_root, "refs/meta/main"),
            Some(Some(c2.clone()))
        );
        {
            let bare_gix = open_isolated(&bare).expect("open bare after pack-refs");
            let mut packed = None;
            assert_eq!(
                find_ref_target_cached(&bare_gix, "refs/meta/main", &mut packed)
                    .unwrap()
                    .map(|id| id.to_hex().to_string()),
                Some(c2.clone())
            );
        }
        run_git(&work, &["update-ref", "refs/meta/local/main", &c1]);
        invalidate_ref_cache_for_dir(&work.join(".git"), "refs/meta/local/main", false);
        assert!(matches!(
            direct_local_push_pack(
                &work_root,
                &bare,
                &c1,
                "refs/meta/main",
                Some(c2.as_str()),
                true,
                false,
            ),
            Some(DirectLocalPush::Pushed)
        ));
        assert_eq!(
            read_local_repo_direct_ref(&bare, "refs/meta/main")
                .flatten()
                .map(|id| id.to_hex().to_string()),
            Some(c1.clone())
        );

        // Ref pointing to a missing OID must be reported by `unreadable_refs`.
        let bad_ref = work.join(".git/refs/meta/bad");
        let missing_oid = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        std::fs::create_dir_all(bad_ref.parent().unwrap()).unwrap();
        std::fs::write(&bad_ref, format!("{missing_oid}\n")).unwrap();
        invalidate_ref_cache_for_dir(&work.join(".git"), "refs/meta/bad", false);
        let bad = unreadable_refs(&work_root, &["refs/meta/local/main", "refs/meta/bad"])
            .expect("unreadable_refs");
        assert_eq!(
            bad,
            vec![("refs/meta/bad".to_owned(), missing_oid.to_owned())]
        );
    }

    #[test]
    fn scoped_config_cache_and_read_file_and_stamp_boundaries() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();

        // 1. Boundary sizes around `read_file_and_stamp`'s 8 KiB single-read fast path.
        for &size in &[0usize, 1, 41, 8191, 8192, 8193, 20_000] {
            let p = base.join(format!("blob_{size}.bin"));
            let expected: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
            std::fs::write(&p, &expected).unwrap();
            let (stamp, got) = read_file_and_stamp(&p).expect("read_file_and_stamp");
            assert_eq!(got, expected, "content mismatch for size {size}");
            assert_eq!(stamp.len, size as u64, "stamp len mismatch for size {size}");
        }

        // 2. `.git/config` + `extra_local_configs` + `inspected_local_remotes` + `config_stamp`
        //    cache hits and invalidation on mutations inside `REPO_SCOPE`.
        let repo_dir = base.join("repo");
        let bare_dir = base.join("bare.git");
        std::fs::create_dir_all(&repo_dir).unwrap();
        std::fs::create_dir_all(&bare_dir).unwrap();
        run_git(&repo_dir, &["init", "-q", "-b", "main"]);
        run_git(&bare_dir, &["init", "--bare", "-q", "-b", "main"]);

        let root = Utf8PathBuf::from_path_buf(repo_dir.clone()).unwrap();
        let common = repo_dir.join(".git");

        let _scope = repo_scope(&root);
        let (_, b1) = read_local_config_bytes_cached(&common).expect("primary config bytes");
        assert!(!b1.is_empty());
        let (inspected_cd, cfg1) =
            inspect_local_repo_fast(&bare_dir).expect("inspect local bare remote");
        assert_eq!(inspected_cd, bare_dir);
        assert!(cfg1.boolean("core.bare").unwrap_or(Some(false)) == Some(true));

        // Second inspect hits `inspected_local_remotes` + `extra_fast_configs`.
        let (inspected_cd2, _) =
            inspect_local_repo_fast(&bare_dir).expect("cached inspect local bare remote");
        assert_eq!(inspected_cd2, bare_dir);

        // `scoped_config_stamp` hit and env-key isolation.
        scoped_config_stamp_put(&root, b"envA".to_vec(), Some(vec![1, 2, 3]));
        assert_eq!(
            scoped_config_stamp_get(&root, b"envA"),
            Some(Some(vec![1, 2, 3]))
        );
        assert_eq!(scoped_config_stamp_get(&root, b"envB"), None);

        // Edit both configs and refresh scope -> caches must invalidate immediately.
        run_git(&repo_dir, &["config", "vci.testKey", "updated-primary"]);
        run_git(&bare_dir, &["config", "vci.remoteKey", "updated-remote"]);
        refresh_config_scope(&root);
        assert_eq!(scoped_config_stamp_get(&root, b"envA"), None);

        let (_, b2) = read_local_config_bytes_cached(&common).expect("refreshed primary config");
        assert!(
            std::str::from_utf8(&b2)
                .unwrap()
                .contains("updated-primary"),
            "primary config edit must be visible after refresh_config_scope"
        );
        let (_, cfg2) = inspect_local_repo_fast(&bare_dir).expect("refreshed bare config");
        assert_eq!(
            cfg2.string("vci.remoteKey").as_deref().map(|s| s.as_ref()),
            Some(b"updated-remote".as_slice())
        );
    }

    #[test]
    fn direct_pack_odb_sync_loose_memo_cap_eviction_and_blob_repair_coherence() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        let common_dir = dir.join(".git");
        let objects_dir = common_dir.join("objects");

        let small_blob = b"small-loose-blob-for-sync-memo\n";
        let small_oid = hash_git_object(Kind::Blob, small_blob).unwrap();
        let big_blob = vec![b'Z'; SCOPED_OBJECT_MAX_SINGLE_BYTES + 128];
        let big_oid = hash_git_object(Kind::Blob, &big_blob).unwrap();
        let tree_body = {
            let mut v = Vec::new();
            v.extend_from_slice(b"100644 f.txt\0");
            v.extend_from_slice(small_oid.as_bytes());
            v
        };
        let tree_oid = hash_git_object(Kind::Tree, &tree_body).unwrap();

        {
            let _scope = repo_scope(&root);
            write_loose_objects_fast(
                &objects_dir,
                &[
                    (Kind::Blob, small_oid, small_blob),
                    (Kind::Blob, big_oid, &big_blob),
                    (Kind::Tree, tree_oid, &tree_body),
                ],
            )
            .expect("write loose objects");

            // Structural tree is cached in `REPO_SCOPE` (not cross-scope ODB_OBJ_CACHE);
            // blobs are NOT blindly cached on write so deletion-repair checks hit disk.
            assert!(scoped_object_get(&common_dir, &tree_oid).is_some());
            assert!(odb_cache_get_raw_object(&common_dir, tree_oid).is_none());
            assert!(scoped_object_get(&common_dir, &small_oid).is_none());

            // Reading through `DirectPackOdbSync::try_find` memoizes <= 64 KiB objects in
            // both `scoped_object` and `ODB_OBJ_CACHE`, while skipping > 64 KiB objects.
            let direct_odb = DirectPackOdb::open(dir).expect("open DirectPackOdb");
            let sync_odb = direct_odb.to_sync();
            let mut buf = Vec::new();
            let d1 = gix::objs::Find::try_find(&sync_odb, &small_oid, &mut buf)
                .unwrap()
                .expect("find small blob");
            assert_eq!(d1.kind, Kind::Blob);
            assert_eq!(d1.data, small_blob);
            assert!(scoped_object_get(&common_dir, &small_oid).is_some());
            assert!(odb_cache_get_raw_object(&common_dir, small_oid).is_some());

            buf.clear();
            let d2 = gix::objs::Find::try_find(&sync_odb, &big_oid, &mut buf)
                .unwrap()
                .expect("find oversized blob");
            assert_eq!(d2.data.len(), big_blob.len());
            assert!(scoped_object_get(&common_dir, &big_oid).is_none());
            assert!(odb_cache_get_raw_object(&common_dir, big_oid).is_none());

            // Deleting the loose blob on disk MUST be detected by `present_objects`,
            // `present_blob_sizes`, and `DirectPackOdb::try_header` even while cached!
            let small_hex = small_oid.to_hex().to_string();
            let loose_path = objects_dir.join(&small_hex[..2]).join(&small_hex[2..]);
            std::fs::remove_file(&loose_path).unwrap();

            let present = present_objects(&root, [small_hex.as_str()]).expect("present_objects");
            assert!(
                !present.contains(&small_hex),
                "deleted loose blob must not be reported present by present_objects"
            );
            let mut want = BTreeSet::new();
            want.insert(small_hex.clone());
            let sizes = present_blob_sizes(&root, &want).expect("present_blob_sizes");
            assert!(
                !sizes.contains_key(&small_hex),
                "deleted loose blob must not be reported present by present_blob_sizes"
            );
            assert!(
                gix::objs::FindHeader::try_header(&direct_odb, &small_oid)
                    .unwrap()
                    .is_none(),
                "deleted loose blob must not be reported present by DirectPackOdb::try_header"
            );
        }

        // After `repo_scope` drops, `scoped_object_get` must be empty.
        assert!(scoped_object_get(&common_dir, &tree_oid).is_none());
        assert!(scoped_object_get(&common_dir, &small_oid).is_none());
    }

    #[test]
    fn scoped_reftable_and_remote_dir_flags_cache_within_scope_and_invalidate_on_refresh() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("work");
        let bare = tmp.path().join("bare.git");
        std::fs::create_dir_all(&dir).unwrap();
        run_git(&dir, &["init", "-q", "-b", "main"]);
        run_git(
            tmp.path(),
            &["init", "--bare", "-q", bare.to_str().unwrap()],
        );
        let root = Utf8PathBuf::from_path_buf(dir.clone()).unwrap();
        let common_dir = dir.join(".git");

        // Simulate a freshly touched `.git` directory (racily-clean window, e.g.
        // SQLite `-wal`/`-shm` creation): inside `repo_scope`, reftable/shallow
        // flags still populate and hit `REPO_SCOPE` without requiring a settled
        // directory stamp, for both local `.git` and inspected remote `bare.git`.
        std::fs::write(common_dir.join("vci-touch-sim-wal"), b"").unwrap();
        {
            let _scope = repo_scope(&root);
            assert!(!has_reftable_and_dir_stamp(&common_dir).0);
            assert!(!has_shallow_file_cached(&common_dir));
            assert_eq!(scoped_has_reftable_get(&common_dir), Some(false));
            assert_eq!(scoped_has_shallow_get(&common_dir), Some(false));

            assert!(!has_reftable_or_shallow_cached(&bare));
            assert_eq!(scoped_has_reftable_get(&bare), Some(false));
            assert_eq!(scoped_has_shallow_get(&bare), Some(false));

            // Creating `.git/reftable` and `bare.git/shallow` then calling
            // `refresh_repo_scope` MUST immediately invalidate both primary
            // and remote dir flags.
            std::fs::create_dir(common_dir.join("reftable")).unwrap();
            std::fs::write(
                bare.join("shallow"),
                b"0000000000000000000000000000000000000000\n",
            )
            .unwrap();
            refresh_repo_scope(&root);
            assert!(has_reftable_and_dir_stamp(&common_dir).0);
            assert!(has_reftable_or_shallow_cached(&bare));

            // Clean up sentinels and verify outside-scope immediate detection.
            std::fs::remove_dir(common_dir.join("reftable")).unwrap();
            std::fs::remove_file(bare.join("shallow")).unwrap();
        }
        assert!(!has_reftable_cached(&common_dir));
        std::fs::create_dir(common_dir.join("reftable")).unwrap();
        assert!(
            has_reftable_cached(&common_dir),
            "outside repo_scope, freshly created .git/reftable must be detected immediately"
        );
    }

    #[test]
    fn live_trees_direct_matches_live_trees_in_repo_across_loose_packed_namesakes_and_tags() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        run_git(dir, &["config", "user.name", "Test"]);
        run_git(dir, &["config", "user.email", "test@example.com"]);
        std::fs::write(dir.join("f.txt"), "v1\n").unwrap();
        run_git(dir, &["add", "f.txt"]);
        run_git(dir, &["commit", "-q", "-m", "c1"]);
        let c1 = run_git(dir, &["rev-parse", "HEAD"]);
        std::fs::write(dir.join("f.txt"), "v2\n").unwrap();
        run_git(dir, &["commit", "-q", "-am", "c2"]);
        let c2 = run_git(dir, &["rev-parse", "HEAD"]);

        run_git(dir, &["update-ref", "refs/heads/feat/one", &c1]);
        run_git(dir, &["update-ref", "refs/remotes/origin/main", &c1]);
        run_git(dir, &["update-ref", "refs/remotes/origin/other", &c2]);
        run_git(dir, &["tag", "light-v1", &c1]);
        run_git(dir, &["pack-refs", "--all"]);
        // Loose override on top of packed-refs + remote HEAD excluded.
        run_git(dir, &["update-ref", "refs/heads/feat/one", &c2]);
        run_git(dir, &["update-ref", "refs/remotes/origin/HEAD", &c1]);

        let common_dir = dir.join(".git");
        let namesakes = vec!["refs/remotes/origin/main".to_owned()];
        let gix_repo = open_isolated(dir).expect("open_isolated");
        let direct = live_trees_direct(&common_dir, &common_dir, &namesakes)
            .expect("live_trees_direct should handle loose+packed direct refs");
        let via_gix = live_trees_in_repo(&gix_repo, &namesakes).expect("live_trees_in_repo");
        assert_eq!(direct, via_gix);
        assert_eq!(direct.len(), 2);

        // Annotated tag causes `live_trees_direct` to fall back cleanly (`None`),
        // and `live_trees_in_repo` resolves it identically.
        run_git(dir, &["tag", "-a", "ann-v1", "-m", "annotated", &c1]);
        assert!(live_trees_direct(&common_dir, &common_dir, &namesakes).is_none());
        let via_gix_ann = live_trees_in_repo(&gix_repo, &namesakes).expect("live_trees_in_repo");
        assert_eq!(via_gix_ann, via_gix);
    }

    #[test]
    fn write_loose_objects_fast_opts_fanout_mask_known_absent_and_already_exists_safety() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        let common_dir = dir.join(".git");
        let objects_dir = common_dir.join("objects");

        let payloads: Vec<Vec<u8>> = (0..12)
            .map(|i| format!("loose-fanout-test-payload-{i:02}\n").into_bytes())
            .collect();
        let objs: Vec<(Kind, gix::ObjectId, &[u8])> = payloads
            .iter()
            .map(|p| {
                let oid = hash_git_object(Kind::Blob, p).unwrap();
                (Kind::Blob, oid, p.as_slice())
            })
            .collect();

        {
            let _scope = repo_scope(&root);
            // First batch with `known_absent = true` populates the 256-bit fanout mask
            // and creates missing fanout subdirs before `tempfile_in`.
            write_loose_objects_fast_opts_inner(&objects_dir, &objs, false, true)
                .expect("write known_absent batch");
            let mask = scoped_objects_fanout_mask_get(&common_dir)
                .expect("fanout mask should be cached in REPO_SCOPE");
            for &(_, oid, _) in &objs {
                let b = oid.as_bytes()[0];
                assert_ne!(mask[(b >> 6) as usize] & (1u64 << (b & 63)), 0);
            }
            // Re-writing the exact same objects with `known_absent = true` and `false`
            // must succeed cleanly via atomic `persist_noclobber` `AlreadyExists`.
            write_loose_objects_fast_opts_inner(&objects_dir, &objs, false, true)
                .expect("rewrite with known_absent = true handles AlreadyExists");
            write_loose_objects_fast_opts_inner(&objects_dir, &objs, false, false)
                .expect("rewrite with known_absent = false skips existing");
        }
        run_git(dir, &["fsck", "--full", "--no-dangling"]);
    }

    #[test]
    fn available_parallelism_cached_matches_std_and_is_positive() {
        let expected = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);
        let got = crate::available_parallelism_cached();
        assert!(got >= 1);
        assert_eq!(got, expected);
        assert_eq!(crate::available_parallelism_cached(), got);
    }
}
