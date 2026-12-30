//! Vitest adapter: drives `vitest` through a generated wrapper config that
//! adds the `@vci/vitest` collectors, and parses their JSONL output.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};

use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

#[cfg(any(test, not(target_os = "linux")))]
use crate::cache_util::read_checked_cache;
#[cfg(target_os = "linux")]
use crate::cache_util::stat_fingerprint_from_libc_stat;
#[cfg(not(target_os = "linux"))]
use crate::cache_util::stat_fingerprint_from_meta;
use crate::cache_util::{
    ExternalCacheRoots, FxHashMap, GitRepo, NativeBinaryIdentity, PROBE_CACHE_ENVELOPE_VERSION,
    StatFingerprint, canonicalize_path_cached, canonicalize_utf8_cached, env_var_pub,
    find_git_repo, find_git_root_fast, hash_env_matching, looks_like_shim_path,
    probe_cache_disabled, stat_fingerprint, write_checked_cache,
};
pub(crate) use crate::cache_util::{apply_env, describe};
use crate::{
    Adapter, AdapterError, ChildEnv, ListedFile, RunOutput, ToolVersions, parse_jsonl_dir,
};

/// Env var naming the `@vci/vitest` package directory (overrides the
/// project's `node_modules/@vci/vitest`).
pub const JS_PLUGIN_ENV: &str = "VCI_JS_PLUGIN";

/// Built-in hash for Vitest (docs/ENV.md): what Node and Vite read where no
/// collector sees it. ICU reads `LANG`/`LC_ALL`/`LC_MESSAGES` for the default
/// locale; `NODE_OPTIONS` reaches every process before the collector (vci adds
/// its own options; the user's value is also a global input);
/// `UV_THREADPOOL_SIZE` sizes libuv's pool; Vite exposes `VITE_*` through
/// `import.meta.env`.
pub const VITEST_HASH: &[&str] = &[
    "LANG",
    "LC_ALL",
    "LC_MESSAGES",
    "NODE_OPTIONS",
    "UV_THREADPOOL_SIZE",
    "VITE_*",
];

/// Built-in ignore for Vitest: its per-worker variables.
pub const VITEST_IGNORE: &[&str] = &["VITEST*"];

/// Env var naming the `node` binary to use (default: `node` on PATH).
pub const NODE_ENV: &str = "VCI_NODE";

const JS_PACKAGE_NAME: &str = "@vci/vitest";

const VITEST_PROBE_CACHE_ENV: &str = "VCI_VITEST_PROBE_CACHE";
const VITEST_ELF_PROBE_ENV: &str = "VCI_VITEST_ELF_PROBE";
const NODE_ELF_CACHE_BUCKET: &str = "node-elf-v1";
const VITEST_STAT_MEMO_BUCKET: &str = "vitest-stat-memo-v1";
const VITEST_NODE_CACHE_BUCKET: &str = "vitest-node-v1";
const VITEST_TOOLS_CACHE_BUCKET: &str = "vitest-tools-v2";
const VITEST_LIST_CACHE_BUCKET: &str = "vitest-list-v2";
const VITEST_WRAPPER_CACHE_BUCKET: &str = "vitest-wrapper-v1";
const VITEST_COMPILE_CACHE_BUCKET: &str = "vitest-node-compile-v1";
const MAX_WALKED_DIRS: usize = 4096;
const MAX_STATIC_WALKED_FILES: usize = 65_536;
const MAX_CACHED_FILE_BYTES: u64 = 512 * 1024;
const MAX_RACY_HASH_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CONFIG_IMPORT_DEPTH: usize = 8;
const MAX_STAT_MEMO_SMALL_UTF8: usize = 2048;
const MAX_STAT_MEMO_FILES: usize = 64;
const MAX_STAT_MEMO_NODE_MODULES: usize = 8;
const MAX_STAT_MEMO_DIRS: usize = 64;
const MAX_STAT_MEMO_DIR_ENTRIES: usize = 256;

/// Ephemeral tool cache directories inside `node_modules/` created by Vite /
/// Vitest / VCI during `vitest list` or `vitest run`. Ignoring them in the
/// `node_modules` directory digest keeps seed clones (which have run Vitest)
/// and fresh clones (which have not) producing identical portable keys.
const EPHEMERAL_NODE_MODULES_ENTRIES: &[&str] =
    &[".vite", ".vite-temp", ".vitest", ".cache", ".vci"];

/// Vitest globs with dot:true. Even `.vci/` can contain tests. Only `.git`
/// (a file in a worktree, a directory in a clone) is discovery-independent.
const IGNORED_PROJECT_DIR_ENTRIES: &[&str] = &[".git"];

/// Config file names Vitest considers when loading a single project config
/// (matching `findUserConfig` in `js/vitest-plugin/src/wrapper.js`).
const USER_CONFIG_NAMES: &[&str] = &[
    "vitest.config.ts",
    "vitest.config.mts",
    "vitest.config.cts",
    "vitest.config.js",
    "vitest.config.mjs",
    "vitest.config.cjs",
    "vite.config.ts",
    "vite.config.mts",
    "vite.config.cts",
    "vite.config.js",
    "vite.config.mjs",
    "vite.config.cjs",
];

/// Config file names Vitest considers, in its lookup order. Every candidate is
/// a global input (present = read, absent = probe) so that adding a config
/// that shadows another one is noticed.
const CONFIG_NAMES: &[&str] = &[
    "vitest.config.ts",
    "vitest.config.mts",
    "vitest.config.cts",
    "vitest.config.js",
    "vitest.config.mjs",
    "vitest.config.cjs",
    "vite.config.ts",
    "vite.config.mts",
    "vite.config.cts",
    "vite.config.js",
    "vite.config.mjs",
    "vite.config.cjs",
    "vitest.workspace.ts",
    "vitest.workspace.mts",
    "vitest.workspace.js",
    "vitest.workspace.mjs",
    "vitest.workspace.json",
];

const WORKSPACE_CONFIG_NAMES: &[&str] = &[
    "vitest.workspace.ts",
    "vitest.workspace.mts",
    "vitest.workspace.js",
    "vitest.workspace.mjs",
    "vitest.workspace.json",
];

const LOCKFILE_NAMES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
];

const NODE_MODULES_SENTINELS: &[&str] = &[
    "node_modules/.package-lock.json",
    "node_modules/.modules.yaml",
    "node_modules/.yarn-integrity",
];

const DOTENV_NAMES: &[&str] = &[".env", ".env.local", ".env.test", ".env.test.local"];

const SKIP_WALK_DIRS: &[&str] = &[".git", "node_modules"];

const CONFIG_RESOLVE_EXTS: &[&str] = &[".ts", ".mts", ".cts", ".js", ".mjs", ".cjs", ".json"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CachedEntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

impl CachedEntryKind {
    fn from_file_type(ft: std::fs::FileType) -> Self {
        if ft.is_symlink() {
            Self::Symlink
        } else if ft.is_dir() {
            Self::Dir
        } else if ft.is_file() {
            Self::File
        } else {
            Self::Other
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::Symlink => b'L',
            Self::Dir => b'D',
            Self::File => b'F',
            Self::Other => b'O',
        }
    }
}

#[derive(Debug, Clone)]
struct CachedDirEntry {
    stat: StatFingerprint,
    entries: Vec<(String, CachedEntryKind)>,
    has_non_utf8: bool,
    verified_wave: Option<u64>,
}

impl CachedDirEntry {
    fn may_contain(&self, name: &str) -> bool {
        self.entries
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case(name))
    }
}

#[derive(Debug, Clone)]
struct CachedNodeModulesEntry {
    stat: StatFingerprint,
    digest: String,
    sentinel_mask: u8,
    verified_wave: Option<u64>,
}

impl CachedNodeModulesEntry {
    fn may_contain_sentinel(&self, idx: usize) -> bool {
        (self.sentinel_mask & (1u8 << idx)) != 0
    }
}

#[derive(Debug, Clone)]
struct CachedFileEntry {
    stat: StatFingerprint,
    check: PortableFileCheck,
    bytes: Option<Vec<u8>>,
    verified_wave: Option<u64>,
}

/// Pre-read 4 KiB head and tail edges of a native binary captured while
/// computing `NativeBinaryIdentity::edge_sha256`, reused by the Linux ELF64
/// Node version inspector so ELF header, section headers, `.shstrtab`, and
/// `.gnu.hash` header reads require zero additional `pread64` syscalls.
#[derive(Debug, Clone)]
struct ElfFileEdges {
    head: Vec<u8>,
    tail_offset: u64,
    tail: Vec<u8>,
}

impl ElfFileEdges {
    fn slice(&self, off: u64, len: u64) -> Option<&[u8]> {
        let end = off.checked_add(len)?;
        if end <= self.head.len() as u64 {
            let s = usize::try_from(off).ok()?;
            let e = usize::try_from(end).ok()?;
            return self.head.get(s..e);
        }
        if !self.tail.is_empty()
            && off >= self.tail_offset
            && end <= self.tail_offset.saturating_add(self.tail.len() as u64)
        {
            let s = usize::try_from(off - self.tail_offset).ok()?;
            let e = usize::try_from(end - self.tail_offset).ok()?;
            return self.tail.get(s..e);
        }
        None
    }
}

fn is_native_binary_magic_bytes(head: &[u8]) -> bool {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct NodeElfCacheEntry {
    canonical_path: String,
    stat: StatFingerprint,
    edge_sha256: String,
    stable_at_write: bool,
    elf_probed: bool,
    elf_version: Option<String>,
}

fn node_elf_cache_key(canonical_path: &Path) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-node-elf-v1\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(os_name_bytes(canonical_path.as_os_str()));
    hex::encode(h.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VitestStatMemoFileEntry {
    stat: StatFingerprint,
    sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    small_utf8: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VitestStatMemoNodeModulesEntry {
    stat: StatFingerprint,
    digest: String,
    sentinel_mask: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VitestStatMemoDirEntry {
    stat: StatFingerprint,
    /// `(name, tag)` where `0 = File`, `1 = Dir`. Entries containing symlinks,
    /// special files, or non-UTF-8 names are never persisted so they fail closed.
    entries: Vec<(String, u8)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct VitestProjectStatMemo {
    files: BTreeMap<String, VitestStatMemoFileEntry>,
    node_modules: BTreeMap<String, VitestStatMemoNodeModulesEntry>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    dirs: BTreeMap<String, VitestStatMemoDirEntry>,
}

/// Process-wide stat-validated bridge sharing non-symlink UTF-8 files (e.g.
/// `vitest.config.ts`) and directory listings already read or loaded from
/// `vitest-stat-memo-v1` with `vci-cli::global` so downstream global-input
/// observation avoids duplicate `openat`/`read`/`read_dir` syscalls.
/// Callers must pass their own live `symlink_metadata` fingerprint and skip
/// lookups inside their racy-timestamp window.
mod shared_fs_bridge {
    use super::*;

    const MAX_ENTRIES: usize = 128;

    type Utf8Map = FxHashMap<PathBuf, (StatFingerprint, Arc<str>)>;
    type DirEntries = Arc<[(String, u8)]>;
    type DirMap = FxHashMap<PathBuf, (StatFingerprint, DirEntries)>;

    fn utf8_cache() -> &'static RwLock<Utf8Map> {
        static CACHE: OnceLock<RwLock<Utf8Map>> = OnceLock::new();
        CACHE.get_or_init(|| RwLock::new(FxHashMap::default()))
    }

    fn dir_cache() -> &'static RwLock<DirMap> {
        static CACHE: OnceLock<RwLock<DirMap>> = OnceLock::new();
        CACHE.get_or_init(|| RwLock::new(FxHashMap::default()))
    }

    pub(super) fn store_utf8(path: &Path, stat: &StatFingerprint, text: &str) {
        if text.len() as u64 > MAX_CACHED_FILE_BYTES {
            return;
        }
        if let Ok(mut g) = utf8_cache().write() {
            if g.len() >= MAX_ENTRIES && !g.contains_key(path) {
                g.clear();
            }
            g.insert(path.to_path_buf(), (stat.clone(), Arc::from(text)));
        }
    }

    pub(super) fn store_dir(
        path: &Path,
        stat: &StatFingerprint,
        entries: &[(String, CachedEntryKind)],
    ) {
        if entries.len() > MAX_STAT_MEMO_DIR_ENTRIES {
            return;
        }
        let encoded: DirEntries = entries
            .iter()
            .map(|(name, kind)| {
                let tag = match kind {
                    CachedEntryKind::File => 0u8,
                    CachedEntryKind::Dir => 1u8,
                    CachedEntryKind::Symlink | CachedEntryKind::Other => 2u8,
                };
                (name.clone(), tag)
            })
            .collect::<Vec<_>>()
            .into();
        if let Ok(mut g) = dir_cache().write() {
            if g.len() >= MAX_ENTRIES && !g.contains_key(path) {
                g.clear();
            }
            g.insert(path.to_path_buf(), (stat.clone(), encoded));
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn lookup_utf8(
        path: &Path,
        dev: u64,
        ino: u64,
        len: u64,
        mtime_sec: i64,
        mtime_nsec: i64,
        ctime_sec: i64,
        ctime_nsec: i64,
    ) -> Option<Arc<str>> {
        let g = utf8_cache().read().ok()?;
        let (st, text) = g.get(path)?;
        if st.dev == dev
            && st.ino == ino
            && st.size == len
            && st.mtime_sec == mtime_sec
            && i64::from(st.mtime_nsec) == mtime_nsec
            && st.ctime_sec == ctime_sec
            && i64::from(st.ctime_nsec) == ctime_nsec
        {
            Some(Arc::clone(text))
        } else {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn lookup_dir(
        dir: &Path,
        dev: u64,
        ino: u64,
        mtime_sec: i64,
        mtime_nsec: i64,
        ctime_sec: i64,
        ctime_nsec: i64,
    ) -> Option<DirEntries> {
        let g = dir_cache().read().ok()?;
        let (st, entries) = g.get(dir)?;
        if st.dev == dev
            && st.ino == ino
            && st.mtime_sec == mtime_sec
            && i64::from(st.mtime_nsec) == mtime_nsec
            && st.ctime_sec == ctime_sec
            && i64::from(st.ctime_nsec) == ctime_nsec
        {
            Some(Arc::clone(entries))
        } else {
            None
        }
    }

    #[cfg(test)]
    pub(super) fn clear_for_test() {
        if let Ok(mut g) = utf8_cache().write() {
            g.clear();
        }
        if let Ok(mut g) = dir_cache().write() {
            g.clear();
        }
    }
}

fn vitest_stat_memo_key(project_dir: &Utf8Path) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-vitest-stat-memo-v1\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(project_dir.as_str().as_bytes());
    hex::encode(h.finalize())
}

#[cfg(target_os = "linux")]
fn readlink_proc_fd_linux(fd: std::os::fd::RawFd) -> Option<PathBuf> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    // Format `/proc/self/fd/<fd>\0` on the stack with zero heap allocation.
    let mut path_buf = [0u8; 40];
    let prefix = b"/proc/self/fd/";
    path_buf[..prefix.len()].copy_from_slice(prefix);
    let mut pos = prefix.len();
    let mut digits = [0u8; 12];
    let mut n = u32::try_from(fd).ok()?;
    let mut dlen = 0usize;
    if n == 0 {
        digits[0] = b'0';
        dlen = 1;
    } else {
        while n > 0 {
            digits[dlen] = b'0' + (n % 10) as u8;
            n /= 10;
            dlen += 1;
        }
    }
    for i in (0..dlen).rev() {
        path_buf[pos] = digits[i];
        pos += 1;
    }
    path_buf[pos] = 0;

    let mut out = std::mem::MaybeUninit::<[u8; 4096]>::uninit();
    let out_ptr = out.as_mut_ptr().cast::<libc::c_char>();
    let out_cap = std::mem::size_of::<[u8; 4096]>();
    // SAFETY: `path_buf` is NUL-terminated and `out_ptr` points to `out_cap`
    // writable bytes.
    let len = unsafe { libc::readlink(path_buf.as_ptr().cast(), out_ptr, out_cap) };
    if len <= 0 {
        return None;
    }
    let len = usize::try_from(len).ok()?;
    if len >= out_cap {
        return None;
    }
    // SAFETY: kernel initialized the first `len` bytes of `out`.
    let bytes = unsafe { std::slice::from_raw_parts(out_ptr.cast::<u8>().cast_const(), len) };
    if bytes.first() != Some(&b'/') || bytes.ends_with(b" (deleted)") || bytes.contains(&0) {
        return None;
    }
    Some(PathBuf::from(OsStr::from_bytes(bytes)))
}

fn fast_canonicalize_utf8(path: &Utf8Path) -> std::io::Result<Utf8PathBuf> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::fd::FromRawFd as _;
        use std::os::unix::ffi::OsStrExt as _;

        if let Ok(c_path) = CString::new(path.as_std_path().as_os_str().as_bytes()) {
            // SAFETY: `c_path` is a valid NUL-terminated path; `O_PATH`
            // resolves every symlink component in a single kernel walk without
            // requiring read permissions or faulting file pages.
            let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
            if fd >= 0 {
                // SAFETY: `fd` is a freshly opened owned descriptor; `OwnedFd`
                // guarantees `close(fd)` on every return path.
                let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
                let resolved = readlink_proc_fd_linux(fd);
                drop(owned);
                if let Some(canon) = resolved
                    && let Ok(utf8) = Utf8PathBuf::from_path_buf(canon)
                {
                    return Ok(utf8);
                }
            }
        }
    }
    canonicalize_utf8_cached(path)
}

#[derive(Debug, Deserialize)]
struct VitestCheckedCacheEnvelope {
    version: u32,
    sha256: String,
    payload: String,
}

fn parse_and_verify_checked_envelope<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Option<T> {
    let env = serde_json::from_slice::<VitestCheckedCacheEnvelope>(bytes).ok()?;
    if env.version != PROBE_CACHE_ENVELOPE_VERSION {
        return None;
    }
    let actual = hex::encode(Sha256::digest(env.payload.as_bytes()));
    if actual != env.sha256 {
        return None;
    }
    serde_json::from_str::<T>(&env.payload).ok()
}

/// Thin cross-platform metadata wrapper backed by `libc::stat` on Linux so
/// `lstat`/`stat`/`fstat` emit `newfstatat`/`fstat` (zero `statx` syscalls).
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
struct FastMeta(libc::stat);

#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
struct FastMeta(std::fs::Metadata);

impl FastMeta {
    #[inline]
    fn is_symlink(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            (self.0.st_mode & libc::S_IFMT) == libc::S_IFLNK
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.0.file_type().is_symlink()
        }
    }

    #[inline]
    fn is_file(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            (self.0.st_mode & libc::S_IFMT) == libc::S_IFREG
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.0.is_file()
        }
    }

    #[inline]
    fn is_dir(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            (self.0.st_mode & libc::S_IFMT) == libc::S_IFDIR
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.0.is_dir()
        }
    }

    #[inline]
    fn len(&self) -> u64 {
        #[cfg(target_os = "linux")]
        {
            u64::try_from(self.0.st_size).unwrap_or(0)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.0.len()
        }
    }

    #[cfg(unix)]
    #[allow(clippy::unnecessary_cast)]
    #[inline]
    fn mode(&self) -> u32 {
        #[cfg(target_os = "linux")]
        {
            self.0.st_mode as u32
        }
        #[cfg(not(target_os = "linux"))]
        {
            use std::os::unix::fs::PermissionsExt as _;
            self.0.permissions().mode()
        }
    }

    #[inline]
    fn fingerprint(&self) -> StatFingerprint {
        #[cfg(target_os = "linux")]
        {
            stat_fingerprint_from_libc_stat(&self.0)
        }
        #[cfg(not(target_os = "linux"))]
        {
            stat_fingerprint_from_meta(&self.0)
        }
    }
}

#[cfg(target_os = "linux")]
fn with_c_path_linux<R>(
    path: &Path,
    f: impl FnOnce(*const libc::c_char) -> R,
) -> std::io::Result<R> {
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt as _;

    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    if bytes.len() < 512 {
        let mut stack = MaybeUninit::<[u8; 512]>::uninit();
        let ptr = stack.as_mut_ptr().cast::<u8>();
        // SAFETY: `bytes.len() < 512`, so copying `bytes` + trailing NUL stays in bounds.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
            *ptr.add(bytes.len()) = 0;
        }
        Ok(f(ptr.cast::<libc::c_char>().cast_const()))
    } else {
        let cstr =
            CString::new(bytes).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        Ok(f(cstr.as_ptr()))
    }
}

#[cfg(target_os = "linux")]
fn fstatat_linux(path: &Path, flags: libc::c_int) -> std::io::Result<FastMeta> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    let rc = with_c_path_linux(path, |c_path| {
        // SAFETY: `c_path` is a valid NUL-terminated path and `st` is writable.
        unsafe { libc::fstatat(libc::AT_FDCWD, c_path, st.as_mut_ptr(), flags) }
    })?;
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fstatat` returned 0 and initialized `st`.
    Ok(FastMeta(unsafe { st.assume_init() }))
}

fn lstat_fast(path: &Path) -> std::io::Result<FastMeta> {
    #[cfg(target_os = "linux")]
    {
        fstatat_linux(path, libc::AT_SYMLINK_NOFOLLOW)
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::fs::symlink_metadata(path).map(FastMeta)
    }
}

fn stat_fast(path: &Path) -> std::io::Result<FastMeta> {
    #[cfg(target_os = "linux")]
    {
        fstatat_linux(path, 0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::fs::metadata(path).map(FastMeta)
    }
}

fn fstat_fast(file: &std::fs::File) -> std::io::Result<FastMeta> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `file` is open and `st` is writable.
        if unsafe { libc::fstat(file.as_raw_fd(), st.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fstat` returned 0 and initialized `st`.
        Ok(FastMeta(unsafe { st.assume_init() }))
    }
    #[cfg(not(target_os = "linux"))]
    {
        file.metadata().map(FastMeta)
    }
}

#[inline]
fn is_file_fast(path: &Path) -> bool {
    stat_fast(path).is_ok_and(|m| m.is_file())
}

#[inline]
fn exists_fast(path: &Path) -> bool {
    stat_fast(path).is_ok()
}

#[cfg(target_os = "linux")]
fn pread64_once_linux(
    fd: libc::c_int,
    buf: *mut u8,
    len: usize,
    offset: i64,
) -> std::io::Result<usize> {
    loop {
        // SAFETY: `fd` is open and `[buf, buf + len)` is writable.
        let n = unsafe { libc::pread(fd, buf.cast::<libc::c_void>(), len, offset) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return usize::try_from(n).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid pread count")
        });
    }
}

fn read_file_to_string_fast(path: &Path) -> std::io::Result<String> {
    #[cfg(target_os = "linux")]
    {
        use std::io::Read as _;
        use std::os::fd::{AsRawFd as _, FromRawFd as _};

        let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC;
        let fd = with_c_path_linux(path, |c_path| {
            // SAFETY: `c_path` is a valid NUL-terminated path.
            unsafe { libc::openat(libc::AT_FDCWD, c_path, flags) }
        })?;
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a freshly opened owned descriptor.
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        let meta = fstat_fast(&file)?;
        if meta.is_dir() {
            return Err(std::io::Error::from_raw_os_error(libc::EISDIR));
        }
        let raw_fd = file.as_raw_fd();
        let bytes = if meta.is_file() {
            let expected = usize::try_from(meta.len()).unwrap_or(0);
            if expected == 0 {
                let mut probe = [0u8; 64];
                let first = pread64_once_linux(raw_fd, probe.as_mut_ptr(), probe.len(), 0)?;
                if first == 0 {
                    Vec::new()
                } else {
                    let mut out = Vec::with_capacity(first.saturating_mul(2));
                    out.extend_from_slice(&probe[..first]);
                    let mut offset = first;
                    let mut chunk = [0u8; 16 * 1024];
                    loop {
                        let got = pread64_once_linux(
                            raw_fd,
                            chunk.as_mut_ptr(),
                            chunk.len(),
                            offset as i64,
                        )?;
                        if got == 0 {
                            break;
                        }
                        out.extend_from_slice(&chunk[..got]);
                        offset += got;
                    }
                    out
                }
            } else {
                let req = expected.saturating_add(1);
                let mut buf: Vec<u8> = Vec::with_capacity(req);
                let first = pread64_once_linux(raw_fd, buf.as_mut_ptr(), req, 0)?;
                // SAFETY: `pread64_once_linux` initialized the first `first` bytes.
                unsafe { buf.set_len(first) };
                if first != expected {
                    let mut offset = first;
                    let mut chunk = [0u8; 16 * 1024];
                    loop {
                        let got = pread64_once_linux(
                            raw_fd,
                            chunk.as_mut_ptr(),
                            chunk.len(),
                            offset as i64,
                        )?;
                        if got == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..got]);
                        offset += got;
                    }
                }
                buf
            }
        } else {
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)?;
            buf
        };
        String::from_utf8(bytes)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::fs::read_to_string(path)
    }
}

fn create_dir_all_no_statx(path: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        if path.as_os_str().is_empty() {
            return Ok(());
        }
        if let Ok(m) = stat_fast(path) {
            return if m.is_dir() {
                Ok(())
            } else {
                Err(std::io::Error::from_raw_os_error(libc::EEXIST))
            };
        }
        let try_mkdir = |p: &Path| -> std::io::Result<()> {
            let rc = with_c_path_linux(p, |c_path| {
                // SAFETY: `c_path` is a valid NUL-terminated path.
                unsafe { libc::mkdirat(libc::AT_FDCWD, c_path, 0o777) }
            })?;
            if rc == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        };
        match try_mkdir(path) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                if stat_fast(path).is_ok_and(|m| m.is_dir()) {
                    Ok(())
                } else {
                    Err(e)
                }
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
                    return Err(e);
                };
                create_dir_all_no_statx(parent)?;
                match try_mkdir(path) {
                    Ok(()) => Ok(()),
                    Err(e2) if e2.raw_os_error() == Some(libc::EEXIST) => {
                        if stat_fast(path).is_ok_and(|m| m.is_dir()) {
                            Ok(())
                        } else {
                            Err(e2)
                        }
                    }
                    Err(e2) => Err(e2),
                }
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::fs::create_dir_all(path)
    }
}

/// Fast checked-cache reader for `vitest` XDG probe buckets. On Linux, avoids
/// `std::fs::read`'s extra `statx(fd)` + trailing EOF `read() == 0` syscalls
/// by reading up to 16 KiB into an uninitialized stack buffer (`O_NOFOLLOW |
/// O_NONBLOCK | O_CLOEXEC`) and verifying the SHA-256 envelope immediately,
/// draining to EOF if the entry exceeds 16 KiB or a short read occurs.
fn read_checked_cache_fast<T: for<'de> Deserialize<'de>>(
    dirs: &[Utf8PathBuf],
    key: &str,
) -> Option<T> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::io::Read as _;
        use std::mem::MaybeUninit;
        use std::os::fd::FromRawFd as _;
        use std::os::unix::ffi::OsStrExt as _;

        const STACK_READ_CAP: usize = 16 * 1024;
        const MAX_CACHE_BYTES: usize = 64 * 1024 * 1024;

        let fname = format!("{key}.json");
        for dir in dirs {
            let path = dir.join(&fname);
            let Ok(c_path) = CString::new(path.as_std_path().as_os_str().as_bytes()) else {
                continue;
            };
            // SAFETY: `c_path` is a valid NUL-terminated path; `O_NOFOLLOW`
            // rejects symlinks and `O_NONBLOCK` avoids blocking on FIFOs.
            let fd = unsafe {
                libc::open(
                    c_path.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                continue;
            }
            // SAFETY: `fd` is a freshly opened owned descriptor; `File`
            // guarantees `close(fd)` on every return path.
            let mut file = unsafe { std::fs::File::from_raw_fd(fd) };

            let mut stack_buf = MaybeUninit::<[u8; STACK_READ_CAP]>::uninit();
            let buf_ptr = stack_buf.as_mut_ptr().cast::<libc::c_void>();
            let first_n = loop {
                // SAFETY: `fd` is open for reading and `buf_ptr` points to
                // `STACK_READ_CAP` writable bytes.
                let n = unsafe { libc::read(fd, buf_ptr, STACK_READ_CAP) };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break None;
                }
                break usize::try_from(n).ok();
            };
            let Some(first_n) = first_n else {
                continue;
            };
            if first_n == 0 {
                continue;
            }
            // SAFETY: kernel initialized the first `first_n` bytes of `stack_buf`.
            let first_slice =
                unsafe { std::slice::from_raw_parts(buf_ptr.cast::<u8>().cast_const(), first_n) };
            if first_n < STACK_READ_CAP
                && let Some(entry) = parse_and_verify_checked_envelope::<T>(first_slice)
            {
                return Some(entry);
            }
            let mut full = Vec::with_capacity(first_n.saturating_mul(2).min(MAX_CACHE_BYTES));
            full.extend_from_slice(first_slice);
            let mut chunk = [0u8; 16 * 1024];
            let mut ok = true;
            loop {
                match file.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if full.len().saturating_add(n) > MAX_CACHE_BYTES {
                            ok = false;
                            break;
                        }
                        full.extend_from_slice(&chunk[..n]);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && let Some(entry) = parse_and_verify_checked_envelope::<T>(&full) {
                return Some(entry);
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        read_checked_cache::<T>(dirs, key)
    }
}

fn native_binary_identity_from_open_file(
    original: &Path,
    canonical: PathBuf,
    f: std::fs::File,
    meta: &FastMeta,
) -> Option<(NativeBinaryIdentity, Arc<std::fs::File>, Arc<ElfFileEdges>)> {
    if looks_like_shim_path(original, &canonical) || !meta.is_file() {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        // Advise random access before reading head/tail so the kernel skips
        // sequential 16 KiB readahead on cold-evicted `node` ELFs.
        unsafe {
            let _ = libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_RANDOM);
        }
    }
    let stat = meta.fingerprint();
    let file_len = meta.len();
    const EDGE: usize = 4096;
    let mut head = vec![0u8; EDGE.min(file_len as usize)];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt as _;
        f.read_exact_at(&mut head, 0).ok()?;
    }
    #[cfg(not(unix))]
    let mut f = {
        use std::io::Read as _;
        let mut f = f;
        f.read_exact(&mut head).ok()?;
        f
    };
    if !is_native_binary_magic_bytes(&head) {
        return None;
    }
    let mut h = Sha256::new();
    h.update(&head);
    let (tail_offset, tail) = if file_len > EDGE as u64 {
        let mut tail = vec![0u8; EDGE];
        let off = file_len - EDGE as u64;
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt as _;
            f.read_exact_at(&mut tail, off).ok()?;
        }
        #[cfg(not(unix))]
        {
            use std::io::{Read as _, Seek as _, SeekFrom};
            f.seek(SeekFrom::End(-(EDGE as i64))).ok()?;
            f.read_exact(&mut tail).ok()?;
        }
        h.update(&tail);
        (off, tail)
    } else {
        (0, Vec::new())
    };
    Some((
        NativeBinaryIdentity {
            canonical_path: canonical.to_string_lossy().into_owned(),
            stat,
            edge_sha256: hex::encode(h.finalize()),
        },
        Arc::new(f),
        Arc::new(ElfFileEdges {
            head,
            tail_offset,
            tail,
        }),
    ))
}

fn native_binary_identity_file_and_edges_resolved(
    original: &Path,
    canonical: PathBuf,
) -> Option<(NativeBinaryIdentity, Arc<std::fs::File>, Arc<ElfFileEdges>)> {
    if looks_like_shim_path(original, &canonical) {
        return None;
    }
    let f = std::fs::File::open(&canonical).ok()?;
    let meta = fstat_fast(&f).ok()?;
    native_binary_identity_from_open_file(original, canonical, f, &meta)
}

#[cfg(test)]
fn native_binary_identity_file_and_edges(
    original: &Path,
) -> Option<(NativeBinaryIdentity, Arc<std::fs::File>, Arc<ElfFileEdges>)> {
    let canonical = canonicalize_path_cached(original).ok()?;
    native_binary_identity_file_and_edges_resolved(original, canonical)
}

#[derive(Debug, Clone)]
enum GitRootProbe {
    /// Non-symlink `.git` directory found directly under a canonical ancestor
    /// `root`. `.git/commondir` is NOT probed yet; `cached_git_repo()` resolves
    /// it lazily only if `<git-common-dir>/vci` is actually needed.
    PendingCommonDir { root: Utf8PathBuf },
    /// Fully resolved `GitRepo` (worktree, submodule, symlink, or already
    /// resolved `commondir`).
    Resolved(GitRepo),
}

impl GitRootProbe {
    fn roots(&self) -> (&Utf8Path, &Utf8Path) {
        match self {
            Self::PendingCommonDir { root } => (root.as_path(), root.as_path()),
            Self::Resolved(repo) => (repo.root.as_path(), repo.raw_root.as_path()),
        }
    }
}

/// Locate the enclosing git repository root starting from a known-canonical
/// directory without probing `.git/commondir` until `common_dir` is actually
/// needed. Falls back immediately to `cache_util::find_git_repo` for gitfile
/// worktrees, submodules, symlinks, or non-canonical start directories.
fn find_git_root_probe_from_canonical(
    canonical_start: &Utf8Path,
    is_canonical: bool,
) -> Option<GitRootProbe> {
    if !is_canonical {
        return find_git_repo(canonical_start).map(GitRootProbe::Resolved);
    }
    for dir in canonical_start.ancestors() {
        let dot_git = dir.join(".git");
        let Ok(lmeta) = lstat_fast(dot_git.as_std_path()) else {
            continue;
        };
        if lmeta.is_dir() {
            return Some(GitRootProbe::PendingCommonDir {
                root: dir.to_owned(),
            });
        }
        if lmeta.is_file() || lmeta.is_symlink() {
            return find_git_repo(canonical_start).map(GitRootProbe::Resolved);
        }
    }
    None
}

/// Resolve `common_dir` for a previously discovered `PendingCommonDir` root.
fn resolve_git_repo_from_pending(canonical_start: &Utf8Path, root: &Utf8Path) -> Option<GitRepo> {
    let dot_git = root.join(".git");
    match read_file_to_string_fast(dot_git.join("commondir").as_std_path()) {
        Ok(s) if !s.trim().is_empty() => find_git_repo(canonical_start),
        _ => Some(GitRepo {
            root: root.to_owned(),
            raw_root: root.to_owned(),
            common_dir: dot_git,
        }),
    }
}

/// Locate the enclosing git repository starting from a known-canonical
/// directory without repeating `canonicalize` on every ancestor. Falls back to
/// `cache_util::find_git_repo` for worktrees, submodules, symlinks, or
/// non-canonical start directories.
fn find_git_repo_from_canonical(canonical_start: &Utf8Path, is_canonical: bool) -> Option<GitRepo> {
    match find_git_root_probe_from_canonical(canonical_start, is_canonical)? {
        GitRootProbe::Resolved(repo) => Some(repo),
        GitRootProbe::PendingCommonDir { root } => {
            resolve_git_repo_from_pending(canonical_start, &root)
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FastDirEntryType {
    File,
    Dir,
    Symlink,
    Other,
    Unknown,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FastReadDirError {
    NotFound,
    NotDirOrSymlink,
    Io,
}

#[cfg(target_os = "linux")]
fn stream_dir_entries_from_fd<F>(
    fd: std::os::fd::RawFd,
    mut on_entry: F,
) -> Result<(), FastReadDirError>
where
    F: FnMut(&[u8], FastDirEntryType) -> Result<(), FastReadDirError>,
{
    use std::mem::MaybeUninit;

    let mut aligned_buf = MaybeUninit::<[u64; 512]>::uninit();
    let buf_ptr = aligned_buf.as_mut_ptr().cast::<u8>();
    let buf_len = std::mem::size_of::<[u64; 512]>();

    loop {
        // SAFETY: `fd` is a valid open directory descriptor and
        // `[buf_ptr, buf_ptr + buf_len)` is valid writable memory.
        let nread = unsafe { libc::syscall(libc::SYS_getdents64, fd, buf_ptr, buf_len) };
        if nread < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(FastReadDirError::Io);
        }
        if nread == 0 {
            break;
        }
        let total = usize::try_from(nread).map_err(|_| FastReadDirError::Io)?;
        if total > buf_len {
            return Err(FastReadDirError::Io);
        }
        // SAFETY: kernel wrote `total` initialized bytes into `aligned_buf`.
        let bytes = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), total) };
        let mut pos = 0usize;
        while pos < total {
            if pos + 19 > total {
                return Err(FastReadDirError::Io);
            }
            let reclen = usize::from(u16::from_ne_bytes([bytes[pos + 16], bytes[pos + 17]]));
            if reclen < 19 || pos + reclen > total {
                return Err(FastReadDirError::Io);
            }
            let d_type = bytes[pos + 18];
            let raw_name = &bytes[pos + 19..pos + reclen];
            let name_end = raw_name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_name.len());
            let name = &raw_name[..name_end];
            pos += reclen;

            if name.is_empty() || name == b"." || name == b".." {
                continue;
            }
            let entry_type = match d_type {
                libc::DT_REG => FastDirEntryType::File,
                libc::DT_DIR => FastDirEntryType::Dir,
                libc::DT_LNK => FastDirEntryType::Symlink,
                libc::DT_UNKNOWN => FastDirEntryType::Unknown,
                _ => FastDirEntryType::Other,
            };
            on_entry(name, entry_type)?;
        }
    }
    Ok(())
}

/// Open `dir` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`,
/// optionally `fstat` its descriptor for `StatFingerprint`, and stream entries
/// via direct `SYS_getdents64` using an uninitialized 4 KiB stack buffer
/// (eliminating separate path-walk `statx` calls, stack zero-init, and glibc
/// `fdopendir` allocations).
#[cfg(target_os = "linux")]
fn for_each_dir_entry_no_symlink<F>(
    dir: &Path,
    need_stat: bool,
    on_entry: F,
) -> Result<Option<StatFingerprint>, FastReadDirError>
where
    F: FnMut(&[u8], FastDirEntryType) -> Result<(), FastReadDirError>,
{
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::ffi::OsStrExt as _;

    let c_path = CString::new(dir.as_os_str().as_bytes()).map_err(|_| FastReadDirError::Io)?;
    // SAFETY: `c_path` is a valid NUL-terminated path string; flags open a
    // directory descriptor atomically without following symlinks.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(match err.raw_os_error() {
            Some(libc::ENOENT) => FastReadDirError::NotFound,
            Some(libc::ELOOP | libc::ENOTDIR) => FastReadDirError::NotDirOrSymlink,
            _ => FastReadDirError::Io,
        });
    }
    // SAFETY: `fd` is a freshly opened owned file descriptor; `File` guarantees
    // `close(fd)` on every return or unwind path.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let dir_stat = if need_stat {
        let meta = fstat_fast(&file).map_err(|_| FastReadDirError::Io)?;
        if !meta.is_dir() {
            return Err(FastReadDirError::NotDirOrSymlink);
        }
        Some(meta.fingerprint())
    } else {
        None
    };

    stream_dir_entries_from_fd(file.as_raw_fd(), on_entry)?;
    Ok(dir_stat)
}

#[cfg(target_os = "linux")]
fn resolve_unknown_entry_type(dir: &Path, name: &OsStr) -> FastDirEntryType {
    match lstat_fast(&dir.join(name)) {
        Ok(m) if m.is_symlink() => FastDirEntryType::Symlink,
        Ok(m) if m.is_file() => FastDirEntryType::File,
        Ok(m) if m.is_dir() => FastDirEntryType::Dir,
        _ => FastDirEntryType::Other,
    }
}

#[cfg(unix)]
const KNOWN_VITEST_BUCKET_COUNT: usize = 5;

#[cfg(unix)]
fn known_vitest_bucket_index(name: &[u8]) -> Option<usize> {
    match name {
        b"node-elf-v1" => Some(0),
        b"vitest-stat-memo-v1" => Some(1),
        b"vitest-node-v1" => Some(2),
        b"vitest-tools-v2" => Some(3),
        b"vitest-list-v2" => Some(4),
        _ => None,
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BucketEntryState {
    Missing,
    Dir,
    NonDirOrSymlink,
    Unknown,
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BucketDirScan {
    Absent,
    InvalidParent,
    Entries([BucketEntryState; KNOWN_VITEST_BUCKET_COUNT]),
}

#[cfg(unix)]
impl BucketDirScan {
    fn entry_state(self, bucket: &str) -> Option<BucketEntryState> {
        match self {
            Self::Absent | Self::InvalidParent => None,
            Self::Entries(slots) => match known_vitest_bucket_index(bucket.as_bytes()) {
                Some(idx) => Some(slots[idx]),
                None => Some(BucketEntryState::Unknown),
            },
        }
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
struct CachedBucketDirSnapshot {
    wave: u64,
    scan: BucketDirScan,
}

#[cfg(target_os = "linux")]
fn scan_bucket_parent_dir(parent: &Path) -> BucketDirScan {
    let mut slots = [BucketEntryState::Missing; KNOWN_VITEST_BUCKET_COUNT];
    match for_each_dir_entry_no_symlink(parent, false, |name, ty| {
        if let Some(idx) = known_vitest_bucket_index(name) {
            slots[idx] = match ty {
                FastDirEntryType::Dir => BucketEntryState::Dir,
                FastDirEntryType::Unknown => BucketEntryState::Unknown,
                FastDirEntryType::Symlink | FastDirEntryType::File | FastDirEntryType::Other => {
                    BucketEntryState::NonDirOrSymlink
                }
            };
        }
        Ok(())
    }) {
        Ok(_) => BucketDirScan::Entries(slots),
        Err(FastReadDirError::NotFound) => BucketDirScan::Absent,
        Err(FastReadDirError::NotDirOrSymlink | FastReadDirError::Io) => {
            BucketDirScan::InvalidParent
        }
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn scan_bucket_parent_dir(parent: &Path) -> BucketDirScan {
    let lmeta = match std::fs::symlink_metadata(parent) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return BucketDirScan::Absent,
        Err(_) => return BucketDirScan::InvalidParent,
    };
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_dir() {
        return BucketDirScan::InvalidParent;
    }
    let Ok(rd) = std::fs::read_dir(parent) else {
        return BucketDirScan::InvalidParent;
    };
    let mut slots = [BucketEntryState::Missing; KNOWN_VITEST_BUCKET_COUNT];
    for ent in rd {
        let Ok(ent) = ent else {
            return BucketDirScan::InvalidParent;
        };
        let fname = ent.file_name();
        if let Some(s) = fname.to_str()
            && let Some(idx) = known_vitest_bucket_index(s.as_bytes())
        {
            slots[idx] = match ent.file_type() {
                Ok(ft) if ft.is_symlink() => BucketEntryState::NonDirOrSymlink,
                Ok(ft) if ft.is_dir() => BucketEntryState::Dir,
                Ok(_) => BucketEntryState::NonDirOrSymlink,
                Err(_) => BucketEntryState::Unknown,
            };
        }
    }
    BucketDirScan::Entries(slots)
}

#[cfg(target_os = "linux")]
enum OpenVciDirOutcome {
    /// `vci_dir` exists as a non-symlink directory; returns its canonical path
    /// (resolved via `/proc/self/fd/<fd>`) and, when `want_scan` is true, its
    /// single-pass bucket directory scan from the same descriptor.
    Opened {
        canonical: Utf8PathBuf,
        scan: Option<BucketDirScan>,
    },
    /// `vci_dir` does not exist yet (`ENOENT`).
    NotFound,
    /// `vci_dir` is a symlink, non-directory, or unreadable.
    InvalidParent,
}

#[cfg(target_os = "linux")]
fn open_and_scan_vci_dir_linux(vci_dir: &Utf8Path, want_scan: bool) -> OpenVciDirOutcome {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::ffi::OsStrExt as _;

    let Ok(c_path) = CString::new(vci_dir.as_std_path().as_os_str().as_bytes()) else {
        return OpenVciDirOutcome::InvalidParent;
    };
    // SAFETY: `c_path` is a valid NUL-terminated path; `O_NOFOLLOW` rejects
    // symlinked `vci` dir while still following any symlinked parent dirs and
    // returning their canonical path via `/proc/self/fd/<fd>`.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ENOENT) => OpenVciDirOutcome::NotFound,
            _ => OpenVciDirOutcome::InvalidParent,
        };
    }
    // SAFETY: `fd` is a freshly opened owned descriptor; `File` closes it on drop.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let canonical = readlink_proc_fd_linux(file.as_raw_fd())
        .and_then(|p| Utf8PathBuf::from_path_buf(p).ok())
        .or_else(|| canonicalize_utf8_cached(vci_dir).ok());
    let Some(canonical) = canonical else {
        return OpenVciDirOutcome::InvalidParent;
    };
    let scan = if want_scan {
        let mut slots = [BucketEntryState::Missing; KNOWN_VITEST_BUCKET_COUNT];
        match stream_dir_entries_from_fd(file.as_raw_fd(), |name, ty| {
            if let Some(idx) = known_vitest_bucket_index(name) {
                slots[idx] = match ty {
                    FastDirEntryType::Dir => BucketEntryState::Dir,
                    FastDirEntryType::Unknown => BucketEntryState::Unknown,
                    FastDirEntryType::Symlink
                    | FastDirEntryType::File
                    | FastDirEntryType::Other => BucketEntryState::NonDirOrSymlink,
                };
            }
            Ok(())
        }) {
            Ok(()) => Some(BucketDirScan::Entries(slots)),
            Err(_) => Some(BucketDirScan::InvalidParent),
        }
    } else {
        None
    };
    OpenVciDirOutcome::Opened { canonical, scan }
}

#[cfg(not(target_os = "linux"))]
fn executable_file_meta(p: &Path) -> Option<FastMeta> {
    let meta = stat_fast(p).ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        if meta.mode() & 0o111 == 0 {
            return None;
        }
    }
    Some(meta)
}

#[cfg(not(target_os = "linux"))]
fn resolve_executable_path_with_meta(
    program: &OsStr,
    env: &ChildEnv,
) -> Option<(PathBuf, FastMeta)> {
    let p = Path::new(program);
    let has_sep = program.to_string_lossy().contains(['/', '\\']);
    if has_sep {
        if !p.is_absolute() {
            return None;
        }
        let meta = executable_file_meta(p)?;
        return Some((p.to_path_buf(), meta));
    }
    let path_env = env_var_pub(env, "PATH")?;
    for dir in std::env::split_paths(&path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let cand = dir.join(p);
        if let Some(meta) = executable_file_meta(&cand) {
            return Some((cand, meta));
        }
    }
    None
}

#[cfg(target_os = "linux")]
struct LinuxResolvedExecutable {
    resolved_path: PathBuf,
    canonical: PathBuf,
    meta: FastMeta,
    open_file: Option<std::fs::File>,
}

#[cfg(target_os = "linux")]
fn open_executable_candidate_linux(cand: &Path) -> Option<LinuxResolvedExecutable> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};

    // SAFETY: `c_path` is a valid NUL-terminated path; `O_NONBLOCK` avoids
    // blocking on FIFOs and follows symlinks like `stat`/`canonicalize`.
    let fd = with_c_path_linux(cand, |c_path| unsafe {
        libc::openat(
            libc::AT_FDCWD,
            c_path,
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    })
    .ok()?;
    let (file, readable) = if fd >= 0 {
        // SAFETY: `fd` is a freshly opened owned descriptor.
        (unsafe { std::fs::File::from_raw_fd(fd) }, true)
    } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::EACCES) {
        // Execute-only binary: open with `O_PATH` so `fstat` and
        // `/proc/self/fd` still work for warm validation or shim checks.
        let pfd = with_c_path_linux(cand, |c_path| unsafe {
            libc::openat(libc::AT_FDCWD, c_path, libc::O_PATH | libc::O_CLOEXEC)
        })
        .ok()?;
        if pfd < 0 {
            return None;
        }
        // SAFETY: `pfd` is a freshly opened owned descriptor.
        (unsafe { std::fs::File::from_raw_fd(pfd) }, false)
    } else {
        return None;
    };

    let meta = fstat_fast(&file).ok()?;
    if !meta.is_file() || meta.mode() & 0o111 == 0 {
        return None;
    }
    let canonical =
        readlink_proc_fd_linux(file.as_raw_fd()).or_else(|| std::fs::canonicalize(cand).ok())?;
    Some(LinuxResolvedExecutable {
        resolved_path: cand.to_path_buf(),
        canonical,
        meta,
        open_file: readable.then_some(file),
    })
}

#[cfg(target_os = "linux")]
fn open_executable_and_canonicalize_linux(
    program: &OsStr,
    env: &ChildEnv,
) -> Option<LinuxResolvedExecutable> {
    let p = Path::new(program);
    let has_sep = program.to_string_lossy().contains(['/', '\\']);
    if has_sep {
        if !p.is_absolute() {
            return None;
        }
        return open_executable_candidate_linux(p);
    }
    let path_env = env_var_pub(env, "PATH")?;
    for dir in std::env::split_paths(&path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let cand = dir.join(p);
        if let Some(hit) = open_executable_candidate_linux(&cand) {
            return Some(hit);
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NodeBinCacheKey {
    program: OsString,
    path_env: Option<OsString>,
    /// Populated only when `$PATH` contains a relative component so changes to
    /// `cwd` invalidate relative `$PATH` lookups while avoiding `getcwd` on the
    /// common all-absolute `$PATH` case.
    cwd: Option<PathBuf>,
}

impl NodeBinCacheKey {
    fn new(program: &OsStr, env: &ChildEnv) -> Self {
        let has_sep = program.to_string_lossy().contains(['/', '\\']);
        if has_sep {
            let cwd = if Path::new(program).is_absolute() {
                None
            } else {
                std::env::current_dir().ok()
            };
            return Self {
                program: program.to_os_string(),
                path_env: None,
                cwd,
            };
        }
        let path_env = env_var_pub(env, "PATH");
        // Treat empty `$PATH` entries as relative (`.` per POSIX) as well.
        let has_relative_path = path_env
            .as_ref()
            .is_some_and(|p| std::env::split_paths(p).any(|dir| !dir.is_absolute()));
        let cwd = if has_relative_path {
            std::env::current_dir().ok()
        } else {
            None
        };
        Self {
            program: program.to_os_string(),
            path_env,
            cwd,
        }
    }
}

#[derive(Clone)]
struct CachedNodeBin {
    key: NodeBinCacheKey,
    resolved_path: PathBuf,
    identity: NativeBinaryIdentity,
    file: Option<Arc<std::fs::File>>,
    edges: Option<Arc<ElfFileEdges>>,
    cached_elf_version: Option<Option<String>>,
    from_xdg_hit: bool,
    generation: u64,
    verified_wave: Option<u64>,
}

#[derive(Default)]
struct NodeBinCacheState {
    entries: Vec<CachedNodeBin>,
    in_flight: Vec<NodeBinCacheKey>,
    waiters: usize,
    generation: u64,
}

type ResolvedNodeBinTuple = (
    NativeBinaryIdentity,
    Option<Arc<std::fs::File>>,
    Option<Arc<ElfFileEdges>>,
);

struct ResolvedNodeBin {
    identity: NativeBinaryIdentity,
    file: Option<Arc<std::fs::File>>,
    edges: Option<Arc<ElfFileEdges>>,
    cached_elf_version: Option<Option<String>>,
    from_xdg_hit: bool,
}

#[derive(Default)]
struct NodeBinCache {
    state: Mutex<NodeBinCacheState>,
    notify: Condvar,
    #[cfg(test)]
    miss_count: std::sync::atomic::AtomicUsize,
}

impl std::fmt::Debug for NodeBinCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.state.lock().map(|g| g.entries.len()).unwrap_or(0);
        f.debug_struct("NodeBinCache")
            .field("entries", &count)
            .finish()
    }
}

impl NodeBinCache {
    const MAX_ENTRIES: usize = 4;

    fn resolve(
        &self,
        program: &OsStr,
        env: &ChildEnv,
        now: Option<(i64, u32)>,
        wave: Option<u64>,
        read_node_elf: impl FnOnce(&Path, &str) -> Option<NodeElfCacheEntry>,
    ) -> Option<ResolvedNodeBin> {
        let key = NodeBinCacheKey::new(program, env);
        let mut guard = self.state.lock().ok()?;
        loop {
            if guard.in_flight.iter().any(|k| k == &key) {
                let wait_gen = guard.generation;
                guard.waiters += 1;
                guard = match self.notify.wait(guard) {
                    Ok(mut g) => {
                        g.waiters = g.waiters.saturating_sub(1);
                        g
                    }
                    Err(_) => return None,
                };
                if let Some(hit) = guard
                    .entries
                    .iter()
                    .find(|e| e.key == key && e.generation > wait_gen)
                {
                    return Some(ResolvedNodeBin {
                        identity: hit.identity.clone(),
                        file: hit.file.as_ref().map(Arc::clone),
                        edges: hit.edges.as_ref().map(Arc::clone),
                        cached_elf_version: hit.cached_elf_version.clone(),
                        from_xdg_hit: hit.from_xdg_hit,
                    });
                }
                continue;
            }

            if let Some(now_ts) = now
                && let Some(hit) = guard.entries.iter().find(|e| e.key == key).cloned()
            {
                drop(guard);
                if wave.is_some() && hit.verified_wave == wave {
                    return Some(ResolvedNodeBin {
                        identity: hit.identity,
                        file: hit.file,
                        edges: hit.edges,
                        cached_elf_version: hit.cached_elf_version,
                        from_xdg_hit: hit.from_xdg_hit,
                    });
                }
                if stat_is_stable_for_cache(&hit.identity.stat, now_ts)
                    && stat_fingerprint(&hit.resolved_path).as_ref() == Some(&hit.identity.stat)
                {
                    if let Some(w) = wave
                        && let Ok(mut g) = self.state.lock()
                        && let Some(e) = g
                            .entries
                            .iter_mut()
                            .find(|e| e.key == key && e.generation == hit.generation)
                    {
                        e.verified_wave = Some(w);
                    }
                    return Some(ResolvedNodeBin {
                        identity: hit.identity,
                        file: hit.file,
                        edges: hit.edges,
                        cached_elf_version: hit.cached_elf_version,
                        from_xdg_hit: hit.from_xdg_hit,
                    });
                }
                guard = self.state.lock().ok()?;
                guard.entries.retain(|e| e.key != key);
                if guard.in_flight.iter().any(|k| k == &key) {
                    continue;
                }
            }

            guard.in_flight.push(key.clone());
            drop(guard);
            break;
        }

        #[cfg(test)]
        self.miss_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        struct InFlightGuard<'a> {
            cache: &'a NodeBinCache,
            key: NodeBinCacheKey,
        }
        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut guard) = self.cache.state.lock() {
                    if let Some(pos) = guard.in_flight.iter().position(|k| k == &self.key) {
                        guard.in_flight.swap_remove(pos);
                    }
                    if guard.waiters > 0 {
                        self.cache.notify.notify_all();
                    }
                }
            }
        }
        let _in_flight = InFlightGuard {
            cache: self,
            key: key.clone(),
        };

        #[cfg(target_os = "linux")]
        let (resolved_path, canonical, resolved_meta, open_file) = {
            let hit = open_executable_and_canonicalize_linux(program, env)?;
            (hit.resolved_path, hit.canonical, hit.meta, hit.open_file)
        };
        #[cfg(not(target_os = "linux"))]
        let (resolved_path, canonical, resolved_meta, open_file) = {
            let (resolved_path, resolved_meta) = resolve_executable_path_with_meta(program, env)?;
            let canonical = std::fs::canonicalize(&resolved_path).ok()?;
            (
                resolved_path,
                canonical,
                resolved_meta,
                None::<std::fs::File>,
            )
        };
        if looks_like_shim_path(&resolved_path, &canonical) {
            return None;
        }

        // Check stat-validated XDG `node-elf-v1` cache before reading `node` so
        // warm-XDG runs issue 0 `read`/`pread64` syscalls and fault 0 pages on
        // the `node` binary while invalidating on any stat change.
        let mut xdg_hit: Option<(NativeBinaryIdentity, Option<Option<String>>)> = None;
        if let Some(now_ts) = now {
            let meta_opt = if cfg!(target_os = "linux") || canonical == resolved_path {
                Some(&resolved_meta)
            } else {
                None
            };
            let fallback_meta;
            let meta_ref = match meta_opt {
                Some(m) => Some(m),
                None => {
                    fallback_meta = stat_fast(&canonical).ok();
                    fallback_meta.as_ref()
                }
            };
            if let Some(meta) = meta_ref
                && meta.is_file()
            {
                let st = meta.fingerprint();
                if stat_is_stable_for_cache(&st, now_ts) {
                    let cache_key = node_elf_cache_key(&canonical);
                    if let Some(entry) = read_node_elf(&canonical, &cache_key) {
                        let canon_str = canonical.to_string_lossy();
                        if entry.stable_at_write
                            && entry.canonical_path == canon_str.as_ref()
                            && entry.stat == st
                            && !entry.edge_sha256.is_empty()
                        {
                            let identity = NativeBinaryIdentity {
                                canonical_path: entry.canonical_path,
                                stat: st,
                                edge_sha256: entry.edge_sha256,
                            };
                            let cached_elf = entry.elf_probed.then_some(entry.elf_version);
                            xdg_hit = Some((identity, cached_elf));
                        }
                    }
                }
            }
        }

        let resolved = if let Some((identity, cached_elf_version)) = xdg_hit {
            // Drop any open descriptor immediately without reading a single byte.
            drop(open_file);
            ResolvedNodeBin {
                identity,
                file: None,
                edges: None,
                cached_elf_version,
                from_xdg_hit: true,
            }
        } else {
            let (identity, file, edges) = match open_file {
                Some(f) => native_binary_identity_from_open_file(
                    &resolved_path,
                    canonical,
                    f,
                    &resolved_meta,
                )?,
                None => native_binary_identity_file_and_edges_resolved(&resolved_path, canonical)?,
            };
            ResolvedNodeBin {
                identity,
                file: Some(file),
                edges: Some(edges),
                cached_elf_version: None,
                from_xdg_hit: false,
            }
        };

        let verified_wave = now
            .filter(|now_ts| stat_is_stable_for_cache(&resolved.identity.stat, *now_ts))
            .and(wave);

        if let Ok(mut guard) = self.state.lock() {
            guard.generation = guard.generation.wrapping_add(1).max(1);
            let generation = guard.generation;
            guard.entries.retain(|e| e.key != key);
            if guard.entries.len() >= Self::MAX_ENTRIES {
                guard.entries.remove(0);
            }
            guard.entries.push(CachedNodeBin {
                key,
                resolved_path,
                identity: resolved.identity.clone(),
                file: resolved.file.as_ref().map(Arc::clone),
                edges: resolved.edges.as_ref().map(Arc::clone),
                cached_elf_version: resolved.cached_elf_version.clone(),
                from_xdg_hit: resolved.from_xdg_hit,
                generation,
                verified_wave,
            });
        }
        Some(resolved)
    }

    fn record_elf_probe(
        &self,
        canonical_path: &str,
        stat: &StatFingerprint,
        elf_probed: bool,
        elf_version: Option<String>,
    ) {
        if let Ok(mut guard) = self.state.lock() {
            for e in &mut guard.entries {
                if e.identity.canonical_path == canonical_path && &e.identity.stat == stat {
                    if elf_probed {
                        e.cached_elf_version = Some(elf_version.clone());
                    }
                    e.from_xdg_hit = true;
                }
            }
        }
    }

    fn needs_identity_persist(&self, canonical_path: &str, stat: &StatFingerprint) -> bool {
        let Ok(guard) = self.state.lock() else {
            return false;
        };
        guard.entries.iter().any(|e| {
            e.identity.canonical_path == canonical_path
                && &e.identity.stat == stat
                && !e.from_xdg_hit
                && e.cached_elf_version.is_none()
        })
    }
}

#[derive(Debug, Clone)]
struct CachedPlugin {
    env_override: Option<OsString>,
    plugin_dir: Utf8PathBuf,
    index: Utf8PathBuf,
    main_preload: Utf8PathBuf,
}

struct CachedExternalRoots {
    xdg: Option<OsString>,
    home: Option<OsString>,
    #[cfg(windows)]
    local_app_data: Option<OsString>,
    roots: ExternalCacheRoots,
}

#[cfg(unix)]
#[derive(Debug, Clone)]
struct CachedExplicitXdg {
    raw_xdg: OsString,
    /// `Some(vci_dir)` when `XDG_CACHE_HOME/vci` is validated outside the
    /// working tree; `None` when it falls inside the working tree (requiring
    /// full `ExternalCacheRoots` fallback to `$HOME` / `<git-common>`).
    vci_dir: Option<Utf8PathBuf>,
    /// True when `vci_dir` already existed and was canonicalized directly at
    /// validation time (so we do not need to re-`lstat` `vci_dir` on every
    /// bucket lookup).
    vci_dir_existed: bool,
    /// Single-pass `O_NOFOLLOW | O_DIRECTORY` scan of `vci_dir` for the active
    /// snapshot wave so repeated bucket lookups and write-path probes issue 0
    /// duplicate `statx` calls while failing closed on symlinks/non-dirs.
    bucket_scan: Option<CachedBucketDirSnapshot>,
}

#[cfg(unix)]
#[derive(Default)]
struct ExplicitXdgState {
    cached: Option<CachedExplicitXdg>,
    in_flight: bool,
    waiters: usize,
}

#[cfg(unix)]
#[derive(Default)]
struct ExplicitXdgSync {
    state: Mutex<ExplicitXdgState>,
    notify: Condvar,
}

#[cfg(unix)]
impl std::fmt::Debug for ExplicitXdgSync {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.state.lock() {
            Ok(g) => f
                .debug_struct("ExplicitXdgSync")
                .field("has_cached", &g.cached.is_some())
                .field("in_flight", &g.in_flight)
                .finish(),
            Err(_) => f.write_str("ExplicitXdgSync(<poisoned>)"),
        }
    }
}

/// Shared project-level probe snapshot computed once per active snapshot wave
/// and reused across `capture_tools_snapshot` and `capture_list_snapshot`.
/// Deduplicates `stop_root`, `vitest/package.json`, `vite/package.json`,
/// root directory snapshot, and ancestor `package.json` + lockfile checks
/// across parallel adapter threads while strictly isolating waves so mutations
/// between waves are always re-verified against live `stat`.
#[derive(Clone)]
struct VitestProbeSnapshot {
    wave: u64,
    project_dir: Utf8PathBuf,
    stop_root: Utf8PathBuf,
    project_rel: String,
    vitest_pj_path: Utf8PathBuf,
    vitest_pj_bytes: Option<Vec<u8>>,
    vitest_pj_probes: PortableProbeList,
    vitest_pj_portable: bool,
    vite_pj_path: Utf8PathBuf,
    vite_pj_bytes: Option<Vec<u8>>,
    vite_pj_probes: PortableProbeList,
    vite_pj_portable: bool,
    manifest_checks: PortableProbeList,
}

/// Per-adapter stat-validated filesystem and root cache to eliminate repeated
/// `statx`, `openat`, `read_dir`, and `canonicalize` (`readlink`) syscalls
/// across `list_test_files`, `tool_versions_with_env`, `run_collect`, and
/// `collector_dirs` within a single CLI run. Every cached file or directory
/// entry is re-validated against its `StatFingerprint` and the racy-timestamp
/// window before reuse so mutations on the same adapter instance fail closed.
#[derive(Default)]
struct VitestFsCache {
    git_root_probe: Option<GitRootProbe>,
    git_repo_in_flight: bool,
    raw_git_repo: Option<GitRepo>,
    ext_roots: Option<CachedExternalRoots>,
    ext_roots_in_flight: bool,
    files: BTreeMap<PathBuf, CachedFileEntry>,
    in_flight_files: BTreeSet<PathBuf>,
    in_flight_dirs: BTreeSet<PathBuf>,
    waiters: usize,
    dirs: BTreeMap<PathBuf, CachedDirEntry>,
    node_modules: BTreeMap<PathBuf, CachedNodeModulesEntry>,
    probe_snapshot: Option<Arc<VitestProbeSnapshot>>,
    probe_snapshot_in_flight: bool,
    probe_waiters: usize,
    stat_memo_loaded: bool,
    stat_memo_in_flight: bool,
    stat_memo_dirty: bool,
    active_snapshot_ops: usize,
    snapshot_generation: u64,
    flushing_snapshot_wave: bool,
    pending_node_elf_identity: Option<(NativeBinaryIdentity, (i64, u32))>,
    plugin: Option<CachedPlugin>,
}

impl VitestFsCache {
    fn current_wave(&self) -> Option<u64> {
        (self.active_snapshot_ops > 0).then_some(self.snapshot_generation)
    }

    fn current_bucket_wave(&self) -> Option<u64> {
        (self.active_snapshot_ops > 0 || self.flushing_snapshot_wave)
            .then_some(self.snapshot_generation)
    }
}

#[derive(Default)]
struct VitestFsCacheSync {
    inner: Mutex<VitestFsCache>,
    notify: Condvar,
    probe_notify: Condvar,
}

impl VitestFsCacheSync {
    fn lock(&self) -> std::sync::LockResult<std::sync::MutexGuard<'_, VitestFsCache>> {
        self.inner.lock()
    }

    fn active_probe_snapshot_for(&self, root: &Utf8Path) -> Option<Arc<VitestProbeSnapshot>> {
        let guard = self.lock().ok()?;
        let wave = guard.current_wave()?;
        let snap = guard.probe_snapshot.as_ref()?;
        (snap.wave == wave && snap.project_dir == root).then(|| Arc::clone(snap))
    }

    /// Check whether `dir` contains a `__snapshots__` entry using an already
    /// captured `VitestFsCache::dirs` snapshot (wave-verified or stat-matched).
    /// Returns `None` when `dir` is not cached or fails stat validation.
    fn has_snapshots_dir_cached(&self, dir: &Utf8Path, now: Option<(i64, u32)>) -> Option<bool> {
        let dir_path = dir.as_std_path();
        {
            let guard = self.lock().ok()?;
            let entry = guard.dirs.get(dir_path)?;
            if let Some(wave) = guard.current_wave()
                && entry.verified_wave == Some(wave)
            {
                return Some(
                    entry
                        .entries
                        .iter()
                        .any(|(name, _)| name == "__snapshots__"),
                );
            }
        }
        let now_ts = now?;
        let lmeta = lstat_fast(dir_path).ok()?;
        if lmeta.is_symlink() || !lmeta.is_dir() {
            return None;
        }
        let st = lmeta.fingerprint();
        if !stat_is_stable_for_cache(&st, now_ts) {
            return None;
        }
        let mut guard = self.lock().ok()?;
        let wave = guard.current_wave();
        let entry = guard.dirs.get_mut(dir_path)?;
        if entry.stat != st {
            return None;
        }
        if let Some(w) = wave {
            entry.verified_wave = Some(w);
        }
        Some(
            entry
                .entries
                .iter()
                .any(|(name, _)| name == "__snapshots__"),
        )
    }
}

impl std::fmt::Debug for VitestFsCacheSync {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.inner.lock() {
            Ok(g) => g.fmt(f),
            Err(_) => f.write_str("VitestFsCacheSync(<poisoned>)"),
        }
    }
}

impl std::fmt::Debug for VitestFsCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VitestFsCache")
            .field("has_git_repo", &self.git_root_probe.is_some())
            .field("has_ext_roots", &self.ext_roots.is_some())
            .field("has_probe_snapshot", &self.probe_snapshot.is_some())
            .field("files", &self.files.len())
            .field("dirs", &self.dirs.len())
            .field("node_modules", &self.node_modules.len())
            .field("has_plugin", &self.plugin.is_some())
            .finish()
    }
}

enum BgWritePayload {
    NodeElf(NodeElfCacheEntry),
    StatMemo(VitestProjectStatMemo),
    NodeVersion(NodeVersionCacheEntry),
    Tools(VitestToolsCacheEntry),
    List(VitestListCacheEntry),
}

struct BgWriteJob {
    bucket: &'static str,
    dirs: Vec<Utf8PathBuf>,
    key: String,
    payload: BgWritePayload,
}

fn execute_bg_write_job(job: BgWriteJob) {
    match job.payload {
        BgWritePayload::NodeElf(entry) => write_checked_cache(&job.dirs, &job.key, &entry),
        BgWritePayload::StatMemo(memo) => write_checked_cache(&job.dirs, &job.key, &memo),
        BgWritePayload::NodeVersion(entry) => write_checked_cache(&job.dirs, &job.key, &entry),
        BgWritePayload::Tools(entry) => write_checked_cache(&job.dirs, &job.key, &entry),
        BgWritePayload::List(entry) => write_checked_cache(&job.dirs, &job.key, &entry),
    }
}

#[derive(Default)]
struct BgCacheWriterState {
    queue: VecDeque<BgWriteJob>,
    in_progress: bool,
    worker_waiting: bool,
    flush_waiters: usize,
    shutdown: bool,
    handle: Option<std::thread::JoinHandle<()>>,
}

#[derive(Default)]
struct BgCacheWriterInner {
    state: Mutex<BgCacheWriterState>,
    notify: Condvar,
}

/// Lazily-spawned single-thread background writer for cold-miss XDG probe
/// caches. Warm hits enqueue nothing and spawn zero threads; cold misses
/// overlap serialization + atomic temp-file/rename persistence with downstream
/// `vci plan` verification, coalesce duplicate `(bucket, key)` writes, batch
/// drain queued jobs under a single lock acquisition, only issue condvar wakes
/// when the worker is actually parked (`worker_waiting`), and join cleanly on
/// `Drop` so no `.tmp` files are ever left behind.
#[derive(Default)]
struct BgCacheWriter {
    inner: Arc<BgCacheWriterInner>,
}

impl std::fmt::Debug for BgCacheWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (queued, active) = self
            .inner
            .state
            .lock()
            .map(|g| (g.queue.len(), g.handle.is_some()))
            .unwrap_or((0, false));
        f.debug_struct("BgCacheWriter")
            .field("queued", &queued)
            .field("active", &active)
            .finish()
    }
}

impl BgCacheWriter {
    const WORKER_STACK_BYTES: usize = 128 * 1024;

    fn push_coalesced(queue: &mut VecDeque<BgWriteJob>, job: BgWriteJob) {
        if let Some(existing) = queue
            .iter_mut()
            .find(|q| q.bucket == job.bucket && q.key == job.key)
        {
            let keep_existing = matches!(
                (&existing.payload, &job.payload),
                (
                    BgWritePayload::NodeElf(old),
                    BgWritePayload::NodeElf(new)
                ) if old.elf_probed && !new.elf_probed
            );
            if !keep_existing {
                *existing = job;
            }
        } else {
            queue.push_back(job);
        }
    }

    fn enqueue(&self, job: BgWriteJob) {
        self.enqueue_many(std::iter::once(job));
    }

    fn enqueue_many(&self, jobs: impl IntoIterator<Item = BgWriteJob>) {
        let mut iter = jobs.into_iter().peekable();
        if iter.peek().is_none() {
            return;
        }
        let fallbacks: Vec<BgWriteJob> = {
            let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.shutdown {
                iter.collect()
            } else {
                let before_len = guard.queue.len();
                for job in iter {
                    Self::push_coalesced(&mut guard.queue, job);
                }
                if guard.handle.is_none() {
                    let worker_inner = Arc::clone(&self.inner);
                    match std::thread::Builder::new()
                        .name("vci-vitest-cache".into())
                        .stack_size(Self::WORKER_STACK_BYTES)
                        .spawn(move || Self::worker_loop(worker_inner))
                    {
                        Ok(handle) => {
                            guard.handle = Some(handle);
                            Vec::new()
                        }
                        Err(_) => guard.queue.drain(before_len..).collect(),
                    }
                } else {
                    if guard.worker_waiting {
                        self.inner.notify.notify_one();
                    }
                    Vec::new()
                }
            }
        };
        for job in fallbacks {
            execute_bg_write_job(job);
        }
    }

    fn worker_loop(inner: Arc<BgCacheWriterInner>) {
        struct PanicCleanup(Arc<BgCacheWriterInner>);
        impl Drop for PanicCleanup {
            fn drop(&mut self) {
                let mut guard = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.in_progress = false;
                guard.worker_waiting = false;
                if guard.flush_waiters > 0 {
                    self.0.notify.notify_all();
                }
            }
        }
        let _cleanup = PanicCleanup(Arc::clone(&inner));
        let mut batch: Vec<BgWriteJob> = Vec::with_capacity(8);
        loop {
            batch.clear();
            {
                let mut guard = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if !guard.queue.is_empty() {
                        batch.extend(guard.queue.drain(..));
                        guard.in_progress = true;
                        break;
                    }
                    if guard.in_progress {
                        guard.in_progress = false;
                        if guard.flush_waiters > 0 {
                            inner.notify.notify_all();
                        }
                    }
                    if guard.shutdown {
                        break;
                    }
                    guard.worker_waiting = true;
                    guard = inner.notify.wait(guard).unwrap_or_else(|e| e.into_inner());
                    guard.worker_waiting = false;
                }
            }
            if batch.is_empty() {
                break;
            }
            for job in batch.drain(..) {
                execute_bg_write_job(job);
            }
        }
    }

    fn flush(&self) {
        let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.queue.is_empty() && !guard.in_progress {
            return;
        }
        guard.flush_waiters += 1;
        while !guard.queue.is_empty() || guard.in_progress {
            if guard.handle.is_none() {
                break;
            }
            guard = self
                .inner
                .notify
                .wait(guard)
                .unwrap_or_else(|e| e.into_inner());
        }
        guard.flush_waiters = guard.flush_waiters.saturating_sub(1);
    }

    #[cfg(test)]
    fn has_spawned_worker(&self) -> bool {
        self.inner
            .state
            .lock()
            .map(|g| g.handle.is_some())
            .unwrap_or(false)
    }
}

impl Drop for BgCacheWriter {
    fn drop(&mut self) {
        let handle = {
            let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.shutdown = true;
            if guard.worker_waiting || guard.flush_waiters > 0 {
                self.inner.notify.notify_all();
            }
            guard.handle.take()
        };
        if let Some(h) = handle {
            let _ = h.join();
        }
    }
}

/// The Vitest adapter.
#[derive(Debug, Clone)]
pub struct VitestAdapter {
    project_dir: Utf8PathBuf,
    raw_project_dir: Utf8PathBuf,
    project_dir_is_canonical: bool,
    node: OsString,
    js_plugin: Option<Utf8PathBuf>,
    fs_cache: Arc<VitestFsCacheSync>,
    #[cfg(unix)]
    explicit_xdg: Arc<ExplicitXdgSync>,
    #[cfg(unix)]
    git_vci_buckets: Arc<Mutex<Option<CachedBucketDirSnapshot>>>,
    node_bin_cache: Arc<NodeBinCache>,
    bg_writer: Arc<BgCacheWriter>,
}

pub(crate) fn walk_up_find(start: &Utf8Path, rel: &str) -> Option<Utf8PathBuf> {
    let mut dir = Some(start);
    while let Some(d) = dir {
        let p = d.join(rel);
        if exists_fast(p.as_std_path()) {
            return Some(p);
        }
        dir = d.parent();
    }
    None
}

fn read_json(p: &Utf8Path) -> Result<Value, AdapterError> {
    let text = read_file_to_string_fast(p.as_std_path())?;
    serde_json::from_str(&text).map_err(|e| AdapterError::Parse {
        what: p.to_string(),
        detail: e.to_string(),
    })
}

fn package_version_from_bytes(pkg_json: &Utf8Path, bytes: &[u8]) -> Result<String, AdapterError> {
    let v: Value = serde_json::from_slice(bytes).map_err(|e| AdapterError::Parse {
        what: pkg_json.to_string(),
        detail: e.to_string(),
    })?;
    v.get("version")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| AdapterError::Parse {
            what: pkg_json.to_string(),
            detail: "no version".into(),
        })
}

fn package_version(pkg_json: &Utf8Path) -> Result<String, AdapterError> {
    read_json(pkg_json)?
        .get("version")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| AdapterError::Parse {
            what: pkg_json.to_string(),
            detail: "no version".into(),
        })
}

/// Locate the `@vci/vitest` package: `$VCI_JS_PLUGIN`, else
/// `node_modules/@vci/vitest` found by walking up from the project dir.
/// Returns the package directory.
pub fn find_js_plugin(project_dir: &Utf8Path) -> Result<Utf8PathBuf, AdapterError> {
    let dir = match std::env::var(JS_PLUGIN_ENV) {
        Ok(v) if !v.is_empty() => {
            let p = Utf8PathBuf::from(v);
            if p.is_absolute() {
                p
            } else {
                Utf8PathBuf::from_path_buf(std::env::current_dir()?)
                    .map_err(|p| AdapterError::NotFound(format!("non-UTF-8 cwd {p:?}")))?
                    .join(p)
            }
        }
        _ => walk_up_find(project_dir, "node_modules/@vci/vitest").ok_or_else(|| {
            AdapterError::NotFound(format!(
                "{JS_PACKAGE_NAME} not found: set {JS_PLUGIN_ENV} or install it in {project_dir}"
            ))
        })?,
    };
    let pj = dir.join("package.json");
    let name = read_json(&pj)?
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_owned);
    if name.as_deref() != Some(JS_PACKAGE_NAME) {
        return Err(AdapterError::NotFound(format!(
            "{pj} is not the {JS_PACKAGE_NAME} package (name {name:?})"
        )));
    }
    // Its real path: an install reached through a symlinked prefix
    // (Homebrew's `opt/vci` -> `Cellar/vci/<version>`, which the formula
    // puts in VCI_JS_PLUGIN; a pnpm link) would otherwise give Node one
    // spelling of the collector's files and the collector another, and its
    // own files would look like inputs outside the repository.
    Ok(canonicalize_utf8_cached(&dir)?)
}

fn wrapper_module_from_json(
    plugin_dir: &Utf8Path,
    pj: &Value,
) -> Result<Utf8PathBuf, AdapterError> {
    let rel = pj
        .get("exports")
        .and_then(|e| e.get("./wrapper"))
        .and_then(Value::as_str)
        .unwrap_or("./src/wrapper.js");
    let p = plugin_dir.join(rel.trim_start_matches("./"));
    if !is_file_fast(p.as_std_path()) {
        return Err(AdapterError::NotFound(format!(
            "wrapper module {p} missing"
        )));
    }
    Ok(p)
}

/// Resolve the plugin entry module (`./index.js` next to the wrapper module,
/// matching `new URL("./index.js", import.meta.url)` in `wrapper.js`).
fn index_module_from_json(plugin_dir: &Utf8Path, pj: &Value) -> Result<Utf8PathBuf, AdapterError> {
    let wrapper = wrapper_module_from_json(plugin_dir, pj)?;
    let index = wrapper.parent().unwrap_or(plugin_dir).join("index.js");
    if !is_file_fast(index.as_std_path()) {
        return Err(AdapterError::NotFound(format!(
            "plugin index module {index} missing"
        )));
    }
    if index.is_absolute() {
        Ok(index)
    } else {
        Ok(Utf8PathBuf::from_path_buf(std::env::current_dir()?)
            .map_err(|p| AdapterError::NotFound(format!("non-UTF-8 cwd {p:?}")))?
            .join(index))
    }
}

fn index_module(plugin_dir: &Utf8Path) -> Result<Utf8PathBuf, AdapterError> {
    let pj = read_json(&plugin_dir.join("package.json"))?;
    index_module_from_json(plugin_dir, &pj)
}

/// The main-process collector (`@vci/vitest/main-preload`), loaded with
/// `node --import` so it is installed before Vitest reads the config. Without
/// it the reporter taints every file (`vci:main-collector-missing`).
fn main_preload_module_from_json(
    plugin_dir: &Utf8Path,
    pj: &Value,
) -> Result<Utf8PathBuf, AdapterError> {
    let rel = pj
        .get("exports")
        .and_then(|e| e.get("./main-preload"))
        .and_then(Value::as_str)
        .unwrap_or("./src/main/preload.js");
    let p = plugin_dir.join(rel.trim_start_matches("./"));
    if !is_file_fast(p.as_std_path()) {
        return Err(AdapterError::NotFound(format!(
            "main-process collector {p} missing (the {JS_PACKAGE_NAME} package is too old)"
        )));
    }
    Ok(p)
}

/// Resolve both the plugin index and main-preload paths from a single read of
/// `plugin_dir/package.json`.
fn resolve_plugin_modules(
    plugin_dir: &Utf8Path,
) -> Result<(Utf8PathBuf, Utf8PathBuf), AdapterError> {
    let pj = read_json(&plugin_dir.join("package.json"))?;
    let index = index_module_from_json(plugin_dir, &pj)?;
    let main_preload = main_preload_module_from_json(plugin_dir, &pj)?;
    Ok((index, main_preload))
}

pub(crate) fn file_url(p: &Utf8Path) -> String {
    // Percent-encode everything outside the unreserved set (plus '/').
    let mut s = String::from("file://");
    for b in p.as_str().bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            s.push(b as char);
        } else {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s
}

/// Format an absolute filesystem path as a `file://` URL matching Node's
/// `url.pathToFileURL(p).href` byte-for-byte.
fn path_to_file_url(p: &Utf8Path) -> String {
    let raw = p.as_str();
    let mut s = String::with_capacity(raw.len() + 16);
    s.push_str("file://");
    #[cfg(windows)]
    let normalized = {
        let mut t = raw.replace('\\', "/");
        if !t.starts_with('/') {
            t.insert(0, '/');
        }
        t
    };
    #[cfg(not(windows))]
    let normalized = raw;

    for b in normalized.bytes() {
        // Node's WHATWG file URL serializer percent-encodes bytes <= 0x20, >= 0x7F,
        // and the ASCII set `"#%<>?[\]^`{|}~`.
        let encode = b <= 0x20
            || b >= 0x7F
            || matches!(
                b,
                b'"' | b'#'
                    | b'%'
                    | b'<'
                    | b'>'
                    | b'?'
                    | b'['
                    | b'\\'
                    | b']'
                    | b'^'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
                    | b'~'
            );
        if encode {
            s.push_str(&format!("%{b:02X}"));
        } else {
            s.push(b as char);
        }
    }
    s
}

fn find_user_config(root: &Utf8Path) -> Option<Utf8PathBuf> {
    for name in USER_CONFIG_NAMES {
        let p = root.join(name);
        if exists_fast(p.as_std_path()) {
            return Some(p);
        }
    }
    None
}

fn render_wrapper_source(
    root: &Utf8Path,
    config_file: Option<&Utf8Path>,
    index_url: &str,
) -> Result<String, AdapterError> {
    let user_import = match config_file {
        Some(cfg) => {
            let quoted = serde_json::to_string(cfg.as_str()).map_err(|e| AdapterError::Parse {
                what: "wrapper config path".into(),
                detail: e.to_string(),
            })?;
            format!("import * as userModule from {quoted};")
        }
        None => "const userModule = {};".to_owned(),
    };
    let quoted_url = serde_json::to_string(index_url).map_err(|e| AdapterError::Parse {
        what: "wrapper plugin url".into(),
        detail: e.to_string(),
    })?;
    let quoted_root = serde_json::to_string(root.as_str()).map_err(|e| AdapterError::Parse {
        what: "wrapper project root".into(),
        detail: e.to_string(),
    })?;

    Ok(format!(
        "// Generated by @vci/vitest writeWrapperConfig(). Do not edit.\n{user_import}\n\nconst pluginUrl = {quoted_url};\nconst pluginOptions = {{}};\nconst projectRoot = {quoted_root};\n\nexport default async function vciWrappedConfig(env) {{\n  // Loaded natively (not bundled with the config) so the plugin's file paths stay valid.\n  const {{ default: vci }} = await import(/* @vite-ignore */ pluginUrl);\n  let config = userModule.default ?? {{}};\n  if (typeof config === 'function') config = await config(env);\n  config = await config;\n  config = {{ ...(config ?? {{}}) }};\n  config.plugins = [...(config.plugins ?? []), vci(pluginOptions)];\n  if (config.root === undefined) config.root = projectRoot;\n  return config;\n}}\n"
    ))
}

fn render_static_native_wrapper_source(
    root: &Utf8Path,
    cfg: &static_list::StaticConfig<'_>,
    index_url: &str,
    flush_compile_cache: bool,
) -> Result<String, AdapterError> {
    let quoted_url = serde_json::to_string(index_url).map_err(|e| AdapterError::Parse {
        what: "static wrapper plugin url".into(),
        detail: e.to_string(),
    })?;
    let quoted_root = serde_json::to_string(root.as_str()).map_err(|e| AdapterError::Parse {
        what: "static wrapper project root".into(),
        detail: e.to_string(),
    })?;
    let mut test_map = serde_json::Map::new();
    if let Some(ref inc) = cfg.include {
        test_map.insert(
            "include".to_owned(),
            Value::Array(inc.iter().map(|s| Value::String((*s).to_owned())).collect()),
        );
    }
    if let Some(ref exc) = cfg.exclude {
        test_map.insert(
            "exclude".to_owned(),
            Value::Array(exc.iter().map(|s| Value::String((*s).to_owned())).collect()),
        );
    }
    if let Some(v) = cfg.globals {
        test_map.insert("globals".to_owned(), Value::Bool(v));
    }
    if let Some(v) = cfg.isolate {
        test_map.insert("isolate".to_owned(), Value::Bool(v));
    }
    if let Some(v) = cfg.pass_with_no_tests {
        test_map.insert("passWithNoTests".to_owned(), Value::Bool(v));
    }
    if let Some(env_name) = cfg.environment {
        test_map.insert("environment".to_owned(), Value::String(env_name.to_owned()));
    }
    let test_line = if test_map.is_empty() {
        String::new()
    } else {
        let test_json =
            serde_json::to_string(&Value::Object(test_map)).map_err(|e| AdapterError::Parse {
                what: "static wrapper test config".into(),
                detail: e.to_string(),
            })?;
        format!("  test: {test_json},\n")
    };
    // Flushing main's V8 compile cache before Vitest forks workers lets every
    // cold worker hit shared modules (Vitest/Vite/collector) immediately and
    // removes main's synchronous exit-time flush from the critical path.
    let (cc_import, cc_flush) = if flush_compile_cache {
        (
            "import _vciMod from \"node:module\";\n",
            "try { if (typeof _vciMod.flushCompileCache === \"function\") _vciMod.flushCompileCache(); } catch {}\n\n",
        )
    } else {
        ("", "")
    };
    Ok(format!(
        "// Generated by @vci/vitest (static native wrapper). Do not edit.\n{cc_import}import vci from {quoted_url};\n\n{cc_flush}export default {{\n{test_line}  plugins: [vci({{ staticConfig: true }})],\n  root: {quoted_root},\n}};\n"
    ))
}

// ---------------------------------------------------------------------------
// Cross-clone portable, fail-closed caching for `tool_versions` and
// `list_test_files`.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum PortablePath {
    /// Path relative to `project_dir` (`""` for `project_dir` itself).
    ProjectRel(String),
    /// Path relative to `stop_root` (git repo root), for ancestor manifests or
    /// monorepo config helpers inside the repo but outside `project_dir`.
    RepoRel(String),
    /// External absolute path strictly outside `stop_root`, `project_dir`, and
    /// `raw_project_dir`.
    External(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum PortableFileCheck {
    Absent,
    File {
        symlink_target: Option<PortablePath>,
        sha256: String,
    },
    Dir {
        symlink_target: Option<PortablePath>,
        entries_sha256: String,
    },
}

type PortableProbeList = Vec<(PortablePath, PortableFileCheck)>;
type PortableProbeMap = BTreeMap<PortablePath, PortableFileCheck>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PortableDirCheck {
    rel_path: String,
    entries_sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct NodeVersionCacheEntry {
    node_bin: NativeBinaryIdentity,
    stable_at_write: bool,
    node_version: String,
}

#[derive(Debug, Clone)]
enum LazyGitFallback {
    /// Bucket name under `<git-common-dir>/vci`, resolved lazily via
    /// `cached_git_repo()` only when primary XDG reads miss so warm XDG hits
    /// never probe `.git/commondir`.
    RepoBucket(String),
}

struct NodeVersionCacheCtx {
    node_bin: NativeBinaryIdentity,
    key: String,
    read_dirs: Vec<Utf8PathBuf>,
    write_dirs: Vec<Utf8PathBuf>,
    lazy_fb: Option<LazyGitFallback>,
}

#[derive(Debug, Serialize, Deserialize)]
struct VitestToolsCacheEntry {
    portable: bool,
    node_bin: NativeBinaryIdentity,
    node_stable_at_write: bool,
    vitest_pj_probes: PortableProbeList,
    vite_pj_probes: PortableProbeList,
    manifest_checks: PortableProbeList,
    node: String,
    runner: String,
    bundler: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PortableListedFile {
    rel: String,
    project: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct VitestListCacheEntry {
    portable: bool,
    node_bin: NativeBinaryIdentity,
    node_stable_at_write: bool,
    vitest_bin_probes: PortableProbeList,
    vitest_pj_probes: PortableProbeList,
    vite_pj_probes: PortableProbeList,
    file_checks: PortableProbeList,
    dir_checks: Vec<PortableDirCheck>,
    files: Vec<PortableListedFile>,
}

struct VitestToolsSnapshot {
    key: String,
    portable: bool,
    node_bin: NativeBinaryIdentity,
    node_file: Option<Arc<std::fs::File>>,
    node_edges: Option<Arc<ElfFileEdges>>,
    node_cached_elf_version: Option<Option<String>>,
    vitest_pj_path: Utf8PathBuf,
    vitest_pj_bytes: Option<Vec<u8>>,
    vite_pj_path: Utf8PathBuf,
    vite_pj_bytes: Option<Vec<u8>>,
    vitest_pj_probes: PortableProbeList,
    vite_pj_probes: PortableProbeList,
    manifest_checks: PortableProbeList,
}

struct VitestListSnapshot {
    key: String,
    portable: bool,
    node_bin: NativeBinaryIdentity,
    vitest_bin_path: Utf8PathBuf,
    vitest_bin_bytes: Option<Vec<u8>>,
    vitest_pj_path: Utf8PathBuf,
    vitest_pj_bytes: Option<Vec<u8>>,
    /// Single-pass static discovery data captured during `capture_project_dir_checks_full`:
    /// `Some(rel_files)` when every walked entry passed static-list invariants.
    static_walked_files: Option<Vec<Utf8PathBuf>>,
    /// Single non-symlink user config content (`Some(Some(text))`), no user config
    /// (`Some(None)`), or ambiguous/symlinked (`None`).
    static_user_config: Option<Option<String>>,
    vitest_bin_probes: PortableProbeList,
    vitest_pj_probes: PortableProbeList,
    vite_pj_probes: PortableProbeList,
    file_checks: PortableProbeList,
    dir_checks: Vec<PortableDirCheck>,
}

fn current_unix_time() -> Option<(i64, u32)> {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some((i64::try_from(dur.as_secs()).ok()?, dur.subsec_nanos()))
}

/// Racy-timestamp guard (modeled after racy-git): refuse to trust a stat
/// fingerprint alone when the latest mtime/ctime is in the future or within
/// the coarse kernel clock tick window of `now` (20 ms on sub-second
/// filesystems, 2 s on coarse 1-second filesystems).
fn stat_is_stable_for_cache(st: &StatFingerprint, now: (i64, u32)) -> bool {
    if !cfg!(unix) {
        return false;
    }
    let m = (st.mtime_sec, st.mtime_nsec);
    let c = (st.ctime_sec, st.ctime_nsec);
    let latest = if m >= c { m } else { c };
    if latest > now {
        return false;
    }
    if st.mtime_nsec == 0 && st.ctime_nsec == 0 {
        return now.0.saturating_sub(latest.0) >= 2;
    }
    let diff_sec = now.0.saturating_sub(latest.0);
    if diff_sec >= 1 {
        return true;
    }
    now.1.saturating_sub(latest.1) >= 20_000_000
}

fn dir_entries_persistable_in_stat_memo(snap: &CachedDirEntry) -> bool {
    !snap.has_non_utf8
        && snap.entries.len() <= MAX_STAT_MEMO_DIR_ENTRIES
        && snap
            .entries
            .iter()
            .all(|(_, k)| matches!(k, CachedEntryKind::File | CachedEntryKind::Dir))
}

fn read_cached_utf8_or_disk(
    path: &Path,
    cache: Option<&VitestFsCacheSync>,
    now: Option<(i64, u32)>,
) -> Option<String> {
    if let (Some(c), Some(now_ts)) = (cache, now)
        && let Ok(lmeta) = lstat_fast(path)
        && !lmeta.is_symlink()
        && lmeta.is_file()
    {
        let st = lmeta.fingerprint();
        if stat_is_stable_for_cache(&st, now_ts)
            && let Ok(guard) = c.lock()
            && let Some(hit) = guard.files.get(path)
            && hit.stat == st
            && let Some(bytes) = hit.bytes.as_deref()
            && let Ok(s) = std::str::from_utf8(bytes)
        {
            return Some(s.to_owned());
        }
    }
    read_file_to_string_fast(path).ok()
}

fn read_and_sha256_file_with_meta(
    path: &Path,
    meta: &FastMeta,
    keep_bytes: bool,
) -> Option<(String, Option<Vec<u8>>)> {
    use std::io::Read as _;

    if !meta.is_file() || meta.len() > MAX_RACY_HASH_BYTES {
        return None;
    }
    let mut f = std::fs::File::open(path).ok()?;
    let want_bytes = keep_bytes && meta.len() <= MAX_CACHED_FILE_BYTES;
    if !want_bytes {
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        if meta.len() <= 64 * 1024 {
            let mut buf = [0u8; 64 * 1024];
            loop {
                match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        total = total.saturating_add(n as u64);
                        if total > MAX_RACY_HASH_BYTES {
                            return None;
                        }
                        hasher.update(&buf[..n]);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return None,
                }
            }
        } else {
            let buf_len = (meta.len() as usize).min(256 * 1024).saturating_add(1);
            let mut buf = vec![0u8; buf_len];
            loop {
                match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        total = total.saturating_add(n as u64);
                        if total > MAX_RACY_HASH_BYTES {
                            return None;
                        }
                        hasher.update(&buf[..n]);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return None,
                }
            }
        }
        return Some((hex::encode(hasher.finalize()), None));
    }
    let cap = (meta.len() as usize).saturating_add(1);
    let mut bytes = vec![0u8; cap];
    let mut filled = 0usize;
    loop {
        if filled == bytes.len() {
            if bytes.len() as u64 > MAX_RACY_HASH_BYTES {
                return None;
            }
            let next_len = bytes
                .len()
                .saturating_mul(2)
                .max(4096)
                .min((MAX_RACY_HASH_BYTES as usize).saturating_add(1));
            bytes.resize(next_len, 0);
        }
        match f.read(&mut bytes[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    bytes.truncate(filled);
    let sha256 = hex::encode(Sha256::digest(&bytes));
    let keep = (bytes.len() as u64 <= MAX_CACHED_FILE_BYTES).then_some(bytes);
    Some((sha256, keep))
}

fn dir_rows_digest(tag: &[u8], rows: &mut [(Vec<u8>, u8)]) -> String {
    rows.sort();
    let mut h = Sha256::new();
    h.update(tag);
    h.update((rows.len() as u64).to_le_bytes());
    for (name, kind) in rows.iter() {
        h.update([*kind]);
        h.update((name.len() as u64).to_le_bytes());
        h.update(name);
        h.update(b"\0");
    }
    hex::encode(h.finalize())
}

fn file_type_tag(ft: std::fs::FileType) -> u8 {
    if ft.is_symlink() {
        b'L'
    } else if ft.is_dir() {
        b'D'
    } else if ft.is_file() {
        b'F'
    } else {
        b'O'
    }
}

fn dir_entries_digest_excluding(dir: &Path, tag: &[u8], excluded: &[&str]) -> Option<String> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut rows: Vec<(Vec<u8>, u8)> = Vec::new();
    for ent in entries {
        let ent = ent.ok()?;
        let fname = ent.file_name();
        if let Some(s) = fname.to_str()
            && excluded.contains(&s)
        {
            continue;
        }
        let kind = file_type_tag(ent.file_type().ok()?);
        rows.push((os_name_bytes(&fname), kind));
    }
    Some(dir_rows_digest(tag, &mut rows))
}

fn project_dir_entries_digest(dir: &Path) -> Option<String> {
    dir_entries_digest_excluding(dir, b"vitest-dir-v2\0", IGNORED_PROJECT_DIR_ENTRIES)
}

#[cfg(test)]
fn node_modules_entries_digest(dir: &Path) -> Option<String> {
    dir_entries_digest_excluding(dir, b"vitest-nm-v2\0", EPHEMERAL_NODE_MODULES_ENTRIES)
}

fn os_name_bytes(s: &OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        s.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        s.to_string_lossy().into_owned().into_bytes()
    }
}

fn find_git_root(start: &Utf8Path) -> Option<Utf8PathBuf> {
    find_git_root_fast(start)
}

fn stop_root_for(project_dir: &Utf8Path) -> Utf8PathBuf {
    find_git_root(project_dir).unwrap_or_else(|| project_dir.to_owned())
}

fn ancestors_up_to<'a>(project_dir: &'a Utf8Path, stop_root: &Utf8Path) -> Vec<&'a Utf8Path> {
    let mut out = Vec::new();
    for dir in project_dir.ancestors() {
        out.push(dir);
        if dir == stop_root {
            break;
        }
    }
    out
}

fn is_safe_rel_path(rel: &str) -> bool {
    if rel.is_empty() {
        return false;
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return false;
    }
    p.components()
        .all(|c| matches!(c, std::path::Component::Normal(_)))
}

fn is_safe_rel_dir_path(rel: &str) -> bool {
    rel.is_empty() || is_safe_rel_path(rel)
}

/// Lexically normalize an absolute UTF-8 path (resolving `.` and `..`) without
/// touching the filesystem. Returns `None` if `..` would escape root or if the
/// path is not absolute.
fn normalize_lexical_path(path: &Utf8Path) -> Option<Utf8PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut out = Utf8PathBuf::new();
    for comp in path.components() {
        match comp {
            camino::Utf8Component::Prefix(p) => out.push(p.as_str()),
            camino::Utf8Component::RootDir => out.push(comp.as_str()),
            camino::Utf8Component::CurDir => {}
            camino::Utf8Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            camino::Utf8Component::Normal(seg) => out.push(seg),
        }
    }
    Some(out)
}

/// `canonical_path` must already be canonical (e.g. `NativeBinaryIdentity::canonical_path`).
fn is_canonical_inside_clone(
    canonical_path: &Path,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    stop_root: &Utf8Path,
) -> bool {
    let roots = [
        project_dir.as_std_path(),
        raw_project_dir.as_std_path(),
        stop_root.as_std_path(),
    ];
    roots.iter().any(|r| canonical_path.starts_with(r))
}

fn classify_portable_path(
    path: &Utf8Path,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    stop_root: &Utf8Path,
) -> Option<PortablePath> {
    let norm = normalize_lexical_path(path)?;
    if norm == project_dir {
        return Some(PortablePath::ProjectRel(String::new()));
    }
    if let Ok(rel) = norm.strip_prefix(project_dir) {
        let s = rel.as_str();
        return is_safe_rel_path(s).then(|| PortablePath::ProjectRel(s.to_owned()));
    }
    if norm == stop_root {
        return Some(PortablePath::RepoRel(String::new()));
    }
    if let Ok(rel) = norm.strip_prefix(stop_root) {
        let s = rel.as_str();
        return is_safe_rel_path(s).then(|| PortablePath::RepoRel(s.to_owned()));
    }
    if raw_project_dir != project_dir && norm.starts_with(raw_project_dir) {
        return None;
    }
    Some(PortablePath::External(norm.into_string()))
}

#[cfg(test)]
fn capture_portable_file_check(
    path: &Path,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    stop_root: &Utf8Path,
    disallow_external_symlink: bool,
) -> Option<PortableFileCheck> {
    capture_portable_file_check_cached(
        path,
        project_dir,
        raw_project_dir,
        stop_root,
        disallow_external_symlink,
        false,
        None,
        None,
    )
    .map(|(check, _)| check)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CachedBytesMode {
    /// Never need file bytes (digest only).
    Discard,
    /// Return cached bytes if already resident (and retain bytes when reading
    /// on a cold miss), but accept a stat-validated digest-only hit from
    /// `vitest-stat-memo-v1` without re-opening the file.
    PreferIfCached,
    /// Callers require the raw bytes (if `<= MAX_CACHED_FILE_BYTES`).
    Require,
}

#[allow(clippy::too_many_arguments)]
fn capture_portable_file_check_cached(
    path: &Path,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    stop_root: &Utf8Path,
    disallow_external_symlink: bool,
    keep_bytes: bool,
    cache: Option<&VitestFsCacheSync>,
    now: Option<(i64, u32)>,
) -> Option<(PortableFileCheck, Option<Vec<u8>>)> {
    capture_portable_file_check_cached_mode(
        path,
        project_dir,
        raw_project_dir,
        stop_root,
        disallow_external_symlink,
        if keep_bytes {
            CachedBytesMode::Require
        } else {
            CachedBytesMode::Discard
        },
        cache,
        now,
    )
}

#[cfg(target_os = "linux")]
enum ColdRegularFileRead {
    Absent,
    Read {
        stat: StatFingerprint,
        sha256: String,
        bytes: Option<Vec<u8>>,
    },
    /// Symlink, directory, non-regular file, or open error that should fall
    /// back to the full `symlink_metadata` path.
    Fallback,
    /// Exceeded `MAX_RACY_HASH_BYTES` or failed I/O after opening a regular file.
    Error,
}

/// On Linux, open a cold non-symlink regular file once (`O_NOFOLLOW |
/// O_NONBLOCK | O_CLOEXEC`), `fstat` the descriptor, and hash/read it in a
/// single `read(len + 1)` syscall for files `<= 64 KiB` (skipping separate
/// path-walk `statx` and redundant trailing EOF `read() == 0` syscalls).
#[cfg(target_os = "linux")]
fn open_and_read_non_symlink_regular_linux(path: &Path, keep_bytes: bool) -> ColdRegularFileRead {
    use std::io::Read as _;
    use std::mem::MaybeUninit;
    use std::os::fd::FromRawFd as _;

    // SAFETY: `c_path` is a valid NUL-terminated path; `O_NOFOLLOW` guarantees
    // symlinks fail with `ELOOP` and fall back to the symlink handler.
    let Ok(fd) = with_c_path_linux(path, |c_path| unsafe {
        libc::openat(
            libc::AT_FDCWD,
            c_path,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    }) else {
        return ColdRegularFileRead::Fallback;
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ENOENT | libc::ENOTDIR) => ColdRegularFileRead::Absent,
            _ => ColdRegularFileRead::Fallback,
        };
    }
    // SAFETY: `fd` is a freshly opened owned descriptor; `File` closes it on drop.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let Ok(meta) = fstat_fast(&file) else {
        return ColdRegularFileRead::Fallback;
    };
    if !meta.is_file() {
        return ColdRegularFileRead::Fallback;
    }
    let file_len = meta.len();
    if file_len > MAX_RACY_HASH_BYTES {
        return ColdRegularFileRead::Error;
    }
    let stat = meta.fingerprint();
    let want_bytes = keep_bytes && file_len <= MAX_CACHED_FILE_BYTES;

    if file_len == 0 {
        // Still probe once in case a zero-reported virtual file has bytes.
        let mut probe = [0u8; 64];
        match pread64_once_linux(fd, probe.as_mut_ptr(), probe.len(), 0) {
            Ok(0) => {
                let sha256 = hex::encode(Sha256::digest([]));
                return ColdRegularFileRead::Read {
                    stat,
                    sha256,
                    bytes: want_bytes.then(Vec::new),
                };
            }
            Ok(_) | Err(_) => return ColdRegularFileRead::Fallback,
        }
    }

    const SMALL_STACK_CAP: usize = 64 * 1024;
    if (file_len as usize) < SMALL_STACK_CAP {
        let req = (file_len as usize) + 1;
        let mut stack_buf = MaybeUninit::<[u8; SMALL_STACK_CAP]>::uninit();
        let buf_ptr = stack_buf.as_mut_ptr().cast::<u8>();
        let Ok(first_n) = pread64_once_linux(fd, buf_ptr, req, 0) else {
            return ColdRegularFileRead::Error;
        };
        // SAFETY: kernel initialized the first `first_n` bytes of `stack_buf`.
        let first_slice = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), first_n) };
        if first_n == file_len as usize {
            // Asked for `file_len + 1` bytes on a regular file and received
            // exactly `file_len`: kernel reached EOF in one syscall.
            let sha256 = hex::encode(Sha256::digest(first_slice));
            let bytes = want_bytes.then(|| first_slice.to_vec());
            return ColdRegularFileRead::Read {
                stat,
                sha256,
                bytes,
            };
        }
        // Short read or concurrent file growth: drain remaining bytes to EOF.
        let mut data = Vec::with_capacity((file_len as usize).max(first_n));
        data.extend_from_slice(first_slice);
        let mut offset = first_n;
        let mut chunk = [0u8; 16 * 1024];
        loop {
            match pread64_once_linux(fd, chunk.as_mut_ptr(), chunk.len(), offset as i64) {
                Ok(0) => break,
                Ok(n) => {
                    if (data.len().saturating_add(n)) as u64 > MAX_RACY_HASH_BYTES {
                        return ColdRegularFileRead::Error;
                    }
                    data.extend_from_slice(&chunk[..n]);
                    offset += n;
                }
                Err(_) => return ColdRegularFileRead::Error,
            }
        }
        let sha256 = hex::encode(Sha256::digest(&data));
        let bytes = (keep_bytes && data.len() as u64 <= MAX_CACHED_FILE_BYTES).then_some(data);
        return ColdRegularFileRead::Read {
            stat,
            sha256,
            bytes,
        };
    }

    // Larger files (> 64 KiB): stream directly from the already-open fd.
    if !want_bytes {
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let buf_len = (file_len as usize).min(256 * 1024).saturating_add(1);
        let mut buf = vec![0u8; buf_len];
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    total = total.saturating_add(n as u64);
                    if total > MAX_RACY_HASH_BYTES {
                        return ColdRegularFileRead::Error;
                    }
                    hasher.update(&buf[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return ColdRegularFileRead::Error,
            }
        }
        return ColdRegularFileRead::Read {
            stat,
            sha256: hex::encode(hasher.finalize()),
            bytes: None,
        };
    }

    let cap = (file_len as usize).saturating_add(1);
    let mut bytes = vec![0u8; cap];
    let mut filled = 0usize;
    loop {
        if filled == bytes.len() {
            if bytes.len() as u64 > MAX_RACY_HASH_BYTES {
                return ColdRegularFileRead::Error;
            }
            let next_len = bytes
                .len()
                .saturating_mul(2)
                .max(4096)
                .min((MAX_RACY_HASH_BYTES as usize).saturating_add(1));
            bytes.resize(next_len, 0);
        }
        match file.read(&mut bytes[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return ColdRegularFileRead::Error,
        }
    }
    bytes.truncate(filled);
    let sha256 = hex::encode(Sha256::digest(&bytes));
    let keep = (bytes.len() as u64 <= MAX_CACHED_FILE_BYTES).then_some(bytes);
    ColdRegularFileRead::Read {
        stat,
        sha256,
        bytes: keep,
    }
}

#[allow(clippy::too_many_arguments)]
fn capture_portable_file_check_cached_mode(
    path: &Path,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    stop_root: &Utf8Path,
    disallow_external_symlink: bool,
    bytes_mode: CachedBytesMode,
    cache: Option<&VitestFsCacheSync>,
    now: Option<(i64, u32)>,
) -> Option<(PortableFileCheck, Option<Vec<u8>>)> {
    let keep_bytes_on_read = bytes_mode != CachedBytesMode::Discard;
    let require_bytes = bytes_mode == CachedBytesMode::Require;
    struct InFlightFileGuard<'a> {
        cache: &'a VitestFsCacheSync,
        path: PathBuf,
    }
    impl Drop for InFlightFileGuard<'_> {
        fn drop(&mut self) {
            if let Ok(mut guard) = self.cache.lock() {
                guard.in_flight_files.remove(&self.path);
                if guard.waiters > 0 {
                    self.cache.notify.notify_all();
                }
            }
        }
    }
    let mut _in_flight_file: Option<InFlightFileGuard<'_>> = None;
    let mut has_memo_candidate = false;
    // Fast path: if a sibling thread in the exact same active snapshot wave
    // already live-validated (or is actively reading/revalidating) this
    // non-symlink regular file, reuse that verification without a duplicate
    // `statx`. Claim `in_flight_files` BEFORE dropping the lock on both warm
    // memo revalidation and cold misses so concurrent threads coalesce.
    if let (Some(c), Some(_now_ts)) = (cache, now)
        && let Ok(mut guard) = c.lock()
    {
        let wave = guard.current_wave();
        loop {
            if let Some(hit) = guard.files.get(path) {
                let satisfies_bytes =
                    !require_bytes || hit.bytes.is_some() || hit.stat.size > MAX_CACHED_FILE_BYTES;
                if satisfies_bytes {
                    if let Some(w) = wave
                        && hit.verified_wave == Some(w)
                    {
                        return Some((
                            hit.check.clone(),
                            if keep_bytes_on_read {
                                hit.bytes.clone()
                            } else {
                                None
                            },
                        ));
                    }
                    has_memo_candidate = true;
                }
            }
            if guard.in_flight_files.contains(path) {
                guard.waiters += 1;
                let Ok(mut next) = c.notify.wait(guard) else {
                    break;
                };
                next.waiters = next.waiters.saturating_sub(1);
                guard = next;
                continue;
            }
            guard.in_flight_files.insert(path.to_path_buf());
            _in_flight_file = Some(InFlightFileGuard {
                cache: c,
                path: path.to_path_buf(),
            });
            break;
        }
    }

    // Cold Linux fast path: open non-symlink regular file once (`O_NOFOLLOW`)
    // + `fstat` + single `read(len + 1)` without a separate path-walk `statx`.
    #[cfg(target_os = "linux")]
    if !has_memo_candidate {
        match open_and_read_non_symlink_regular_linux(path, keep_bytes_on_read) {
            ColdRegularFileRead::Absent => {
                return Some((PortableFileCheck::Absent, None));
            }
            ColdRegularFileRead::Error => return None,
            ColdRegularFileRead::Read {
                stat: st,
                sha256,
                bytes,
            } => {
                let check = PortableFileCheck::File {
                    symlink_target: None,
                    sha256,
                };
                if let Some(b) = bytes.as_deref()
                    && let Ok(text) = std::str::from_utf8(b)
                {
                    shared_fs_bridge::store_utf8(path, &st, text);
                }
                if let Some(c) = cache
                    && let Ok(mut guard) = c.lock()
                {
                    let verified_wave = now
                        .filter(|now_ts| stat_is_stable_for_cache(&st, *now_ts))
                        .and_then(|_| guard.current_wave());
                    guard.files.insert(
                        path.to_path_buf(),
                        CachedFileEntry {
                            stat: st,
                            check: check.clone(),
                            bytes: bytes.clone(),
                            verified_wave,
                        },
                    );
                    guard.stat_memo_dirty = true;
                }
                return Some((check, bytes));
            }
            ColdRegularFileRead::Fallback => {}
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = has_memo_candidate;

    let lmeta = match lstat_fast(path) {
        Ok(m) => m,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Some((PortableFileCheck::Absent, None));
        }
        Err(_) => return None,
    };
    let is_symlink = lmeta.is_symlink();
    // For non-symlink regular files, validate against our stat-keyed cache
    // when the file's mtime/ctime are past the racy-timestamp window.
    if !is_symlink
        && lmeta.is_file()
        && let (Some(c), Some(now_ts)) = (cache, now)
    {
        let st = lmeta.fingerprint();
        if stat_is_stable_for_cache(&st, now_ts)
            && let Ok(mut guard) = c.lock()
        {
            let wave = guard.current_wave();
            if let Some(hit) = guard.files.get_mut(path)
                && hit.stat == st
                && (!require_bytes || hit.bytes.is_some() || lmeta.len() > MAX_CACHED_FILE_BYTES)
            {
                if let Some(w) = wave {
                    hit.verified_wave = Some(w);
                }
                return Some((
                    hit.check.clone(),
                    if keep_bytes_on_read {
                        hit.bytes.clone()
                    } else {
                        None
                    },
                ));
            }
        }
    }
    let (symlink_target, check_path, tmeta) = if is_symlink {
        let canon = canonicalize_path_cached(path).ok()?;
        let canon_utf8 = Utf8PathBuf::from_path_buf(canon.clone()).ok()?;
        let classified =
            classify_portable_path(&canon_utf8, project_dir, raw_project_dir, stop_root)?;
        if disallow_external_symlink && matches!(classified, PortablePath::External(_)) {
            return None;
        }
        let tmeta = stat_fast(&canon).ok()?;
        (Some(classified), canon, tmeta)
    } else {
        (None, path.to_path_buf(), lmeta)
    };
    if tmeta.is_file() {
        let st = tmeta.fingerprint();
        let (sha256, bytes) =
            read_and_sha256_file_with_meta(&check_path, &tmeta, keep_bytes_on_read)?;
        let check = PortableFileCheck::File {
            symlink_target,
            sha256,
        };
        if !is_symlink {
            if let Some(b) = bytes.as_deref()
                && let Ok(text) = std::str::from_utf8(b)
            {
                shared_fs_bridge::store_utf8(path, &st, text);
            }
            if let Some(c) = cache
                && let Ok(mut guard) = c.lock()
            {
                let verified_wave = now
                    .filter(|now_ts| stat_is_stable_for_cache(&st, *now_ts))
                    .and_then(|_| guard.current_wave());
                guard.files.insert(
                    path.to_path_buf(),
                    CachedFileEntry {
                        stat: st,
                        check: check.clone(),
                        bytes: bytes.clone(),
                        verified_wave,
                    },
                );
                guard.stat_memo_dirty = true;
            }
        }
        Some((check, bytes))
    } else if tmeta.is_dir() {
        let entries_sha256 = project_dir_entries_digest(&check_path)?;
        Some((
            PortableFileCheck::Dir {
                symlink_target,
                entries_sha256,
            },
            None,
        ))
    } else {
        None
    }
}

fn node_modules_entries_digest_and_sentinels(
    dir: &Path,
    stat: StatFingerprint,
) -> Option<CachedNodeModulesEntry> {
    let rd = std::fs::read_dir(dir).ok()?;
    let mut rows: Vec<(Vec<u8>, u8)> = Vec::new();
    let mut sentinel_mask = 0u8;
    for ent in rd {
        let ent = ent.ok()?;
        let fname = ent.file_name();
        let ft = ent.file_type().ok()?;
        if let Some(s) = fname.to_str() {
            for (idx, rel) in NODE_MODULES_SENTINELS.iter().enumerate() {
                let leaf = rel.strip_prefix("node_modules/").unwrap_or(rel);
                if s.eq_ignore_ascii_case(leaf) {
                    sentinel_mask |= 1u8 << idx;
                }
            }
            if EPHEMERAL_NODE_MODULES_ENTRIES.contains(&s) {
                continue;
            }
        }
        rows.push((os_name_bytes(&fname), file_type_tag(ft)));
    }
    let digest = dir_rows_digest(b"vitest-nm-v2\0", &mut rows);
    Some(CachedNodeModulesEntry {
        stat,
        digest,
        sentinel_mask,
        verified_wave: None,
    })
}

#[cfg(target_os = "linux")]
fn node_modules_entries_digest_and_sentinels_no_symlink(
    dir: &Path,
) -> Result<CachedNodeModulesEntry, FastReadDirError> {
    use std::os::unix::ffi::OsStrExt as _;

    let mut rows: Vec<(Vec<u8>, u8)> = Vec::new();
    let mut sentinel_mask = 0u8;
    let stat = for_each_dir_entry_no_symlink(dir, true, |name, raw_ty| {
        if let Ok(s) = std::str::from_utf8(name) {
            for (idx, rel) in NODE_MODULES_SENTINELS.iter().enumerate() {
                let leaf = rel.strip_prefix("node_modules/").unwrap_or(rel);
                if s.eq_ignore_ascii_case(leaf) {
                    sentinel_mask |= 1u8 << idx;
                }
            }
            if EPHEMERAL_NODE_MODULES_ENTRIES.contains(&s) {
                return Ok(());
            }
        }
        let ty = match raw_ty {
            FastDirEntryType::Unknown => resolve_unknown_entry_type(dir, OsStr::from_bytes(name)),
            other => other,
        };
        let tag = match ty {
            FastDirEntryType::Symlink => b'L',
            FastDirEntryType::Dir => b'D',
            FastDirEntryType::File => b'F',
            FastDirEntryType::Other | FastDirEntryType::Unknown => b'O',
        };
        rows.push((name.to_vec(), tag));
        Ok(())
    })?
    .ok_or(FastReadDirError::Io)?;
    let digest = dir_rows_digest(b"vitest-nm-v2\0", &mut rows);
    Ok(CachedNodeModulesEntry {
        stat,
        digest,
        sentinel_mask,
        verified_wave: None,
    })
}

fn capture_node_modules_dir_check_cached(
    path: &Path,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    stop_root: &Utf8Path,
    cache: Option<&VitestFsCacheSync>,
    now: Option<(i64, u32)>,
) -> Option<(PortableFileCheck, Option<CachedNodeModulesEntry>)> {
    let mut has_cached_entry = false;
    if let (Some(c), Some(_now_ts)) = (cache, now)
        && let Ok(guard) = c.lock()
        && let Some(hit) = guard.node_modules.get(path)
    {
        has_cached_entry = true;
        if let Some(wave) = guard.current_wave()
            && hit.verified_wave == Some(wave)
        {
            return Some((
                PortableFileCheck::Dir {
                    symlink_target: None,
                    entries_sha256: hit.digest.clone(),
                },
                Some(hit.clone()),
            ));
        }
    }
    #[cfg(target_os = "linux")]
    if !has_cached_entry {
        match node_modules_entries_digest_and_sentinels_no_symlink(path) {
            Ok(mut snap) => {
                if let Some(c) = cache
                    && let Ok(mut guard) = c.lock()
                {
                    snap.verified_wave = now
                        .filter(|now_ts| stat_is_stable_for_cache(&snap.stat, *now_ts))
                        .and_then(|_| guard.current_wave());
                    guard.node_modules.insert(path.to_path_buf(), snap.clone());
                    guard.stat_memo_dirty = true;
                }
                return Some((
                    PortableFileCheck::Dir {
                        symlink_target: None,
                        entries_sha256: snap.digest.clone(),
                    },
                    Some(snap),
                ));
            }
            Err(FastReadDirError::NotFound) => {
                return Some((PortableFileCheck::Absent, None));
            }
            Err(FastReadDirError::NotDirOrSymlink) => {
                // Fall through to symlink/non-dir handling below.
            }
            Err(FastReadDirError::Io) => return None,
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = has_cached_entry;
    let lmeta = match lstat_fast(path) {
        Ok(m) => m,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Some((PortableFileCheck::Absent, None));
        }
        Err(_) => return None,
    };
    let is_symlink = lmeta.is_symlink();
    let (symlink_target, check_path, tmeta) = if is_symlink {
        let canon = canonicalize_path_cached(path).ok()?;
        let canon_utf8 = Utf8PathBuf::from_path_buf(canon.clone()).ok()?;
        let classified =
            classify_portable_path(&canon_utf8, project_dir, raw_project_dir, stop_root)?;
        let tmeta = stat_fast(&canon).ok()?;
        (Some(classified), canon, tmeta)
    } else {
        (None, path.to_path_buf(), lmeta)
    };
    if !tmeta.is_dir() {
        return None;
    }
    let st = tmeta.fingerprint();
    if !is_symlink
        && let (Some(c), Some(now_ts)) = (cache, now)
        && stat_is_stable_for_cache(&st, now_ts)
        && let Ok(mut guard) = c.lock()
    {
        let wave = guard.current_wave();
        if let Some(hit) = guard.node_modules.get_mut(&check_path)
            && hit.stat == st
        {
            if let Some(w) = wave {
                hit.verified_wave = Some(w);
            }
            return Some((
                PortableFileCheck::Dir {
                    symlink_target,
                    entries_sha256: hit.digest.clone(),
                },
                Some(hit.clone()),
            ));
        }
    }
    let mut snap = node_modules_entries_digest_and_sentinels(&check_path, st)?;
    if !is_symlink
        && let Some(c) = cache
        && let Ok(mut guard) = c.lock()
    {
        snap.verified_wave = now
            .filter(|now_ts| stat_is_stable_for_cache(&snap.stat, *now_ts))
            .and_then(|_| guard.current_wave());
        guard.node_modules.insert(check_path, snap.clone());
        guard.stat_memo_dirty = true;
    }
    Some((
        PortableFileCheck::Dir {
            symlink_target,
            entries_sha256: snap.digest.clone(),
        },
        Some(snap),
    ))
}

#[allow(clippy::too_many_arguments)]
fn capture_walk_up_portable_cached(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    stop_root: &Utf8Path,
    rel: &str,
    cache: Option<&VitestFsCacheSync>,
    now: Option<(i64, u32)>,
) -> Option<(Utf8PathBuf, Option<Vec<u8>>, PortableProbeList, bool)> {
    let mut probes = Vec::new();
    let mut portable = true;
    for dir in project_dir.ancestors() {
        let p = dir.join(rel);
        let in_repo = dir.starts_with(stop_root);
        let (check, bytes) = capture_portable_file_check_cached_mode(
            p.as_std_path(),
            project_dir,
            raw_project_dir,
            stop_root,
            false,
            CachedBytesMode::PreferIfCached,
            cache,
            now,
        )?;
        let hit = !matches!(check, PortableFileCheck::Absent);
        let pp = classify_portable_path(&p, project_dir, raw_project_dir, stop_root)?;
        if !in_repo || matches!(pp, PortablePath::External(_)) {
            portable = false;
        }
        probes.push((pp, check));
        if hit {
            return Some((p, bytes, probes, portable));
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn capture_vite_pj_portable_cached(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    stop_root: &Utf8Path,
    vitest_pj: &Utf8Path,
    cache: Option<&VitestFsCacheSync>,
    now: Option<(i64, u32)>,
) -> Option<(Utf8PathBuf, Option<Vec<u8>>, PortableProbeList, bool)> {
    let mut in_repo_probes = Vec::new();
    let mut all_probes = Vec::new();
    for dir in project_dir.ancestors() {
        let p = dir.join("node_modules/vite/package.json");
        let in_repo = dir.starts_with(stop_root);
        let (check, bytes) = capture_portable_file_check_cached_mode(
            p.as_std_path(),
            project_dir,
            raw_project_dir,
            stop_root,
            false,
            CachedBytesMode::PreferIfCached,
            cache,
            now,
        )?;
        let hit = !matches!(check, PortableFileCheck::Absent);
        let pp = classify_portable_path(&p, project_dir, raw_project_dir, stop_root)?;
        if in_repo && !matches!(pp, PortablePath::External(_)) {
            in_repo_probes.push((pp.clone(), check.clone()));
        }
        all_probes.push((pp, check));
        if hit {
            if in_repo && all_probes.len() == in_repo_probes.len() {
                return Some((p, bytes, in_repo_probes, true));
            }
            return Some((p, bytes, all_probes, false));
        }
    }

    // Not found in any ancestor of `project_dir` (including above `stop_root`).
    // Mirror Vitest/collector fallback: walk up from `vitest`'s canonical dir.
    let real = fast_canonicalize_utf8(vitest_pj.parent()?).ok()?;
    let mut fallback_probes = Vec::new();
    let mut portable = true;
    for dir in real.ancestors() {
        let p = dir.join("node_modules/vite/package.json");
        let in_repo = dir.starts_with(stop_root);
        let (check, bytes) = capture_portable_file_check_cached_mode(
            p.as_std_path(),
            project_dir,
            raw_project_dir,
            stop_root,
            false,
            CachedBytesMode::PreferIfCached,
            cache,
            now,
        )?;
        let hit = !matches!(check, PortableFileCheck::Absent);
        let pp = classify_portable_path(&p, project_dir, raw_project_dir, stop_root)?;
        if !in_repo || matches!(pp, PortablePath::External(_)) {
            portable = false;
        }
        fallback_probes.push((pp, check));
        if hit {
            let mut combined = if portable { in_repo_probes } else { all_probes };
            combined.extend(fallback_probes);
            return Some((p, bytes, combined, portable));
        }
    }
    None
}

fn node_options_non_empty(env: &ChildEnv) -> bool {
    env_var_pub(env, "NODE_OPTIONS").is_some_and(|v| !v.is_empty())
}

fn node_options_loads_code(env: &ChildEnv) -> bool {
    let Some(raw) = env_var_pub(env, "NODE_OPTIONS") else {
        return false;
    };
    let s = raw.to_string_lossy();
    if s.trim().is_empty() {
        return false;
    }
    for tok in s.split_whitespace() {
        if matches!(tok, "-r" | "-C")
            || tok.starts_with("--require")
            || tok.starts_with("--import")
            || tok.starts_with("--loader")
            || tok.starts_with("--experimental-loader")
            || tok.starts_with("--conditions")
        {
            return true;
        }
    }
    false
}

fn list_env_relevant(key: &str) -> bool {
    if key.starts_with("VCI_") || key.starts_with("OTEL_") {
        return false;
    }
    !matches!(
        key,
        "XDG_CACHE_HOME" | "TMPDIR" | "TEMP" | "TMP" | "PWD" | "OLDPWD" | "SHLVL" | "_"
    )
}

fn hash_len_str(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
    h.update(b"\0");
}

fn hash_portable_path(h: &mut Sha256, p: &PortablePath) {
    match p {
        PortablePath::ProjectRel(s) => {
            h.update(b"P\0");
            hash_len_str(h, s);
        }
        PortablePath::RepoRel(s) => {
            h.update(b"R\0");
            hash_len_str(h, s);
        }
        PortablePath::External(s) => {
            h.update(b"E\0");
            hash_len_str(h, s);
        }
    }
}

fn hash_portable_file_check(h: &mut Sha256, check: &PortableFileCheck) {
    match check {
        PortableFileCheck::Absent => h.update(b"A\0"),
        PortableFileCheck::File {
            symlink_target,
            sha256,
        } => {
            h.update(b"F\0");
            match symlink_target {
                Some(t) => {
                    h.update(b"L");
                    hash_portable_path(h, t);
                }
                None => h.update(b"N"),
            }
            hash_len_str(h, sha256);
        }
        PortableFileCheck::Dir {
            symlink_target,
            entries_sha256,
        } => {
            h.update(b"D\0");
            match symlink_target {
                Some(t) => {
                    h.update(b"L");
                    hash_portable_path(h, t);
                }
                None => h.update(b"N"),
            }
            hash_len_str(h, entries_sha256);
        }
    }
}

fn hash_portable_probes(h: &mut Sha256, tag: &str, probes: &[(PortablePath, PortableFileCheck)]) {
    hash_len_str(h, tag);
    h.update((probes.len() as u64).to_le_bytes());
    for (p, c) in probes {
        hash_portable_path(h, p);
        hash_portable_file_check(h, c);
    }
}

fn hash_portable_dir_checks(h: &mut Sha256, dirs: &[PortableDirCheck]) {
    hash_len_str(h, "dirs");
    h.update((dirs.len() as u64).to_le_bytes());
    for d in dirs {
        hash_len_str(h, &d.rel_path);
        hash_len_str(h, &d.entries_sha256);
    }
}

/// XDG-first cache directories for cross-clone portable Vitest caches:
/// 1. Explicit `$XDG_CACHE_HOME/vci/<bucket>` (when set and outside working tree),
///    OR `$HOME/.cache/vci/<bucket>` (`$LOCALAPPDATA/vci/<bucket>` on Windows)
///    when `XDG_CACHE_HOME` is unset or inside the working tree.
/// 2. `<git-common-dir>/vci/<bucket>` fallback.
#[cfg(test)]
fn vitest_xdg_cache_dirs_for_env(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    env: &ChildEnv,
    bucket: &str,
) -> Vec<Utf8PathBuf> {
    let mut dirs = crate::cache_util::probe_cache_dirs(project_dir, raw_project_dir, env, bucket);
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

fn node_cache_key(node_bin: &NativeBinaryIdentity) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-vitest-node-v1\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(node_bin.canonical_path.as_bytes());
    hex::encode(h.finalize())
}

#[allow(clippy::too_many_arguments)]
fn tools_cache_key(
    portable: bool,
    project_dir: &Utf8Path,
    stop_root: &Utf8Path,
    project_rel: &str,
    node_bin: &NativeBinaryIdentity,
    vitest_pj_probes: &[(PortablePath, PortableFileCheck)],
    vite_pj_probes: &[(PortablePath, PortableFileCheck)],
    manifest_checks: &[(PortablePath, PortableFileCheck)],
) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-vitest-tools-v2\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    node_bin.hash_into(&mut h);
    hash_len_str(&mut h, project_rel);
    if portable {
        h.update(b"scope\0portable\0");
    } else {
        h.update(b"scope\0local\0");
        hash_len_str(&mut h, project_dir.as_str());
        hash_len_str(&mut h, stop_root.as_str());
    }
    hash_portable_probes(&mut h, "vitest_pj", vitest_pj_probes);
    hash_portable_probes(&mut h, "vite_pj", vite_pj_probes);
    hash_portable_probes(&mut h, "manifests", manifest_checks);
    hex::encode(h.finalize())
}

#[allow(clippy::too_many_arguments)]
fn list_cache_key(
    portable: bool,
    project_dir: &Utf8Path,
    stop_root: &Utf8Path,
    project_rel: &str,
    node_bin: &NativeBinaryIdentity,
    vitest_bin_probes: &[(PortablePath, PortableFileCheck)],
    vitest_pj_probes: &[(PortablePath, PortableFileCheck)],
    vite_pj_probes: &[(PortablePath, PortableFileCheck)],
    file_checks: &[(PortablePath, PortableFileCheck)],
    dir_checks: &[PortableDirCheck],
    env: &ChildEnv,
) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-vitest-list-v2\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    node_bin.hash_into(&mut h);
    hash_len_str(&mut h, project_rel);
    if portable {
        h.update(b"scope\0portable\0");
    } else {
        h.update(b"scope\0local\0");
        hash_len_str(&mut h, project_dir.as_str());
        hash_len_str(&mut h, stop_root.as_str());
    }
    hash_portable_probes(&mut h, "vitest_bin", vitest_bin_probes);
    hash_portable_probes(&mut h, "vitest_pj", vitest_pj_probes);
    hash_portable_probes(&mut h, "vite_pj", vite_pj_probes);
    hash_portable_probes(&mut h, "files", file_checks);
    hash_portable_dir_checks(&mut h, dir_checks);
    hash_env_matching(&mut h, env, list_env_relevant);
    hex::encode(h.finalize())
}

/// Strip JS/TS single-line (`//`) and block (`/* */`) comments while keeping
/// string literals intact so our conservative import/dynamic-API scanner does
/// not get fooled by comments.
fn strip_js_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' || b == b'"' || b == b'`' {
            let quote = b;
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == quote {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            out.push_str(&src[start..i]);
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
        } else {
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn read_quoted_literal(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    let quote = *bytes.get(start)?;
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    let mut i = start + 1;
    let mut buf = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            let next = *bytes.get(i + 1)?;
            buf.push(next);
            i += 2;
        } else if b == quote {
            let s = String::from_utf8(buf).ok()?;
            return Some((s, i + 1));
        } else if b == b'\n' || b == b'\r' {
            return None;
        } else {
            buf.push(b);
            i += 1;
        }
    }
    None
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn read_ident(src: &str, start: usize) -> Option<(&str, usize)> {
    let bytes = src.as_bytes();
    if start >= bytes.len() || !is_ident_byte(bytes[start]) {
        return None;
    }
    let mut end = start;
    while end < bytes.len() && is_ident_byte(bytes[end]) {
        end += 1;
    }
    Some((&src[start..end], end))
}

/// Validate a property access after `process.env` or `import.meta.env`.
/// Only static lookups of hashed/deterministic keys are permitted; anything
/// dynamic (computed indexing, destructuring, passing the env object around,
/// or reading unhashed keys like `PWD`/`TMPDIR`/`XDG_CACHE_HOME`/`VCI_*`)
/// fails closed.
fn validate_static_env_key_access(
    src: &str,
    mut pos: usize,
    allow_vite_builtin: bool,
) -> Option<usize> {
    let bytes = src.as_bytes();
    pos = skip_ws(bytes, pos);
    let key_is_ok = |key: &str| -> bool {
        if matches!(
            key,
            "hasOwnProperty" | "toString" | "valueOf" | "constructor" | "__proto__"
        ) {
            return false;
        }
        if allow_vite_builtin && matches!(key, "MODE" | "DEV" | "PROD" | "SSR" | "BASE_URL") {
            return true;
        }
        list_env_relevant(key)
    };
    if pos + 1 < bytes.len() && bytes[pos] == b'?' && bytes[pos + 1] == b'.' {
        pos = skip_ws(bytes, pos + 2);
        let (key, end) = read_ident(src, pos)?;
        return key_is_ok(key).then_some(end);
    }
    if pos < bytes.len() && bytes[pos] == b'.' {
        pos = skip_ws(bytes, pos + 1);
        let (key, end) = read_ident(src, pos)?;
        return key_is_ok(key).then_some(end);
    }
    if pos < bytes.len() && bytes[pos] == b'[' {
        pos = skip_ws(bytes, pos + 1);
        let (key, end) = read_quoted_literal(bytes, pos)?;
        let close = skip_ws(bytes, end);
        if bytes.get(close) != Some(&b']') {
            return None;
        }
        return key_is_ok(&key).then_some(close + 1);
    }
    None
}

/// Fail closed on any path-sensitive or unsafe `process.*` / `import.meta.*`
/// access (including inside template literal `${...}` expressions).
fn validate_process_and_import_meta(clean: &str) -> bool {
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Skip single- and double-quoted string literals, but intentionally
        // DO NOT skip backtick template literals so `${process.cwd()}` and
        // `${process.env.PWD}` are always inspected.
        if bytes[i] == b'\'' || bytes[i] == b'"' {
            let quote = bytes[i];
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == quote {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if is_ident_byte(bytes[i]) {
            let word_start = i;
            let (word, end) = read_ident(clean, i).unwrap();
            i = end;
            if word == "process" {
                let j = skip_ws(bytes, i);
                let dot_after = if j + 1 < bytes.len() && bytes[j] == b'?' && bytes[j + 1] == b'.' {
                    Some(j + 2)
                } else if j < bytes.len() && bytes[j] == b'.' {
                    Some(j + 1)
                } else {
                    None
                };
                let Some(prop_start) = dot_after.map(|p| skip_ws(bytes, p)) else {
                    // Reject bare `process` aliasing (`const p = process`) and
                    // computed `process["env"]` / `process["cwd"]`.
                    return false;
                };
                let Some((prop, prop_end)) = read_ident(clean, prop_start) else {
                    return false;
                };
                if prop == "env" {
                    let Some(next) = validate_static_env_key_access(clean, prop_end, false) else {
                        return false;
                    };
                    i = next;
                } else if matches!(
                    prop,
                    "cwd"
                        | "chdir"
                        | "argv"
                        | "argv0"
                        | "execPath"
                        | "execArgv"
                        | "pid"
                        | "ppid"
                        | "hrtime"
                        | "mainModule"
                ) {
                    return false;
                } else {
                    i = prop_end;
                }
            } else if word == "import" {
                let prev_is_dot = word_start > 0 && bytes[word_start - 1] == b'.';
                if prev_is_dot {
                    continue;
                }
                let j = skip_ws(bytes, i);
                if j < bytes.len() && bytes[j] == b'.' {
                    let k = skip_ws(bytes, j + 1);
                    if let Some(("meta", meta_end)) = read_ident(clean, k) {
                        let m = skip_ws(bytes, meta_end);
                        let dot_after =
                            if m + 1 < bytes.len() && bytes[m] == b'?' && bytes[m + 1] == b'.' {
                                Some(m + 2)
                            } else if m < bytes.len() && bytes[m] == b'.' {
                                Some(m + 1)
                            } else {
                                None
                            };
                        let Some(prop_start) = dot_after.map(|p| skip_ws(bytes, p)) else {
                            return false;
                        };
                        let Some((prop, prop_end)) = read_ident(clean, prop_start) else {
                            return false;
                        };
                        if prop == "env" {
                            let Some(next) = validate_static_env_key_access(clean, prop_end, true)
                            else {
                                return false;
                            };
                            i = next;
                        } else {
                            // `import.meta.url`, `import.meta.dirname`,
                            // `import.meta.filename`, `import.meta.resolve`, etc.
                            return false;
                        }
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    true
}

fn string_literal_has_parent_traversal(s: &str) -> bool {
    s == ".." || s.starts_with("../") || s.ends_with("/..") || s.contains("/../")
}

/// Conservatively inspect a JS/TS Vitest/Vite config (or helper module it
/// imports) for cacheability. Returns `None` (fail closed) if the config uses
/// in-source testing (`includeSource`), filesystem/glob APIs, path-sensitive
/// clone-dependent APIs (`process.cwd()`, `__dirname`, `import.meta.url`),
/// unsafe/unhashed env var access, outside-project `..` paths, or computed
/// dynamic imports/requires. Otherwise returns every static module specifier
/// referenced by `import`, `export ... from`, or `require`.
fn scan_js_config_specifiers(src: &str) -> Option<Vec<String>> {
    let clean = strip_js_comments(src);
    // Reject dynamic or path-sensitive config patterns where test discovery
    // depends on file contents, arbitrary filesystem reads, clone paths, or
    // non-deterministic runtime values.
    for forbidden in [
        "includeSource",
        "node:fs",
        "\"fs\"",
        "'fs'",
        "readdir",
        "readFile",
        "writeFile",
        "mkdir",
        "statSync",
        "lstatSync",
        "existsSync",
        "globSync",
        "glob(",
        "fast-glob",
        "tinyglobby",
        "fg.",
        "child_process",
        "execSync",
        "spawnSync",
        "fileURLToPath",
        "loadEnv",
        "Date.now",
        "new Date",
        "Math.random",
        "eval(",
        "new Function",
        "__dirname",
        "__filename",
        "os.tmpdir",
        "os.homedir",
        "os.hostname",
    ] {
        if clean.contains(forbidden) {
            return None;
        }
    }

    if !validate_process_and_import_meta(&clean) {
        return None;
    }

    let bytes = clean.as_bytes();
    let mut specs = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        // Non-import string literals: reject parent-directory traversal (`..`)
        // that could point `include`/`dir`/`root` outside `project_dir`.
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let quote = bytes[i];
            let start = i + 1;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == quote {
                    let lit = &clean[start..i];
                    if string_literal_has_parent_traversal(lit) {
                        return None;
                    }
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }

        if is_ident_byte(bytes[i]) {
            let word_start = i;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let word = &clean[word_start..i];
            let prev_is_dot = word_start > 0 && bytes[word_start - 1] == b'.';
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            match word {
                "from" if !prev_is_dot => {
                    if let Some((spec, end)) = read_quoted_literal(bytes, j) {
                        specs.push(spec);
                        i = end;
                    }
                }
                "import" if !prev_is_dot => {
                    if j < bytes.len() && (bytes[j] == b'\'' || bytes[j] == b'"') {
                        if let Some((spec, end)) = read_quoted_literal(bytes, j) {
                            specs.push(spec);
                            i = end;
                        }
                    } else if j < bytes.len() && bytes[j] == b'(' {
                        // Dynamic `import(...)`: allow only a static string literal.
                        let mut k = j + 1;
                        while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        let (spec, end) = read_quoted_literal(bytes, k)?;
                        let mut m = end;
                        while m < bytes.len() && bytes[m].is_ascii_whitespace() {
                            m += 1;
                        }
                        if bytes.get(m) != Some(&b')') && bytes.get(m) != Some(&b',') {
                            return None;
                        }
                        specs.push(spec);
                        i = end;
                    }
                }
                "require" if !prev_is_dot && j < bytes.len() && bytes[j] == b'(' => {
                    let mut k = j + 1;
                    while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    let (spec, end) = read_quoted_literal(bytes, k)?;
                    let mut m = end;
                    while m < bytes.len() && bytes[m].is_ascii_whitespace() {
                        m += 1;
                    }
                    if bytes.get(m) != Some(&b')') {
                        return None;
                    }
                    specs.push(spec);
                    i = end;
                }
                _ => {}
            }
        } else {
            i += 1;
        }
    }
    Some(specs)
}

#[allow(clippy::too_many_arguments)]
fn resolve_local_config_import(
    base_dir: &Utf8Path,
    spec: &str,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    stop_root: &Utf8Path,
    checks: &mut BTreeMap<PortablePath, PortableFileCheck>,
    cache: Option<&VitestFsCacheSync>,
    now: Option<(i64, u32)>,
) -> Option<(Utf8PathBuf, Option<Vec<u8>>)> {
    let raw = if let Some(rest) = spec.strip_prefix("file://") {
        Utf8PathBuf::from(rest)
    } else if spec.starts_with('/') {
        Utf8PathBuf::from(spec)
    } else {
        base_dir.join(spec)
    };
    let raw = normalize_lexical_path(&raw)?;
    let mut candidates = Vec::new();
    candidates.push(raw.clone());
    // TypeScript ESM configs may import `./helper.js` when `./helper.ts` is on disk.
    for (js_ext, ts_ext) in [(".js", ".ts"), (".mjs", ".mts"), (".cjs", ".cts")] {
        if let Some(stem) = raw.as_str().strip_suffix(js_ext) {
            candidates.push(Utf8PathBuf::from(format!("{stem}{ts_ext}")));
        }
    }
    for ext in CONFIG_RESOLVE_EXTS {
        candidates.push(Utf8PathBuf::from(format!("{raw}{ext}")));
    }
    for ext in CONFIG_RESOLVE_EXTS {
        candidates.push(raw.join(format!("index{ext}")));
    }
    for cand in candidates {
        let pp = classify_portable_path(&cand, project_dir, raw_project_dir, stop_root)?;
        // Fail closed if any config import candidate points outside the repo.
        if matches!(pp, PortablePath::External(_)) {
            return None;
        }
        let std_p = cand.as_std_path();
        match stat_fast(std_p) {
            Ok(m) if m.is_file() => {
                // Also verify canonical path stays inside `stop_root` (no symlink escape).
                let canon = canonicalize_path_cached(std_p).ok()?;
                if !canon.starts_with(stop_root.as_std_path()) {
                    return None;
                }
                let (check, bytes) = capture_portable_file_check_cached(
                    std_p,
                    project_dir,
                    raw_project_dir,
                    stop_root,
                    true,
                    true,
                    cache,
                    now,
                )?;
                checks.insert(pp, check);
                return Some((cand, bytes));
            }
            Ok(m) if m.is_dir() => {}
            _ => {
                checks.entry(pp).or_insert(PortableFileCheck::Absent);
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn track_js_config_graph(
    config_path: &Utf8Path,
    pre_read_bytes: Option<&[u8]>,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    stop_root: &Utf8Path,
    checks: &mut BTreeMap<PortablePath, PortableFileCheck>,
    visited: &mut BTreeSet<String>,
    depth: usize,
    cache: Option<&VitestFsCacheSync>,
    now: Option<(i64, u32)>,
) -> Option<()> {
    if depth > MAX_CONFIG_IMPORT_DEPTH {
        return None;
    }
    let key = config_path.to_string();
    if !visited.insert(key) {
        return Some(());
    }
    let owned_text;
    let text = match pre_read_bytes {
        Some(b) => std::str::from_utf8(b).ok()?,
        None => {
            owned_text = read_cached_utf8_or_disk(config_path.as_std_path(), cache, now)?;
            &owned_text
        }
    };
    let specs = scan_js_config_specifiers(text)?;
    let base_dir = config_path.parent()?;
    for spec in specs {
        if spec.starts_with("./")
            || spec.starts_with("../")
            || spec.starts_with('/')
            || spec.starts_with("file:")
        {
            let (target, target_bytes) = resolve_local_config_import(
                base_dir,
                &spec,
                project_dir,
                raw_project_dir,
                stop_root,
                checks,
                cache,
                now,
            )?;
            if target.extension() != Some("json") {
                track_js_config_graph(
                    &target,
                    target_bytes.as_deref(),
                    project_dir,
                    raw_project_dir,
                    stop_root,
                    checks,
                    visited,
                    depth + 1,
                    cache,
                    now,
                )?;
            }
        } else if spec.starts_with('#') || spec.starts_with("@/") || spec.starts_with("~/") {
            // Subpath imports or custom path aliases can point to local files.
            return None;
        }
    }
    Some(())
}

#[allow(clippy::too_many_arguments)]
fn track_tsconfig_extends(
    tsconfig_path: &Utf8Path,
    pre_read_bytes: Option<&[u8]>,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    stop_root: &Utf8Path,
    checks: &mut BTreeMap<PortablePath, PortableFileCheck>,
    depth: usize,
    cache: Option<&VitestFsCacheSync>,
    now: Option<(i64, u32)>,
) -> Option<()> {
    if depth > MAX_CONFIG_IMPORT_DEPTH {
        return Some(());
    }
    let owned_text;
    let text = match pre_read_bytes {
        Some(b) => match std::str::from_utf8(b) {
            Ok(s) => s,
            Err(_) => return Some(()),
        },
        None => match read_file_to_string_fast(tsconfig_path.as_std_path()) {
            Ok(s) => {
                owned_text = s;
                &owned_text
            }
            Err(_) => return Some(()),
        },
    };
    let clean = strip_js_comments(text);
    let Ok(val) = serde_json::from_str::<Value>(&clean) else {
        // JSONC with trailing commas: conservatively bail out if "extends" is present.
        return (!clean.contains("\"extends\"")).then_some(());
    };
    let Some(ext) = val.get("extends") else {
        return Some(());
    };
    let mut specs = Vec::new();
    match ext {
        Value::String(s) => specs.push(s.as_str()),
        Value::Array(arr) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    specs.push(s);
                }
            }
        }
        _ => return None,
    }
    let base_dir = tsconfig_path.parent()?;
    for spec in specs {
        if spec.starts_with("./") || spec.starts_with("../") || spec.starts_with('/') {
            let base = if spec.starts_with('/') {
                Utf8PathBuf::from(spec)
            } else {
                base_dir.join(spec)
            };
            let base = normalize_lexical_path(&base)?;
            let candidates = [
                base.clone(),
                Utf8PathBuf::from(format!("{base}.json")),
                base.join("tsconfig.json"),
            ];
            let mut found = None;
            for cand in candidates {
                let pp = classify_portable_path(&cand, project_dir, raw_project_dir, stop_root)?;
                if matches!(pp, PortablePath::External(_)) {
                    return None;
                }
                if is_file_fast(cand.as_std_path()) {
                    let canon = canonicalize_path_cached(cand.as_std_path()).ok()?;
                    if !canon.starts_with(stop_root.as_std_path()) {
                        return None;
                    }
                    let (check, bytes) = capture_portable_file_check_cached(
                        cand.as_std_path(),
                        project_dir,
                        raw_project_dir,
                        stop_root,
                        true,
                        true,
                        cache,
                        now,
                    )?;
                    checks.insert(pp, check);
                    found = Some((cand, bytes));
                    break;
                } else {
                    checks.entry(pp).or_insert(PortableFileCheck::Absent);
                }
            }
            let (target, target_bytes) = found?;
            track_tsconfig_extends(
                &target,
                target_bytes.as_deref(),
                project_dir,
                raw_project_dir,
                stop_root,
                checks,
                depth + 1,
                cache,
                now,
            )?;
        }
    }
    Some(())
}

fn read_dir_snapshot_cached(
    dir: &Path,
    cache: Option<&VitestFsCacheSync>,
    now: Option<(i64, u32)>,
) -> Option<CachedDirEntry> {
    read_dir_snapshot_cached_inner(dir, cache, now, true)
}

fn read_dir_snapshot_cached_inner(
    dir: &Path,
    cache: Option<&VitestFsCacheSync>,
    now: Option<(i64, u32)>,
    allow_symlink_dir: bool,
) -> Option<CachedDirEntry> {
    struct InFlightDirGuard<'a> {
        cache: &'a VitestFsCacheSync,
        dir: PathBuf,
    }
    impl Drop for InFlightDirGuard<'_> {
        fn drop(&mut self) {
            if let Ok(mut guard) = self.cache.lock() {
                guard.in_flight_dirs.remove(&self.dir);
                if guard.waiters > 0 {
                    self.cache.notify.notify_all();
                }
            }
        }
    }
    let mut _in_flight_dir: Option<InFlightDirGuard<'_>> = None;
    let mut has_cached_entry = false;
    if let (Some(c), Some(_now_ts)) = (cache, now)
        && let Ok(mut guard) = c.lock()
    {
        let wave = guard.current_wave();
        loop {
            if let Some(hit) = guard.dirs.get(dir) {
                has_cached_entry = true;
                if let Some(w) = wave
                    && hit.verified_wave == Some(w)
                {
                    return Some(hit.clone());
                }
            }
            if guard.in_flight_dirs.contains(dir) {
                guard.waiters += 1;
                let Ok(mut next) = c.notify.wait(guard) else {
                    break;
                };
                next.waiters = next.waiters.saturating_sub(1);
                guard = next;
                continue;
            }
            // Claim in-flight slot before both cold Linux `open + fstat +
            // getdents64` AND warm memo `symlink_metadata` revalidation so
            // concurrent threads coalesce without a duplicate `statx`.
            guard.in_flight_dirs.insert(dir.to_path_buf());
            _in_flight_dir = Some(InFlightDirGuard {
                cache: c,
                dir: dir.to_path_buf(),
            });
            break;
        }
    }

    #[cfg(target_os = "linux")]
    if !has_cached_entry {
        use std::os::unix::ffi::OsStrExt as _;

        let mut entries = Vec::new();
        let mut has_non_utf8 = false;
        match for_each_dir_entry_no_symlink(dir, true, |name, raw_ty| {
            let ty = match raw_ty {
                FastDirEntryType::Unknown => {
                    resolve_unknown_entry_type(dir, OsStr::from_bytes(name))
                }
                other => other,
            };
            let kind = match ty {
                FastDirEntryType::File => CachedEntryKind::File,
                FastDirEntryType::Dir => CachedEntryKind::Dir,
                FastDirEntryType::Symlink => CachedEntryKind::Symlink,
                FastDirEntryType::Other | FastDirEntryType::Unknown => CachedEntryKind::Other,
            };
            if let Ok(s) = std::str::from_utf8(name) {
                entries.push((s.to_owned(), kind));
            } else {
                has_non_utf8 = true;
            }
            Ok(())
        }) {
            Ok(Some(st)) => {
                let mut snap = CachedDirEntry {
                    stat: st,
                    entries,
                    has_non_utf8,
                    verified_wave: None,
                };
                if !snap.has_non_utf8 {
                    shared_fs_bridge::store_dir(dir, &snap.stat, &snap.entries);
                }
                if let Some(c) = cache
                    && let Ok(mut guard) = c.lock()
                {
                    let stable =
                        now.is_some_and(|now_ts| stat_is_stable_for_cache(&snap.stat, now_ts));
                    if stable {
                        snap.verified_wave = guard.current_wave();
                    }
                    let should_mark_dirty = dir_entries_persistable_in_stat_memo(&snap)
                        && stable
                        && (guard.dirs.len() < MAX_STAT_MEMO_DIRS || guard.dirs.contains_key(dir))
                        && guard
                            .dirs
                            .get(dir)
                            .is_none_or(|prev| prev.stat != snap.stat);
                    guard.dirs.insert(dir.to_path_buf(), snap.clone());
                    if should_mark_dirty {
                        guard.stat_memo_dirty = true;
                    }
                }
                return Some(snap);
            }
            Ok(None) | Err(FastReadDirError::NotFound | FastReadDirError::Io) => return None,
            Err(FastReadDirError::NotDirOrSymlink) => {
                if !allow_symlink_dir {
                    return None;
                }
                // Fall through to symlink-allowing path below.
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = has_cached_entry;

    let lmeta = lstat_fast(dir).ok()?;
    let is_symlink = lmeta.is_symlink();
    if is_symlink && !allow_symlink_dir {
        return None;
    }
    let meta = if is_symlink {
        stat_fast(dir).ok()?
    } else {
        lmeta
    };
    if !meta.is_dir() {
        return None;
    }
    let st = meta.fingerprint();
    if !is_symlink
        && let (Some(c), Some(now_ts)) = (cache, now)
        && stat_is_stable_for_cache(&st, now_ts)
        && let Ok(mut guard) = c.lock()
    {
        let wave = guard.current_wave();
        loop {
            if let Some(hit) = guard.dirs.get_mut(dir)
                && hit.stat == st
            {
                if let Some(w) = wave {
                    hit.verified_wave = Some(w);
                }
                return Some(hit.clone());
            }
            if _in_flight_dir.is_none() && guard.in_flight_dirs.contains(dir) {
                guard.waiters += 1;
                let Ok(mut next) = c.notify.wait(guard) else {
                    break;
                };
                next.waiters = next.waiters.saturating_sub(1);
                guard = next;
                continue;
            }
            if _in_flight_dir.is_none() {
                guard.in_flight_dirs.insert(dir.to_path_buf());
                _in_flight_dir = Some(InFlightDirGuard {
                    cache: c,
                    dir: dir.to_path_buf(),
                });
            }
            break;
        }
    }
    let mut entries = Vec::new();
    let mut has_non_utf8 = false;
    for ent in std::fs::read_dir(dir).ok()? {
        let ent = ent.ok()?;
        let fname = ent.file_name();
        let ft = ent.file_type().ok()?;
        if let Some(s) = fname.to_str() {
            entries.push((s.to_owned(), CachedEntryKind::from_file_type(ft)));
        } else {
            has_non_utf8 = true;
        }
    }
    let mut snap = CachedDirEntry {
        stat: st,
        entries,
        has_non_utf8,
        verified_wave: None,
    };
    if !is_symlink {
        if !snap.has_non_utf8 {
            shared_fs_bridge::store_dir(dir, &snap.stat, &snap.entries);
        }
        if let Some(c) = cache
            && let Ok(mut guard) = c.lock()
        {
            let stable = now.is_some_and(|now_ts| stat_is_stable_for_cache(&snap.stat, now_ts));
            if stable {
                snap.verified_wave = guard.current_wave();
            }
            let should_mark_dirty = dir_entries_persistable_in_stat_memo(&snap)
                && stable
                && (guard.dirs.len() < MAX_STAT_MEMO_DIRS || guard.dirs.contains_key(dir))
                && guard
                    .dirs
                    .get(dir)
                    .is_none_or(|prev| prev.stat != snap.stat);
            guard.dirs.insert(dir.to_path_buf(), snap.clone());
            if should_mark_dirty {
                guard.stat_memo_dirty = true;
            }
        }
    }
    Some(snap)
}

/// Recursively walk `project_dir` capturing project-relative `PortableDirCheck`
/// for every directory outside `SKIP_WALK_DIRS`, plus the root directory entry
/// snapshot and (when all static-discovery invariants hold) the walked file list.
fn capture_project_dir_checks_full(
    project_dir: &Utf8Path,
    cache: Option<&VitestFsCacheSync>,
    now: Option<(i64, u32)>,
    preloaded_root_snap: Option<CachedDirEntry>,
) -> Option<(
    Vec<PortableDirCheck>,
    CachedDirEntry,
    Option<Vec<Utf8PathBuf>>,
)> {
    let mut out = Vec::new();
    let mut stack = vec![project_dir.to_owned()];
    let mut root_snap: Option<CachedDirEntry> = None;
    let mut preloaded_root = preloaded_root_snap;
    let mut static_eligible = true;
    let mut static_files: Vec<Utf8PathBuf> = Vec::new();
    while let Some(dir) = stack.pop() {
        if out.len() >= MAX_WALKED_DIRS {
            return None;
        }
        let std_dir = dir.as_std_path();
        let is_root = dir == project_dir;
        let rel_path = if is_root {
            String::new()
        } else {
            let rel = dir.strip_prefix(project_dir).ok()?.as_str();
            if !is_safe_rel_path(rel) {
                return None;
            }
            rel.to_owned()
        };
        let mut rows: Vec<(Vec<u8>, u8)> = Vec::new();
        let mut subdirs = Vec::new();
        if is_root {
            let snap = match preloaded_root.take() {
                Some(s) => s,
                None => read_dir_snapshot_cached(std_dir, cache, now)?,
            };
            if snap.has_non_utf8 {
                return None;
            }
            for (name_str, kind) in &snap.entries {
                if !IGNORED_PROJECT_DIR_ENTRIES.contains(&name_str.as_str()) {
                    rows.push((name_str.as_bytes().to_vec(), kind.tag()));
                }
                if SKIP_WALK_DIRS.contains(&name_str.as_str()) {
                    continue;
                }
                if static_eligible {
                    if name_str.contains(['\\', '\r', '\n', '\u{2028}', '\u{2029}'])
                        || !matches!(kind, CachedEntryKind::File | CachedEntryKind::Dir)
                    {
                        static_eligible = false;
                    } else {
                        let lower = name_str.to_ascii_lowercase();
                        if lower.starts_with("vitest.workspace.")
                            || ((lower.starts_with("vitest.config.")
                                || lower.starts_with("vite.config."))
                                && !USER_CONFIG_NAMES.contains(&name_str.as_str()))
                        {
                            static_eligible = false;
                        }
                    }
                }
                let child = dir.join(name_str);
                match kind {
                    CachedEntryKind::Symlink => {
                        let Ok(tmeta) = stat_fast(child.as_std_path()) else {
                            return None;
                        };
                        if tmeta.is_dir() {
                            return None;
                        }
                    }
                    CachedEntryKind::Dir => subdirs.push(child),
                    CachedEntryKind::File if static_eligible => {
                        if static_files.len() >= MAX_STATIC_WALKED_FILES {
                            static_eligible = false;
                            static_files.clear();
                        } else {
                            static_files.push(Utf8Path::new(&rel_path).join(name_str));
                        }
                    }
                    _ => {}
                }
            }
            root_snap = Some(snap);
        } else {
            let snap = read_dir_snapshot_cached_inner(std_dir, cache, now, false)?;
            if snap.has_non_utf8 {
                return None;
            }
            for (name_str, kind) in &snap.entries {
                if !IGNORED_PROJECT_DIR_ENTRIES.contains(&name_str.as_str()) {
                    rows.push((name_str.as_bytes().to_vec(), kind.tag()));
                }
                if SKIP_WALK_DIRS.contains(&name_str.as_str()) {
                    continue;
                }
                if static_eligible
                    && (name_str.contains(['\\', '\r', '\n', '\u{2028}', '\u{2029}'])
                        || !matches!(kind, CachedEntryKind::File | CachedEntryKind::Dir))
                {
                    static_eligible = false;
                }
                let child = dir.join(name_str);
                match kind {
                    CachedEntryKind::Symlink => {
                        // Fail closed on symlinked directories (or broken symlinks) inside the project tree.
                        let Ok(tmeta) = stat_fast(child.as_std_path()) else {
                            return None;
                        };
                        if tmeta.is_dir() {
                            return None;
                        }
                    }
                    CachedEntryKind::Dir => subdirs.push(child),
                    CachedEntryKind::File if static_eligible => {
                        if static_files.len() >= MAX_STATIC_WALKED_FILES {
                            static_eligible = false;
                            static_files.clear();
                        } else {
                            static_files.push(Utf8Path::new(&rel_path).join(name_str));
                        }
                    }
                    _ => {}
                }
            }
        }
        let entries_sha256 = dir_rows_digest(b"vitest-dir-v2\0", &mut rows);
        out.push(PortableDirCheck {
            rel_path,
            entries_sha256,
        });
        subdirs.sort();
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Some((out, root_snap?, static_eligible.then_some(static_files)))
}

/// Recursively walk `project_dir` capturing project-relative `PortableDirCheck`
/// for every directory outside `SKIP_WALK_DIRS`. Fails closed (`None`) if any
/// symlinked directory or broken symlink is encountered or if the directory
/// count exceeds `MAX_WALKED_DIRS`.
#[cfg(test)]
fn capture_project_dir_checks(project_dir: &Utf8Path) -> Option<Vec<PortableDirCheck>> {
    capture_project_dir_checks_full(project_dir, None, None, None).map(|(dirs, _, _)| dirs)
}

fn collect_manifest_checks_cached(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    stop_root: &Utf8Path,
    cache: Option<&VitestFsCacheSync>,
    now: Option<(i64, u32)>,
) -> Option<(PortableProbeList, Option<CachedDirEntry>)> {
    let mut map = BTreeMap::new();
    let mut root_snap = None;
    for dir in ancestors_up_to(project_dir, stop_root) {
        let dir_snap = read_dir_snapshot_cached(dir.as_std_path(), cache, now);
        let pj = dir.join("package.json");
        let pp = classify_portable_path(&pj, project_dir, raw_project_dir, stop_root)?;
        let pj_check = if dir_snap
            .as_ref()
            .is_some_and(|s| !s.may_contain("package.json"))
        {
            PortableFileCheck::Absent
        } else {
            capture_portable_file_check_cached(
                pj.as_std_path(),
                project_dir,
                raw_project_dir,
                stop_root,
                false,
                false,
                cache,
                now,
            )?
            .0
        };
        map.insert(pp, pj_check);
        for lock in LOCKFILE_NAMES {
            let p = dir.join(lock);
            let lpp = classify_portable_path(&p, project_dir, raw_project_dir, stop_root)?;
            let lcheck = if dir_snap.as_ref().is_some_and(|s| !s.may_contain(lock)) {
                PortableFileCheck::Absent
            } else {
                capture_portable_file_check_cached(
                    p.as_std_path(),
                    project_dir,
                    raw_project_dir,
                    stop_root,
                    false,
                    false,
                    cache,
                    now,
                )?
                .0
            };
            map.insert(lpp, lcheck);
        }
        if dir == project_dir {
            root_snap = dir_snap;
        }
    }
    Some((map.into_iter().collect(), root_snap))
}

struct SnapshotOpGuard<'a> {
    adapter: &'a VitestAdapter,
    env: &'a ChildEnv,
}

impl Drop for SnapshotOpGuard<'_> {
    fn drop(&mut self) {
        let idle = if let Ok(mut guard) = self.adapter.fs_cache.lock() {
            guard.active_snapshot_ops = guard.active_snapshot_ops.saturating_sub(1);
            if guard.active_snapshot_ops == 0 {
                guard.flushing_snapshot_wave = true;
                true
            } else {
                false
            }
        } else {
            false
        };
        if idle {
            struct ClearFlushingWave<'a>(&'a VitestFsCacheSync);
            impl Drop for ClearFlushingWave<'_> {
                fn drop(&mut self) {
                    if let Ok(mut guard) = self.0.lock() {
                        guard.flushing_snapshot_wave = false;
                    }
                }
            }
            let _clear = ClearFlushingWave(&self.adapter.fs_cache);
            self.adapter.flush_persistent_memos_if_idle(self.env);
        }
    }
}

impl VitestAdapter {
    /// Stat-validated lookup into small UTF-8 files already read or loaded from
    /// `vitest-stat-memo-v1` in this process. Intended for `vci-cli::global`.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn lookup_cached_utf8_if_stat_matches(
        path: &Path,
        dev: u64,
        ino: u64,
        len: u64,
        mtime_sec: i64,
        mtime_nsec: i64,
        ctime_sec: i64,
        ctime_nsec: i64,
    ) -> Option<Arc<str>> {
        shared_fs_bridge::lookup_utf8(
            path, dev, ino, len, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec,
        )
    }

    /// Stat-validated lookup into non-symlink directory snapshots already read
    /// or loaded from `vitest-stat-memo-v1` in this process. Each tuple is
    /// `(name, tag)` with `0 = File`, `1 = Dir`, `2 = Other/Symlink`.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn lookup_cached_dir_if_stat_matches(
        dir: &Path,
        dev: u64,
        ino: u64,
        mtime_sec: i64,
        mtime_nsec: i64,
        ctime_sec: i64,
        ctime_nsec: i64,
    ) -> Option<Arc<[(String, u8)]>> {
        shared_fs_bridge::lookup_dir(dir, dev, ino, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec)
    }

    /// Check whether `dir` has a `__snapshots__` entry using this adapter's
    /// wave-verified or stat-validated directory snapshot cache.
    #[doc(hidden)]
    pub fn has_snapshots_dir_cached(&self, dir: &Utf8Path) -> Option<bool> {
        self.fs_cache
            .has_snapshots_dir_cached(dir, current_unix_time())
    }

    /// `project_dir` must be absolute (it is canonicalised if possible).
    pub fn new(project_dir: &Utf8Path) -> Self {
        let raw_project_dir = project_dir.to_owned();
        let (project_dir, project_dir_is_canonical) = match fast_canonicalize_utf8(project_dir) {
            Ok(canon) => (canon, true),
            Err(_) => (project_dir.to_owned(), false),
        };
        let node = std::env::var_os(NODE_ENV)
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "node".into());
        Self {
            project_dir,
            raw_project_dir,
            project_dir_is_canonical,
            node,
            js_plugin: None,
            fs_cache: Arc::new(VitestFsCacheSync::default()),
            #[cfg(unix)]
            explicit_xdg: Arc::new(ExplicitXdgSync::default()),
            #[cfg(unix)]
            git_vci_buckets: Arc::new(Mutex::new(None)),
            node_bin_cache: Arc::new(NodeBinCache::default()),
            bg_writer: Arc::new(BgCacheWriter::default()),
        }
    }

    /// Wait for any deferred background XDG probe-cache writes enqueued by
    /// this adapter to complete atomically on disk. Dropping the last clone of
    /// `VitestAdapter` also flushes and joins automatically.
    pub fn flush_cache_writes(&self) {
        self.bg_writer.flush();
    }

    /// Use this `@vci/vitest` package directory instead of looking it up.
    pub fn with_js_plugin(mut self, dir: impl Into<Utf8PathBuf>) -> Self {
        self.js_plugin = Some(dir.into());
        if let Ok(mut guard) = self.fs_cache.lock() {
            guard.plugin = None;
        }
        self
    }

    /// Resolve enclosing git repository `(root, raw_root)` without probing
    /// `.git/commondir` on standard repos. Negative results are never cached so
    /// deferred `git init` is still observed.
    fn cached_git_root(&self) -> Option<(Utf8PathBuf, Utf8PathBuf)> {
        let Ok(mut guard) = self.fs_cache.lock() else {
            return find_git_root_probe_from_canonical(
                &self.project_dir,
                self.project_dir_is_canonical,
            )
            .map(|p| {
                let (r, raw) = p.roots();
                (r.to_owned(), raw.to_owned())
            });
        };
        loop {
            if let Some(ref probe) = guard.git_root_probe {
                let (r, raw) = probe.roots();
                return Some((r.to_owned(), raw.to_owned()));
            }
            if guard.git_repo_in_flight {
                guard.waiters += 1;
                guard = match self.fs_cache.notify.wait(guard) {
                    Ok(mut g) => {
                        g.waiters = g.waiters.saturating_sub(1);
                        g
                    }
                    Err(_) => {
                        return find_git_root_probe_from_canonical(
                            &self.project_dir,
                            self.project_dir_is_canonical,
                        )
                        .map(|p| {
                            let (r, raw) = p.roots();
                            (r.to_owned(), raw.to_owned())
                        });
                    }
                };
                if let Some(ref probe) = guard.git_root_probe {
                    let (r, raw) = probe.roots();
                    return Some((r.to_owned(), raw.to_owned()));
                }
                if !guard.git_repo_in_flight {
                    return None;
                }
                continue;
            }
            guard.git_repo_in_flight = true;
            drop(guard);
            break;
        }
        struct GitRepoInFlight<'a>(&'a VitestFsCacheSync);
        impl Drop for GitRepoInFlight<'_> {
            fn drop(&mut self) {
                if let Ok(mut guard) = self.0.lock() {
                    guard.git_repo_in_flight = false;
                    if guard.waiters > 0 {
                        self.0.notify.notify_all();
                    }
                }
            }
        }
        let _in_flight = GitRepoInFlight(&self.fs_cache);
        let probe =
            find_git_root_probe_from_canonical(&self.project_dir, self.project_dir_is_canonical)?;
        let roots = {
            let (r, raw) = probe.roots();
            (r.to_owned(), raw.to_owned())
        };
        if let Ok(mut guard) = self.fs_cache.lock()
            && !matches!(guard.git_root_probe, Some(GitRootProbe::Resolved(_)))
        {
            guard.git_root_probe = Some(probe);
        }
        Some(roots)
    }

    fn cached_git_repo(&self) -> Option<GitRepo> {
        let Ok(mut guard) = self.fs_cache.lock() else {
            return find_git_repo_from_canonical(&self.project_dir, self.project_dir_is_canonical);
        };
        let mut pending_root: Option<Utf8PathBuf> = None;
        loop {
            match guard.git_root_probe {
                Some(GitRootProbe::Resolved(ref repo)) => return Some(repo.clone()),
                Some(GitRootProbe::PendingCommonDir { ref root }) if !guard.git_repo_in_flight => {
                    pending_root = Some(root.clone());
                    guard.git_repo_in_flight = true;
                    drop(guard);
                    break;
                }
                _ if guard.git_repo_in_flight => {
                    guard.waiters += 1;
                    guard = match self.fs_cache.notify.wait(guard) {
                        Ok(mut g) => {
                            g.waiters = g.waiters.saturating_sub(1);
                            g
                        }
                        Err(_) => {
                            return find_git_repo_from_canonical(
                                &self.project_dir,
                                self.project_dir_is_canonical,
                            );
                        }
                    };
                    if let Some(GitRootProbe::Resolved(ref repo)) = guard.git_root_probe {
                        return Some(repo.clone());
                    }
                    // Previous in-flight probe found no `.git`; do not cache
                    // negative results so deferred `git init` is still observed.
                    if !guard.git_repo_in_flight && guard.git_root_probe.is_none() {
                        return None;
                    }
                    continue;
                }
                _ => {
                    guard.git_repo_in_flight = true;
                    drop(guard);
                    break;
                }
            }
        }
        struct GitRepoInFlight<'a>(&'a VitestFsCacheSync);
        impl Drop for GitRepoInFlight<'_> {
            fn drop(&mut self) {
                if let Ok(mut guard) = self.0.lock() {
                    guard.git_repo_in_flight = false;
                    if guard.waiters > 0 {
                        self.0.notify.notify_all();
                    }
                }
            }
        }
        let _in_flight = GitRepoInFlight(&self.fs_cache);
        let repo = match pending_root {
            Some(root) => resolve_git_repo_from_pending(&self.project_dir, &root)?,
            None => find_git_repo_from_canonical(&self.project_dir, self.project_dir_is_canonical)?,
        };
        if let Ok(mut guard) = self.fs_cache.lock() {
            guard.git_root_probe = Some(GitRootProbe::Resolved(repo.clone()));
        }
        Some(repo)
    }

    fn cached_raw_git_repo(&self) -> Option<GitRepo> {
        if self.raw_project_dir == self.project_dir {
            return None;
        }
        let Ok(guard) = self.fs_cache.lock() else {
            return find_git_repo(&self.raw_project_dir);
        };
        if let Some(ref repo) = guard.raw_git_repo {
            return Some(repo.clone());
        }
        drop(guard);
        let repo = find_git_repo(&self.raw_project_dir)?;
        if let Ok(mut guard) = self.fs_cache.lock() {
            guard.raw_git_repo = Some(repo.clone());
        }
        Some(repo)
    }

    fn cached_stop_root(&self) -> Utf8PathBuf {
        if let Some((_, raw_root)) = self.cached_git_root()
            && self.project_dir.starts_with(&raw_root)
        {
            return raw_root;
        }
        stop_root_for(&self.project_dir)
    }

    fn node_elf_cache_dirs_for_read_with_fallback(
        &self,
        env: &ChildEnv,
        canonical_node: &Path,
    ) -> (Vec<Utf8PathBuf>, Option<LazyGitFallback>) {
        if !cfg!(unix) || probe_cache_disabled(env, VITEST_PROBE_CACHE_ENV) {
            return (Vec::new(), None);
        }
        let stop_root = self.cached_stop_root();
        let portable = !is_canonical_inside_clone(
            canonical_node,
            &self.project_dir,
            &self.raw_project_dir,
            &stop_root,
        );
        self.cache_dirs_for_read_with_fallback(env, NODE_ELF_CACHE_BUCKET, portable)
    }

    fn node_elf_cache_dirs_for_write(
        &self,
        env: &ChildEnv,
        canonical_node: &Path,
    ) -> Vec<Utf8PathBuf> {
        if !cfg!(unix) || probe_cache_disabled(env, VITEST_PROBE_CACHE_ENV) {
            return Vec::new();
        }
        let stop_root = self.cached_stop_root();
        let portable = !is_canonical_inside_clone(
            canonical_node,
            &self.project_dir,
            &self.raw_project_dir,
            &stop_root,
        );
        self.cache_dirs_for(env, NODE_ELF_CACHE_BUCKET, portable)
    }

    fn current_snapshot_wave(&self) -> Option<u64> {
        self.fs_cache.lock().ok().and_then(|g| g.current_wave())
    }

    #[cfg(unix)]
    fn current_bucket_wave(&self) -> Option<u64> {
        self.fs_cache
            .lock()
            .ok()
            .and_then(|g| g.current_bucket_wave())
    }

    fn git_vci_bucket_is_readable_dir(&self, bucket_dir: &Utf8Path) -> bool {
        #[cfg(unix)]
        if let Some(wave) = self.current_bucket_wave()
            && let (Some(parent), Some(bucket_name)) = (bucket_dir.parent(), bucket_dir.file_name())
            && let Ok(mut guard) = self.git_vci_buckets.lock()
        {
            let scan = match guard.as_ref() {
                Some(cached) if cached.wave == wave => cached.scan,
                _ => {
                    let fresh = scan_bucket_parent_dir(parent.as_std_path());
                    *guard = Some(CachedBucketDirSnapshot { wave, scan: fresh });
                    fresh
                }
            };
            return match scan.entry_state(bucket_name) {
                None | Some(BucketEntryState::Missing | BucketEntryState::NonDirOrSymlink) => false,
                Some(BucketEntryState::Dir) => true,
                Some(BucketEntryState::Unknown) => lstat_fast(bucket_dir.as_std_path())
                    .is_ok_and(|m| !m.is_symlink() && m.is_dir()),
            };
        }
        lstat_fast(bucket_dir.as_std_path()).is_ok_and(|m| !m.is_symlink() && m.is_dir())
    }

    fn resolve_lazy_git_fallback(&self, fb: &LazyGitFallback) -> Option<Utf8PathBuf> {
        let LazyGitFallback::RepoBucket(bucket) = fb;
        let repo = self.cached_git_repo()?;
        Some(if bucket.is_empty() {
            repo.common_dir.join("vci")
        } else {
            repo.common_dir.join("vci").join(bucket)
        })
    }

    fn with_git_fallback_write_dir(
        &self,
        mut dirs: Vec<Utf8PathBuf>,
        bucket: &str,
    ) -> Vec<Utf8PathBuf> {
        if let Some(repo) = self.cached_git_repo() {
            let git_bucket = if bucket.is_empty() {
                repo.common_dir.join("vci")
            } else {
                repo.common_dir.join("vci").join(bucket)
            };
            if !dirs.contains(&git_bucket) {
                dirs.push(git_bucket);
            }
        }
        dirs
    }

    fn read_checked_cache_with_git_fallback<T: for<'de> Deserialize<'de>>(
        &self,
        primary_dirs: &[Utf8PathBuf],
        lazy_fallback: Option<&LazyGitFallback>,
        key: &str,
    ) -> Option<T> {
        if !primary_dirs.is_empty()
            && let Some(hit) = read_checked_cache_fast::<T>(primary_dirs, key)
        {
            return Some(hit);
        }
        if let Some(fb) = lazy_fallback
            && let Some(fb_dir) = self.resolve_lazy_git_fallback(fb)
            && !primary_dirs.contains(&fb_dir)
            && self.git_vci_bucket_is_readable_dir(&fb_dir)
        {
            return read_checked_cache_fast::<T>(std::slice::from_ref(&fb_dir), key);
        }
        None
    }

    fn cached_resolve_node_bin_full(
        &self,
        env: &ChildEnv,
        now: Option<(i64, u32)>,
    ) -> Option<ResolvedNodeBin> {
        let wave = self.current_snapshot_wave();
        self.node_bin_cache
            .resolve(&self.node, env, now, wave, |canon, cache_key| {
                let (dirs, lazy_fb) = self.node_elf_cache_dirs_for_read_with_fallback(env, canon);
                if dirs.is_empty() && lazy_fb.is_none() {
                    return None;
                }
                self.read_checked_cache_with_git_fallback::<NodeElfCacheEntry>(
                    &dirs,
                    lazy_fb.as_ref(),
                    cache_key,
                )
            })
    }

    fn cached_resolve_node_bin(
        &self,
        env: &ChildEnv,
        now: Option<(i64, u32)>,
        want_file: bool,
    ) -> Option<ResolvedNodeBinTuple> {
        let resolved = self.cached_resolve_node_bin_full(env, now)?;
        if want_file {
            Some((resolved.identity, resolved.file, resolved.edges))
        } else {
            Some((resolved.identity, None, None))
        }
    }

    fn persist_node_elf_cache(
        &self,
        env: &ChildEnv,
        bin: &NativeBinaryIdentity,
        now: Option<(i64, u32)>,
        elf_probed: bool,
        elf_version: Option<String>,
    ) {
        if !cfg!(unix) || probe_cache_disabled(env, VITEST_PROBE_CACHE_ENV) {
            return;
        }
        let Some(now_ts) = now else {
            return;
        };
        if !stat_is_stable_for_cache(&bin.stat, now_ts) {
            return;
        }
        let canonical = Path::new(&bin.canonical_path);
        let dirs = self.node_elf_cache_dirs_for_write(env, canonical);
        if dirs.is_empty() {
            return;
        }
        let key = node_elf_cache_key(canonical);
        let entry = NodeElfCacheEntry {
            canonical_path: bin.canonical_path.clone(),
            stat: bin.stat.clone(),
            edge_sha256: bin.edge_sha256.clone(),
            stable_at_write: true,
            elf_probed,
            elf_version: elf_version.clone(),
        };
        self.node_bin_cache.record_elf_probe(
            &bin.canonical_path,
            &bin.stat,
            elf_probed,
            elf_version,
        );
        self.bg_writer.enqueue(BgWriteJob {
            bucket: NODE_ELF_CACHE_BUCKET,
            dirs,
            key,
            payload: BgWritePayload::NodeElf(entry),
        });
    }

    fn ensure_stat_memo_loaded(&self, env: &ChildEnv) {
        if !cfg!(unix) || probe_cache_disabled(env, VITEST_PROBE_CACHE_ENV) {
            return;
        }
        let Ok(mut guard) = self.fs_cache.lock() else {
            return;
        };
        loop {
            if guard.stat_memo_loaded {
                return;
            }
            if guard.stat_memo_in_flight {
                guard.waiters += 1;
                guard = match self.fs_cache.notify.wait(guard) {
                    Ok(mut g) => {
                        g.waiters = g.waiters.saturating_sub(1);
                        g
                    }
                    Err(_) => return,
                };
                continue;
            }
            guard.stat_memo_in_flight = true;
            drop(guard);
            break;
        }
        struct StatMemoLoadGuard<'a>(&'a VitestFsCacheSync);
        impl Drop for StatMemoLoadGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut guard) = self.0.lock() {
                    guard.stat_memo_in_flight = false;
                    guard.stat_memo_loaded = true;
                    if guard.waiters > 0 {
                        self.0.notify.notify_all();
                    }
                }
            }
        }
        let _load_guard = StatMemoLoadGuard(&self.fs_cache);

        let (dirs, lazy_fb) =
            self.vitest_xdg_cache_dirs_for_read_with_fallback(env, VITEST_STAT_MEMO_BUCKET);
        if dirs.is_empty() && lazy_fb.is_none() {
            return;
        }
        let key = vitest_stat_memo_key(&self.project_dir);
        let Some(memo) = self.read_checked_cache_with_git_fallback::<VitestProjectStatMemo>(
            &dirs,
            lazy_fb.as_ref(),
            &key,
        ) else {
            return;
        };
        let mut bridge_utf8 = Vec::new();
        let mut bridge_dirs = Vec::new();
        if let Ok(mut guard) = self.fs_cache.lock() {
            for (path_str, f) in memo.files {
                let pb = PathBuf::from(path_str);
                if let Some(text) = f.small_utf8.as_ref() {
                    bridge_utf8.push((pb.clone(), f.stat.clone(), text.clone()));
                }
                guard.files.entry(pb).or_insert_with(|| CachedFileEntry {
                    stat: f.stat,
                    check: PortableFileCheck::File {
                        symlink_target: None,
                        sha256: f.sha256,
                    },
                    bytes: f.small_utf8.map(String::into_bytes),
                    verified_wave: None,
                });
            }
            for (path_str, nm) in memo.node_modules {
                let pb = PathBuf::from(path_str);
                guard
                    .node_modules
                    .entry(pb)
                    .or_insert_with(|| CachedNodeModulesEntry {
                        stat: nm.stat,
                        digest: nm.digest,
                        sentinel_mask: nm.sentinel_mask,
                        verified_wave: None,
                    });
            }
            for (path_str, d) in memo.dirs {
                if d.entries.len() > MAX_STAT_MEMO_DIR_ENTRIES {
                    continue;
                }
                let mut decoded = Vec::with_capacity(d.entries.len());
                let mut valid = true;
                for (name, tag) in d.entries {
                    match tag {
                        0 => decoded.push((name, CachedEntryKind::File)),
                        1 => decoded.push((name, CachedEntryKind::Dir)),
                        _ => {
                            valid = false;
                            break;
                        }
                    }
                }
                if !valid {
                    continue;
                }
                let pb = PathBuf::from(path_str);
                bridge_dirs.push((pb.clone(), d.stat.clone(), decoded.clone()));
                guard.dirs.entry(pb).or_insert_with(|| CachedDirEntry {
                    stat: d.stat,
                    entries: decoded,
                    has_non_utf8: false,
                    verified_wave: None,
                });
            }
        }
        for (pb, stat, text) in bridge_utf8 {
            shared_fs_bridge::store_utf8(&pb, &stat, &text);
        }
        for (pb, stat, entries) in bridge_dirs {
            shared_fs_bridge::store_dir(&pb, &stat, &entries);
        }
    }

    fn flush_persistent_memos_if_idle(&self, env: &ChildEnv) {
        if !cfg!(unix) || probe_cache_disabled(env, VITEST_PROBE_CACHE_ENV) {
            return;
        }
        let Some(now_ts) = current_unix_time() else {
            return;
        };
        let (memo_opt, pending_node_elf) = {
            let Ok(mut guard) = self.fs_cache.lock() else {
                return;
            };
            if guard.active_snapshot_ops > 0 {
                return;
            }
            let pending_node_elf = guard.pending_node_elf_identity.take();
            let memo_opt = if guard.stat_memo_dirty {
                guard.stat_memo_dirty = false;
                let mut files = BTreeMap::new();
                for (path, entry) in &guard.files {
                    if files.len() >= MAX_STAT_MEMO_FILES {
                        break;
                    }
                    if !stat_is_stable_for_cache(&entry.stat, now_ts) {
                        continue;
                    }
                    let PortableFileCheck::File {
                        symlink_target: None,
                        sha256,
                    } = &entry.check
                    else {
                        continue;
                    };
                    let Some(path_str) = path.to_str() else {
                        continue;
                    };
                    let small_utf8 = entry
                        .bytes
                        .as_ref()
                        .filter(|b| b.len() <= MAX_STAT_MEMO_SMALL_UTF8)
                        .and_then(|b| std::str::from_utf8(b).ok())
                        .map(str::to_owned);
                    files.insert(
                        path_str.to_owned(),
                        VitestStatMemoFileEntry {
                            stat: entry.stat.clone(),
                            sha256: sha256.clone(),
                            small_utf8,
                        },
                    );
                }
                let mut node_modules = BTreeMap::new();
                for (path, entry) in &guard.node_modules {
                    if node_modules.len() >= MAX_STAT_MEMO_NODE_MODULES {
                        break;
                    }
                    if !stat_is_stable_for_cache(&entry.stat, now_ts) {
                        continue;
                    }
                    let Some(path_str) = path.to_str() else {
                        continue;
                    };
                    node_modules.insert(
                        path_str.to_owned(),
                        VitestStatMemoNodeModulesEntry {
                            stat: entry.stat.clone(),
                            digest: entry.digest.clone(),
                            sentinel_mask: entry.sentinel_mask,
                        },
                    );
                }
                let mut dirs = BTreeMap::new();
                for (path, entry) in &guard.dirs {
                    if dirs.len() >= MAX_STAT_MEMO_DIRS {
                        break;
                    }
                    if !stat_is_stable_for_cache(&entry.stat, now_ts)
                        || !dir_entries_persistable_in_stat_memo(entry)
                    {
                        continue;
                    }
                    let Some(path_str) = path.to_str() else {
                        continue;
                    };
                    let encoded = entry
                        .entries
                        .iter()
                        .map(|(name, kind)| {
                            let tag = match kind {
                                CachedEntryKind::File => 0u8,
                                CachedEntryKind::Dir => 1u8,
                                CachedEntryKind::Symlink | CachedEntryKind::Other => 2u8,
                            };
                            (name.clone(), tag)
                        })
                        .collect();
                    dirs.insert(
                        path_str.to_owned(),
                        VitestStatMemoDirEntry {
                            stat: entry.stat.clone(),
                            entries: encoded,
                        },
                    );
                }
                if files.is_empty() && node_modules.is_empty() && dirs.is_empty() {
                    None
                } else {
                    Some(VitestProjectStatMemo {
                        files,
                        node_modules,
                        dirs,
                    })
                }
            } else {
                None
            };
            (memo_opt, pending_node_elf)
        };

        let mut jobs: Vec<BgWriteJob> = Vec::with_capacity(2);
        if let Some(memo) = memo_opt {
            let dirs = self.vitest_xdg_cache_dirs(env, VITEST_STAT_MEMO_BUCKET);
            if !dirs.is_empty() {
                let key = vitest_stat_memo_key(&self.project_dir);
                jobs.push(BgWriteJob {
                    bucket: VITEST_STAT_MEMO_BUCKET,
                    dirs,
                    key,
                    payload: BgWritePayload::StatMemo(memo),
                });
            }
        }
        if let Some((bin, captured_now)) = pending_node_elf
            && self
                .node_bin_cache
                .needs_identity_persist(&bin.canonical_path, &bin.stat)
            && !probe_cache_disabled(env, VITEST_PROBE_CACHE_ENV)
            && stat_is_stable_for_cache(&bin.stat, captured_now)
        {
            let canonical = Path::new(&bin.canonical_path);
            let dirs = self.node_elf_cache_dirs_for_write(env, canonical);
            if !dirs.is_empty() {
                let key = node_elf_cache_key(canonical);
                let entry = NodeElfCacheEntry {
                    canonical_path: bin.canonical_path.clone(),
                    stat: bin.stat.clone(),
                    edge_sha256: bin.edge_sha256.clone(),
                    stable_at_write: true,
                    elf_probed: false,
                    elf_version: None,
                };
                self.node_bin_cache
                    .record_elf_probe(&bin.canonical_path, &bin.stat, false, None);
                jobs.push(BgWriteJob {
                    bucket: NODE_ELF_CACHE_BUCKET,
                    dirs,
                    key,
                    payload: BgWritePayload::NodeElf(entry),
                });
            }
        }
        if !jobs.is_empty() {
            self.bg_writer.enqueue_many(jobs);
        }
    }

    fn record_pending_node_elf_identity(
        &self,
        bin: &NativeBinaryIdentity,
        now: (i64, u32),
        from_xdg_hit: bool,
    ) {
        if !from_xdg_hit
            && stat_is_stable_for_cache(&bin.stat, now)
            && let Ok(mut guard) = self.fs_cache.lock()
        {
            guard.pending_node_elf_identity = Some((bin.clone(), now));
        }
    }

    fn begin_snapshot_op<'a>(&'a self, env: &'a ChildEnv) -> SnapshotOpGuard<'a> {
        if let Ok(mut guard) = self.fs_cache.lock() {
            if guard.active_snapshot_ops == 0 {
                guard.snapshot_generation = guard.snapshot_generation.wrapping_add(1).max(1);
                guard.flushing_snapshot_wave = false;
            }
            guard.active_snapshot_ops += 1;
        }
        SnapshotOpGuard { adapter: self, env }
    }

    fn cached_plugin(&self) -> Result<(Utf8PathBuf, Utf8PathBuf, Utf8PathBuf), AdapterError> {
        let env_override = if self.js_plugin.is_none() {
            std::env::var_os(JS_PLUGIN_ENV)
        } else {
            None
        };
        if let Ok(guard) = self.fs_cache.lock()
            && let Some(ref p) = guard.plugin
            && p.env_override == env_override
            && is_file_fast(p.index.as_std_path())
            && is_file_fast(p.main_preload.as_std_path())
        {
            return Ok((
                p.plugin_dir.clone(),
                p.index.clone(),
                p.main_preload.clone(),
            ));
        }
        let plugin_dir = match &self.js_plugin {
            Some(p) => canonicalize_utf8_cached(p).unwrap_or_else(|_| p.clone()),
            None => find_js_plugin(&self.project_dir)?,
        };
        let (index, main_preload) = resolve_plugin_modules(&plugin_dir)?;
        if let Ok(mut guard) = self.fs_cache.lock() {
            guard.plugin = Some(CachedPlugin {
                env_override,
                plugin_dir: plugin_dir.clone(),
                index: index.clone(),
                main_preload: main_preload.clone(),
            });
        }
        Ok((plugin_dir, index, main_preload))
    }

    fn with_ext_roots<R>(&self, env: &ChildEnv, f: impl FnOnce(&ExternalCacheRoots) -> R) -> R {
        let synth = self.cache_env_for(env);
        let eff = synth.as_ref().unwrap_or(env);
        let xdg = env_var_pub(eff, "XDG_CACHE_HOME");
        let home = env_var_pub(eff, "HOME");
        #[cfg(windows)]
        let local_app_data = env_var_pub(eff, "LOCALAPPDATA");

        let matches_cached = |cached: &CachedExternalRoots| -> bool {
            #[cfg(windows)]
            let win_ok = cached.local_app_data == local_app_data;
            #[cfg(not(windows))]
            let win_ok = true;
            cached.xdg == xdg && cached.home == home && win_ok
        };

        let mut claim_in_flight = false;
        if let Ok(mut guard) = self.fs_cache.lock() {
            loop {
                if let Some(ref cached) = guard.ext_roots
                    && matches_cached(cached)
                {
                    return f(&cached.roots);
                }
                if guard.ext_roots_in_flight {
                    guard.waiters += 1;
                    let Ok(mut next) = self.fs_cache.notify.wait(guard) else {
                        break;
                    };
                    next.waiters = next.waiters.saturating_sub(1);
                    guard = next;
                    continue;
                }
                guard.ext_roots_in_flight = true;
                claim_in_flight = true;
                break;
            }
        }
        struct ExtRootsInFlight<'a>(&'a VitestFsCacheSync, bool);
        impl Drop for ExtRootsInFlight<'_> {
            fn drop(&mut self) {
                if self.1
                    && let Ok(mut guard) = self.0.lock()
                {
                    guard.ext_roots_in_flight = false;
                    if guard.waiters > 0 {
                        self.0.notify.notify_all();
                    }
                }
            }
        }
        let _in_flight = ExtRootsInFlight(&self.fs_cache, claim_in_flight);

        let git_repo = self.cached_git_repo();
        let raw_git_repo = if self.raw_project_dir == self.project_dir {
            git_repo.clone()
        } else {
            self.cached_raw_git_repo()
        };
        let roots = ExternalCacheRoots::resolve(
            &self.project_dir,
            &self.raw_project_dir,
            git_repo.as_ref(),
            raw_git_repo.as_ref(),
            eff,
        );
        let res = f(&roots);
        // Only cache `ExternalCacheRoots` when a git repo is already present so
        // creating `.git` later on a non-git tempdir is observed immediately.
        if git_repo.is_some()
            && let Ok(mut guard) = self.fs_cache.lock()
        {
            guard.ext_roots = Some(CachedExternalRoots {
                xdg,
                home,
                #[cfg(windows)]
                local_app_data,
                roots,
            });
        }
        res
    }

    fn vitest_bin(&self) -> Result<Utf8PathBuf, AdapterError> {
        if let Some(snap) = self.fs_cache.active_probe_snapshot_for(&self.project_dir)
            && let Some(dir) = snap.vitest_pj_path.parent()
        {
            let cand = dir.join("vitest.mjs");
            let cached_present = self
                .fs_cache
                .lock()
                .ok()
                .and_then(|g| {
                    let wave = g.current_wave()?;
                    let ent = g.files.get(cand.as_std_path())?;
                    (ent.verified_wave == Some(wave)
                        && !matches!(ent.check, PortableFileCheck::Absent))
                    .then_some(true)
                })
                .unwrap_or(false);
            if cached_present || exists_fast(cand.as_std_path()) {
                return Ok(cand);
            }
        }
        walk_up_find(&self.project_dir, "node_modules/vitest/vitest.mjs").ok_or_else(|| {
            AdapterError::NotFound(format!(
                "vitest is not installed (no node_modules/vitest/vitest.mjs above {})",
                self.project_dir
            ))
        })
    }

    fn node_cmd(&self) -> Command {
        let mut c = Command::new(&self.node);
        c.current_dir(&self.project_dir);
        c
    }

    /// Write the wrapper config into `dir`; returns its path.
    pub fn write_wrapper(
        &self,
        plugin_dir: &Utf8Path,
        dir: &Utf8Path,
    ) -> Result<Utf8PathBuf, AdapterError> {
        let index = index_module(plugin_dir)?;
        self.write_wrapper_with_index(&index, dir)
    }

    fn write_wrapper_with_index(
        &self,
        index: &Utf8Path,
        dir: &Utf8Path,
    ) -> Result<Utf8PathBuf, AdapterError> {
        let _s = vci_core::span!(info, "vci.adapter.write_wrapper", adapter = "vitest");
        let index_url = path_to_file_url(index);
        let config_file = find_user_config(&self.project_dir);
        let out_file = if dir.is_absolute() {
            dir.join("vitest.config.vci.mjs")
        } else {
            Utf8PathBuf::from_path_buf(std::env::current_dir()?)
                .map_err(|p| AdapterError::NotFound(format!("non-UTF-8 cwd {p:?}")))?
                .join(dir)
                .join("vitest.config.vci.mjs")
        };
        if let Some(parent) = out_file.parent() {
            create_dir_all_no_statx(parent.as_std_path())?;
        }
        let source = render_wrapper_source(&self.project_dir, config_file.as_deref(), &index_url)?;
        std::fs::write(&out_file, source)?;
        Ok(out_file)
    }

    fn cache_env_for(&self, env: &ChildEnv) -> Option<ChildEnv> {
        if env.is_some()
            && env_var_pub(env, "XDG_CACHE_HOME").is_none()
            && let Some(host_xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty())
        {
            let mut vars = vec![(OsString::from("XDG_CACHE_HOME"), host_xdg)];
            if let Some(home) = env_var_pub(env, "HOME").or_else(|| std::env::var_os("HOME")) {
                vars.push((OsString::from("HOME"), home));
            }
            #[cfg(windows)]
            if let Some(local) =
                env_var_pub(env, "LOCALAPPDATA").or_else(|| std::env::var_os("LOCALAPPDATA"))
            {
                vars.push((OsString::from("LOCALAPPDATA"), local));
            }
            return Some(Some(vars));
        }
        None
    }

    #[cfg(unix)]
    fn try_explicit_xdg_cache_dirs_rw(
        &self,
        env: &ChildEnv,
        bucket: &str,
        include_git_write_dir: bool,
    ) -> Option<(Vec<Utf8PathBuf>, Vec<Utf8PathBuf>, Option<LazyGitFallback>)> {
        let synth = self.cache_env_for(env);
        let eff = synth.as_ref().unwrap_or(env);
        let xdg_os = env_var_pub(eff, "XDG_CACHE_HOME")?;
        if xdg_os.is_empty() {
            return None;
        }
        let xdg_pb = PathBuf::from(&xdg_os);
        if !xdg_pb.is_absolute() {
            return None;
        }
        let xdg_root = Utf8PathBuf::from_path_buf(xdg_pb).ok()?;

        let wave = self.current_bucket_wave();
        let mut read_dirs = Vec::with_capacity(1);
        let mut write_dirs = Vec::with_capacity(2);
        let mut resolved_from_scan = false;

        // Lock-free-during-I/O singleflight for `XDG_CACHE_HOME/vci`
        // validation + bucket directory scan.
        struct XdgInFlightGuard<'a>(&'a ExplicitXdgSync);
        impl Drop for XdgInFlightGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut g) = self.0.state.lock() {
                    g.in_flight = false;
                    if g.waiters > 0 {
                        self.0.notify.notify_all();
                    }
                }
            }
        }

        let (vci_dir, vci_dir_existed, wave_scan) = {
            let mut in_flight_guard: Option<XdgInFlightGuard<'_>> = None;
            let mut reuse_existing: Option<(Utf8PathBuf, bool)> = None;
            let mut cached_hit: Option<(Option<Utf8PathBuf>, bool, Option<BucketDirScan>)> = None;

            {
                let mut guard = self
                    .explicit_xdg
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                loop {
                    if let Some(cached_xdg) = guard.cached.as_ref().filter(|c| c.raw_xdg == xdg_os)
                    {
                        match cached_xdg.vci_dir.as_ref() {
                            None => {
                                cached_hit = Some((None, false, None));
                                break;
                            }
                            Some(vci_dir) => {
                                if !bucket.is_empty()
                                    && let Some(w) = wave
                                {
                                    if let Some(snap) = cached_xdg.bucket_scan
                                        && snap.wave == w
                                    {
                                        cached_hit = Some((
                                            Some(vci_dir.clone()),
                                            cached_xdg.vci_dir_existed,
                                            Some(snap.scan),
                                        ));
                                        break;
                                    }
                                    if guard.in_flight {
                                        guard.waiters += 1;
                                        guard = self
                                            .explicit_xdg
                                            .notify
                                            .wait(guard)
                                            .unwrap_or_else(|e| e.into_inner());
                                        guard.waiters = guard.waiters.saturating_sub(1);
                                        continue;
                                    }
                                    let vci_dir_owned = vci_dir.clone();
                                    let existed = cached_xdg.vci_dir_existed;
                                    guard.in_flight = true;
                                    in_flight_guard = Some(XdgInFlightGuard(&self.explicit_xdg));
                                    reuse_existing = Some((vci_dir_owned, existed));
                                    break;
                                }
                                cached_hit =
                                    Some((Some(vci_dir.clone()), cached_xdg.vci_dir_existed, None));
                                break;
                            }
                        }
                    }
                    if guard.in_flight {
                        guard.waiters += 1;
                        guard = self
                            .explicit_xdg
                            .notify
                            .wait(guard)
                            .unwrap_or_else(|e| e.into_inner());
                        guard.waiters = guard.waiters.saturating_sub(1);
                        continue;
                    }
                    guard.in_flight = true;
                    in_flight_guard = Some(XdgInFlightGuard(&self.explicit_xdg));
                    break;
                }
            }

            if let Some((validated, existed, scan)) = cached_hit {
                (validated?, existed, scan)
            } else if let Some((vci_dir_owned, existed)) = reuse_existing {
                let fresh = scan_bucket_parent_dir(vci_dir_owned.as_std_path());
                if let Some(w) = wave
                    && let Ok(mut guard) = self.explicit_xdg.state.lock()
                    && let Some(cached_xdg) = guard.cached.as_mut().filter(|c| c.raw_xdg == xdg_os)
                {
                    cached_xdg.bucket_scan = Some(CachedBucketDirSnapshot {
                        wave: w,
                        scan: fresh,
                    });
                }
                drop(in_flight_guard);
                (vci_dir_owned, existed, Some(fresh))
            } else {
                // Full cold XDG validation + single-pass bucket scan performed
                // completely outside the `explicit_xdg` lock.
                let git_root = self.cached_git_root();
                let stop_root = self.cached_stop_root();
                let vci_dir = xdg_root.join("vci");
                let inside_lexical = vci_dir.starts_with(&self.project_dir)
                    || vci_dir.starts_with(&self.raw_project_dir)
                    || vci_dir.starts_with(&stop_root)
                    || git_root
                        .as_ref()
                        .is_some_and(|(r, raw)| vci_dir.starts_with(r) || vci_dir.starts_with(raw));
                let want_scan = wave.is_some() && !bucket.is_empty();
                let mut validated: Option<Utf8PathBuf> = None;
                let mut existed = false;
                let mut initial_scan_raw: Option<BucketDirScan> = None;

                if !inside_lexical {
                    #[cfg(target_os = "linux")]
                    let linux_outcome = Some(open_and_scan_vci_dir_linux(&vci_dir, want_scan));
                    #[cfg(not(target_os = "linux"))]
                    let linux_outcome: Option<()> = None;

                    #[cfg(target_os = "linux")]
                    match linux_outcome {
                        Some(OpenVciDirOutcome::Opened { canonical, scan }) => {
                            let inside_canon = is_canonical_inside_clone(
                                canonical.as_std_path(),
                                &self.project_dir,
                                &self.raw_project_dir,
                                &stop_root,
                            ) || git_root.as_ref().is_some_and(|(r, raw)| {
                                canonical.starts_with(r) || canonical.starts_with(raw)
                            });
                            if !inside_canon {
                                validated = Some(vci_dir);
                                existed = true;
                                initial_scan_raw = scan;
                            }
                        }
                        Some(OpenVciDirOutcome::InvalidParent) => {
                            validated = Some(vci_dir);
                            existed = false;
                            initial_scan_raw = Some(BucketDirScan::InvalidParent);
                        }
                        Some(OpenVciDirOutcome::NotFound) | None => {
                            let mut tail: Vec<&str> = Vec::new();
                            let mut cur = vci_dir.as_path();
                            let mut base_canon = None;
                            while let (Some(parent), Some(name)) = (cur.parent(), cur.file_name()) {
                                tail.push(name);
                                if let Ok(canon) = fast_canonicalize_utf8(parent) {
                                    base_canon = Some(canon);
                                    break;
                                }
                                cur = parent;
                            }
                            if let Some(mut resolved) = base_canon {
                                for seg in tail.into_iter().rev() {
                                    resolved.push(seg);
                                }
                                let inside_canon = is_canonical_inside_clone(
                                    resolved.as_std_path(),
                                    &self.project_dir,
                                    &self.raw_project_dir,
                                    &stop_root,
                                ) || git_root.as_ref().is_some_and(
                                    |(r, raw)| resolved.starts_with(r) || resolved.starts_with(raw),
                                );
                                if !inside_canon {
                                    validated = Some(vci_dir);
                                    existed = false;
                                    if want_scan {
                                        initial_scan_raw = Some(BucketDirScan::Absent);
                                    }
                                }
                            } else {
                                drop(in_flight_guard);
                                return None;
                            }
                        }
                    }

                    #[cfg(not(target_os = "linux"))]
                    {
                        let _ = linux_outcome;
                        let (resolved, dir_existed) = match canonicalize_utf8_cached(&vci_dir) {
                            Ok(canon) => (Some(canon), true),
                            Err(_) => {
                                let mut tail: Vec<&str> = Vec::new();
                                let mut cur = vci_dir.as_path();
                                let mut base_canon = None;
                                while let (Some(parent), Some(name)) =
                                    (cur.parent(), cur.file_name())
                                {
                                    tail.push(name);
                                    if let Ok(canon) = canonicalize_utf8_cached(parent) {
                                        base_canon = Some(canon);
                                        break;
                                    }
                                    cur = parent;
                                }
                                let resolved = base_canon.map(|mut base| {
                                    for seg in tail.into_iter().rev() {
                                        base.push(seg);
                                    }
                                    base
                                });
                                (resolved, false)
                            }
                        };
                        let Some(resolved) = resolved else {
                            drop(in_flight_guard);
                            return None;
                        };
                        let inside_canon = is_canonical_inside_clone(
                            resolved.as_std_path(),
                            &self.project_dir,
                            &self.raw_project_dir,
                            &stop_root,
                        ) || git_root.as_ref().is_some_and(|(r, raw)| {
                            resolved.starts_with(r) || resolved.starts_with(raw)
                        });
                        if !inside_canon {
                            if want_scan {
                                initial_scan_raw =
                                    Some(scan_bucket_parent_dir(vci_dir.as_std_path()));
                            }
                            validated = Some(vci_dir);
                            existed = dir_existed;
                        }
                    }
                }

                let initial_scan = wave
                    .zip(initial_scan_raw)
                    .map(|(w, scan)| CachedBucketDirSnapshot { wave: w, scan });
                if git_root.is_some()
                    && let Ok(mut guard) = self.explicit_xdg.state.lock()
                {
                    guard.cached = Some(CachedExplicitXdg {
                        raw_xdg: xdg_os,
                        vci_dir: validated.clone(),
                        vci_dir_existed: existed,
                        bucket_scan: initial_scan,
                    });
                }
                drop(in_flight_guard);
                (validated?, existed, initial_scan_raw)
            }
        };

        if let Some(scan) = wave_scan
            && !bucket.is_empty()
        {
            let bucket_dir = vci_dir.join(bucket);
            match scan {
                BucketDirScan::InvalidParent => return None,
                BucketDirScan::Absent => {
                    write_dirs.push(bucket_dir);
                    resolved_from_scan = true;
                }
                BucketDirScan::Entries(_) => match scan.entry_state(bucket) {
                    Some(BucketEntryState::Dir) => {
                        read_dirs.push(bucket_dir.clone());
                        write_dirs.push(bucket_dir);
                        resolved_from_scan = true;
                    }
                    Some(BucketEntryState::NonDirOrSymlink) => return None,
                    Some(BucketEntryState::Missing) | None => {
                        write_dirs.push(bucket_dir);
                        resolved_from_scan = true;
                    }
                    Some(BucketEntryState::Unknown) => {}
                },
            }
        }

        if !resolved_from_scan {
            if !vci_dir_existed && lstat_fast(vci_dir.as_std_path()).is_ok_and(|m| m.is_symlink()) {
                return None;
            }
            if bucket.is_empty() {
                read_dirs.push(vci_dir.clone());
                write_dirs.push(vci_dir);
            } else {
                let bucket_dir = vci_dir.join(bucket);
                match lstat_fast(bucket_dir.as_std_path()) {
                    Ok(m) if m.is_symlink() => return None,
                    Ok(m) if m.is_dir() => {
                        read_dirs.push(bucket_dir.clone());
                        write_dirs.push(bucket_dir);
                    }
                    Ok(_) => return None,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        write_dirs.push(bucket_dir);
                    }
                    Err(_) => return None,
                }
            }
        }
        let mut lazy_git_fallback = None;
        if include_git_write_dir {
            if let Some(repo) = self.cached_git_repo() {
                let git_bucket = if bucket.is_empty() {
                    repo.common_dir.join("vci")
                } else {
                    repo.common_dir.join("vci").join(bucket)
                };
                if !write_dirs.contains(&git_bucket) {
                    write_dirs.push(git_bucket.clone());
                }
                if !read_dirs.contains(&git_bucket) {
                    lazy_git_fallback = Some(LazyGitFallback::RepoBucket(bucket.to_owned()));
                }
            }
        } else if self.cached_git_root().is_some() {
            lazy_git_fallback = Some(LazyGitFallback::RepoBucket(bucket.to_owned()));
        }
        Some((read_dirs, write_dirs, lazy_git_fallback))
    }

    fn vitest_xdg_cache_dirs(&self, env: &ChildEnv, bucket: &str) -> Vec<Utf8PathBuf> {
        #[cfg(unix)]
        if let Some((_, write_dirs, _)) = self.try_explicit_xdg_cache_dirs_rw(env, bucket, true) {
            return write_dirs;
        }
        self.with_ext_roots(env, |r| r.xdg_first_dirs(bucket))
    }

    fn vitest_xdg_cache_dirs_for_read_with_fallback(
        &self,
        env: &ChildEnv,
        bucket: &str,
    ) -> (Vec<Utf8PathBuf>, Option<LazyGitFallback>) {
        #[cfg(unix)]
        if let Some((read_dirs, _, lazy_fb)) =
            self.try_explicit_xdg_cache_dirs_rw(env, bucket, false)
        {
            return (read_dirs, lazy_fb);
        }
        (self.with_ext_roots(env, |r| r.xdg_first_dirs(bucket)), None)
    }

    fn vitest_local_cache_dirs(&self, env: &ChildEnv, bucket: &str) -> Vec<Utf8PathBuf> {
        self.with_ext_roots(env, |r| r.probe_dirs(bucket))
    }

    fn cache_dirs_for(&self, env: &ChildEnv, bucket: &str, portable: bool) -> Vec<Utf8PathBuf> {
        if portable {
            self.vitest_xdg_cache_dirs(env, bucket)
        } else {
            self.vitest_local_cache_dirs(env, bucket)
        }
    }

    fn cache_dirs_for_read_with_fallback(
        &self,
        env: &ChildEnv,
        bucket: &str,
        portable: bool,
    ) -> (Vec<Utf8PathBuf>, Option<LazyGitFallback>) {
        if portable {
            self.vitest_xdg_cache_dirs_for_read_with_fallback(env, bucket)
        } else {
            (self.vitest_local_cache_dirs(env, bucket), None)
        }
    }

    fn cache_dirs_rw(
        &self,
        env: &ChildEnv,
        bucket: &str,
        portable: bool,
    ) -> (Vec<Utf8PathBuf>, Vec<Utf8PathBuf>, Option<LazyGitFallback>) {
        if portable {
            #[cfg(unix)]
            if let Some(triple) = self.try_explicit_xdg_cache_dirs_rw(env, bucket, false) {
                return triple;
            }
            let dirs = self.with_ext_roots(env, |r| r.xdg_first_dirs(bucket));
            (dirs.clone(), dirs, None)
        } else {
            let dirs = self.vitest_local_cache_dirs(env, bucket);
            (dirs.clone(), dirs, None)
        }
    }

    fn node_version_cache_ctx(
        &self,
        env: &ChildEnv,
        known_node_bin: Option<&NativeBinaryIdentity>,
    ) -> Option<NodeVersionCacheCtx> {
        if !cfg!(unix)
            || probe_cache_disabled(env, VITEST_PROBE_CACHE_ENV)
            || node_options_non_empty(env)
        {
            return None;
        }
        let now = current_unix_time()?;
        let node_bin = match known_node_bin {
            Some(bin) => bin.clone(),
            None => self.cached_resolve_node_bin(env, Some(now), false)?.0,
        };
        if !stat_is_stable_for_cache(&node_bin.stat, now) {
            return None;
        }
        let stop_root = self.cached_stop_root();
        let portable = !is_canonical_inside_clone(
            Path::new(&node_bin.canonical_path),
            &self.project_dir,
            &self.raw_project_dir,
            &stop_root,
        );
        let key = node_cache_key(&node_bin);
        let (read_dirs, write_dirs, lazy_fb) =
            self.cache_dirs_rw(env, VITEST_NODE_CACHE_BUCKET, portable);
        Some(NodeVersionCacheCtx {
            node_bin,
            key,
            read_dirs,
            write_dirs,
            lazy_fb,
        })
    }

    fn read_node_version_cache_from_ctx(
        &self,
        node_bin: &NativeBinaryIdentity,
        key: &str,
        dirs: &[Utf8PathBuf],
        lazy_fb: Option<&LazyGitFallback>,
    ) -> Option<String> {
        let entry: NodeVersionCacheEntry =
            self.read_checked_cache_with_git_fallback(dirs, lazy_fb, key)?;
        if !entry.stable_at_write || entry.node_bin != *node_bin {
            return None;
        }
        Some(entry.node_version)
    }

    fn write_node_version_cache_from_ctx(
        &self,
        node_bin: NativeBinaryIdentity,
        key: String,
        dirs: Vec<Utf8PathBuf>,
        node_version: &str,
    ) {
        let dirs = self.with_git_fallback_write_dir(dirs, VITEST_NODE_CACHE_BUCKET);
        let entry = NodeVersionCacheEntry {
            node_bin,
            stable_at_write: true,
            node_version: node_version.to_owned(),
        };
        self.bg_writer.enqueue(BgWriteJob {
            bucket: VITEST_NODE_CACHE_BUCKET,
            dirs,
            key,
            payload: BgWritePayload::NodeVersion(entry),
        });
    }

    /// Capture or reuse the shared wave-scoped project-level
    /// `VitestProbeSnapshot` (`stop_root`, `vitest/package.json`,
    /// `vite/package.json`, root directory snapshot, and ancestor
    /// `package.json` + lockfile checks). Coalesces concurrent calls within
    /// the same active snapshot wave via singleflight so `list_test_files` and
    /// `tool_versions_with_env` never duplicate probes, while strictly
    /// invalidating across waves so between-wave edits always re-stat live.
    fn capture_or_reuse_probe_snapshot(&self, now: (i64, u32)) -> Option<Arc<VitestProbeSnapshot>> {
        struct ProbeSnapInFlight<'a>(&'a VitestFsCacheSync);
        impl Drop for ProbeSnapInFlight<'_> {
            fn drop(&mut self) {
                if let Ok(mut guard) = self.0.lock() {
                    guard.probe_snapshot_in_flight = false;
                    if guard.probe_waiters > 0 {
                        self.0.probe_notify.notify_all();
                    }
                }
            }
        }

        let mut _in_flight: Option<ProbeSnapInFlight<'_>> = None;
        let wave = if let Ok(mut guard) = self.fs_cache.lock() {
            let current_wave = guard.current_wave();
            if let Some(w) = current_wave {
                loop {
                    if let Some(ref snap) = guard.probe_snapshot
                        && snap.wave == w
                    {
                        return Some(Arc::clone(snap));
                    }
                    if guard.probe_snapshot_in_flight {
                        guard.probe_waiters += 1;
                        guard = match self.fs_cache.probe_notify.wait(guard) {
                            Ok(mut g) => {
                                g.probe_waiters = g.probe_waiters.saturating_sub(1);
                                g
                            }
                            Err(_) => break,
                        };
                        continue;
                    }
                    guard.probe_snapshot_in_flight = true;
                    _in_flight = Some(ProbeSnapInFlight(&self.fs_cache));
                    break;
                }
            }
            current_wave
        } else {
            None
        };

        let stop_root = self.cached_stop_root();
        let project_rel = self
            .project_dir
            .strip_prefix(&stop_root)
            .ok()
            .map(Utf8Path::as_str)
            .unwrap_or("")
            .to_owned();
        let (vitest_pj_path, vitest_pj_bytes, vitest_pj_probes, vitest_pj_portable) =
            capture_walk_up_portable_cached(
                &self.project_dir,
                &self.raw_project_dir,
                &stop_root,
                "node_modules/vitest/package.json",
                Some(&self.fs_cache),
                Some(now),
            )?;
        let (vite_pj_path, vite_pj_bytes, vite_pj_probes, vite_pj_portable) =
            capture_vite_pj_portable_cached(
                &self.project_dir,
                &self.raw_project_dir,
                &stop_root,
                &vitest_pj_path,
                Some(&self.fs_cache),
                Some(now),
            )?;
        let (manifest_checks, _root_snap) = collect_manifest_checks_cached(
            &self.project_dir,
            &self.raw_project_dir,
            &stop_root,
            Some(&self.fs_cache),
            Some(now),
        )?;
        let snap = Arc::new(VitestProbeSnapshot {
            wave: wave.unwrap_or(0),
            project_dir: self.project_dir.clone(),
            stop_root,
            project_rel,
            vitest_pj_path,
            vitest_pj_bytes,
            vitest_pj_probes,
            vitest_pj_portable,
            vite_pj_path,
            vite_pj_bytes,
            vite_pj_probes,
            vite_pj_portable,
            manifest_checks,
        });
        if let Some(w) = wave
            && let Ok(mut guard) = self.fs_cache.lock()
            && guard.current_wave() == Some(w)
        {
            guard.probe_snapshot = Some(Arc::clone(&snap));
        }
        Some(snap)
    }

    fn capture_tools_snapshot(&self, env: &ChildEnv) -> Option<VitestToolsSnapshot> {
        if !cfg!(unix)
            || probe_cache_disabled(env, VITEST_PROBE_CACHE_ENV)
            || node_options_non_empty(env)
        {
            return None;
        }
        let now = current_unix_time()?;
        self.ensure_stat_memo_loaded(env);
        // Capture the shared project-level `VitestProbeSnapshot` BEFORE
        // resolving `node`: `list_test_files` runs concurrently and starts
        // with `cached_resolve_node_bin`, so staging the work in opposite
        // order overlaps both cores with zero singleflight `futex` stalls and
        // deduplicates every `$PATH` scan, `openat`, manifest, and package
        // check across both threads.
        let probe = self.capture_or_reuse_probe_snapshot(now)?;
        let resolved_node = self.cached_resolve_node_bin_full(env, Some(now))?;
        if !stat_is_stable_for_cache(&resolved_node.identity.stat, now) {
            return None;
        }
        self.record_pending_node_elf_identity(
            &resolved_node.identity,
            now,
            resolved_node.from_xdg_hit,
        );
        let node_bin = resolved_node.identity;
        let portable = probe.vitest_pj_portable
            && probe.vite_pj_portable
            && !is_canonical_inside_clone(
                Path::new(&node_bin.canonical_path),
                &self.project_dir,
                &self.raw_project_dir,
                &probe.stop_root,
            );
        let key = tools_cache_key(
            portable,
            &self.project_dir,
            &probe.stop_root,
            &probe.project_rel,
            &node_bin,
            &probe.vitest_pj_probes,
            &probe.vite_pj_probes,
            &probe.manifest_checks,
        );
        Some(VitestToolsSnapshot {
            key,
            portable,
            node_bin,
            node_file: resolved_node.file,
            node_edges: resolved_node.edges,
            node_cached_elf_version: resolved_node.cached_elf_version,
            vitest_pj_path: probe.vitest_pj_path.clone(),
            vitest_pj_bytes: probe.vitest_pj_bytes.clone(),
            vite_pj_path: probe.vite_pj_path.clone(),
            vite_pj_bytes: probe.vite_pj_bytes.clone(),
            vitest_pj_probes: probe.vitest_pj_probes.clone(),
            vite_pj_probes: probe.vite_pj_probes.clone(),
            manifest_checks: probe.manifest_checks.clone(),
        })
    }

    fn read_tools_cache(
        &self,
        dirs: &[Utf8PathBuf],
        lazy_fb: Option<&LazyGitFallback>,
        snap: &VitestToolsSnapshot,
    ) -> Option<ToolVersions> {
        let entry: VitestToolsCacheEntry =
            self.read_checked_cache_with_git_fallback(dirs, lazy_fb, &snap.key)?;
        if entry.portable != snap.portable
            || !entry.node_stable_at_write
            || entry.node_bin != snap.node_bin
            || entry.vitest_pj_probes != snap.vitest_pj_probes
            || entry.vite_pj_probes != snap.vite_pj_probes
            || entry.manifest_checks != snap.manifest_checks
        {
            return None;
        }
        Some(ToolVersions {
            node: entry.node,
            runner: entry.runner,
            bundler: entry.bundler,
            ..Default::default()
        })
    }

    fn write_tools_cache(
        &self,
        dirs: &[Utf8PathBuf],
        snap: &VitestToolsSnapshot,
        versions: &ToolVersions,
    ) {
        let dirs = self.with_git_fallback_write_dir(dirs.to_vec(), VITEST_TOOLS_CACHE_BUCKET);
        let entry = VitestToolsCacheEntry {
            portable: snap.portable,
            node_bin: snap.node_bin.clone(),
            node_stable_at_write: true,
            vitest_pj_probes: snap.vitest_pj_probes.clone(),
            vite_pj_probes: snap.vite_pj_probes.clone(),
            manifest_checks: snap.manifest_checks.clone(),
            node: versions.node.clone(),
            runner: versions.runner.clone(),
            bundler: versions.bundler.clone(),
        };
        self.bg_writer.enqueue(BgWriteJob {
            bucket: VITEST_TOOLS_CACHE_BUCKET,
            dirs,
            key: snap.key.clone(),
            payload: BgWritePayload::Tools(entry),
        });
    }

    fn capture_list_snapshot(&self, env: &ChildEnv) -> Option<VitestListSnapshot> {
        if !cfg!(unix)
            || probe_cache_disabled(env, VITEST_PROBE_CACHE_ENV)
            || node_options_loads_code(env)
        {
            return None;
        }
        let now = current_unix_time()?;
        let resolved_node = self.cached_resolve_node_bin_full(env, Some(now))?;
        if !stat_is_stable_for_cache(&resolved_node.identity.stat, now) {
            return None;
        }
        self.record_pending_node_elf_identity(
            &resolved_node.identity,
            now,
            resolved_node.from_xdg_hit,
        );
        self.ensure_stat_memo_loaded(env);
        let node_bin = resolved_node.identity;
        let stop_root = self.cached_stop_root();
        let (vitest_bin_path, vitest_bin_bytes, vitest_bin_probes, vitest_bin_portable) =
            capture_walk_up_portable_cached(
                &self.project_dir,
                &self.raw_project_dir,
                &stop_root,
                "node_modules/vitest/vitest.mjs",
                Some(&self.fs_cache),
                Some(now),
            )?;
        // Run list-specific directory walk and config/node_modules checks
        // BEFORE joining the shared `VitestProbeSnapshot`: `tool_versions`
        // concurrently builds `VitestProbeSnapshot` (`vitest/package.json`,
        // `vite/package.json`, `package.json`, lockfiles), so staging the
        // disjoint work first overlaps both cores and lets `list_test_files`
        // reuse the completed `VitestProbeSnapshot` without blocking.
        let (dir_checks, root_snap, static_walked_files) = capture_project_dir_checks_full(
            &self.project_dir,
            Some(&self.fs_cache),
            Some(now),
            None,
        )?;
        let (mut checks_map, static_user_config) =
            self.capture_list_file_checks_map(&stop_root, &root_snap, now)?;
        let probe = self.capture_or_reuse_probe_snapshot(now)?;
        let portable = !is_canonical_inside_clone(
            Path::new(&node_bin.canonical_path),
            &self.project_dir,
            &self.raw_project_dir,
            &probe.stop_root,
        ) && vitest_bin_portable
            && probe.vitest_pj_portable
            && probe.vite_pj_portable;
        for (pp, check) in &probe.manifest_checks {
            checks_map.insert(pp.clone(), check.clone());
        }
        let file_checks: PortableProbeList = checks_map.into_iter().collect();
        let key = list_cache_key(
            portable,
            &self.project_dir,
            &probe.stop_root,
            &probe.project_rel,
            &node_bin,
            &vitest_bin_probes,
            &probe.vitest_pj_probes,
            &probe.vite_pj_probes,
            &file_checks,
            &dir_checks,
            env,
        );
        Some(VitestListSnapshot {
            key,
            portable,
            node_bin,
            vitest_bin_path,
            vitest_bin_bytes,
            vitest_pj_path: probe.vitest_pj_path.clone(),
            vitest_pj_bytes: probe.vitest_pj_bytes.clone(),
            static_walked_files,
            static_user_config,
            vitest_bin_probes,
            vitest_pj_probes: probe.vitest_pj_probes.clone(),
            vite_pj_probes: probe.vite_pj_probes.clone(),
            file_checks,
            dir_checks,
        })
    }

    fn read_list_cache(
        &self,
        dirs: &[Utf8PathBuf],
        lazy_fb: Option<&LazyGitFallback>,
        snap: &VitestListSnapshot,
    ) -> Option<Vec<ListedFile>> {
        let entry: VitestListCacheEntry =
            self.read_checked_cache_with_git_fallback(dirs, lazy_fb, &snap.key)?;
        if entry.portable != snap.portable
            || !entry.node_stable_at_write
            || entry.node_bin != snap.node_bin
            || entry.vitest_bin_probes != snap.vitest_bin_probes
            || entry.vitest_pj_probes != snap.vitest_pj_probes
            || entry.vite_pj_probes != snap.vite_pj_probes
            || entry.file_checks != snap.file_checks
            || entry.dir_checks != snap.dir_checks
        {
            return None;
        }
        let walked_set: Option<BTreeSet<&str>> = snap
            .static_walked_files
            .as_ref()
            .map(|files| files.iter().map(|p| p.as_str()).collect());
        let mut out = Vec::with_capacity(entry.files.len());
        for f in entry.files {
            if !is_safe_rel_path(&f.rel) {
                return None;
            }
            let abs = self.project_dir.join(&f.rel);
            let exists_as_file = match walked_set {
                Some(ref set) => set.contains(f.rel.as_str()),
                None => is_file_fast(abs.as_std_path()),
            };
            if !exists_as_file {
                return None;
            }
            out.push(ListedFile {
                abs,
                project: f.project,
            });
        }
        Some(out)
    }

    fn write_list_cache(
        &self,
        dirs: &[Utf8PathBuf],
        snap: &VitestListSnapshot,
        files: &[ListedFile],
    ) {
        let walked_dirs: BTreeSet<&str> = snap
            .dir_checks
            .iter()
            .map(|d| d.rel_path.as_str())
            .collect();
        let mut cached_files = Vec::with_capacity(files.len());
        for f in files {
            let Ok(rel) = f.abs.strip_prefix(&self.project_dir) else {
                // Fail closed if Vitest listed a test file outside `project_dir`.
                return;
            };
            let rel_str = rel.as_str();
            if !is_safe_rel_path(rel_str) {
                return;
            }
            let parent_rel = rel.parent().map(Utf8Path::as_str).unwrap_or("");
            if !is_safe_rel_dir_path(parent_rel) || !walked_dirs.contains(parent_rel) {
                // Fail closed if Vitest listed a test file outside the walked tree
                // (e.g., sibling workspace package or inside node_modules).
                return;
            }
            cached_files.push(PortableListedFile {
                rel: rel_str.to_owned(),
                project: f.project.clone(),
            });
        }

        let dirs = self.with_git_fallback_write_dir(dirs.to_vec(), VITEST_LIST_CACHE_BUCKET);
        let entry = VitestListCacheEntry {
            portable: snap.portable,
            node_bin: snap.node_bin.clone(),
            node_stable_at_write: true,
            vitest_bin_probes: snap.vitest_bin_probes.clone(),
            vitest_pj_probes: snap.vitest_pj_probes.clone(),
            vite_pj_probes: snap.vite_pj_probes.clone(),
            file_checks: snap.file_checks.clone(),
            dir_checks: snap.dir_checks.clone(),
            files: cached_files,
        };
        self.bg_writer.enqueue(BgWriteJob {
            bucket: VITEST_LIST_CACHE_BUCKET,
            dirs,
            key: snap.key.clone(),
            payload: BgWritePayload::List(entry),
        });
    }

    fn capture_list_file_checks_map(
        &self,
        stop_root: &Utf8Path,
        root_snap: &CachedDirEntry,
        now: (i64, u32),
    ) -> Option<(PortableProbeMap, Option<Option<String>>)> {
        let mut checks: BTreeMap<PortablePath, PortableFileCheck> = BTreeMap::new();
        let mut tsconfigs: Vec<(Utf8PathBuf, Option<Vec<u8>>)> = Vec::new();

        // Ancestor tsconfigs, node_modules dirs & sentinels.
        for dir in ancestors_up_to(&self.project_dir, stop_root) {
            let owned_snap;
            let dir_snap = if dir == self.project_dir {
                Some(root_snap)
            } else {
                owned_snap =
                    read_dir_snapshot_cached(dir.as_std_path(), Some(&self.fs_cache), Some(now));
                owned_snap.as_ref()
            };
            {
                let rel = "tsconfig.json";
                let p = dir.join(rel);
                let pp = classify_portable_path(
                    &p,
                    &self.project_dir,
                    &self.raw_project_dir,
                    stop_root,
                )?;
                let is_proj_tsconfig = dir == self.project_dir;
                let (check, bytes) = if dir_snap.is_some_and(|s| !s.may_contain(rel)) {
                    (PortableFileCheck::Absent, None)
                } else {
                    capture_portable_file_check_cached(
                        p.as_std_path(),
                        &self.project_dir,
                        &self.raw_project_dir,
                        stop_root,
                        is_proj_tsconfig,
                        is_proj_tsconfig,
                        Some(&self.fs_cache),
                        Some(now),
                    )?
                };
                if is_proj_tsconfig && matches!(check, PortableFileCheck::File { .. }) {
                    tsconfigs.push((p, bytes));
                }
                checks.insert(pp, check);
            }

            let nm = dir.join("node_modules");
            let nm_pp =
                classify_portable_path(&nm, &self.project_dir, &self.raw_project_dir, stop_root)?;
            let (nm_check, nm_snap) = if dir_snap.is_some_and(|s| !s.may_contain("node_modules")) {
                (PortableFileCheck::Absent, None)
            } else {
                capture_node_modules_dir_check_cached(
                    nm.as_std_path(),
                    &self.project_dir,
                    &self.raw_project_dir,
                    stop_root,
                    Some(&self.fs_cache),
                    Some(now),
                )?
            };
            checks.insert(nm_pp, nm_check);

            for (idx, rel) in NODE_MODULES_SENTINELS.iter().enumerate() {
                let p = dir.join(rel);
                let pp = classify_portable_path(
                    &p,
                    &self.project_dir,
                    &self.raw_project_dir,
                    stop_root,
                )?;
                let check = if nm_snap
                    .as_ref()
                    .is_none_or(|s| !s.may_contain_sentinel(idx))
                {
                    PortableFileCheck::Absent
                } else {
                    capture_portable_file_check_cached(
                        p.as_std_path(),
                        &self.project_dir,
                        &self.raw_project_dir,
                        stop_root,
                        false,
                        false,
                        Some(&self.fs_cache),
                        Some(now),
                    )?
                    .0
                };
                checks.insert(pp, check);
            }
        }

        // Project-local Vitest, Vite, Workspace, and dotenv files.
        let mut active_js_configs: Vec<(Utf8PathBuf, Option<Vec<u8>>)> = Vec::new();
        let mut static_user_config: Option<Option<String>> = Some(None);
        for name in CONFIG_NAMES {
            let p = self.project_dir.join(name);
            let (check, bytes) = if !root_snap.may_contain(name) {
                (PortableFileCheck::Absent, None)
            } else {
                capture_portable_file_check_cached(
                    p.as_std_path(),
                    &self.project_dir,
                    &self.raw_project_dir,
                    stop_root,
                    true,
                    true,
                    Some(&self.fs_cache),
                    Some(now),
                )?
            };
            let exists = !matches!(check, PortableFileCheck::Absent);
            if exists && USER_CONFIG_NAMES.contains(name) {
                match (&check, &static_user_config) {
                    (
                        PortableFileCheck::File {
                            symlink_target: None,
                            ..
                        },
                        Some(None),
                    ) => {
                        let text = match bytes.as_deref() {
                            Some(b) => std::str::from_utf8(b).ok().map(str::to_owned),
                            None => read_cached_utf8_or_disk(
                                p.as_std_path(),
                                Some(&self.fs_cache),
                                Some(now),
                            ),
                        };
                        static_user_config = text.map(Some);
                    }
                    _ => {
                        static_user_config = None;
                    }
                }
            }
            checks.insert(PortablePath::ProjectRel((*name).to_owned()), check);
            if exists {
                if WORKSPACE_CONFIG_NAMES.contains(name) {
                    let owned_text;
                    let text = match bytes.as_deref() {
                        Some(b) => std::str::from_utf8(b).ok()?,
                        None => {
                            owned_text = read_cached_utf8_or_disk(
                                p.as_std_path(),
                                Some(&self.fs_cache),
                                Some(now),
                            )?;
                            &owned_text
                        }
                    };
                    // Workspace referencing parent/sibling or absolute paths outside project_dir: fail closed.
                    if text.contains("..")
                        || text.contains("\"/")
                        || text.contains("'/")
                        || text.contains("`/")
                    {
                        return None;
                    }
                    if *name != "vitest.workspace.json" {
                        active_js_configs.push((p, bytes));
                    }
                } else {
                    active_js_configs.push((p, bytes));
                }
            }
        }
        for name in DOTENV_NAMES {
            let check = if !root_snap.may_contain(name) {
                PortableFileCheck::Absent
            } else {
                let p = self.project_dir.join(name);
                capture_portable_file_check_cached(
                    p.as_std_path(),
                    &self.project_dir,
                    &self.raw_project_dir,
                    stop_root,
                    true,
                    false,
                    Some(&self.fs_cache),
                    Some(now),
                )?
                .0
            };
            checks.insert(PortablePath::ProjectRel((*name).to_owned()), check);
        }

        // Project-local `tsconfig*.json` and `jsconfig.json` (plus relative `extends`).
        let jsconfig_check = if !root_snap.may_contain("jsconfig.json") {
            PortableFileCheck::Absent
        } else {
            let jsconfig = self.project_dir.join("jsconfig.json");
            capture_portable_file_check_cached(
                jsconfig.as_std_path(),
                &self.project_dir,
                &self.raw_project_dir,
                stop_root,
                true,
                false,
                Some(&self.fs_cache),
                Some(now),
            )?
            .0
        };
        checks.insert(
            PortablePath::ProjectRel("jsconfig.json".to_owned()),
            jsconfig_check,
        );
        for (s, kind) in &root_snap.entries {
            if s != "tsconfig.json" && s.starts_with("tsconfig") && s.ends_with(".json") {
                let p = self.project_dir.join(s);
                let is_file = matches!(kind, CachedEntryKind::File)
                    || (matches!(kind, CachedEntryKind::Symlink) && is_file_fast(p.as_std_path()));
                if is_file {
                    let (check, bytes) = capture_portable_file_check_cached(
                        p.as_std_path(),
                        &self.project_dir,
                        &self.raw_project_dir,
                        stop_root,
                        true,
                        true,
                        Some(&self.fs_cache),
                        Some(now),
                    )?;
                    checks.insert(PortablePath::ProjectRel(s.clone()), check);
                    tsconfigs.push((p, bytes));
                }
            }
        }
        for (ts, ts_bytes) in tsconfigs {
            track_tsconfig_extends(
                &ts,
                ts_bytes.as_deref(),
                &self.project_dir,
                &self.raw_project_dir,
                stop_root,
                &mut checks,
                0,
                Some(&self.fs_cache),
                Some(now),
            )?;
        }

        // Statically verify every active JS/TS config is cacheable and track
        // any relative helper modules it imports.
        let mut visited = BTreeSet::new();
        for (cfg, cfg_bytes) in active_js_configs {
            track_js_config_graph(
                &cfg,
                cfg_bytes.as_deref(),
                &self.project_dir,
                &self.raw_project_dir,
                stop_root,
                &mut checks,
                &mut visited,
                0,
                Some(&self.fs_cache),
                Some(now),
            )?;
        }

        Some((checks, static_user_config))
    }

    fn resolve_node_version_with_bin(
        &self,
        env: &ChildEnv,
        known_node_bin: Option<&NativeBinaryIdentity>,
        known_node_file: Option<&std::fs::File>,
        known_node_edges: Option<&ElfFileEdges>,
        known_cached_elf_version: Option<Option<&str>>,
    ) -> Result<String, AdapterError> {
        let mut cache_ctx = self.node_version_cache_ctx(env, known_node_bin);
        if let Some(ref ctx) = cache_ctx
            && (!ctx.read_dirs.is_empty() || ctx.lazy_fb.is_some())
            && let Some(cached) = self.read_node_version_cache_from_ctx(
                &ctx.node_bin,
                &ctx.key,
                &ctx.read_dirs,
                ctx.lazy_fb.as_ref(),
            )
        {
            return Ok(cached);
        }
        if let Some((ver, probed_bin)) = self.try_linux_elf_node_version(
            env,
            known_node_bin,
            known_node_file,
            known_node_edges,
            known_cached_elf_version,
        ) {
            if let Some(ctx) = cache_ctx
                .take()
                .or_else(|| self.node_version_cache_ctx(env, probed_bin.as_ref()))
            {
                self.write_node_version_cache_from_ctx(ctx.node_bin, ctx.key, ctx.write_dirs, &ver);
            }
            return Ok(ver);
        }
        let _s = vci_core::span!(info, "vci.adapter.tool", tool = "node --version");
        let mut cmd = self.node_cmd();
        cmd.arg("--version");
        apply_env(&mut cmd, env);
        let out = cmd.stdin(Stdio::null()).output()?;
        if !out.status.success() {
            return Err(AdapterError::Command {
                cmd: describe(&cmd),
                status: out.status.to_string(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
        }
        let node = String::from_utf8_lossy(&out.stdout)
            .trim()
            .trim_start_matches('v')
            .to_owned();
        if let Some(ctx) = cache_ctx
            .take()
            .or_else(|| self.node_version_cache_ctx(env, known_node_bin))
        {
            self.write_node_version_cache_from_ctx(ctx.node_bin, ctx.key, ctx.write_dirs, &node);
        }
        Ok(node)
    }

    fn try_linux_elf_node_version(
        &self,
        env: &ChildEnv,
        known_node_bin: Option<&NativeBinaryIdentity>,
        known_node_file: Option<&std::fs::File>,
        known_node_edges: Option<&ElfFileEdges>,
        known_cached_elf_version: Option<Option<&str>>,
    ) -> Option<(String, Option<NativeBinaryIdentity>)> {
        if !cfg!(target_os = "linux")
            || node_options_non_empty(env)
            || env_var_pub(env, "LD_PRELOAD").is_some_and(|v| !v.is_empty())
            || env_var_pub(env, "LD_AUDIT").is_some_and(|v| !v.is_empty())
            || env_var_pub(env, VITEST_ELF_PROBE_ENV).as_deref() == Some(OsStr::new("0"))
        {
            return None;
        }
        let _s = vci_core::span!(
            info,
            "vci.adapter.node_elf_probe",
            outcome = vci_core::trace::Empty,
        );
        let now = current_unix_time();
        let mut owned_bin = None;
        let mut owned_file = None;
        let mut owned_edges = None;
        let mut cached_elf: Option<Option<String>> =
            known_cached_elf_version.map(|o| o.map(str::to_owned));
        let bin = match known_node_bin {
            Some(bin) => bin,
            None => {
                let resolved = self.cached_resolve_node_bin_full(env, now)?;
                owned_bin = Some(resolved.identity);
                owned_file = resolved.file;
                owned_edges = resolved.edges;
                if cached_elf.is_none() {
                    cached_elf = resolved.cached_elf_version;
                }
                owned_bin.as_ref()?
            }
        };
        if let Some(hit) = cached_elf {
            return match hit {
                Some(ver) => {
                    vci_core::record!(_s, "outcome", "hit_elf_cache");
                    Some((ver, owned_bin))
                }
                None => {
                    vci_core::record!(_s, "outcome", "miss_elf_cache");
                    None
                }
            };
        }
        let edges = known_node_edges.or(owned_edges.as_deref());
        let ver = match known_node_file.or(owned_file.as_deref()) {
            Some(f) => inspect_linux_elf_node_version_file_with_edges(f, edges),
            None => inspect_linux_elf_node_version(Path::new(&bin.canonical_path)),
        };
        self.persist_node_elf_cache(env, bin, now, true, ver.clone());
        match ver {
            Some(ver) => {
                vci_core::record!(_s, "outcome", "hit_elf");
                Some((ver, owned_bin))
            }
            None => {
                vci_core::record!(_s, "outcome", "miss");
                None
            }
        }
    }

    fn maybe_prepare_compile_cache(&self, env: &ChildEnv) -> Option<Utf8PathBuf> {
        if probe_cache_disabled(env, VITEST_PROBE_CACHE_ENV)
            || env_var_pub(env, "NODE_COMPILE_CACHE").is_some()
            || env_var_pub(env, "NODE_DISABLE_COMPILE_CACHE").is_some_and(|v| !v.is_empty())
        {
            return None;
        }
        self.vitest_xdg_cache_dirs(env, VITEST_COMPILE_CACHE_BUCKET)
            .into_iter()
            .find(|dir| create_dir_all_no_statx(dir.as_std_path()).is_ok())
    }

    /// Spawn a background Node process to pre-seed worker & plugin modules into
    /// a brand-new empty `NODE_COMPILE_CACHE` while the main Vitest process
    /// compiles its own startup modules on another core.
    ///
    /// Without this, when Vitest forks multiple concurrent workers on an empty
    /// compile cache, every worker simultaneously misses and compiles the same
    /// ~27 worker-only modules (chai, tinypool, Vitest worker runtime, plugin
    /// collector) and races writing them to disk. The pre-seeder finishes in
    /// ~90 ms (well before Vitest forks workers), converting that N-way miss
    /// storm into near-100% cache hits with zero regression on warm runs.
    fn spawn_compile_cache_preseed(
        &self,
        bin: &Utf8Path,
        plugin_dir: &Utf8Path,
        cc_dir: &Utf8Path,
        env: &ChildEnv,
    ) -> PreseedGuard {
        const SCRIPT: &str = r#"
import mod, { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
const [vitestDir, pluginDir] = process.argv.slice(1);
const req = createRequire(vitestDir + "/package.json");
try { req(vitestDir + "/suppress-warnings.cjs"); } catch {}
const urls = [
  vitestDir + "/dist/index.js",
  vitestDir + "/dist/workers/forks.js",
  vitestDir + "/dist/runtime.js",
  pluginDir + "/src/worker/preload.js",
  pluginDir + "/src/index.js",
].map((p) => pathToFileURL(p).href);
await Promise.allSettled(urls.map((u) => import(u)));
mod.flushCompileCache?.();
process.exit(0);
"#;
        if node_options_non_empty(env) || !compile_cache_is_empty(cc_dir) {
            return PreseedGuard(None);
        }
        let Some(vitest_dir) = bin.parent() else {
            return PreseedGuard(None);
        };
        if !is_file_fast(vitest_dir.join("package.json").as_std_path()) {
            return PreseedGuard(None);
        }
        let mut cmd = self.node_cmd();
        cmd.arg("--input-type=module")
            .arg("-e")
            .arg(SCRIPT)
            .arg(vitest_dir.as_str())
            .arg(plugin_dir.as_str());
        apply_env(&mut cmd, env);
        cmd.env("NODE_COMPILE_CACHE", cc_dir.as_str())
            .env_remove("VCI_OUT")
            .env_remove("VCI_WORKER")
            .env_remove("VCI_STATIC_WRAPPER")
            .env_remove("VCI_INTERNAL_COMPILE_CACHE")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        PreseedGuard(cmd.spawn().ok())
    }

    fn write_cached_wrapper(
        &self,
        env: &ChildEnv,
        src: &str,
    ) -> Result<(Utf8PathBuf, Option<tempfile::TempDir>), AdapterError> {
        if !probe_cache_disabled(env, VITEST_PROBE_CACHE_ENV) {
            let hash = hex::encode(Sha256::digest(src.as_bytes()));
            for dir in self.vitest_xdg_cache_dirs(env, VITEST_WRAPPER_CACHE_BUCKET) {
                let dest = dir.join(format!("{hash}.mjs"));
                if lstat_fast(dest.as_std_path())
                    .is_ok_and(|m| m.is_file() && m.len() == src.len() as u64)
                {
                    return Ok((dest, None));
                }
                if create_dir_all_no_statx(dir.as_std_path()).is_ok()
                    && let Ok(mut tmp) = tempfile::Builder::new()
                        .prefix(".vci-wrap-")
                        .suffix(".tmp")
                        .tempfile_in(dir.as_std_path())
                    && std::io::Write::write_all(&mut tmp, src.as_bytes()).is_ok()
                    && tmp.persist(dest.as_std_path()).is_ok()
                {
                    return Ok((dest, None));
                }
            }
        }
        let wrapper_dir = tempfile::Builder::new().prefix("vci-wrapper-").tempdir()?;
        let wrapper_dir_p = Utf8Path::from_path(wrapper_dir.path())
            .ok_or_else(|| AdapterError::NotFound("non-UTF-8 temp dir".into()))?;
        let out_file = wrapper_dir_p.join("vitest.config.vci.mjs");
        std::fs::write(&out_file, src)?;
        Ok((out_file, Some(wrapper_dir)))
    }
}

fn compile_cache_is_empty(dir: &Utf8Path) -> bool {
    let Ok(mut entries) = std::fs::read_dir(dir.as_std_path()) else {
        return false;
    };
    entries.next().is_none()
}

struct PreseedGuard(Option<Child>);

impl Drop for PreseedGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            match child.try_wait() {
                Ok(Some(_)) => {}
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ElfProbeStats {
    pread_calls: usize,
    pread_bytes: u64,
}

#[cfg(target_os = "linux")]
fn inspect_linux_elf_node_version(path: &Path) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    inspect_linux_elf_node_version_file_with_edges_and_stats(&file, None, None)
}

#[cfg(target_os = "linux")]
fn inspect_linux_elf_node_version_file_with_edges(
    file: &std::fs::File,
    edges: Option<&ElfFileEdges>,
) -> Option<String> {
    inspect_linux_elf_node_version_file_with_edges_and_stats(file, edges, None)
}

#[cfg(target_os = "linux")]
fn parse_canonical_semver_triplet(ver: &str) -> Option<(u32, u32, u32)> {
    let mut parts = ver.split('.');
    let a = parts.next()?;
    let b = parts.next()?;
    let c = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let parse_part = |s: &str| -> Option<u32> {
        if s.is_empty()
            || (s.len() > 1 && s.starts_with('0'))
            || !s.bytes().all(|ch| ch.is_ascii_digit())
        {
            return None;
        }
        s.parse::<u32>().ok()
    };
    let major = parse_part(a)?;
    let minor = parse_part(b)?;
    let patch = parse_part(c)?;
    if !(1..=999).contains(&major) || minor > 999 || patch > 999 {
        return None;
    }
    Some((major, minor, patch))
}

#[cfg(target_os = "linux")]
fn parse_official_node_release_url(s: &str, is_headers: bool) -> Option<String> {
    let rest = s.strip_prefix("https://nodejs.org/download/release/v")?;
    let (v1, tail) = rest.split_once("/node-v")?;
    let suffix = if is_headers {
        "-headers.tar.gz"
    } else {
        ".tar.gz"
    };
    let v2 = tail.strip_suffix(suffix)?;
    if v1 != v2 {
        return None;
    }
    parse_canonical_semver_triplet(v1)?;
    Some(v1.to_owned())
}

/// Detect GCC/libstdc++'s inline SSO construction of `Metadata::Release::name = "node"`
/// on x86_64 (`movl $"node", disp8(%rdi|%rbx)` paired with `movq $4, (disp8-8)(%reg)`
/// and `movb $0, (disp8+4)(%reg)` in the same constructor).
#[cfg(target_os = "linux")]
fn has_inline_sso_node_name_x86_64(code: &[u8]) -> bool {
    if code.len() < 7 {
        return false;
    }
    for i in 0..=code.len() - 7 {
        if code[i] == 0xc7
            && (code[i + 1] == 0x47 || code[i + 1] == 0x43)
            && &code[i + 3..i + 7] == b"node"
        {
            let modrm = code[i + 1];
            let disp = code[i + 2] as i8;
            let (Some(len_disp), Some(nul_disp)) = (disp.checked_sub(8), disp.checked_add(4))
            else {
                continue;
            };
            let len_pat = [0x48, 0xc7, modrm, len_disp as u8, 0x04, 0x00, 0x00, 0x00];
            let nul_pat = [0xc6, modrm, nul_disp as u8, 0x00];
            let win = &code[i.saturating_sub(24)..(i + 32).min(code.len())];
            let has_len = win.windows(len_pat.len()).any(|w| w == len_pat);
            let has_nul = win.windows(nul_pat.len()).any(|w| w == nul_pat);
            if has_len && has_nul {
                return true;
            }
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn verify_release_c1ev_fast_path(
    rel_code: &[u8],
    is_x86_64: bool,
    rel_cstrs: &[&str],
) -> Option<String> {
    let mut fast_source_ver: Option<String> = None;
    let mut fast_headers_ver: Option<String> = None;
    let mut fast_conflict = false;
    let mut rel_has_rodata_node_name = false;
    for &s in rel_cstrs {
        if s == "node" {
            rel_has_rodata_node_name = true;
        } else if let Some(v) = parse_official_node_release_url(s, false) {
            match &fast_source_ver {
                None => fast_source_ver = Some(v),
                Some(prev) if prev == &v => {}
                Some(_) => fast_conflict = true,
            }
        } else if let Some(v) = parse_official_node_release_url(s, true) {
            match &fast_headers_ver {
                None => fast_headers_ver = Some(v),
                Some(prev) if prev == &v => {}
                Some(_) => fast_conflict = true,
            }
        }
    }
    let rel_has_inline_node_name = is_x86_64 && has_inline_sso_node_name_x86_64(rel_code);
    if !fast_conflict
        && let Some(ver) = fast_source_ver
        && fast_headers_ver.as_deref() == Some(ver.as_str())
        && (rel_has_rodata_node_name || rel_has_inline_node_name)
    {
        return Some(ver);
    }
    None
}

#[cfg(target_os = "linux")]
fn inspect_linux_elf_node_version_file_with_edges_and_stats(
    file: &std::fs::File,
    edges: Option<&ElfFileEdges>,
    mut stats: Option<&mut ElfProbeStats>,
) -> Option<String> {
    use std::os::unix::fs::FileExt as _;

    const ET_EXEC: u16 = 2;
    const ET_DYN: u16 = 3;
    const EM_X86_64: u16 = 62;
    const EM_AARCH64: u16 = 183;
    const SHT_NOBITS: u32 = 8;
    const SHF_WRITE: u64 = 0x1;
    const SHF_ALLOC: u64 = 0x2;
    const SHF_EXECINSTR: u64 = 0x4;
    const STT_FUNC: u8 = 2;
    const R_X86_64_RELATIVE: u32 = 8;
    const R_AARCH64_RELATIVE: u32 = 1027;
    const MAX_GNU_HASH_CHAIN: usize = 1024;

    const SMALL_GNUHASH_READ: u64 = 16 * 1024;
    // Keep coalescing bounds page-tight so evicted-ELF page faults never
    // increase: two reads are merged only when they sit within the same or an
    // immediately adjacent 4 KiB page (matching the proven `pytest.rs` design).
    const BUCKET_COALESCE_MAX_GAP: u64 = 1024;
    const BUCKET_COALESCE_MAX_SPAN: usize = 4 * 1024;
    const CHAIN_BATCH_ENTRIES: usize = 8;
    const CHAIN_COALESCE_MAX_GAP: u64 = 1024;
    const CHAIN_COALESCE_MAX_SPAN: usize = 4 * 1024;
    const SYM_COALESCE_MAX_GAP: u64 = 1024;
    const SYM_COALESCE_MAX_SPAN: usize = 4 * 1024;
    const TEXT_COALESCE_MAX_GAP: u64 = 4 * 1024;
    const TEXT_COALESCE_MAX_SPAN: usize = 8 * 1024;
    const RODATA_COALESCE_MAX_GAP: u64 = 4 * 1024;
    const RODATA_COALESCE_MAX_SPAN: usize = 8 * 1024;

    #[derive(Clone, Copy)]
    struct Shdr64 {
        sh_name: u32,
        sh_type: u32,
        sh_flags: u64,
        sh_addr: u64,
        sh_offset: u64,
        sh_size: u64,
        sh_entsize: u64,
    }

    fn read_exact_at_counted(
        file: &std::fs::File,
        buf: &mut [u8],
        off: u64,
        stats: &mut Option<&mut ElfProbeStats>,
    ) -> Option<()> {
        if let Some(st) = stats.as_deref_mut() {
            st.pread_calls += 1;
            st.pread_bytes += buf.len() as u64;
        }
        file.read_exact_at(buf, off).ok()
    }

    fn read_bytes_or_edges(
        file: &std::fs::File,
        edges: Option<&ElfFileEdges>,
        off: u64,
        len: u64,
        cap: usize,
        stats: &mut Option<&mut ElfProbeStats>,
    ) -> Option<Vec<u8>> {
        let len_usize = usize::try_from(len).ok()?;
        if len_usize == 0 || len_usize > cap {
            return None;
        }
        if let Some(slice) = edges.and_then(|e| e.slice(off, len)) {
            return Some(slice.to_vec());
        }
        let mut buf = vec![0u8; len_usize];
        read_exact_at_counted(file, &mut buf, off, stats)?;
        Some(buf)
    }

    /// Read multiple `(file_offset, len)` spans while serving any span already
    /// contained in `edges` with zero syscalls and coalescing nearby disk spans
    /// within `(max_gap, max_group_len)` into a single bounded `pread64`.
    fn read_coalesced_file_spans(
        file: &std::fs::File,
        edges: Option<&ElfFileEdges>,
        reqs: &[(u64, usize)],
        max_gap: u64,
        max_group_len: usize,
        stats: &mut Option<&mut ElfProbeStats>,
    ) -> Option<Vec<Vec<u8>>> {
        let mut out: Vec<Vec<u8>> = vec![Vec::new(); reqs.len()];
        let mut pending: Vec<(u64, usize, usize)> = Vec::new();
        for (idx, &(off, len)) in reqs.iter().enumerate() {
            if len == 0 || off.checked_add(len as u64).is_none() {
                return None;
            }
            if let Some(slice) = edges.and_then(|e| e.slice(off, len as u64)) {
                out[idx] = slice.to_vec();
            } else {
                pending.push((off, len, idx));
            }
        }
        pending.sort_unstable_by_key(|&(off, _, _)| off);

        let mut stack_buf = [0u8; 4096];
        let mut i = 0usize;
        while i < pending.len() {
            let group_start = pending[i].0;
            let mut group_end = group_start.checked_add(pending[i].1 as u64)?;
            let mut j = i + 1;
            while j < pending.len() {
                let (next_off, next_len, _) = pending[j];
                let next_end = next_off.checked_add(next_len as u64)?;
                let merged_end = group_end.max(next_end);
                if next_off <= group_end.saturating_add(max_gap)
                    && merged_end.saturating_sub(group_start) <= max_group_len as u64
                {
                    group_end = merged_end;
                    j += 1;
                } else {
                    break;
                }
            }
            let span_len = usize::try_from(group_end.checked_sub(group_start)?).ok()?;
            if span_len <= stack_buf.len() {
                read_exact_at_counted(file, &mut stack_buf[..span_len], group_start, stats)?;
                for &(off, len, orig_idx) in &pending[i..j] {
                    let local = usize::try_from(off - group_start).ok()?;
                    out[orig_idx] = stack_buf[local..local + len].to_vec();
                }
            } else {
                let mut heap_buf = vec![0u8; span_len];
                read_exact_at_counted(file, &mut heap_buf, group_start, stats)?;
                for &(off, len, orig_idx) in &pending[i..j] {
                    let local = usize::try_from(off - group_start).ok()?;
                    out[orig_idx] = heap_buf[local..local + len].to_vec();
                }
            }
            i = j;
        }
        Some(out)
    }

    fn read_cstr_slice(buf: &[u8], start: usize) -> Option<&str> {
        let rest = buf.get(start..)?;
        let nul = rest.iter().position(|&b| b == 0)?;
        std::str::from_utf8(&rest[..nul]).ok()
    }

    fn gnu_hash(name: &[u8]) -> u32 {
        let mut h: u32 = 5381;
        for &b in name {
            h = h.wrapping_mul(33).wrapping_add(u32::from(b));
        }
        h
    }

    #[derive(Clone, Copy)]
    struct GnuHashHeader {
        nbuckets: u64,
        symoffset: u32,
        buckets_rel: u64,
        chains_rel: u64,
    }

    fn parse_gnu_hash_header(hdr: &[u8], sh_size: u64) -> Option<GnuHashHeader> {
        if hdr.len() < 16 || sh_size < 16 {
            return None;
        }
        let nbuckets = u64::from(u32::from_le_bytes(hdr[0..4].try_into().ok()?));
        let symoffset = u32::from_le_bytes(hdr[4..8].try_into().ok()?);
        let bloom_size = u64::from(u32::from_le_bytes(hdr[8..12].try_into().ok()?));
        if nbuckets == 0 || bloom_size == 0 {
            return None;
        }
        let buckets_rel = 16u64.checked_add(bloom_size.checked_mul(8)?)?;
        let chains_rel = buckets_rel.checked_add(nbuckets.checked_mul(4)?)?;
        if chains_rel > sh_size {
            return None;
        }
        Some(GnuHashHeader {
            nbuckets,
            symoffset,
            buckets_rel,
            chains_rel,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn lookup_gnu_hash_funcs_batch<const N: usize>(
        file: &std::fs::File,
        edges: Option<&ElfFileEdges>,
        sh_gnuhash: Shdr64,
        gh: GnuHashHeader,
        small_gnuhash: Option<&[u8]>,
        sh_dynsym: Shdr64,
        sh_dynstr: Shdr64,
        sections_len: usize,
        names: [&[u8]; N],
        stats: &mut Option<&mut ElfProbeStats>,
    ) -> Option<[(u16, u64, u64); N]> {
        if sh_dynsym.sh_entsize != 24 {
            return None;
        }
        let max_syms = sh_dynsym.sh_size / 24;
        let mut hashes = [0u32; N];
        let mut bucket_offs = [0u64; N];
        for i in 0..N {
            let h = gnu_hash(names[i]);
            hashes[i] = h;
            let bucket_idx = u64::from(h) % gh.nbuckets;
            bucket_offs[i] = sh_gnuhash
                .sh_offset
                .checked_add(gh.buckets_rel)?
                .checked_add(bucket_idx.checked_mul(4)?)?;
        }

        let mut sym_idx = [0u32; N];
        if let Some(gh_buf) = small_gnuhash {
            for i in 0..N {
                let rel =
                    usize::try_from(bucket_offs[i].checked_sub(sh_gnuhash.sh_offset)?).ok()?;
                let arr: [u8; 4] = gh_buf.get(rel..rel + 4)?.try_into().ok()?;
                let idx = u32::from_le_bytes(arr);
                if idx < gh.symoffset {
                    return None;
                }
                sym_idx[i] = idx;
            }
        } else {
            let reqs: Vec<(u64, usize)> = bucket_offs.iter().map(|&o| (o, 4)).collect();
            let bufs = read_coalesced_file_spans(
                file,
                edges,
                &reqs,
                BUCKET_COALESCE_MAX_GAP,
                BUCKET_COALESCE_MAX_SPAN,
                stats,
            )?;
            for i in 0..N {
                let arr: [u8; 4] = bufs[i].as_slice().try_into().ok()?;
                let idx = u32::from_le_bytes(arr);
                if idx < gh.symoffset {
                    return None;
                }
                sym_idx[i] = idx;
            }
        }

        let mut results: [Option<(u16, u64, u64)>; N] = [None; N];
        let mut steps = [0usize; N];
        let mut chain_bufs: [Vec<u8>; N] = std::array::from_fn(|_| Vec::new());
        let mut chain_pos = [0usize; N];

        while results.iter().any(Option::is_none) {
            // Refill chain buffers for unresolved symbols whose buffer is exhausted.
            if let Some(gh_buf) = small_gnuhash {
                for i in 0..N {
                    if results[i].is_some() || chain_pos[i] * 4 < chain_bufs[i].len() {
                        continue;
                    }
                    if steps[i] >= MAX_GNU_HASH_CHAIN {
                        return None;
                    }
                    let chain_idx = u64::from(sym_idx[i].checked_sub(gh.symoffset)?);
                    let chain_rel = gh.chains_rel.checked_add(chain_idx.checked_mul(4)?)?;
                    let avail_bytes = sh_gnuhash.sh_size.checked_sub(chain_rel)?;
                    let batch_entries = usize::try_from(avail_bytes / 4)
                        .ok()?
                        .min(CHAIN_BATCH_ENTRIES)
                        .min(MAX_GNU_HASH_CHAIN - steps[i]);
                    if batch_entries == 0 {
                        return None;
                    }
                    let start = usize::try_from(chain_rel).ok()?;
                    let end = start.checked_add(batch_entries * 4)?;
                    chain_bufs[i] = gh_buf.get(start..end)?.to_vec();
                    chain_pos[i] = 0;
                }
            } else {
                let mut need_indices = Vec::new();
                let mut reqs = Vec::new();
                for i in 0..N {
                    if results[i].is_some() || chain_pos[i] * 4 < chain_bufs[i].len() {
                        continue;
                    }
                    if steps[i] >= MAX_GNU_HASH_CHAIN {
                        return None;
                    }
                    let chain_idx = u64::from(sym_idx[i].checked_sub(gh.symoffset)?);
                    let chain_rel = gh.chains_rel.checked_add(chain_idx.checked_mul(4)?)?;
                    let avail_bytes = sh_gnuhash.sh_size.checked_sub(chain_rel)?;
                    let batch_entries = usize::try_from(avail_bytes / 4)
                        .ok()?
                        .min(CHAIN_BATCH_ENTRIES)
                        .min(MAX_GNU_HASH_CHAIN - steps[i]);
                    if batch_entries == 0 {
                        return None;
                    }
                    need_indices.push(i);
                    reqs.push((
                        sh_gnuhash.sh_offset.checked_add(chain_rel)?,
                        batch_entries * 4,
                    ));
                }
                if !reqs.is_empty() {
                    let fetched = read_coalesced_file_spans(
                        file,
                        edges,
                        &reqs,
                        CHAIN_COALESCE_MAX_GAP,
                        CHAIN_COALESCE_MAX_SPAN,
                        stats,
                    )?;
                    for (slot, &sym_slot) in need_indices.iter().enumerate() {
                        chain_bufs[sym_slot] = fetched[slot].clone();
                        chain_pos[sym_slot] = 0;
                    }
                }
            }

            // Advance each unresolved symbol through its buffered chain entries
            // until a hash candidate is found, end-of-chain is hit, or the buffer empties.
            let mut candidates: Vec<(usize, u32, u32)> = Vec::new(); // (slot, sym_idx, ch)
            for i in 0..N {
                if results[i].is_some() {
                    continue;
                }
                let entries = chain_bufs[i].len() / 4;
                while chain_pos[i] < entries {
                    let pos = chain_pos[i];
                    let ch =
                        u32::from_le_bytes(chain_bufs[i][pos * 4..pos * 4 + 4].try_into().ok()?);
                    chain_pos[i] += 1;
                    if (ch | 1) == (hashes[i] | 1) && u64::from(sym_idx[i]) < max_syms {
                        candidates.push((i, sym_idx[i], ch));
                        break;
                    }
                    if (ch & 1) != 0 {
                        return None;
                    }
                    sym_idx[i] = sym_idx[i].checked_add(1)?;
                    steps[i] += 1;
                }
            }

            if candidates.is_empty() {
                continue;
            }

            // Batch-read `.dynsym` entries for all hash-matching candidates.
            let mut sym_reqs = Vec::with_capacity(candidates.len());
            for &(_, sidx, _) in &candidates {
                sym_reqs.push((
                    sh_dynsym
                        .sh_offset
                        .checked_add(u64::from(sidx).checked_mul(24)?)?,
                    24usize,
                ));
            }
            let sym_bufs = read_coalesced_file_spans(
                file,
                edges,
                &sym_reqs,
                SYM_COALESCE_MAX_GAP,
                SYM_COALESCE_MAX_SPAN,
                stats,
            )?;

            // Batch-read `.dynstr` names for candidates whose `st_name` is in bounds.
            let mut str_indices = Vec::new();
            let mut str_reqs = Vec::new();
            for (c_idx, &(slot, _, _)) in candidates.iter().enumerate() {
                let sym = &sym_bufs[c_idx];
                let st_name = u64::from(u32::from_le_bytes(sym[0..4].try_into().ok()?));
                let need = names[slot].len().checked_add(1)?;
                if st_name.checked_add(need as u64)? <= sh_dynstr.sh_size {
                    str_indices.push(c_idx);
                    str_reqs.push((sh_dynstr.sh_offset.checked_add(st_name)?, need));
                }
            }
            let str_bufs = if !str_reqs.is_empty() {
                read_coalesced_file_spans(
                    file,
                    edges,
                    &str_reqs,
                    SYM_COALESCE_MAX_GAP,
                    SYM_COALESCE_MAX_SPAN,
                    stats,
                )?
            } else {
                Vec::new()
            };

            let mut str_by_cand: Vec<Option<&[u8]>> = vec![None; candidates.len()];
            for (s_pos, &c_idx) in str_indices.iter().enumerate() {
                str_by_cand[c_idx] = Some(&str_bufs[s_pos]);
            }

            for (c_idx, &(slot, _, ch)) in candidates.iter().enumerate() {
                let name = names[slot];
                let matched = str_by_cand[c_idx].is_some_and(|b| {
                    b.len() == name.len() + 1 && &b[..name.len()] == name && b[name.len()] == 0
                });
                if matched {
                    let sym = &sym_bufs[c_idx];
                    let st_info = sym[4];
                    let st_shndx = u16::from_le_bytes(sym[6..8].try_into().ok()?);
                    let st_value = u64::from_le_bytes(sym[8..16].try_into().ok()?);
                    let st_size = u64::from_le_bytes(sym[16..24].try_into().ok()?);
                    if st_shndx != 0
                        && usize::from(st_shndx) < sections_len
                        && (st_info & 0x0f) == STT_FUNC
                        && st_size > 0
                    {
                        results[slot] = Some((st_shndx, st_value, st_size));
                    } else {
                        return None;
                    }
                } else {
                    if (ch & 1) != 0 {
                        return None;
                    }
                    sym_idx[slot] = sym_idx[slot].checked_add(1)?;
                    steps[slot] += 1;
                }
            }
        }

        let mut out = [(0u16, 0u64, 0u64); N];
        for i in 0..N {
            out[i] = results[i]?;
        }
        Some(out)
    }

    fn vaddr_to_ro_off(sections: &[Shdr64], vaddr: u64, min_len: u64) -> Option<u64> {
        let end = vaddr.checked_add(min_len)?;
        for sh in sections {
            let is_ro = sh.sh_type != SHT_NOBITS
                && (sh.sh_flags & SHF_ALLOC) != 0
                && (sh.sh_flags & SHF_WRITE) == 0
                && (sh.sh_flags & SHF_EXECINSTR) == 0;
            if !is_ro || sh.sh_addr == 0 {
                continue;
            }
            let Some(sec_end) = sh.sh_addr.checked_add(sh.sh_size) else {
                continue;
            };
            if vaddr >= sh.sh_addr && end <= sec_end {
                return sh.sh_offset.checked_add(vaddr - sh.sh_addr);
            }
        }
        None
    }

    fn vaddr_to_data_off(sections: &[Shdr64], vaddr: u64, min_len: u64) -> Option<u64> {
        let end = vaddr.checked_add(min_len)?;
        for sh in sections {
            let is_data = sh.sh_type != SHT_NOBITS
                && (sh.sh_flags & SHF_ALLOC) != 0
                && (sh.sh_flags & SHF_EXECINSTR) == 0;
            if !is_data || sh.sh_addr == 0 {
                continue;
            }
            let Some(sec_end) = sh.sh_addr.checked_add(sh.sh_size) else {
                continue;
            };
            if vaddr >= sh.sh_addr && end <= sec_end {
                return sh.sh_offset.checked_add(vaddr - sh.sh_addr);
            }
        }
        None
    }

    fn find_rela_relative_addend(
        file: &std::fs::File,
        edges: Option<&ElfFileEdges>,
        sh_rela: Shdr64,
        target_offset: u64,
        expected_type: u32,
        stats: &mut Option<&mut ElfProbeStats>,
    ) -> Option<u64> {
        if sh_rela.sh_entsize != 24 || sh_rela.sh_size == 0 || sh_rela.sh_size > 32 * 1024 * 1024 {
            return None;
        }
        if let Some(slice) = edges.and_then(|e| e.slice(sh_rela.sh_offset, sh_rela.sh_size)) {
            for entry in slice.as_chunks::<24>().0 {
                let r_offset = u64::from_le_bytes(entry[0..8].try_into().ok()?);
                if r_offset == target_offset {
                    let r_info = u64::from_le_bytes(entry[8..16].try_into().ok()?);
                    let r_type = (r_info & 0xffff_ffff) as u32;
                    if r_type == expected_type {
                        let r_addend = i64::from_le_bytes(entry[16..24].try_into().ok()?);
                        return u64::try_from(r_addend).ok();
                    }
                    return None;
                }
            }
            return None;
        }
        const CHUNK: usize = (256 * 1024 / 24) * 24;
        let mut buf = vec![0u8; CHUNK];
        let mut off = 0u64;
        while off < sh_rela.sh_size {
            let take = ((sh_rela.sh_size - off) as usize).min(CHUNK);
            let aligned = (take / 24) * 24;
            if aligned == 0 {
                break;
            }
            read_exact_at_counted(
                file,
                &mut buf[..aligned],
                sh_rela.sh_offset.checked_add(off)?,
                stats,
            )?;
            for entry in buf[..aligned].as_chunks::<24>().0 {
                let r_offset = u64::from_le_bytes(entry[0..8].try_into().ok()?);
                if r_offset == target_offset {
                    let r_info = u64::from_le_bytes(entry[8..16].try_into().ok()?);
                    let r_type = (r_info & 0xffff_ffff) as u32;
                    if r_type == expected_type {
                        let r_addend = i64::from_le_bytes(entry[16..24].try_into().ok()?);
                        return u64::try_from(r_addend).ok();
                    }
                    return None;
                }
            }
            off = off.checked_add(aligned as u64)?;
        }
        None
    }

    fn extract_napi_struct_vaddr_x86_64(
        code: &[u8],
        func_vaddr: u64,
        is_et_exec: bool,
    ) -> Option<u64> {
        let mut found: Option<u64> = None;
        let mut record = |addr: u64| -> bool {
            match found {
                None => {
                    found = Some(addr);
                    true
                }
                Some(prev) => prev == addr,
            }
        };
        let len = code.len();
        for i in 0..len {
            // `movq $imm32, (%rsi)`: 48 c7 06 <imm32> (ET_EXEC non-PIE).
            if is_et_exec
                && i + 7 <= len
                && code[i] == 0x48
                && code[i + 1] == 0xc7
                && code[i + 2] == 0x06
            {
                let imm = i32::from_le_bytes(code[i + 3..i + 7].try_into().ok()?);
                let addr = i64::from(imm) as u64;
                if !record(addr) {
                    return None;
                }
            }
            // `lea disp32(%rip), %reg` followed shortly by `mov %reg, (%rsi)` (PIE / ET_DYN).
            if i + 7 <= len
                && (code[i] == 0x48 || code[i] == 0x4c)
                && code[i + 1] == 0x8d
                && (code[i + 2] & 0xc7) == 0x05
            {
                let rex_r = u8::from(code[i] == 0x4c);
                let reg = (code[i + 2] >> 3) & 7;
                let disp = i32::from_le_bytes(code[i + 3..i + 7].try_into().ok()?);
                let target = func_vaddr
                    .checked_add((i + 7) as u64)?
                    .wrapping_add_signed(i64::from(disp));
                let want_rex = if rex_r == 1 { 0x4c } else { 0x48 };
                let want_modrm = (reg << 3) | 0x06;
                let win_end = (i + 24).min(len);
                for j in (i + 7)..win_end.saturating_sub(2) {
                    if code[j] == want_rex && code[j + 1] == 0x89 && code[j + 2] == want_modrm {
                        if !record(target) {
                            return None;
                        }
                        break;
                    }
                }
            }
        }
        found
    }

    fn decode_aarch64_adrp_imm(insn: u32) -> i64 {
        let immlo = u64::from((insn >> 29) & 0x3);
        let immhi = u64::from((insn >> 5) & 0x7ffff);
        let imm21 = (immhi << 2) | immlo;
        ((imm21 as i64) << 43) >> 43
    }

    fn extract_napi_struct_vaddr_aarch64(code: &[u8], func_vaddr: u64) -> Option<u64> {
        let mut adrp_page = [None::<u64>; 32];
        let mut reg_val = [None::<u64>; 32];
        let mut found: Option<u64> = None;
        for (idx, chunk) in code.as_chunks::<4>().0.iter().enumerate() {
            let insn = u32::from_le_bytes(*chunk);
            let pc = func_vaddr.checked_add((idx * 4) as u64)?;
            let rd = (insn & 0x1f) as usize;
            if (insn & 0x9f00_0000) == 0x9000_0000 {
                // ADRP Xd, label
                let signed_pages = decode_aarch64_adrp_imm(insn);
                let page = (pc & !0xfff).wrapping_add_signed(signed_pages << 12);
                adrp_page[rd] = Some(page);
                reg_val[rd] = None;
            } else if (insn & 0x9f00_0000) == 0x1000_0000 {
                // ADR Xd, label
                let signed_off = decode_aarch64_adrp_imm(insn);
                adrp_page[rd] = None;
                reg_val[rd] = Some(pc.wrapping_add_signed(signed_off));
            } else if (insn & 0xff80_0000) == 0x9100_0000 {
                // ADD Xd, Xn, #imm12{, lsl #12}
                let rn = ((insn >> 5) & 0x1f) as usize;
                let imm12 = u64::from((insn >> 10) & 0xfff);
                let shift = if ((insn >> 22) & 1) != 0 { 12 } else { 0 };
                reg_val[rd] = adrp_page[rn].map(|p| p.wrapping_add(imm12 << shift));
                if rd != rn {
                    adrp_page[rd] = None;
                }
            } else if (insn & 0xffff_ffe0) == 0xf900_0020 {
                // STR Xt, [X1]
                if let Some(addr) = reg_val[rd] {
                    match found {
                        None => found = Some(addr),
                        Some(prev) if prev == addr => {}
                        Some(_) => return None,
                    }
                }
            }
        }
        found
    }

    fn collect_rodata_refs_x86_64(
        code: &[u8],
        func_vaddr: u64,
        is_et_exec: bool,
        sections: &[Shdr64],
    ) -> Vec<u64> {
        let mut out = Vec::new();
        let len = code.len();
        let mut push_ro = |addr: u64| {
            if vaddr_to_ro_off(sections, addr, 1).is_some() && !out.contains(&addr) {
                out.push(addr);
            }
        };
        for i in 0..len {
            // `lea disp32(%rip), %reg`
            if i + 7 <= len
                && (code[i] == 0x48 || code[i] == 0x4c)
                && code[i + 1] == 0x8d
                && (code[i + 2] & 0xc7) == 0x05
            {
                let disp = i32::from_le_bytes([code[i + 3], code[i + 4], code[i + 5], code[i + 6]]);
                if let Some(next_ip) = func_vaddr.checked_add((i + 7) as u64) {
                    push_ro(next_ip.wrapping_add_signed(i64::from(disp)));
                }
            }
            if !is_et_exec {
                continue;
            }
            // `mov $imm32, %eXX` (b8..bf)
            if i + 5 <= len && (0xb8..=0xbf).contains(&code[i]) {
                let addr = u64::from(u32::from_le_bytes([
                    code[i + 1],
                    code[i + 2],
                    code[i + 3],
                    code[i + 4],
                ]));
                push_ro(addr);
            }
            // `mov $imm32, %r8d..%r15d` (41 b8..bf)
            if i + 6 <= len && code[i] == 0x41 && (0xb8..=0xbf).contains(&code[i + 1]) {
                let addr = u64::from(u32::from_le_bytes([
                    code[i + 2],
                    code[i + 3],
                    code[i + 4],
                    code[i + 5],
                ]));
                push_ro(addr);
            }
            // `movq $imm32, %rXX` (48/49 c7 c0..c7)
            if i + 7 <= len
                && (code[i] == 0x48 || code[i] == 0x49)
                && code[i + 1] == 0xc7
                && (0xc0..=0xc7).contains(&code[i + 2])
            {
                let imm = i32::from_le_bytes([code[i + 3], code[i + 4], code[i + 5], code[i + 6]]);
                push_ro(i64::from(imm) as u64);
            }
        }
        out
    }

    fn collect_rodata_refs_aarch64(code: &[u8], func_vaddr: u64, sections: &[Shdr64]) -> Vec<u64> {
        let mut out = Vec::new();
        let mut adrp_page = [None::<u64>; 32];
        let mut push_ro = |addr: u64| {
            if vaddr_to_ro_off(sections, addr, 1).is_some() && !out.contains(&addr) {
                out.push(addr);
            }
        };
        for (idx, chunk) in code.as_chunks::<4>().0.iter().enumerate() {
            let insn = u32::from_le_bytes(*chunk);
            let Some(pc) = func_vaddr.checked_add((idx * 4) as u64) else {
                break;
            };
            let rd = (insn & 0x1f) as usize;
            if (insn & 0x9f00_0000) == 0x9000_0000 {
                let signed_pages = decode_aarch64_adrp_imm(insn);
                adrp_page[rd] = Some((pc & !0xfff).wrapping_add_signed(signed_pages << 12));
            } else if (insn & 0x9f00_0000) == 0x1000_0000 {
                let signed_off = decode_aarch64_adrp_imm(insn);
                adrp_page[rd] = None;
                push_ro(pc.wrapping_add_signed(signed_off));
            } else if (insn & 0xff80_0000) == 0x9100_0000 {
                let rn = ((insn >> 5) & 0x1f) as usize;
                let imm12 = u64::from((insn >> 10) & 0xfff);
                let shift = if ((insn >> 22) & 1) != 0 { 12 } else { 0 };
                if let Some(page) = adrp_page[rn] {
                    push_ro(page.wrapping_add(imm12 << shift));
                }
                if rd != rn {
                    adrp_page[rd] = None;
                }
            }
        }
        out
    }

    fn cluster_rodata_offsets(offs: &[u64], max_gap: u64) -> Vec<Vec<u64>> {
        let mut clusters: Vec<(u64, u64, Vec<u64>)> = Vec::new();
        for &off in offs {
            let mut placed = false;
            for (lo, hi, members) in &mut clusters {
                if off + max_gap >= *lo && off <= hi.saturating_add(max_gap) {
                    *lo = (*lo).min(off);
                    *hi = (*hi).max(off);
                    members.push(off);
                    placed = true;
                    break;
                }
            }
            if !placed {
                clusters.push((off, off, vec![off]));
            }
        }
        clusters.into_iter().map(|(_, _, m)| m).collect()
    }

    let mut ehdr = [0u8; 64];
    if let Some(slice) = edges.and_then(|e| e.slice(0, 64)) {
        ehdr.copy_from_slice(slice);
    } else {
        read_exact_at_counted(file, &mut ehdr, 0, &mut stats)?;
    }
    if &ehdr[0..4] != b"\x7fELF" || ehdr[4] != 2 || ehdr[5] != 1 {
        return None;
    }
    let e_type = u16::from_le_bytes(ehdr[16..18].try_into().ok()?);
    let e_machine = u16::from_le_bytes(ehdr[18..20].try_into().ok()?);
    if !matches!(e_type, ET_EXEC | ET_DYN) || !matches!(e_machine, EM_X86_64 | EM_AARCH64) {
        return None;
    }
    let e_shoff = u64::from_le_bytes(ehdr[40..48].try_into().ok()?);
    let e_shentsize = u16::from_le_bytes(ehdr[58..60].try_into().ok()?);
    let e_shnum = u16::from_le_bytes(ehdr[60..62].try_into().ok()?);
    let e_shstrndx = u16::from_le_bytes(ehdr[62..64].try_into().ok()?);
    if e_shoff == 0 || e_shentsize != 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
        return None;
    }

    let sh_len = u64::from(e_shnum) * 64;
    let sh_owned;
    let sh_bytes: &[u8] = if let Some(slice) = edges.and_then(|e| e.slice(e_shoff, sh_len)) {
        slice
    } else {
        sh_owned = read_bytes_or_edges(file, edges, e_shoff, sh_len, 4 * 1024 * 1024, &mut stats)?;
        &sh_owned
    };
    let mut sections = Vec::with_capacity(usize::from(e_shnum));
    for chunk in sh_bytes.as_chunks::<64>().0 {
        sections.push(Shdr64 {
            sh_name: u32::from_le_bytes(chunk[0..4].try_into().ok()?),
            sh_type: u32::from_le_bytes(chunk[4..8].try_into().ok()?),
            sh_flags: u64::from_le_bytes(chunk[8..16].try_into().ok()?),
            sh_addr: u64::from_le_bytes(chunk[16..24].try_into().ok()?),
            sh_offset: u64::from_le_bytes(chunk[24..32].try_into().ok()?),
            sh_size: u64::from_le_bytes(chunk[32..40].try_into().ok()?),
            sh_entsize: u64::from_le_bytes(chunk[56..64].try_into().ok()?),
        });
    }
    let shstr_hdr = sections[usize::from(e_shstrndx)];
    let shstr_owned;
    let shstrtab: &[u8] =
        if let Some(slice) = edges.and_then(|e| e.slice(shstr_hdr.sh_offset, shstr_hdr.sh_size)) {
            slice
        } else {
            shstr_owned = read_bytes_or_edges(
                file,
                edges,
                shstr_hdr.sh_offset,
                shstr_hdr.sh_size,
                4 * 1024 * 1024,
                &mut stats,
            )?;
            &shstr_owned
        };

    let mut sec_gnuhash: Option<Shdr64> = None;
    let mut sec_dynsym: Option<Shdr64> = None;
    let mut sec_dynstr: Option<Shdr64> = None;
    let mut sec_rela_dyn: Option<Shdr64> = None;
    for sh in &sections {
        let Some(name) = read_cstr_slice(shstrtab, sh.sh_name as usize) else {
            continue;
        };
        match name {
            ".gnu.hash" => sec_gnuhash = Some(*sh),
            ".dynsym" => sec_dynsym = Some(*sh),
            ".dynstr" => sec_dynstr = Some(*sh),
            ".rela.dyn" => sec_rela_dyn = Some(*sh),
            _ => {}
        }
    }
    let (sh_gnuhash, sh_dynsym, sh_dynstr) = (sec_gnuhash?, sec_dynsym?, sec_dynstr?);

    // Read `.gnu.hash` header (or entire `.gnu.hash` when compact <= 16 KiB).
    let small_gh_owned;
    let (gh, small_gnuhash): (GnuHashHeader, Option<&[u8]>) =
        if sh_gnuhash.sh_size <= SMALL_GNUHASH_READ {
            let buf: &[u8] = if let Some(slice) =
                edges.and_then(|e| e.slice(sh_gnuhash.sh_offset, sh_gnuhash.sh_size))
            {
                slice
            } else {
                small_gh_owned = read_bytes_or_edges(
                    file,
                    edges,
                    sh_gnuhash.sh_offset,
                    sh_gnuhash.sh_size,
                    SMALL_GNUHASH_READ as usize,
                    &mut stats,
                )?;
                &small_gh_owned
            };
            (parse_gnu_hash_header(buf, sh_gnuhash.sh_size)?, Some(buf))
        } else {
            let mut hdr = [0u8; 16];
            if let Some(slice) = edges.and_then(|e| e.slice(sh_gnuhash.sh_offset, 16)) {
                hdr.copy_from_slice(slice);
            } else {
                read_exact_at_counted(file, &mut hdr, sh_gnuhash.sh_offset, &mut stats)?;
            }
            (parse_gnu_hash_header(&hdr, sh_gnuhash.sh_size)?, None)
        };

    fn vaddr_to_ro_off_and_avail(sections: &[Shdr64], vaddr: u64) -> Option<(u64, u64)> {
        for sh in sections {
            let is_ro = sh.sh_type != SHT_NOBITS
                && (sh.sh_flags & SHF_ALLOC) != 0
                && (sh.sh_flags & SHF_WRITE) == 0
                && (sh.sh_flags & SHF_EXECINSTR) == 0;
            if !is_ro || sh.sh_addr == 0 {
                continue;
            }
            let Some(sec_end) = sh.sh_addr.checked_add(sh.sh_size) else {
                continue;
            };
            if vaddr >= sh.sh_addr && vaddr < sec_end {
                let off = sh.sh_offset.checked_add(vaddr - sh.sh_addr)?;
                return Some((off, sec_end - vaddr));
            }
        }
        None
    }

    let func_span =
        |shndx: u16, func_vaddr: u64, func_size: u64, max_len: u64| -> Option<(u64, usize)> {
            let sec = sections[usize::from(shndx)];
            if sec.sh_type == SHT_NOBITS
                || (sec.sh_flags & SHF_EXECINSTR) == 0
                || func_vaddr < sec.sh_addr
            {
                return None;
            }
            let delta = func_vaddr.checked_sub(sec.sh_addr)?;
            let avail = sec.sh_size.checked_sub(delta)?;
            let take = func_size.min(max_len).min(avail);
            if take == 0 {
                return None;
            }
            let file_off = sec.sh_offset.checked_add(delta)?;
            Some((file_off, usize::try_from(take).ok()?))
        };

    // 1. Single-symbol fast path: lookup only `_ZN4node8Metadata7ReleaseC1Ev`
    //    (cuts cold `.gnu.hash`/`.dynsym`/`.dynstr`/`.text`/`.rodata` preads
    //    by ~65% and evicted-ELF page faults from ~24 down to ~9-10).
    //    An official Node.js release constructor references:
    //      - `source_url  == "https://nodejs.org/download/release/v{M}.{m}.{p}/node-v{M}.{m}.{p}.tar.gz"`
    //      - `headers_url == "https://nodejs.org/download/release/v{M}.{m}.{p}/node-v{M}.{m}.{p}-headers.tar.gz"`
    //      - `name        == "node"` (`.rodata` `"node\0"` or inline SSO store)
    //    which jointly prove `NODE_VERSION_IS_RELEASE == 1`, `NODE_TAG == ""`,
    //    and `NODE_RELEASE == "node"`. If any check is absent (e.g. stripped
    //    headers URL or non-x86_64 inline SSO), fall back to the full 3-symbol
    //    verification via `napi_get_node_version` + `Metadata::Versions`.
    let [(rel_shndx, rel_vaddr, rel_size)] = lookup_gnu_hash_funcs_batch(
        file,
        edges,
        sh_gnuhash,
        gh,
        small_gnuhash,
        sh_dynsym,
        sh_dynstr,
        sections.len(),
        [b"_ZN4node8Metadata7ReleaseC1Ev"],
        &mut stats,
    )?;

    let rel_text_span = func_span(rel_shndx, rel_vaddr, rel_size, 512)?;
    let rel_text_bufs = read_coalesced_file_spans(
        file,
        edges,
        &[rel_text_span],
        TEXT_COALESCE_MAX_GAP,
        TEXT_COALESCE_MAX_SPAN,
        &mut stats,
    )?;
    let rel_code = &rel_text_bufs[0];
    let is_et_exec = e_type == ET_EXEC;
    let rel_refs = match e_machine {
        EM_X86_64 => collect_rodata_refs_x86_64(rel_code, rel_vaddr, is_et_exec, &sections),
        EM_AARCH64 => collect_rodata_refs_aarch64(rel_code, rel_vaddr, &sections),
        _ => return None,
    };

    // Longest official release URL (`v999.999.999-headers.tar.gz\0`) is 84 B.
    const MAX_RELEASE_URL_CSTR: u64 = 88;
    let mut rel_reqs: Vec<(u64, usize)> = Vec::with_capacity(rel_refs.len());
    for &addr in &rel_refs {
        if let Some((off, avail)) = vaddr_to_ro_off_and_avail(&sections, addr) {
            let take = usize::try_from(avail.min(MAX_RELEASE_URL_CSTR)).ok()?;
            if take > 0 {
                rel_reqs.push((off, take));
            }
        }
    }
    let rel_rodata_bufs = if !rel_reqs.is_empty() {
        read_coalesced_file_spans(
            file,
            edges,
            &rel_reqs,
            RODATA_COALESCE_MAX_GAP,
            RODATA_COALESCE_MAX_SPAN,
            &mut stats,
        )?
    } else {
        Vec::new()
    };

    let mut rel_cstrs: Vec<&str> = Vec::with_capacity(rel_rodata_bufs.len());
    for buf in &rel_rodata_bufs {
        if let Some(s) = read_cstr_slice(buf, 0) {
            rel_cstrs.push(s);
        }
    }
    if let Some(ver) = verify_release_c1ev_fast_path(rel_code, e_machine == EM_X86_64, &rel_cstrs) {
        return Some(ver);
    }

    // 2. Fallback: batch-lookup `napi_get_node_version` + `Metadata::Versions`
    //    and cross-verify against `Metadata::Release` (reusing `rel_cstrs`).
    let [
        (napi_shndx, napi_vaddr, napi_size),
        (ver_shndx, ver_vaddr, ver_size),
    ] = lookup_gnu_hash_funcs_batch(
        file,
        edges,
        sh_gnuhash,
        gh,
        small_gnuhash,
        sh_dynsym,
        sh_dynstr,
        sections.len(),
        [b"napi_get_node_version", b"_ZN4node8Metadata8VersionsC1Ev"],
        &mut stats,
    )?;

    let text_reqs = [
        func_span(napi_shndx, napi_vaddr, napi_size, 256)?,
        func_span(ver_shndx, ver_vaddr, ver_size, 512)?,
    ];
    let text_bufs = read_coalesced_file_spans(
        file,
        edges,
        &text_reqs,
        TEXT_COALESCE_MAX_GAP,
        TEXT_COALESCE_MAX_SPAN,
        &mut stats,
    )?;
    let (napi_code, ver_code) = (&text_bufs[0], &text_bufs[1]);

    // 3. Decode `napi_get_node_version` and `Metadata::Versions`.
    let struct_vaddr = match e_machine {
        EM_X86_64 => extract_napi_struct_vaddr_x86_64(napi_code, napi_vaddr, is_et_exec)?,
        EM_AARCH64 => extract_napi_struct_vaddr_aarch64(napi_code, napi_vaddr)?,
        _ => return None,
    };
    let ver_refs = match e_machine {
        EM_X86_64 => collect_rodata_refs_x86_64(ver_code, ver_vaddr, is_et_exec, &sections),
        EM_AARCH64 => collect_rodata_refs_aarch64(ver_code, ver_vaddr, &sections),
        _ => return None,
    };

    // 4. Read `napi_node_version { major, minor, patch, pad, release }`.
    let struct_off = vaddr_to_data_off(&sections, struct_vaddr, 24)?;
    let mut ver_struct = [0u8; 24];
    if let Some(slice) = edges.and_then(|e| e.slice(struct_off, 24)) {
        ver_struct.copy_from_slice(slice);
    } else {
        read_exact_at_counted(file, &mut ver_struct, struct_off, &mut stats)?;
    }
    let major = u32::from_le_bytes(ver_struct[0..4].try_into().ok()?);
    let minor = u32::from_le_bytes(ver_struct[4..8].try_into().ok()?);
    let patch = u32::from_le_bytes(ver_struct[8..12].try_into().ok()?);
    let pad = u32::from_le_bytes(ver_struct[12..16].try_into().ok()?);
    let mut release_ptr = u64::from_le_bytes(ver_struct[16..24].try_into().ok()?);
    if pad != 0 || !(1..=999).contains(&major) || minor > 999 || patch > 999 {
        return None;
    }
    if e_type == ET_DYN && release_ptr == 0 {
        let rel_type = if e_machine == EM_X86_64 {
            R_X86_64_RELATIVE
        } else {
            R_AARCH64_RELATIVE
        };
        release_ptr = find_rela_relative_addend(
            file,
            edges,
            sec_rela_dyn?,
            struct_vaddr.checked_add(16)?,
            rel_type,
            &mut stats,
        )?;
    }

    let version = format!("{major}.{minor}.{patch}");
    let expected_url =
        format!("https://nodejs.org/download/release/v{version}/node-v{version}.tar.gz");
    if !rel_cstrs.iter().any(|&s| s == expected_url) {
        return None;
    }

    // 5. Coalesced `.rodata` verification of `release_ptr == "node\0"` and
    //    `Versions` referencing `"{M}.{m}.{p}\0"`.
    let release_off = vaddr_to_ro_off(&sections, release_ptr, 5)?;
    let ver_need = version.len().checked_add(1)?;

    let ver_offs: Vec<u64> = ver_refs
        .iter()
        .filter_map(|&addr| vaddr_to_ro_off(&sections, addr, ver_need as u64))
        .collect();
    if ver_offs.is_empty() {
        return None;
    }

    let ver_clusters = cluster_rodata_offsets(&ver_offs, RODATA_COALESCE_MAX_GAP);
    let mut batch_reqs: Vec<(u64, usize)> = Vec::with_capacity(1 + ver_clusters[0].len());
    batch_reqs.push((release_off, 5));
    for &off in &ver_clusters[0] {
        batch_reqs.push((off, ver_need));
    }
    let batch_bufs = read_coalesced_file_spans(
        file,
        edges,
        &batch_reqs,
        RODATA_COALESCE_MAX_GAP,
        RODATA_COALESCE_MAX_SPAN,
        &mut stats,
    )?;

    if batch_bufs[0].as_slice() != b"node\0" {
        return None;
    }

    let matches_cstr = |buf: &[u8], expected: &[u8]| -> bool {
        buf.len() == expected.len() + 1
            && &buf[..expected.len()] == expected
            && buf[expected.len()] == 0
    };

    let mut ver_ok = batch_bufs[1..]
        .iter()
        .any(|b| matches_cstr(b, version.as_bytes()));
    if !ver_ok {
        for cluster in &ver_clusters[1..] {
            let reqs: Vec<(u64, usize)> = cluster.iter().map(|&o| (o, ver_need)).collect();
            let bufs = read_coalesced_file_spans(
                file,
                edges,
                &reqs,
                RODATA_COALESCE_MAX_GAP,
                RODATA_COALESCE_MAX_SPAN,
                &mut stats,
            )?;
            if bufs.iter().any(|b| matches_cstr(b, version.as_bytes())) {
                ver_ok = true;
                break;
            }
        }
    }
    if !ver_ok {
        return None;
    }

    Some(version)
}

#[cfg(not(target_os = "linux"))]
fn inspect_linux_elf_node_version(_path: &Path) -> Option<String> {
    None
}

#[cfg(not(target_os = "linux"))]
fn inspect_linux_elf_node_version_file_with_edges(
    _file: &std::fs::File,
    _edges: Option<&ElfFileEdges>,
) -> Option<String> {
    None
}

// Only for the unfiltered `list --filesOnly` command below. This is an
// allowlist of complete configurations, NOT a search for interesting keys:
// a plugin, helper import, spread or even a trailing statement could change
// discovery. Leave all other JS and glob syntax to the installed runner.
mod static_list {
    use super::*;

    const DEFAULT_INCLUDE: &str = "**/*.{test,spec}.?(c|m)[jt]s?(x)";
    const DEFAULT_EXCLUDE: [&str; 2] = ["**/node_modules/**", "**/.git/**"];

    pub(super) struct StaticConfig<'a> {
        pub(super) include: Option<Vec<&'a str>>,
        pub(super) exclude: Option<Vec<&'a str>>,
        pub(super) globals: Option<bool>,
        pub(super) isolate: Option<bool>,
        pub(super) pass_with_no_tests: Option<bool>,
        pub(super) environment: Option<&'a str>,
        effective_include: Vec<&'a str>,
        extra_excludes: Vec<&'a str>,
    }

    impl Default for StaticConfig<'_> {
        fn default() -> Self {
            Self {
                include: None,
                exclude: None,
                globals: None,
                isolate: None,
                pass_with_no_tests: None,
                environment: None,
                effective_include: vec![DEFAULT_INCLUDE],
                extra_excludes: vec![],
            }
        }
    }

    // Tokenize only the small grammar below. In particular, don't use the
    // permissive cache scanner's handling of escapes or unterminated comments.
    fn tokens(mut src: &str) -> Option<Vec<&str>> {
        if src.len() > 65536 || src.contains(['\\', '\u{2028}', '\u{2029}']) {
            return None;
        }
        let mut out = Vec::new();
        while !src.is_empty() {
            let b = src.as_bytes()[0];
            if b.is_ascii_whitespace() {
                src = &src[1..];
            } else if let Some(rest) = src.strip_prefix("//") {
                src = rest.split_once(['\r', '\n']).map_or("", |(_, tail)| tail);
            } else if let Some(rest) = src.strip_prefix("/*") {
                src = rest.split_once("*/")?.1;
            } else {
                let end = match b {
                    b'"' | b'\'' => src[1..].find(b as char)? + 2,
                    b'{' | b'}' | b'(' | b')' | b'[' | b']' | b',' | b':' | b';' => 1,
                    _ => read_ident(src, 0)?.1,
                };
                out.push(&src[..end]);
                src = &src[end..];
            }
        }
        Some(out)
    }

    fn literal(token: &str) -> Option<&str> {
        token
            .starts_with(['\'', '"'])
            .then(|| &token[1..token.len() - 1])
    }

    fn array<'a>(ts: &mut &[&'a str]) -> Option<Vec<&'a str>> {
        *ts = ts.strip_prefix(&["["])?;
        let mut values = Vec::new();
        while let [value, rest @ ..] = *ts {
            if *value == "]" {
                *ts = rest;
                return Some(values);
            }
            values.push(literal(value)?);
            *ts = match rest {
                [",", more @ ..] => more,
                ["]", ..] => rest,
                _ => return None,
            };
        }
        None
    }

    fn plain(s: &str) -> bool {
        !s.is_empty()
            && !matches!(s, "." | ".." | ".git" | "node_modules")
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    }

    // A literal file, or a suffix glob such as `src/**/*.test.ts`. No general picomatch
    // emulation: e.g. negations, ranges, brace expansion and extglobs differ
    // between glob engines.
    fn supported(pattern: &str) -> bool {
        if pattern == DEFAULT_INCLUDE {
            return true;
        }
        let mut parts = pattern.rsplit('/');
        let name = parts.next().unwrap();
        if let Some(suffix) = name.strip_prefix('*') {
            if !suffix.starts_with('.') || !plain(suffix) {
                return false;
            }
            if parts.clone().next() == Some("**") {
                parts.next();
            }
        } else if !plain(name) {
            return false;
        }
        parts.all(plain)
    }

    pub(super) fn parse(src: &str) -> Option<StaticConfig<'_>> {
        let toks = tokens(src)?;
        let ts = toks.strip_suffix(&[";"]).unwrap_or(&toks);
        let ts = match ts {
            [
                "import",
                "{",
                "defineConfig",
                "}",
                "from",
                module,
                ";",
                rest @ ..,
            ] if literal(module) == Some("vitest/config") => {
                // Require an explicit statement boundary rather than trying
                // to implement JS automatic semicolon insertion.
                rest.strip_prefix(&["export", "default", "defineConfig", "("])?
                    .strip_suffix(&[")"])?
            }
            _ => ts.strip_prefix(&["export", "default"])?,
        };
        let mut cfg = StaticConfig::default();
        if ts == ["{", "}"] {
            return Some(cfg);
        }
        let mut ts = ts.strip_prefix(&["{", "test", ":", "{"])?;
        let mut seen = BTreeSet::new();
        while let [key, ":", rest @ ..] = ts {
            let key = literal(key).unwrap_or(key);
            if !seen.insert(key) {
                return None;
            }
            ts = rest;
            match key {
                "include" => {
                    let inc = array(&mut ts)?;
                    if !inc.iter().all(|p| supported(p)) {
                        return None;
                    }
                    cfg.effective_include = inc.clone();
                    cfg.include = Some(inc);
                }
                "exclude" => {
                    let excludes = array(&mut ts)?;
                    // Custom excludes replace the defaults. Never assume
                    // the two skipped subtrees are still safe to omit.
                    if !DEFAULT_EXCLUDE.iter().all(|p| excludes.contains(p)) {
                        return None;
                    }
                    for &pattern in &excludes {
                        if !DEFAULT_EXCLUDE.contains(&pattern) {
                            let dir = pattern.strip_suffix("/**")?;
                            if !dir.split('/').all(plain) {
                                return None;
                            }
                            cfg.extra_excludes.push(dir);
                        }
                    }
                    cfg.exclude = Some(excludes);
                }
                "globals" => match ts {
                    ["true", rest @ ..] => {
                        cfg.globals = Some(true);
                        ts = rest;
                    }
                    ["false", rest @ ..] => {
                        cfg.globals = Some(false);
                        ts = rest;
                    }
                    _ => return None,
                },
                "isolate" => match ts {
                    ["true", rest @ ..] => {
                        cfg.isolate = Some(true);
                        ts = rest;
                    }
                    ["false", rest @ ..] => {
                        cfg.isolate = Some(false);
                        ts = rest;
                    }
                    _ => return None,
                },
                "passWithNoTests" => match ts {
                    ["true", rest @ ..] => {
                        cfg.pass_with_no_tests = Some(true);
                        ts = rest;
                    }
                    ["false", rest @ ..] => {
                        cfg.pass_with_no_tests = Some(false);
                        ts = rest;
                    }
                    _ => return None,
                },
                "environment" if literal(ts.first()?) == Some("node") => {
                    cfg.environment = Some("node");
                    ts = &ts[1..];
                }
                _ => return None,
            }
            if let Some(rest) = ts.strip_prefix(&[","]) {
                ts = rest;
            } else {
                break;
            }
        }
        matches!(ts, ["}", "}"] | ["}", ",", "}"]).then_some(cfg)
    }

    fn parse_semver_major_minor(version: &str) -> Option<(u64, u64)> {
        let mut parts = version.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor_raw = parts.next()?;
        let minor_digits = minor_raw.split(['-', '+']).next()?;
        let minor = minor_digits.parse::<u64>().ok()?;
        Some((major, minor))
    }

    /// True when the installed Vitest + Vite pair supports `--configLoader native`
    /// (Vite >= 6.1.0, stock Vitest 4.x/5.x CLI).
    #[cfg(test)]
    pub(super) fn supports_native_config_loader(root: &Utf8Path, bin: &Utf8Path) -> bool {
        supports_native_config_loader_cached(root, bin, None)
    }

    pub(super) fn supports_native_config_loader_cached(
        root: &Utf8Path,
        bin: &Utf8Path,
        cache: Option<&VitestFsCacheSync>,
    ) -> bool {
        if root.as_str().contains('\\') {
            return false;
        }
        let Some(vitest_dir) = bin.parent() else {
            return false;
        };
        let now = current_unix_time();
        let active_probe = cache.and_then(|c| c.active_probe_snapshot_for(root));
        let package = vitest_dir.join("package.json");
        let pj: Value = if let Some(ref snap) = active_probe {
            if snap.vitest_pj_path != package {
                return false;
            }
            if let Some(ref bytes) = snap.vitest_pj_bytes {
                let Ok(v) = serde_json::from_slice::<Value>(bytes) else {
                    return false;
                };
                v
            } else {
                let Some(pj_src) = read_cached_utf8_or_disk(package.as_std_path(), cache, now)
                else {
                    return false;
                };
                let Ok(v) = serde_json::from_str::<Value>(&pj_src) else {
                    return false;
                };
                v
            }
        } else {
            let Some(pj_src) = read_cached_utf8_or_disk(package.as_std_path(), cache, now) else {
                return false;
            };
            let Ok(v) = serde_json::from_str::<Value>(&pj_src) else {
                return false;
            };
            if walk_up_find(root, "node_modules/vitest/package.json").as_ref() != Some(&package) {
                return false;
            }
            v
        };
        let Some(version) = pj["version"].as_str() else {
            return false;
        };
        let Some((vitest_major, _)) = parse_semver_major_minor(version) else {
            return false;
        };
        if pj["name"] != "vitest"
            || !(4..6).contains(&vitest_major)
            || read_cached_utf8_or_disk(bin.as_std_path(), cache, now)
                .as_deref()
                .map(str::trim)
                != Some("#!/usr/bin/env node\nimport './dist/cli.js'")
        {
            return false;
        }
        let vite_json: Value = if let Some(ref snap) = active_probe {
            if let Some(ref bytes) = snap.vite_pj_bytes {
                let Ok(v) = serde_json::from_slice::<Value>(bytes) else {
                    return false;
                };
                v
            } else {
                let Some(vite_src) =
                    read_cached_utf8_or_disk(snap.vite_pj_path.as_std_path(), cache, now)
                else {
                    return false;
                };
                let Ok(v) = serde_json::from_str::<Value>(&vite_src) else {
                    return false;
                };
                v
            }
        } else {
            let vite_pj = walk_up_find(root, "node_modules/vite/package.json").or_else(|| {
                let real = fast_canonicalize_utf8(vitest_dir).ok()?;
                walk_up_find(&real, "node_modules/vite/package.json")
            });
            let Some(vite_pj) = vite_pj else {
                return false;
            };
            let Some(vite_src) = read_cached_utf8_or_disk(vite_pj.as_std_path(), cache, now) else {
                return false;
            };
            let Ok(v) = serde_json::from_str::<Value>(&vite_src) else {
                return false;
            };
            v
        };
        let Some(vite_ver) = vite_json["version"].as_str() else {
            return false;
        };
        let Some((vite_major, vite_minor)) = parse_semver_major_minor(vite_ver) else {
            return false;
        };
        (vite_major, vite_minor) >= (6, 1)
    }

    /// Inspect `root` for a single static user config (or no config at all).
    /// Fails closed (`None`) on workspaces, multiple configs, unknown config
    /// extensions, symlinks, or any config rejected by `parse`.
    #[cfg(test)]
    pub(super) fn load_static_config_for_root(root: &Utf8Path) -> Option<Option<String>> {
        load_static_config_for_root_cached(root, None)
    }

    pub(super) fn load_static_config_for_root_cached(
        root: &Utf8Path,
        cache: Option<&VitestFsCacheSync>,
    ) -> Option<Option<String>> {
        let now = current_unix_time();
        let snap = read_dir_snapshot_cached(root.as_std_path(), cache, now)?;
        if snap.has_non_utf8 {
            return None;
        }
        let mut config_name: Option<String> = None;
        for (n, kind) in &snap.entries {
            let lower = n.to_ascii_lowercase();
            if lower.starts_with("vitest.workspace.") {
                return None;
            }
            if USER_CONFIG_NAMES.contains(&n.as_str()) {
                if config_name.is_some() {
                    return None;
                }
                if *kind != CachedEntryKind::File {
                    return None;
                }
                config_name = Some(n.clone());
            } else if lower.starts_with("vitest.config.") || lower.starts_with("vite.config.") {
                return None;
            }
        }
        match config_name {
            Some(name) => {
                let src = read_cached_utf8_or_disk(root.join(name).as_std_path(), cache, now)?;
                parse(&src)?;
                Some(Some(src))
            }
            None => Some(None),
        }
    }

    fn matches_file(pattern: &str, path: &str) -> bool {
        let name = path.rsplit('/').next().unwrap();
        if pattern == DEFAULT_INCLUDE {
            let Some((stem, ext)) = name.rsplit_once('.') else {
                return false;
            };
            let ext = ext.strip_prefix(['c', 'm']).unwrap_or(ext);
            // picomatch also accepts the literal bracket spelling of [jt].
            return (stem.ends_with(".test") || stem.ends_with(".spec"))
                && matches!(ext.strip_suffix('x').unwrap_or(ext), "js" | "ts" | "[jt]s");
        }
        let Some((prefix, suffix)) = pattern.rsplit_once('*') else {
            return path == pattern;
        };
        let Some(rest) = path.strip_prefix(prefix.strip_suffix("**/").unwrap_or(prefix)) else {
            return false;
        };
        (prefix.ends_with("**/") || !rest.contains('/')) && name.ends_with(suffix)
    }

    pub(super) fn discover(
        root: &Utf8Path,
        bin: &Utf8Path,
        snap: &VitestListSnapshot,
    ) -> Option<Vec<ListedFile>> {
        // Pin the behavior checked by the fixture differential tests. Older
        // versions have different excludes. Don't guess for a modified CLI.
        if root.as_str().contains('\\') {
            return None;
        }
        let package = bin.parent()?.join("package.json");
        if snap.vitest_pj_path != package {
            return None;
        }
        let pj: Value = if let Some(ref bytes) = snap.vitest_pj_bytes {
            serde_json::from_slice(bytes).ok()?
        } else {
            read_json(&package).ok()?
        };
        let bin_matches = if snap.vitest_bin_path == bin
            && let Some(ref bytes) = snap.vitest_bin_bytes
        {
            std::str::from_utf8(bytes).ok()?.trim() == "#!/usr/bin/env node\nimport './dist/cli.js'"
        } else {
            read_file_to_string_fast(bin.as_std_path()).ok()?.trim()
                == "#!/usr/bin/env node\nimport './dist/cli.js'"
        };
        if pj["name"] != "vitest" || pj["version"] != "5.0.2" || !bin_matches {
            return None;
        }
        let cfg_src = snap.static_user_config.as_ref()?;
        let cfg = match cfg_src.as_deref() {
            Some(src) => parse(src)?,
            None => StaticConfig::default(),
        };
        let rel_files = snap.static_walked_files.as_ref()?;
        let mut files = Vec::new();
        for rel in rel_files {
            if !cfg.extra_excludes.iter().any(|dir| rel.starts_with(dir))
                && cfg
                    .effective_include
                    .iter()
                    .any(|pattern| matches_file(pattern, rel.as_str()))
            {
                files.push(ListedFile {
                    abs: root.join(rel),
                    project: String::new(),
                });
            }
        }
        files.sort_by(|a, b| a.abs.as_str().cmp(b.abs.as_str()));
        Some(files)
    }

    #[test]
    fn only_complete_static_configs_are_accepted() {
        let cfg = parse(
            r#"
            import { defineConfig } from "vitest/config";
            // projects: ignored in comments
            export default defineConfig({test: {include: ['src/**/*.test.ts',],},});
        "#,
        )
        .unwrap();
        assert_eq!(cfg.effective_include, ["src/**/*.test.ts"]);
        assert_eq!(cfg.include.as_deref(), Some(&["src/**/*.test.ts"][..]));
        for src in [
            "export default { test: { includeSource: ['src/**/*.ts'] } }",
            "export default { test: { include: [process.env.SUITE] } }",
            "export default { test: { include: [`${suite}/**/*.ts`] } }",
            "export default { test: { include: ['../other/a.ts'] } }",
            "export default { test: { include: ['node_modules/a.ts'] } }",
            "export default { test: { include: ['!src/**/*.ts'] } }",
            "export default { test: { include: ['**/*.{tsx,ts}'] } }",
            "export default { test: { exclude: ['dist/**'] } }",
            "export default { test: { dir: 'src' } }",
            "export default { test: { projects: [] } }",
            "export default { test: { workspace: 'vitest.workspace.ts' } }",
            "export default { test: { typecheck: {enabled: true} } }",
            "export default { test: { ...opts } }",
            "export default { root: './app' }",
            "export default { plugins: [custom()] }",
            "export default { test: {}, test: {} }",
            "import {} from './side-effect'; export default {}",
            "import {defineConfig} from 'vitest/config' export default defineConfig({})",
            "export default defineConfig({})",
            "export default {}; /*",
            "export default {}; // comment\rdoSomething()",
            "export default {}; // comment\u{2028}doSomething()",
        ] {
            assert!(parse(src).is_none(), "{src}");
        }
    }
}

impl Adapter for VitestAdapter {
    fn name(&self) -> &'static str {
        "vitest"
    }

    fn project_dir(&self) -> &Utf8Path {
        &self.project_dir
    }

    fn list_test_files(&self, env: &ChildEnv) -> Result<Vec<ListedFile>, AdapterError> {
        let _s = vci_core::span!(info, "vci.adapter.list_test_files", adapter = "vitest");
        let _op_guard = self.begin_snapshot_op(env);
        let snapshot = self.capture_list_snapshot(env);
        let cache_dirs_pair = snapshot
            .as_ref()
            .map(|snap| self.cache_dirs_rw(env, VITEST_LIST_CACHE_BUCKET, snap.portable));
        if let (Some(snap), Some((read_dirs, _, lazy_fb))) =
            (snapshot.as_ref(), cache_dirs_pair.as_ref())
            && (!read_dirs.is_empty() || lazy_fb.is_some())
            && let Some(cached) = self.read_list_cache(read_dirs, lazy_fb.as_ref(), snap)
        {
            return Ok(cached);
        }
        let cache_dirs = cache_dirs_pair.map(|(_, write_dirs, _)| write_dirs);
        let bin = match snapshot.as_ref() {
            Some(snap) => snap.vitest_bin_path.clone(),
            None => self.vitest_bin()?,
        };
        if let (Some(snap), Some(dirs)) = (snapshot.as_ref(), cache_dirs.as_deref())
            && !node_options_non_empty(env)
            && let Some(files) = static_list::discover(&self.project_dir, &bin, snap)
        {
            self.write_list_cache(dirs, snap, &files);
            return Ok(files);
        }
        let tmp = tempfile::tempdir()?;
        let json_path = tmp.path().join("list.json");
        let mut cmd = self.node_cmd();
        cmd.arg(bin.as_str())
            .args(["list", "--filesOnly"])
            .arg(format!("--json={}", json_path.display()));
        apply_env(&mut cmd, env);
        let out = {
            let _t = vci_core::span!(info, "vci.adapter.tool", tool = "vitest list");
            cmd.stdin(Stdio::null()).output()?
        };
        if !out.status.success() {
            return Err(AdapterError::Command {
                cmd: describe(&cmd),
                status: out.status.to_string(),
                stderr: format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
            });
        }
        let text = read_file_to_string_fast(json_path.as_path())?;
        let v: Value = serde_json::from_str(&text).map_err(|e| AdapterError::Parse {
            what: "vitest list --json".into(),
            detail: e.to_string(),
        })?;
        let arr = v.as_array().ok_or_else(|| AdapterError::Parse {
            what: "vitest list --json".into(),
            detail: "not an array".into(),
        })?;
        let mut files = Vec::new();
        for item in arr {
            let file =
                item.get("file")
                    .and_then(Value::as_str)
                    .ok_or_else(|| AdapterError::Parse {
                        what: "vitest list --json".into(),
                        detail: format!("entry without file: {item}"),
                    })?;
            let p = Utf8Path::new(file);
            let abs = if p.is_absolute() {
                p.to_owned()
            } else {
                self.project_dir.join(p)
            };
            let project = item
                .get("projectName")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            files.push(ListedFile { abs, project });
        }
        if let (Some(snap), Some(dirs)) = (snapshot.as_ref(), cache_dirs.as_deref()) {
            self.write_list_cache(dirs, snap, &files);
        }
        Ok(files)
    }

    fn tool_versions(&self) -> Result<ToolVersions, AdapterError> {
        self.tool_versions_with_env(&None)
    }

    fn tool_versions_with_env(&self, env: &ChildEnv) -> Result<ToolVersions, AdapterError> {
        let _s = vci_core::span!(info, "vci.adapter.tool_versions", adapter = "vitest");
        let _op_guard = self.begin_snapshot_op(env);
        let snapshot = self.capture_tools_snapshot(env);
        let cache_dirs_pair = snapshot
            .as_ref()
            .map(|snap| self.cache_dirs_rw(env, VITEST_TOOLS_CACHE_BUCKET, snap.portable));
        if let (Some(snap), Some((read_dirs, _, lazy_fb))) =
            (snapshot.as_ref(), cache_dirs_pair.as_ref())
            && (!read_dirs.is_empty() || lazy_fb.is_some())
            && let Some(cached) = self.read_tools_cache(read_dirs, lazy_fb.as_ref(), snap)
        {
            return Ok(cached);
        }
        let cache_dirs = cache_dirs_pair.map(|(_, write_dirs, _)| write_dirs);
        let node = self.resolve_node_version_with_bin(
            env,
            snapshot.as_ref().map(|s| &s.node_bin),
            snapshot.as_ref().and_then(|s| s.node_file.as_deref()),
            snapshot.as_ref().and_then(|s| s.node_edges.as_deref()),
            snapshot
                .as_ref()
                .and_then(|s| s.node_cached_elf_version.as_ref())
                .map(|o| o.as_deref()),
        )?;
        let fallback_probe = if snapshot.is_none()
            && cfg!(unix)
            && !probe_cache_disabled(env, VITEST_PROBE_CACHE_ENV)
        {
            current_unix_time().and_then(|now| self.capture_or_reuse_probe_snapshot(now))
        } else {
            None
        };
        let mut resolved_vitest_pj: Option<Utf8PathBuf> = None;
        let runner = if let Some(snap) = snapshot.as_ref()
            && let Some(ref bytes) = snap.vitest_pj_bytes
        {
            package_version_from_bytes(&snap.vitest_pj_path, bytes)?
        } else if let Some(probe) = fallback_probe.as_ref()
            && let Some(ref bytes) = probe.vitest_pj_bytes
        {
            package_version_from_bytes(&probe.vitest_pj_path, bytes)?
        } else {
            let vitest_pj = match (snapshot.as_ref(), fallback_probe.as_ref()) {
                (Some(snap), _) => snap.vitest_pj_path.clone(),
                (None, Some(probe)) => probe.vitest_pj_path.clone(),
                (None, None) => walk_up_find(&self.project_dir, "node_modules/vitest/package.json")
                    .ok_or_else(|| AdapterError::NotFound("vitest package.json".into()))?,
            };
            let ver = package_version(&vitest_pj)?;
            resolved_vitest_pj = Some(vitest_pj);
            ver
        };
        let bundler = if let Some(snap) = snapshot.as_ref()
            && let Some(ref bytes) = snap.vite_pj_bytes
        {
            package_version_from_bytes(&snap.vite_pj_path, bytes)?
        } else if let Some(probe) = fallback_probe.as_ref()
            && let Some(ref bytes) = probe.vite_pj_bytes
        {
            package_version_from_bytes(&probe.vite_pj_path, bytes)?
        } else {
            // Same lookup order as the collector: vite resolved from the project
            // root first, then from vitest's own location.
            let vite_pj = match (snapshot.as_ref(), fallback_probe.as_ref()) {
                (Some(snap), _) => snap.vite_pj_path.clone(),
                (None, Some(probe)) => probe.vite_pj_path.clone(),
                (None, None) => {
                    let vitest_pj = match resolved_vitest_pj {
                        Some(p) => p,
                        None => walk_up_find(&self.project_dir, "node_modules/vitest/package.json")
                            .ok_or_else(|| AdapterError::NotFound("vitest package.json".into()))?,
                    };
                    walk_up_find(&self.project_dir, "node_modules/vite/package.json")
                        .or_else(|| {
                            let real = fast_canonicalize_utf8(vitest_pj.parent()?).ok()?;
                            walk_up_find(&real, "node_modules/vite/package.json")
                        })
                        .ok_or_else(|| AdapterError::NotFound("vite package.json".into()))?
                }
            };
            package_version(&vite_pj)?
        };
        let versions = ToolVersions {
            node,
            runner,
            bundler,
            ..Default::default()
        };
        if let (Some(snap), Some(dirs)) = (snapshot.as_ref(), cache_dirs.as_deref()) {
            self.write_tools_cache(dirs, snap, &versions);
        }
        Ok(versions)
    }

    fn canonical_argv(&self, project_dir_rel_to_repo: &str, project_rel: &str) -> Vec<String> {
        vec![
            "vitest".into(),
            "run".into(),
            "--root".into(),
            project_dir_rel_to_repo.into(),
            project_rel.into(),
        ]
    }

    fn config_candidates(&self) -> Vec<Utf8PathBuf> {
        CONFIG_NAMES
            .iter()
            .map(|n| self.project_dir.join(n))
            .collect()
    }

    fn snapshot_candidates(&self, test_abs: &Utf8Path) -> Vec<Utf8PathBuf> {
        match (test_abs.parent(), test_abs.file_name()) {
            (Some(dir), Some(name)) => vec![dir.join("__snapshots__").join(format!("{name}.snap"))],
            _ => vec![],
        }
    }

    fn collector_dirs(&self) -> Vec<Utf8PathBuf> {
        self.cached_plugin()
            .map(|(dir, _, _)| dir)
            .ok()
            .into_iter()
            .collect()
    }

    fn builtin_hash(&self) -> &'static [&'static str] {
        VITEST_HASH
    }

    fn builtin_ignore(&self) -> &'static [&'static str] {
        VITEST_IGNORE
    }

    fn run_collect(&self, files: &[String], env: &ChildEnv) -> Result<RunOutput, AdapterError> {
        let bin = self.vitest_bin()?;
        let (plugin, index, main_preload) = self.cached_plugin()?;
        let out_dir = tempfile::Builder::new().prefix("vci-out-").tempdir()?;
        let out_dir_p = Utf8Path::from_path(out_dir.path())
            .ok_or_else(|| AdapterError::NotFound("non-UTF-8 temp dir".into()))?;
        let index_url = path_to_file_url(&index);

        let cc_dir = self.maybe_prepare_compile_cache(env);
        let _preseed = cc_dir
            .as_ref()
            .map(|cc| self.spawn_compile_cache_preseed(&bin, &plugin, cc, env));
        let static_src = if !node_options_non_empty(env)
            && static_list::supports_native_config_loader_cached(
                &self.project_dir,
                &bin,
                Some(&self.fs_cache),
            ) {
            static_list::load_static_config_for_root_cached(&self.project_dir, Some(&self.fs_cache))
        } else {
            None
        };
        let (wrapper_src, native_loader) = if let Some(maybe_cfg_src) = static_src {
            let cfg = match maybe_cfg_src.as_deref() {
                Some(s) => static_list::parse(s),
                None => Some(static_list::StaticConfig::default()),
            };
            if let Some(cfg) = cfg {
                (
                    render_static_native_wrapper_source(
                        &self.project_dir,
                        &cfg,
                        &index_url,
                        cc_dir.is_some(),
                    )?,
                    true,
                )
            } else {
                let user_cfg = find_user_config(&self.project_dir);
                (
                    render_wrapper_source(&self.project_dir, user_cfg.as_deref(), &index_url)?,
                    false,
                )
            }
        } else {
            let user_cfg = find_user_config(&self.project_dir);
            (
                render_wrapper_source(&self.project_dir, user_cfg.as_deref(), &index_url)?,
                false,
            )
        };
        let (wrapper, _wrapper_dir) = self.write_cached_wrapper(env, &wrapper_src)?;

        let mut cmd = self.node_cmd();
        cmd.arg("--import")
            .arg(file_url(&main_preload))
            .arg(bin.as_str())
            .arg("run")
            .arg("--config")
            .arg(wrapper.as_str());
        if native_loader {
            cmd.args(["--configLoader", "native"]);
        }
        cmd.args(files);
        apply_env(&mut cmd, env);
        cmd.env("VCI_OUT", out_dir_p.as_str());
        if native_loader {
            cmd.env("VCI_STATIC_WRAPPER", wrapper.as_str());
        }
        if let Some(cc_dir) = cc_dir {
            cmd.env("NODE_COMPILE_CACHE", cc_dir.as_str());
            cmd.env("VCI_INTERNAL_COMPILE_CACHE", "1");
        }
        // Vitest's own output goes to our stderr so that stdout stays clean for
        // machine-readable output of the CLI.
        cmd.stdin(Stdio::null()).stdout(std::io::stderr());
        let status = {
            let _t = vci_core::span!(info, "vci.adapter.tool", tool = "vitest run");
            cmd.status()?
        };
        let files = parse_jsonl_dir(out_dir_p)?;
        Ok(RunOutput {
            exit_code: status.code(),
            files,
        })
    }

    fn run_plain(&self, files: &[String], env: &ChildEnv) -> Result<Option<i32>, AdapterError> {
        let bin = self.vitest_bin()?;
        let mut cmd = self.node_cmd();
        cmd.arg(bin.as_str()).arg("run").args(files);
        apply_env(&mut cmd, env);
        cmd.stdin(Stdio::null()).stdout(std::io::stderr());
        Ok(cmd.status()?.code())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache_util::resolve_native_executable;

    #[test]
    fn file_url_escapes() {
        assert_eq!(
            file_url(Utf8Path::new("/a b/c#d.js")),
            "file:///a%20b/c%23d.js"
        );
    }

    #[test]
    fn path_to_file_url_matches_node() {
        assert_eq!(
            path_to_file_url(Utf8Path::new("/a b/c#d.js")),
            "file:///a%20b/c%23d.js"
        );
        assert_eq!(
            path_to_file_url(Utf8Path::new("/tmp/@vci/vitest/src/index.js")),
            "file:///tmp/@vci/vitest/src/index.js"
        );
        assert_eq!(
            path_to_file_url(Utf8Path::new("/tmp/a+b~c[d]/café.js")),
            "file:///tmp/a+b%7Ec%5Bd%5D/caf%C3%A9.js"
        );
        assert_eq!(
            path_to_file_url(Utf8Path::new("/tmp/a:b=c,d;e!f$g&h'i(j)k*l")),
            "file:///tmp/a:b=c,d;e!f$g&h'i(j)k*l"
        );
    }

    #[test]
    fn snapshot_candidates_follow_vitest_layout() {
        let a = VitestAdapter::new(Utf8Path::new("/nonexistent/proj"));
        assert_eq!(
            a.snapshot_candidates(Utf8Path::new("/p/src/b.test.ts")),
            vec![Utf8PathBuf::from("/p/src/__snapshots__/b.test.ts.snap")]
        );
        assert_eq!(
            a.canonical_argv(".", "src/b.test.ts"),
            ["vitest", "run", "--root", ".", "src/b.test.ts"]
        );
        assert!(
            a.config_candidates()
                .iter()
                .any(|p| p.ends_with("vitest.config.ts"))
        );
    }

    #[test]
    fn config_scanner_accepts_static_and_rejects_dynamic_or_insource() {
        let simple = r#"
            import { defineConfig } from "vitest/config";
            // includeSource, process.cwd(), and __dirname in comments must not trip the scanner
            export default defineConfig({ test: { include: ["src/**/*.test.ts"] } });
        "#;
        assert_eq!(
            scan_js_config_specifiers(simple),
            Some(vec!["vitest/config".to_owned()])
        );

        let with_local = r#"
            import base from "./vitest.base";
            const extra = require("../shared/extra");
            export default { ...base, ...extra };
        "#;
        assert_eq!(
            scan_js_config_specifiers(with_local),
            Some(vec![
                "./vitest.base".to_owned(),
                "../shared/extra".to_owned()
            ])
        );

        // Static hashed env var accesses are allowed because `list_env_relevant` hashes them.
        assert_eq!(
            scan_js_config_specifiers(
                "export default { test: { include: process.env.MY_SUITE ? [process.env['MY_SUITE']] : ['src/**/*.test.ts'] } };"
            ),
            Some(vec![])
        );
        assert_eq!(
            scan_js_config_specifiers(
                "export default { test: { include: process.env?.CI ? ['src/a.test.ts'] : ['src/b.test.ts'] } };"
            ),
            Some(vec![])
        );
        assert_eq!(
            scan_js_config_specifiers(
                "export default { define: { MODE: import.meta.env.MODE, X: import.meta.env.VITE_FLAG } };"
            ),
            Some(vec![])
        );

        // Dynamic, in-source, filesystem, path-sensitive, and unhashed env configs fail closed.
        for bad in [
            "export default { test: { includeSource: ['src/**/*.ts'] } };",
            "import fs from 'node:fs'; export default {};",
            "const m = await import(dynamicPath); export default m;",
            "const m = require(getPath()); export default m;",
            "export default { root: process.cwd() };",
            "export default { root: `${process.cwd()}/sub` };",
            "export default { root: __dirname };",
            "export default { root: `${__dirname}/sub` };",
            "export default { root: __filename };",
            "export default { root: import.meta.dirname };",
            "export default { root: import.meta.filename };",
            "export default { root: import.meta.url };",
            "import { fileURLToPath } from 'node:url'; export default {};",
            "import { loadEnv } from 'vite'; export default {};",
            "export default { test: { include: ['../other/**/*.test.ts'] } };",
            "export default { test: { dir: '..' } };",
            "export default { test: { include: process.env.PWD ? ['a'] : ['b'] } };",
            "export default { test: { include: process.env['XDG_CACHE_HOME'] ? ['a'] : ['b'] } };",
            "export default { test: { include: process.env.TMPDIR ? ['a'] : ['b'] } };",
            "export default { test: { include: process.env.VCI_CUSTOM ? ['a'] : ['b'] } };",
            "export default { test: { include: process.env[key] ? ['a'] : ['b'] } };",
            "const { CI } = process.env; export default {};",
            "const keys = Object.keys(process.env); export default {};",
            "const p = process; export default {};",
            "export default { test: { include: import.meta.env.PWD ? ['a'] : ['b'] } };",
            "export default { test: { include: import.meta.env[k] ? ['a'] : ['b'] } };",
            "export default { test: { seed: Date.now() } };",
            "export default { test: { seed: Math.random() } };",
        ] {
            assert_eq!(scan_js_config_specifiers(bad), None, "must reject: {bad}");
        }
    }

    #[test]
    fn stat_is_stable_for_cache_rejects_future_and_racy_timestamps() {
        let mk = |ms, mns, cs, cns| StatFingerprint {
            dev: 1,
            ino: 2,
            size: 100,
            mtime_sec: ms,
            mtime_nsec: mns,
            ctime_sec: cs,
            ctime_nsec: cns,
            mode: 0o100644,
        };
        let now = (1_700_000_000, 500_000_000);
        assert!(!stat_is_stable_for_cache(
            &mk(now.0 + 1, 0, now.0 - 5, 1),
            now
        ));
        assert!(!stat_is_stable_for_cache(
            &mk(now.0, now.1 - 5_000_000, now.0, now.1 - 5_000_000),
            now
        ));
        assert!(stat_is_stable_for_cache(
            &mk(now.0, now.1 - 25_000_000, now.0, now.1 - 25_000_000),
            now
        ));
        // Coarse 1-second timestamp (nsec == 0) requires >= 2s margin.
        assert!(!stat_is_stable_for_cache(
            &mk(now.0 - 1, 0, now.0 - 1, 0),
            now
        ));
        assert!(stat_is_stable_for_cache(
            &mk(now.0 - 2, 0, now.0 - 2, 0),
            now
        ));
    }

    #[test]
    fn racy_same_tick_file_and_dir_mutation_is_caught_via_digest() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let dir = root.join("src");
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = root.join("vitest.config.ts");
        std::fs::write(&cfg, "export default { test: { include: ['a'] } };\n").unwrap();

        let file_check_before =
            capture_portable_file_check(cfg.as_std_path(), &root, &root, &root, true).unwrap();
        assert!(matches!(file_check_before, PortableFileCheck::File { .. }));

        // Same-length overwrite inside the same timestamp tick must change the digest.
        std::fs::write(&cfg, "export default { test: { include: ['b'] } };\n").unwrap();
        let file_check_after =
            capture_portable_file_check(cfg.as_std_path(), &root, &root, &root, true).unwrap();
        assert_ne!(file_check_before, file_check_after);

        // Same for directory entries within the same tick.
        let dir_checks_before = capture_project_dir_checks(&root).unwrap();
        let src_before = dir_checks_before
            .iter()
            .find(|d| d.rel_path == "src")
            .unwrap()
            .clone();
        std::fs::write(dir.join("new.test.ts"), "").unwrap();
        let dir_checks_after = capture_project_dir_checks(&root).unwrap();
        let src_after = dir_checks_after
            .iter()
            .find(|d| d.rel_path == "src")
            .unwrap();
        assert_ne!(src_before, *src_after);
    }

    #[test]
    fn vitest_xdg_cache_dirs_prefers_xdg_and_home_over_git_common_dir() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        let home = base.join("home");
        let xdg = base.join("custom-xdg");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();

        // 1. Unset XDG_CACHE_HOME: `$HOME/.cache` precedes `.git/vci`.
        let env_home: ChildEnv = Some(vec![("HOME".into(), home.as_str().into())]);
        let dirs_home =
            vitest_xdg_cache_dirs_for_env(&repo, &repo, &env_home, VITEST_LIST_CACHE_BUCKET);
        assert_eq!(
            dirs_home,
            vec![
                home.join(".cache/vci").join(VITEST_LIST_CACHE_BUCKET),
                repo.join(".git/vci").join(VITEST_LIST_CACHE_BUCKET),
            ]
        );

        // 2. Explicit external XDG_CACHE_HOME: precedes `.git/vci` and omits `$HOME/.cache`.
        let env_xdg: ChildEnv = Some(vec![
            ("HOME".into(), home.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
        ]);
        let dirs_xdg =
            vitest_xdg_cache_dirs_for_env(&repo, &repo, &env_xdg, VITEST_LIST_CACHE_BUCKET);
        assert_eq!(
            dirs_xdg,
            vec![
                xdg.join("vci").join(VITEST_LIST_CACHE_BUCKET),
                repo.join(".git/vci").join(VITEST_LIST_CACHE_BUCKET),
            ]
        );

        // 3. In-tree XDG_CACHE_HOME: rejected; falls back to `$HOME/.cache` then `.git/vci`.
        let env_inside: ChildEnv = Some(vec![
            ("HOME".into(), home.as_str().into()),
            (
                "XDG_CACHE_HOME".into(),
                repo.join("inside-xdg").as_str().into(),
            ),
        ]);
        let dirs_inside =
            vitest_xdg_cache_dirs_for_env(&repo, &repo, &env_inside, VITEST_LIST_CACHE_BUCKET);
        assert_eq!(
            dirs_inside,
            vec![
                home.join(".cache/vci").join(VITEST_LIST_CACHE_BUCKET),
                repo.join(".git/vci").join(VITEST_LIST_CACHE_BUCKET),
            ]
        );
    }

    #[test]
    fn digests_ignore_ephemeral_vite_and_git_but_track_vci_entries() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let nm = root.join("node_modules");
        std::fs::create_dir_all(nm.join("vitest")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();

        let nm_before = node_modules_entries_digest(nm.as_std_path()).unwrap();
        for ephemeral in EPHEMERAL_NODE_MODULES_ENTRIES {
            std::fs::create_dir_all(nm.join(ephemeral)).unwrap();
        }
        assert_eq!(
            node_modules_entries_digest(nm.as_std_path()).unwrap(),
            nm_before,
            "ephemeral Vite/Vitest cache dirs must not bust node_modules digest"
        );
        std::fs::create_dir_all(nm.join("extra-pkg")).unwrap();
        assert_ne!(
            node_modules_entries_digest(nm.as_std_path()).unwrap(),
            nm_before,
            "adding a real package must bust node_modules digest"
        );

        let proj_before = project_dir_entries_digest(root.as_std_path()).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        assert_eq!(
            project_dir_entries_digest(root.as_std_path()).unwrap(),
            proj_before,
            ".git must not bust project dir digest"
        );
        std::fs::create_dir_all(root.join(".vci")).unwrap();
        assert_ne!(
            project_dir_entries_digest(root.as_std_path()).unwrap(),
            proj_before
        );
        let proj_before = project_dir_entries_digest(root.as_std_path()).unwrap();
        std::fs::write(root.join("extra.test.ts"), "").unwrap();
        assert_ne!(
            project_dir_entries_digest(root.as_std_path()).unwrap(),
            proj_before,
            "adding a test file must bust project dir digest"
        );
    }

    #[test]
    fn portable_keys_match_across_clones_and_exclude_pwd() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        // Use the compiled test executable itself as a guaranteed native binary
        // outside both clones (`resolve_native_executable` rejects shell scripts).
        let native_bin =
            Utf8PathBuf::from_path_buf(std::env::current_exe().unwrap().canonicalize().unwrap())
                .unwrap();
        // Sleep past the 20 ms racy-stat margin if the test binary was just linked.
        std::thread::sleep(std::time::Duration::from_millis(30));

        let setup_clone = |name: &str, with_vite_temp: bool| -> Utf8PathBuf {
            let dir = base.join(name);
            std::fs::create_dir_all(dir.join(".git")).unwrap();
            std::fs::create_dir_all(dir.join("src")).unwrap();
            std::fs::create_dir_all(dir.join("node_modules/vitest")).unwrap();
            std::fs::create_dir_all(dir.join("node_modules/vite")).unwrap();
            if with_vite_temp {
                std::fs::create_dir_all(dir.join("node_modules/.vite-temp")).unwrap();
                std::fs::create_dir_all(dir.join("node_modules/.vite")).unwrap();
            }
            std::fs::write(dir.join("package.json"), r#"{"name":"demo"}"#).unwrap();
            std::fs::write(dir.join("package-lock.json"), r#"{"lockfileVersion":3}"#).unwrap();
            std::fs::write(dir.join("node_modules/vitest/vitest.mjs"), "// vitest\n").unwrap();
            std::fs::write(
                dir.join("node_modules/vitest/package.json"),
                r#"{"version":"5.0.2"}"#,
            )
            .unwrap();
            std::fs::write(
                dir.join("node_modules/vite/package.json"),
                r#"{"version":"7.0.0"}"#,
            )
            .unwrap();
            std::fs::write(
                dir.join("vitest.config.ts"),
                "export default { test: { include: ['src/**/*.test.ts'] } };\n",
            )
            .unwrap();
            std::fs::write(dir.join("src/a.test.ts"), "test('a', () => {});\n").unwrap();
            dir
        };

        let clone_a = setup_clone("clone-a", true);
        let clone_b = setup_clone("clone-b-different-length", false);
        let mut a = VitestAdapter::new(&clone_a);
        let mut b = VitestAdapter::new(&clone_b);
        a.node = native_bin.as_str().into();
        b.node = native_bin.as_str().into();

        let env_a: ChildEnv = Some(vec![
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("PWD".into(), clone_a.as_str().into()),
            ("XDG_CACHE_HOME".into(), base.join("xdg").as_str().into()),
        ]);
        let env_b: ChildEnv = Some(vec![
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("PWD".into(), clone_b.as_str().into()),
            ("XDG_CACHE_HOME".into(), base.join("xdg").as_str().into()),
        ]);

        let ta = a.capture_tools_snapshot(&env_a).unwrap();
        let tb = b.capture_tools_snapshot(&env_b).unwrap();
        assert!(ta.portable && tb.portable);
        assert_eq!(
            ta.key, tb.key,
            "tools key must match across distinct clones"
        );

        let la = a.capture_list_snapshot(&env_a).unwrap();
        let lb = b.capture_list_snapshot(&env_b).unwrap();
        assert!(la.portable && lb.portable);
        assert_eq!(la.key, lb.key, "list key must match across distinct clones");

        // Changing a relevant env var must invalidate the portable list key.
        let mut env_b2 = env_b.clone().unwrap();
        env_b2.push(("MY_FILTER".into(), "smoke".into()));
        let lb2 = b.capture_list_snapshot(&Some(env_b2)).unwrap();
        assert_ne!(la.key, lb2.key, "relevant env var must change list key");
    }

    #[test]
    fn single_pass_project_dir_checks_matches_digest_and_fails_closed_on_dir_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        std::fs::create_dir_all(root.join("src/sub")).unwrap();
        std::fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
        std::fs::write(root.join("package.json"), "{}\n").unwrap();
        std::fs::write(root.join("src/a.test.ts"), "test\n").unwrap();
        std::fs::write(root.join("src/sub/b.test.ts"), "test\n").unwrap();

        let checks = capture_project_dir_checks(&root).unwrap();
        assert_eq!(checks.len(), 3);
        for check in &checks {
            let dir = if check.rel_path.is_empty() {
                root.clone()
            } else {
                root.join(&check.rel_path)
            };
            assert_eq!(
                Some(check.entries_sha256.clone()),
                project_dir_entries_digest(dir.as_std_path()),
                "digest mismatch for {:?}",
                check.rel_path
            );
        }

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("src/sub"), root.join("src/linked-sub")).unwrap();
            assert!(
                capture_project_dir_checks(&root).is_none(),
                "symlinked subdirectory must fail closed"
            );
        }
    }

    #[test]
    fn static_config_preserves_all_fields_and_renders_native_wrapper() {
        let src = r#"
            import { defineConfig } from "vitest/config";
            export default defineConfig({
                test: {
                    include: ["src/**/*.test.ts"],
                    exclude: ["**/node_modules/**", "**/.git/**", "dist/**"],
                    globals: true,
                    isolate: false,
                    passWithNoTests: true,
                    environment: "node",
                },
            });
        "#;
        let cfg = static_list::parse(src).expect("static config should parse");
        assert_eq!(cfg.include.as_deref(), Some(&["src/**/*.test.ts"][..]));
        assert_eq!(
            cfg.exclude.as_deref(),
            Some(&["**/node_modules/**", "**/.git/**", "dist/**"][..])
        );
        assert_eq!(cfg.globals, Some(true));
        assert_eq!(cfg.isolate, Some(false));
        assert_eq!(cfg.pass_with_no_tests, Some(true));
        assert_eq!(cfg.environment, Some("node"));

        let rendered = render_static_native_wrapper_source(
            Utf8Path::new("/repo/proj"),
            &cfg,
            "file:///plugin/src/index.js",
            false,
        )
        .unwrap();
        assert!(rendered.contains("import vci from \"file:///plugin/src/index.js\";"));
        assert!(!rendered.contains("flushCompileCache"));
        assert!(rendered.contains("plugins: [vci({ staticConfig: true })],"));
        assert!(rendered.contains("root: \"/repo/proj\","));
        assert!(rendered.contains("\"include\":[\"src/**/*.test.ts\"]"));
        assert!(rendered.contains("\"isolate\":false"));
        assert!(rendered.contains("\"globals\":true"));
        assert!(rendered.contains("\"passWithNoTests\":true"));
        assert!(rendered.contains("\"environment\":\"node\""));

        let flushed = render_static_native_wrapper_source(
            Utf8Path::new("/repo/proj"),
            &cfg,
            "file:///plugin/src/index.js",
            true,
        )
        .unwrap();
        assert!(flushed.contains("import _vciMod from \"node:module\";"));
        assert!(flushed.contains("flushCompileCache"));
        assert!(flushed.contains("plugins: [vci({ staticConfig: true })],"));

        let empty = render_static_native_wrapper_source(
            Utf8Path::new("/repo/proj"),
            &static_list::StaticConfig::default(),
            "file:///plugin/src/index.js",
            false,
        )
        .unwrap();
        assert!(!empty.contains("test:"));
    }

    #[test]
    fn load_static_config_for_root_fails_closed_on_ambiguous_workspace_or_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        // No config -> empty static config allowed.
        assert_eq!(static_list::load_static_config_for_root(&root), Some(None));

        // Single static config -> accepted.
        let static_src = "export default { test: { include: ['src/**/*.test.ts'] } };\n";
        std::fs::write(root.join("vitest.config.ts"), static_src).unwrap();
        assert_eq!(
            static_list::load_static_config_for_root(&root),
            Some(Some(static_src.to_owned()))
        );

        // Ambiguous second config -> fail closed.
        std::fs::write(root.join("vite.config.ts"), "export default {};\n").unwrap();
        assert_eq!(static_list::load_static_config_for_root(&root), None);
        std::fs::remove_file(root.join("vite.config.ts")).unwrap();

        // Workspace file -> fail closed.
        std::fs::write(root.join("vitest.workspace.ts"), "export default [];\n").unwrap();
        assert_eq!(static_list::load_static_config_for_root(&root), None);
        std::fs::remove_file(root.join("vitest.workspace.ts")).unwrap();

        // Dynamic config -> fail closed.
        std::fs::write(
            root.join("vitest.config.ts"),
            "export default { plugins: [custom()] };\n",
        )
        .unwrap();
        assert_eq!(static_list::load_static_config_for_root(&root), None);

        #[cfg(unix)]
        {
            std::fs::remove_file(root.join("vitest.config.ts")).unwrap();
            let target = root.join("real.config.ts");
            std::fs::write(&target, static_src).unwrap();
            std::os::unix::fs::symlink(&target, root.join("vitest.config.ts")).unwrap();
            assert_eq!(
                static_list::load_static_config_for_root(&root),
                None,
                "symlinked config must fail closed"
            );
        }
    }

    #[test]
    fn supports_native_config_loader_checks_vitest_and_vite_versions() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let vitest_dir = root.join("node_modules/vitest");
        let vite_dir = root.join("node_modules/vite");
        std::fs::create_dir_all(&vitest_dir).unwrap();
        std::fs::create_dir_all(&vite_dir).unwrap();
        let bin = vitest_dir.join("vitest.mjs");
        std::fs::write(&bin, "#!/usr/bin/env node\nimport './dist/cli.js'\n").unwrap();
        std::fs::write(
            vitest_dir.join("package.json"),
            r#"{"name":"vitest","version":"5.0.2"}"#,
        )
        .unwrap();
        std::fs::write(
            vite_dir.join("package.json"),
            r#"{"name":"vite","version":"8.0.0"}"#,
        )
        .unwrap();
        assert!(static_list::supports_native_config_loader(&root, &bin));

        // Vite 6.0.9 does not support --configLoader native.
        std::fs::write(
            vite_dir.join("package.json"),
            r#"{"name":"vite","version":"6.0.9"}"#,
        )
        .unwrap();
        assert!(!static_list::supports_native_config_loader(&root, &bin));

        // Vitest 3.x fails closed.
        std::fs::write(
            vite_dir.join("package.json"),
            r#"{"name":"vite","version":"6.2.0"}"#,
        )
        .unwrap();
        std::fs::write(
            vitest_dir.join("package.json"),
            r#"{"name":"vitest","version":"3.2.4"}"#,
        )
        .unwrap();
        assert!(!static_list::supports_native_config_loader(&root, &bin));
    }

    #[test]
    fn write_cached_wrapper_and_compile_cache_use_xdg_and_respect_overrides() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let proj = base.join("proj");
        let xdg = base.join("xdg");
        std::fs::create_dir_all(&proj).unwrap();
        let adapter = VitestAdapter::new(&proj);

        let env: ChildEnv = Some(vec![("XDG_CACHE_HOME".into(), xdg.as_str().into())]);
        let cc = adapter.maybe_prepare_compile_cache(&env).unwrap();
        assert_eq!(cc, xdg.join("vci").join(VITEST_COMPILE_CACHE_BUCKET));
        assert!(cc.as_std_path().is_dir());

        // Respects explicit user NODE_COMPILE_CACHE and NODE_DISABLE_COMPILE_CACHE.
        let env_user_cc: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
            ("NODE_COMPILE_CACHE".into(), "/custom/cc".into()),
        ]);
        assert!(adapter.maybe_prepare_compile_cache(&env_user_cc).is_none());

        let env_disable_cc: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
            ("NODE_DISABLE_COMPILE_CACHE".into(), "1".into()),
        ]);
        assert!(
            adapter
                .maybe_prepare_compile_cache(&env_disable_cc)
                .is_none()
        );

        let env_probe_off: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
            (VITEST_PROBE_CACHE_ENV.into(), "0".into()),
        ]);
        assert!(
            adapter
                .maybe_prepare_compile_cache(&env_probe_off)
                .is_none()
        );

        // Content-addressed wrapper reuses the same cached file path on repeat writes.
        let src = "export default {};\n";
        let (p1, g1) = adapter.write_cached_wrapper(&env, src).unwrap();
        let (p2, g2) = adapter.write_cached_wrapper(&env, src).unwrap();
        assert!(g1.is_none() && g2.is_none());
        assert_eq!(p1, p2);
        assert!(p1.starts_with(xdg.join("vci").join(VITEST_WRAPPER_CACHE_BUCKET)));
        assert_eq!(std::fs::read_to_string(&p1).unwrap(), src);

        // When cache is disabled, falls back to a temporary directory.
        let (p3, g3) = adapter.write_cached_wrapper(&env_probe_off, src).unwrap();
        assert!(g3.is_some());
        assert_ne!(p3, p1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_elf_node_version_probe_matches_live_node_and_fails_closed() {
        let t = tempfile::tempdir().unwrap();
        let proj = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();

        // 1. Live parity against real `node` binary on PATH (when ELF64 official release).
        if let Some(node_bin) = resolve_native_executable(OsStr::new("node"), &None) {
            let out = Command::new(&node_bin.canonical_path)
                .arg("--version")
                .output()
                .unwrap();
            assert!(out.status.success());
            let expected = String::from_utf8_lossy(&out.stdout)
                .trim()
                .trim_start_matches('v')
                .to_owned();
            let probed = inspect_linux_elf_node_version(Path::new(&node_bin.canonical_path));
            if let Some(got) = probed {
                assert_eq!(
                    got, expected,
                    "ELF64 probe must match `node --version` byte-for-byte"
                );
            }
            // Official release binaries (e.g. `22.24.0`, no `-pre`/`-rc` suffix) on x86_64/aarch64
            // without libnode.so should hit the fast path.
            if !expected.contains('-') {
                let mut adapter = VitestAdapter::new(&proj);
                adapter.node = OsString::from(&node_bin.canonical_path);
                let env_clean: ChildEnv = Some(vec![
                    ("PATH".into(), std::env::var_os("PATH").unwrap_or_default()),
                    (VITEST_PROBE_CACHE_ENV.into(), "0".into()),
                ]);
                let got_ver = adapter
                    .resolve_node_version_with_bin(&env_clean, None, None, None, None)
                    .unwrap();
                assert_eq!(got_ver, expected);

                // Kill-switch, NODE_OPTIONS, LD_PRELOAD, and LD_AUDIT all fail closed (`None`).
                for (k, v) in [
                    (VITEST_ELF_PROBE_ENV, "0"),
                    ("NODE_OPTIONS", "--no-warnings"),
                    ("LD_PRELOAD", "/nonexistent.so"),
                    ("LD_AUDIT", "/nonexistent.so"),
                ] {
                    let env_guard: ChildEnv = Some(vec![
                        ("PATH".into(), std::env::var_os("PATH").unwrap_or_default()),
                        (k.into(), v.into()),
                    ]);
                    assert!(
                        adapter
                            .try_linux_elf_node_version(&env_guard, None, None, None, None)
                            .is_none(),
                        "ELF probe must fail closed when {k}={v}"
                    );
                }
            }
        }

        // 2. Non-Node ELF binary (this test runner executable) fails closed cleanly.
        let self_exe = std::env::current_exe().unwrap();
        assert!(inspect_linux_elf_node_version(&self_exe).is_none());

        // 3. Truncated / non-ELF file fails closed cleanly.
        let bad = proj.join("not-node");
        std::fs::write(&bad, b"#!/bin/sh\necho v20.99.0\n").unwrap();
        assert!(inspect_linux_elf_node_version(bad.as_std_path()).is_none());
        std::fs::write(&bad, b"\x7fELF\x02\x01\x01\x00truncated").unwrap();
        assert!(inspect_linux_elf_node_version(bad.as_std_path()).is_none());

        // 4. Shell script wrapper still resolves via `node --version` fallback.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let shim = proj.join("node-shim");
            std::fs::write(&shim, "#!/bin/sh\necho v20.99.1-custom\n").unwrap();
            std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut adapter = VitestAdapter::new(&proj);
            adapter.node = OsString::from(shim.as_str());
            let env_shim: ChildEnv = Some(vec![
                ("PATH".into(), std::env::var_os("PATH").unwrap_or_default()),
                (VITEST_PROBE_CACHE_ENV.into(), "0".into()),
            ]);
            assert!(
                adapter
                    .try_linux_elf_node_version(&env_shim, None, None, None, None)
                    .is_none()
            );
            assert_eq!(
                adapter
                    .resolve_node_version_with_bin(&env_shim, None, None, None, None)
                    .unwrap(),
                "20.99.1-custom"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_elf_node_version_probe_synthetic_pie_x86_64_aarch64_and_prerelease_reject() {
        fn build_synthetic_node_elf(
            e_machine: u16,
            major: u32,
            minor: u32,
            patch: u32,
            release_cstr: &[u8],
            ver_cstr: &[u8],
            url_cstr: &[u8],
        ) -> Vec<u8> {
            fn gnu_hash(name: &[u8]) -> u32 {
                let mut h: u32 = 5381;
                for &b in name {
                    h = h.wrapping_mul(33).wrapping_add(u32::from(b));
                }
                h
            }
            const TEXT_VA: u64 = 0x1000;
            const RODATA_VA: u64 = 0x2000;
            const RELRO_VA: u64 = 0x3000;

            let mut rodata = Vec::new();
            let rel_off = rodata.len() as u64;
            rodata.extend_from_slice(release_cstr);
            rodata.push(0);
            let ver_off = rodata.len() as u64;
            rodata.extend_from_slice(ver_cstr);
            rodata.push(0);
            let url_off = rodata.len() as u64;
            rodata.extend_from_slice(url_cstr);
            rodata.push(0);

            let rel_va = RODATA_VA + rel_off;
            let ver_va = RODATA_VA + ver_off;
            let url_va = RODATA_VA + url_off;

            // napi_node_version { major, minor, patch, pad=0, release_ptr=0 (filled by .rela.dyn) }
            let mut relro = Vec::new();
            relro.extend_from_slice(&major.to_le_bytes());
            relro.extend_from_slice(&minor.to_le_bytes());
            relro.extend_from_slice(&patch.to_le_bytes());
            relro.extend_from_slice(&0u32.to_le_bytes());
            relro.extend_from_slice(&0u64.to_le_bytes());

            let rela_type: u64 = if e_machine == 62 { 8 } else { 1027 };
            let mut rela_dyn = Vec::new();
            rela_dyn.extend_from_slice(&(RELRO_VA + 16).to_le_bytes());
            rela_dyn.extend_from_slice(&rela_type.to_le_bytes());
            rela_dyn.extend_from_slice(&(rel_va as i64).to_le_bytes());

            let mut text = Vec::new();
            let (napi_off, napi_sz, ver_fn_off, ver_fn_sz, rel_fn_off, rel_fn_sz);
            if e_machine == 62 {
                // x86_64 PIE: `lea disp32(%rip), %rax; mov %rax, (%rsi); ret`
                napi_off = text.len() as u64;
                let disp = (RELRO_VA as i64) - ((TEXT_VA + napi_off + 7) as i64);
                text.extend_from_slice(&[0x48, 0x8d, 0x05]);
                text.extend_from_slice(&(disp as i32).to_le_bytes());
                text.extend_from_slice(&[0x48, 0x89, 0x06, 0xc3]);
                napi_sz = text.len() as u64 - napi_off;

                ver_fn_off = text.len() as u64;
                let disp_v = (ver_va as i64) - ((TEXT_VA + ver_fn_off + 7) as i64);
                text.extend_from_slice(&[0x48, 0x8d, 0x0d]);
                text.extend_from_slice(&(disp_v as i32).to_le_bytes());
                text.push(0xc3);
                ver_fn_sz = text.len() as u64 - ver_fn_off;

                rel_fn_off = text.len() as u64;
                let disp_u = (url_va as i64) - ((TEXT_VA + rel_fn_off + 7) as i64);
                text.extend_from_slice(&[0x48, 0x8d, 0x0d]);
                text.extend_from_slice(&(disp_u as i32).to_le_bytes());
                text.push(0xc3);
                rel_fn_sz = text.len() as u64 - rel_fn_off;
            } else {
                // aarch64 PIE: `adrp x0, page; add x0, x0, #lo12; str x0, [x1]; ret`
                fn encode_adrp(rd: u32, pc: u64, target: u64) -> u32 {
                    let delta_pages = ((target & !0xfff) as i64 - (pc & !0xfff) as i64) >> 12;
                    let imm = (delta_pages as u64) & 0x1fffff;
                    let immlo = ((imm & 0x3) as u32) << 29;
                    let immhi = (((imm >> 2) & 0x7ffff) as u32) << 5;
                    0x9000_0000 | immlo | immhi | rd
                }
                fn encode_add_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
                    0x9100_0000 | ((imm12 & 0xfff) << 10) | (rn << 5) | rd
                }
                napi_off = text.len() as u64;
                text.extend_from_slice(&encode_adrp(0, TEXT_VA + napi_off, RELRO_VA).to_le_bytes());
                text.extend_from_slice(
                    &encode_add_imm(0, 0, (RELRO_VA & 0xfff) as u32).to_le_bytes(),
                );
                text.extend_from_slice(&0xf900_0020u32.to_le_bytes()); // str x0, [x1]
                text.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret
                napi_sz = text.len() as u64 - napi_off;

                ver_fn_off = text.len() as u64;
                text.extend_from_slice(&encode_adrp(2, TEXT_VA + ver_fn_off, ver_va).to_le_bytes());
                text.extend_from_slice(
                    &encode_add_imm(2, 2, (ver_va & 0xfff) as u32).to_le_bytes(),
                );
                text.extend_from_slice(&0xd65f_03c0u32.to_le_bytes());
                ver_fn_sz = text.len() as u64 - ver_fn_off;

                rel_fn_off = text.len() as u64;
                text.extend_from_slice(&encode_adrp(3, TEXT_VA + rel_fn_off, url_va).to_le_bytes());
                text.extend_from_slice(
                    &encode_add_imm(3, 3, (url_va & 0xfff) as u32).to_le_bytes(),
                );
                text.extend_from_slice(&0xd65f_03c0u32.to_le_bytes());
                rel_fn_sz = text.len() as u64 - rel_fn_off;
            }

            let syms: &[(&[u8], u64, u64)] = &[
                (b"napi_get_node_version", TEXT_VA + napi_off, napi_sz),
                (
                    b"_ZN4node8Metadata8VersionsC1Ev",
                    TEXT_VA + ver_fn_off,
                    ver_fn_sz,
                ),
                (
                    b"_ZN4node8Metadata7ReleaseC1Ev",
                    TEXT_VA + rel_fn_off,
                    rel_fn_sz,
                ),
            ];
            let mut dynstr = vec![0u8];
            let mut dynsym = vec![0u8; 24]; // sym 0 = STN_UNDEF
            let mut chains = Vec::new();
            for (idx, (name, va, sz)) in syms.iter().enumerate() {
                let noff = dynstr.len() as u32;
                dynstr.extend_from_slice(name);
                dynstr.push(0);
                dynsym.extend_from_slice(&noff.to_le_bytes());
                dynsym.push((1 << 4) | 2); // STB_GLOBAL | STT_FUNC
                dynsym.push(0);
                dynsym.extend_from_slice(&1u16.to_le_bytes()); // section 1 = .text
                dynsym.extend_from_slice(&va.to_le_bytes());
                dynsym.extend_from_slice(&sz.to_le_bytes());
                let mut h = gnu_hash(name) & !1;
                if idx + 1 == syms.len() {
                    h |= 1;
                }
                chains.push(h);
            }
            // .gnu.hash: nbuckets=1, symoffset=1, bloom_size=1, bloom_shift=1
            let mut gnuhash = Vec::new();
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            gnuhash.extend_from_slice(&(!0u64).to_le_bytes()); // bloom word
            gnuhash.extend_from_slice(&1u32.to_le_bytes()); // bucket 0 -> sym 1
            for h in chains {
                gnuhash.extend_from_slice(&h.to_le_bytes());
            }

            let mut shstrtab = vec![0u8];
            let mut add_shname = |s: &[u8]| -> u32 {
                let off = shstrtab.len() as u32;
                shstrtab.extend_from_slice(s);
                shstrtab.push(0);
                off
            };
            let n_text = add_shname(b".text");
            let n_rodata = add_shname(b".rodata");
            let n_relro = add_shname(b".data.rel.ro");
            let n_gnuhash = add_shname(b".gnu.hash");
            let n_dynsym = add_shname(b".dynsym");
            let n_dynstr = add_shname(b".dynstr");
            let n_rela = add_shname(b".rela.dyn");
            let n_shstr = add_shname(b".shstrtab");

            let mut img = vec![0u8; 64];
            let mut append = |data: &[u8]| -> (u64, u64) {
                while img.len() % 8 != 0 {
                    img.push(0);
                }
                let off = img.len() as u64;
                img.extend_from_slice(data);
                (off, data.len() as u64)
            };
            let (text_foff, text_fsz) = append(&text);
            let (ro_foff, ro_fsz) = append(&rodata);
            let (relro_foff, relro_fsz) = append(&relro);
            let (gh_foff, gh_fsz) = append(&gnuhash);
            let (dsym_foff, dsym_fsz) = append(&dynsym);
            let (dstr_foff, dstr_fsz) = append(&dynstr);
            let (rela_foff, rela_fsz) = append(&rela_dyn);
            let (shstr_foff, shstr_fsz) = append(&shstrtab);

            while img.len() % 8 != 0 {
                img.push(0);
            }
            let e_shoff = img.len() as u64;
            let push_shdr = |buf: &mut Vec<u8>,
                             name: u32,
                             stype: u32,
                             flags: u64,
                             addr: u64,
                             off: u64,
                             size: u64,
                             entsize: u64| {
                buf.extend_from_slice(&name.to_le_bytes());
                buf.extend_from_slice(&stype.to_le_bytes());
                buf.extend_from_slice(&flags.to_le_bytes());
                buf.extend_from_slice(&addr.to_le_bytes());
                buf.extend_from_slice(&off.to_le_bytes());
                buf.extend_from_slice(&size.to_le_bytes());
                buf.extend_from_slice(&0u32.to_le_bytes());
                buf.extend_from_slice(&0u32.to_le_bytes());
                buf.extend_from_slice(&8u64.to_le_bytes());
                buf.extend_from_slice(&entsize.to_le_bytes());
            };
            push_shdr(&mut img, 0, 0, 0, 0, 0, 0, 0); // 0: SHT_NULL
            push_shdr(&mut img, n_text, 1, 0x6, TEXT_VA, text_foff, text_fsz, 0);
            push_shdr(&mut img, n_rodata, 1, 0x2, RODATA_VA, ro_foff, ro_fsz, 0);
            push_shdr(
                &mut img, n_relro, 1, 0x3, RELRO_VA, relro_foff, relro_fsz, 0,
            );
            push_shdr(&mut img, n_gnuhash, 0x6fff_fff6, 0x2, 0, gh_foff, gh_fsz, 0);
            push_shdr(&mut img, n_dynsym, 11, 0x2, 0, dsym_foff, dsym_fsz, 24);
            push_shdr(&mut img, n_dynstr, 3, 0x2, 0, dstr_foff, dstr_fsz, 0);
            push_shdr(&mut img, n_rela, 4, 0x2, 0, rela_foff, rela_fsz, 24);
            push_shdr(&mut img, n_shstr, 3, 0, 0, shstr_foff, shstr_fsz, 0);

            // Populate ELF64 LE ET_DYN header.
            img[0..4].copy_from_slice(b"\x7fELF");
            img[4] = 2;
            img[5] = 1;
            img[6] = 1;
            img[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
            img[18..20].copy_from_slice(&e_machine.to_le_bytes());
            img[20..24].copy_from_slice(&1u32.to_le_bytes());
            img[40..48].copy_from_slice(&e_shoff.to_le_bytes());
            img[52..54].copy_from_slice(&64u16.to_le_bytes());
            img[58..60].copy_from_slice(&64u16.to_le_bytes());
            img[60..62].copy_from_slice(&9u16.to_le_bytes());
            img[62..64].copy_from_slice(&8u16.to_le_bytes());
            img
        }

        let t = tempfile::tempdir().unwrap();
        for (arch_name, e_machine) in [("x86_64", 62u16), ("aarch64", 183u16)] {
            let p = t.path().join(format!("node-{arch_name}-pie"));
            let ok_elf = build_synthetic_node_elf(
                e_machine,
                22,
                24,
                0,
                b"node",
                b"22.24.0",
                b"https://nodejs.org/download/release/v22.24.0/node-v22.24.0.tar.gz",
            );
            std::fs::write(&p, ok_elf).unwrap();
            assert_eq!(
                inspect_linux_elf_node_version(&p).as_deref(),
                Some("22.24.0"),
                "{arch_name} PIE official release must decode"
            );

            // Prerelease / custom tag mismatch must fail closed (`None`).
            let pre_elf = build_synthetic_node_elf(
                e_machine,
                22,
                24,
                0,
                b"node",
                b"22.24.0-rc.0",
                b"https://nodejs.org/download/release/v22.24.0-rc.0/node-v22.24.0-rc.0.tar.gz",
            );
            std::fs::write(&p, pre_elf).unwrap();
            assert!(
                inspect_linux_elf_node_version(&p).is_none(),
                "{arch_name} prerelease tag must fail closed"
            );

            // Non-node release name (e.g. fork) must fail closed (`None`).
            let fork_elf = build_synthetic_node_elf(
                e_machine,
                22,
                24,
                0,
                b"io.js",
                b"22.24.0",
                b"https://nodejs.org/download/release/v22.24.0/node-v22.24.0.tar.gz",
            );
            std::fs::write(&p, fork_elf).unwrap();
            assert!(
                inspect_linux_elf_node_version(&p).is_none(),
                "{arch_name} non-node release must fail closed"
            );
        }
    }

    #[test]
    fn compile_cache_empty_and_preseed_guards() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let cc = root.join("cc");
        assert!(!compile_cache_is_empty(&cc));
        std::fs::create_dir_all(&cc).unwrap();
        assert!(compile_cache_is_empty(&cc));

        let vitest_dir = root.join("node_modules/vitest");
        std::fs::create_dir_all(&vitest_dir).unwrap();
        std::fs::write(vitest_dir.join("package.json"), r#"{"name":"vitest"}"#).unwrap();
        let bin = vitest_dir.join("vitest.mjs");
        let plugin = root.join("plugin");
        let adapter = VitestAdapter::new(&root);

        // Non-empty NODE_OPTIONS disables pre-seeding even on an empty dir.
        let env_opts: ChildEnv = Some(vec![("NODE_OPTIONS".into(), "--no-warnings".into())]);
        let g = adapter.spawn_compile_cache_preseed(&bin, &plugin, &cc, &env_opts);
        assert!(g.0.is_none());

        // Non-empty compile cache dir disables pre-seeding (warm runs spawn nothing).
        std::fs::write(cc.join("entry"), b"cached").unwrap();
        assert!(!compile_cache_is_empty(&cc));
        let g2 = adapter.spawn_compile_cache_preseed(&bin, &plugin, &cc, &None);
        assert!(g2.0.is_none());
    }

    #[test]
    fn fs_cache_revalidates_mutations_and_deferred_git_init() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let sub = root.join("app");
        std::fs::create_dir_all(&sub).unwrap();
        let adapter = VitestAdapter::new(&sub);

        // Before `.git` exists, stop_root is `sub` and `None` is not cached permanently.
        assert_eq!(adapter.cached_stop_root(), sub);
        std::fs::create_dir_all(root.join(".git")).unwrap();
        assert_eq!(adapter.cached_stop_root(), root);

        // File cache hit and fail-closed invalidation on mutation.
        let f = sub.join("package.json");
        std::fs::write(&f, br#"{"name":"a","version":"1.0.0"}"#).unwrap();
        let future = (i64::MAX / 2, 0u32);
        let (c1, b1) = capture_portable_file_check_cached(
            f.as_std_path(),
            &sub,
            &sub,
            &root,
            false,
            true,
            Some(&adapter.fs_cache),
            Some(future),
        )
        .unwrap();
        assert_eq!(
            b1.as_deref(),
            Some(&br#"{"name":"a","version":"1.0.0"}"#[..])
        );

        // Mutating file size/mtime invalidates cached entry immediately.
        std::fs::write(&f, br#"{"name":"a","version":"2.0.0-updated"}"#).unwrap();
        let (c2, b2) = capture_portable_file_check_cached(
            f.as_std_path(),
            &sub,
            &sub,
            &root,
            false,
            true,
            Some(&adapter.fs_cache),
            Some(future),
        )
        .unwrap();
        assert_ne!(c1, c2);
        assert_eq!(
            b2.as_deref(),
            Some(&br#"{"name":"a","version":"2.0.0-updated"}"#[..])
        );

        // Directory snapshot invalidation when a new file is added.
        let d1 = read_dir_snapshot_cached(sub.as_std_path(), Some(&adapter.fs_cache), Some(future))
            .unwrap();
        assert!(!d1.may_contain("pnpm-lock.yaml"));
        std::fs::write(sub.join("pnpm-lock.yaml"), b"lockfileVersion: '9.0'\n").unwrap();
        let d2 = read_dir_snapshot_cached(
            sub.as_std_path(),
            Some(&adapter.fs_cache),
            current_unix_time(),
        )
        .unwrap();
        assert!(d2.may_contain("pnpm-lock.yaml"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_elf_node_version_coalesced_reads_match_edges_and_bound_preads() {
        let Some(expected_id) = resolve_native_executable(OsStr::new("node"), &None) else {
            return;
        };
        let out = Command::new(&expected_id.canonical_path)
            .arg("--version")
            .output()
            .unwrap();
        assert!(out.status.success());
        let expected_ver = String::from_utf8_lossy(&out.stdout)
            .trim()
            .trim_start_matches('v')
            .to_owned();

        let (got_id, file, edges) =
            native_binary_identity_file_and_edges(Path::new(&expected_id.canonical_path))
                .expect("native binary identity + edges");
        assert_eq!(got_id, expected_id);

        let mut stats_with_edges = ElfProbeStats::default();
        let v_edges = inspect_linux_elf_node_version_file_with_edges_and_stats(
            &file,
            Some(&edges),
            Some(&mut stats_with_edges),
        );
        let mut stats_no_edges = ElfProbeStats::default();
        let v_no_edges = inspect_linux_elf_node_version_file_with_edges_and_stats(
            &file,
            None,
            Some(&mut stats_no_edges),
        );
        assert_eq!(v_edges, v_no_edges);

        if let Some(ver) = v_edges {
            assert_eq!(ver, expected_ver);
            // Reusing `ElfFileEdges` eliminates `ehdr`, `shdrs`, `.shstrtab`,
            // and `.gnu.hash` header `pread64` calls (at least 4 fewer calls)
            // while keeping total `pread64` bytes compact (<= 4 KiB).
            assert!(
                stats_with_edges.pread_calls + 4 <= stats_no_edges.pread_calls,
                "expected edges to eliminate >=4 pread64s: with={stats_with_edges:?} without={stats_no_edges:?}"
            );
            assert!(
                stats_with_edges.pread_calls <= 8,
                "too many pread64s with edges (expected <=8 coalesced reads): {stats_with_edges:?}"
            );
            assert!(
                stats_with_edges.pread_bytes <= 1536,
                "pread64 bytes grew too large (evicted-ELF risk): {stats_with_edges:?}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_elf_release_c1ev_single_symbol_fast_path_and_fail_closed() {
        // 1. Canonical `.rodata` `"node\0"` + matching `source_url` & `headers_url` -> Some("22.23.4").
        let rel_rodata = [
            "node",
            "https://nodejs.org/download/release/v22.23.4/node-v22.23.4.tar.gz",
            "https://nodejs.org/download/release/v22.23.4/node-v22.23.4-headers.tar.gz",
        ];
        assert_eq!(
            verify_release_c1ev_fast_path(&[], true, &rel_rodata).as_deref(),
            Some("22.23.4")
        );

        // 2. x86_64 GCC/libstdc++ inline SSO `"node"` store (`movl $0x65646f6e`, `movq $4`, `movb $0`)
        //    with only `source_url` and `headers_url` in `.rodata` -> Some("22.23.4").
        let mut sso_code = Vec::new();
        // `movl $0x65646f6e, 0x10(%rbx)` (c7 43 10 6e 6f 64 65)
        sso_code.extend_from_slice(&[0xc7, 0x43, 0x10, b'n', b'o', b'd', b'e']);
        // `movq $4, 0x08(%rbx)` (48 c7 43 08 04 00 00 00)
        sso_code.extend_from_slice(&[0x48, 0xc7, 0x43, 0x08, 0x04, 0x00, 0x00, 0x00]);
        // `movb $0, 0x14(%rbx)` (c6 43 14 00)
        sso_code.extend_from_slice(&[0xc6, 0x43, 0x14, 0x00]);
        assert!(has_inline_sso_node_name_x86_64(&sso_code));
        let rel_urls_only = [
            "https://nodejs.org/download/release/v22.23.4/node-v22.23.4.tar.gz",
            "https://nodejs.org/download/release/v22.23.4/node-v22.23.4-headers.tar.gz",
        ];
        assert_eq!(
            verify_release_c1ev_fast_path(&sso_code, true, &rel_urls_only).as_deref(),
            Some("22.23.4")
        );
        // Non-x86_64 must not interpret x86_64 opcodes as SSO `"node"`.
        assert_eq!(
            verify_release_c1ev_fast_path(&sso_code, false, &rel_urls_only),
            None
        );

        // 3. Fail-closed: missing `"node"` name (neither `.rodata` nor SSO).
        assert_eq!(
            verify_release_c1ev_fast_path(&[], true, &rel_urls_only),
            None
        );

        // 4. Fail-closed: mismatched `source_url` vs `headers_url` versions.
        let rel_mismatch = [
            "node",
            "https://nodejs.org/download/release/v22.23.4/node-v22.23.4.tar.gz",
            "https://nodejs.org/download/release/v22.23.5/node-v22.23.5-headers.tar.gz",
        ];
        assert_eq!(
            verify_release_c1ev_fast_path(&[], true, &rel_mismatch),
            None
        );

        // 5. Fail-closed: prerelease / nightly URLs.
        let rel_pre = [
            "node",
            "https://nodejs.org/download/release/v22.23.4-rc.1/node-v22.23.4-rc.1.tar.gz",
            "https://nodejs.org/download/release/v22.23.4-rc.1/node-v22.23.4-rc.1-headers.tar.gz",
        ];
        assert_eq!(verify_release_c1ev_fast_path(&[], true, &rel_pre), None);

        // 6. Fail-closed: fork URL domain or non-node binary name.
        let rel_fork = [
            "io.js",
            "https://example.invalid/download/release/v22.23.4/node-v22.23.4.tar.gz",
            "https://example.invalid/download/release/v22.23.4/node-v22.23.4-headers.tar.gz",
        ];
        assert_eq!(verify_release_c1ev_fast_path(&[], true, &rel_fork), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_elf_node_version_probe_shifted_large_gap_truncated_and_collision_layouts() {
        fn gnu_hash(name: &[u8]) -> u32 {
            let mut h: u32 = 5381;
            for &b in name {
                h = h.wrapping_mul(33).wrapping_add(u32::from(b));
            }
            h
        }

        // Builds a customizable x86_64 ET_DYN synthetic Node ELF64 to exercise:
        // - `text_gap`: extra padding between Metadata::Release and Metadata::Versions
        // - `ro_gap`: extra padding between `.rodata` strings
        // - `extra_dummy_syms`: colliding symbols in bucket 0 (`nbuckets = 1`)
        // - `trailing_pad`: bytes appended AFTER section headers (pushes shdrs out of tail)
        #[allow(clippy::too_many_arguments)]
        fn build_custom_elf(
            major: u32,
            minor: u32,
            patch: u32,
            text_gap: usize,
            ro_gap: usize,
            extra_dummy_syms: usize,
            trailing_pad: usize,
            include_release_sym: bool,
            bad_release_ptr: bool,
        ) -> Vec<u8> {
            const TEXT_VA: u64 = 0x10_0000;
            const RODATA_VA: u64 = 0x20_0000;
            const RELRO_VA: u64 = 0x30_0000;

            let ver_cstr = format!("{major}.{minor}.{patch}");
            let url_cstr =
                format!("https://nodejs.org/download/release/v{ver_cstr}/node-v{ver_cstr}.tar.gz");

            let mut rodata = Vec::new();
            let ro_rel = rodata.len() as u64;
            rodata.extend_from_slice(b"node\0");
            rodata.resize(rodata.len() + ro_gap, 0);
            let ro_ver = rodata.len() as u64;
            rodata.extend_from_slice(ver_cstr.as_bytes());
            rodata.push(0);
            rodata.resize(rodata.len() + ro_gap, 0);
            let ro_url = rodata.len() as u64;
            rodata.extend_from_slice(url_cstr.as_bytes());
            rodata.push(0);

            let mut relro = vec![0u8; 24];
            relro[0..4].copy_from_slice(&major.to_le_bytes());
            relro[4..8].copy_from_slice(&minor.to_le_bytes());
            relro[8..12].copy_from_slice(&patch.to_le_bytes());
            let mut rela = vec![0u8; 24];
            rela[0..8].copy_from_slice(&(RELRO_VA + 16).to_le_bytes());
            rela[8..16].copy_from_slice(&8u64.to_le_bytes()); // R_X86_64_RELATIVE
            let rel_addend = if bad_release_ptr {
                0x9999_0000u64
            } else {
                RODATA_VA + ro_rel
            };
            rela[16..24].copy_from_slice(&rel_addend.to_le_bytes());

            let emit_lea = |buf: &mut Vec<u8>, target_va: u64| {
                let pc = TEXT_VA + buf.len() as u64 + 7;
                let disp = (target_va as i64 - pc as i64) as i32;
                buf.extend_from_slice(&[0x48, 0x8d, 0x05]);
                buf.extend_from_slice(&disp.to_le_bytes());
            };
            let mut text = Vec::new();
            let f_napi_off = text.len() as u64;
            emit_lea(&mut text, RELRO_VA);
            text.extend_from_slice(&[0x48, 0x89, 0x06, 0xc3]); // mov %rax, (%rsi); ret
            let f_napi_sz = text.len() as u64 - f_napi_off;

            let f_rel_off = text.len() as u64;
            emit_lea(&mut text, RODATA_VA + ro_url);
            text.push(0xc3);
            let f_rel_sz = text.len() as u64 - f_rel_off;

            text.resize(text.len() + text_gap, 0x90);
            let f_ver_off = text.len() as u64;
            emit_lea(&mut text, RODATA_VA + ro_ver);
            text.push(0xc3);
            let f_ver_sz = text.len() as u64 - f_ver_off;

            let mut syms: Vec<(String, u64, u64)> = Vec::new();
            for i in 0..extra_dummy_syms {
                syms.push((format!("dummy_collider_{i}"), TEXT_VA, 1));
            }
            syms.push((
                "napi_get_node_version".into(),
                TEXT_VA + f_napi_off,
                f_napi_sz,
            ));
            syms.push((
                "_ZN4node8Metadata8VersionsC1Ev".into(),
                TEXT_VA + f_ver_off,
                f_ver_sz,
            ));
            if include_release_sym {
                syms.push((
                    "_ZN4node8Metadata7ReleaseC1Ev".into(),
                    TEXT_VA + f_rel_off,
                    f_rel_sz,
                ));
            }

            let mut dynstr = vec![0u8];
            let mut dynsym = vec![0u8; 24];
            let mut chains = Vec::new();
            for (idx, (name, va, sz)) in syms.iter().enumerate() {
                let off = dynstr.len() as u32;
                dynstr.extend_from_slice(name.as_bytes());
                dynstr.push(0);
                let mut sym = [0u8; 24];
                sym[0..4].copy_from_slice(&off.to_le_bytes());
                sym[4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
                sym[6..8].copy_from_slice(&1u16.to_le_bytes()); // .text
                sym[8..16].copy_from_slice(&va.to_le_bytes());
                sym[16..24].copy_from_slice(&sz.to_le_bytes());
                dynsym.extend_from_slice(&sym);
                let mut h = gnu_hash(name.as_bytes()) & !1;
                if idx + 1 == syms.len() {
                    h |= 1;
                }
                chains.push(h);
            }

            // nbuckets = 1 puts ALL symbols in one collision chain starting at symoffset=1.
            let mut gnuhash = Vec::new();
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            gnuhash.extend_from_slice(&0u32.to_le_bytes());
            gnuhash.extend_from_slice(&u64::MAX.to_le_bytes());
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            for c in chains {
                gnuhash.extend_from_slice(&c.to_le_bytes());
            }

            let mut shstrtab = vec![0u8];
            let mut add_s = |s: &[u8]| -> u32 {
                let o = shstrtab.len() as u32;
                shstrtab.extend_from_slice(s);
                shstrtab.push(0);
                o
            };
            let n_text = add_s(b".text");
            let n_rodata = add_s(b".rodata");
            let n_relro = add_s(b".data.rel.ro");
            let n_gnuhash = add_s(b".gnu.hash");
            let n_dynsym = add_s(b".dynsym");
            let n_dynstr = add_s(b".dynstr");
            let n_rela = add_s(b".rela.dyn");
            let n_shstr = add_s(b".shstrtab");

            let mut img = vec![0u8; 64];
            let mut push_sec = |data: &[u8]| -> (u64, u64) {
                while !img.len().is_multiple_of(8) {
                    img.push(0);
                }
                let off = img.len() as u64;
                img.extend_from_slice(data);
                (off, data.len() as u64)
            };
            let (gh_foff, gh_fsz) = push_sec(&gnuhash);
            let (text_foff, text_fsz) = push_sec(&text);
            let (ro_foff, ro_fsz) = push_sec(&rodata);
            let (relro_foff, relro_fsz) = push_sec(&relro);
            let (dsym_foff, dsym_fsz) = push_sec(&dynsym);
            let (dstr_foff, dstr_fsz) = push_sec(&dynstr);
            let (rela_foff, rela_fsz) = push_sec(&rela);
            let (shstr_foff, shstr_fsz) = push_sec(&shstrtab);
            while !img.len().is_multiple_of(8) {
                img.push(0);
            }
            let e_shoff = img.len() as u64;
            let push_shdr = |buf: &mut Vec<u8>,
                             name: u32,
                             ty: u32,
                             flags: u64,
                             addr: u64,
                             off: u64,
                             size: u64,
                             entsize: u64| {
                let mut s = [0u8; 64];
                s[0..4].copy_from_slice(&name.to_le_bytes());
                s[4..8].copy_from_slice(&ty.to_le_bytes());
                s[8..16].copy_from_slice(&flags.to_le_bytes());
                s[16..24].copy_from_slice(&addr.to_le_bytes());
                s[24..32].copy_from_slice(&off.to_le_bytes());
                s[32..40].copy_from_slice(&size.to_le_bytes());
                s[56..64].copy_from_slice(&entsize.to_le_bytes());
                buf.extend_from_slice(&s);
            };
            push_shdr(&mut img, 0, 0, 0, 0, 0, 0, 0);
            push_shdr(&mut img, n_text, 1, 0x6, TEXT_VA, text_foff, text_fsz, 0);
            push_shdr(&mut img, n_rodata, 1, 0x2, RODATA_VA, ro_foff, ro_fsz, 0);
            push_shdr(
                &mut img, n_relro, 1, 0x3, RELRO_VA, relro_foff, relro_fsz, 0,
            );
            push_shdr(&mut img, n_gnuhash, 0x6fff_fff6, 0x2, 0, gh_foff, gh_fsz, 0);
            push_shdr(&mut img, n_dynsym, 11, 0x2, 0, dsym_foff, dsym_fsz, 24);
            push_shdr(&mut img, n_dynstr, 3, 0x2, 0, dstr_foff, dstr_fsz, 0);
            push_shdr(&mut img, n_rela, 4, 0x2, 0, rela_foff, rela_fsz, 24);
            push_shdr(&mut img, n_shstr, 3, 0, 0, shstr_foff, shstr_fsz, 0);
            img.resize(img.len() + trailing_pad, 0xab);

            img[0..4].copy_from_slice(b"\x7fELF");
            img[4] = 2;
            img[5] = 1;
            img[6] = 1;
            img[16..18].copy_from_slice(&3u16.to_le_bytes());
            img[18..20].copy_from_slice(&62u16.to_le_bytes());
            img[20..24].copy_from_slice(&1u32.to_le_bytes());
            img[40..48].copy_from_slice(&e_shoff.to_le_bytes());
            img[52..54].copy_from_slice(&64u16.to_le_bytes());
            img[58..60].copy_from_slice(&64u16.to_le_bytes());
            img[60..62].copy_from_slice(&9u16.to_le_bytes());
            img[62..64].copy_from_slice(&8u16.to_le_bytes());
            img
        }

        let t = tempfile::tempdir().unwrap();

        // 1. Compact layout with `ElfFileEdges`: almost everything sits inside
        //    head/tail edges so pread count is tiny and result is exact.
        let p_compact = t.path().join("node-compact");
        std::fs::write(
            &p_compact,
            build_custom_elf(22, 23, 4, 0, 0, 0, 0, true, false),
        )
        .unwrap();
        let (_, f_compact, e_compact) = native_binary_identity_file_and_edges(&p_compact).unwrap();
        let mut st_compact = ElfProbeStats::default();
        assert_eq!(
            inspect_linux_elf_node_version_file_with_edges_and_stats(
                &f_compact,
                Some(&e_compact),
                Some(&mut st_compact),
            )
            .as_deref(),
            Some("22.23.4")
        );
        assert!(
            st_compact.pread_calls <= 2,
            "compact synthetic ELF should serve almost entirely from edges: {st_compact:?}"
        );

        // 2. Shifted section headers (16 KiB trailing padding pushes shdrs and
        //    `.shstrtab` outside the 4 KiB tail) + large gaps (> 16 KiB in `.text`
        //    and `.rodata`) + long `.gnu.hash` collision chain (12 dummy entries
        //    forcing multi-batch chain refills beyond CHAIN_BATCH_ENTRIES=8).
        let p_shifted = t.path().join("node-shifted-large-gap");
        std::fs::write(
            &p_shifted,
            build_custom_elf(24, 1, 7, 20 * 1024, 20 * 1024, 12, 16 * 1024, true, false),
        )
        .unwrap();
        let (_, f_shifted, e_shifted) = native_binary_identity_file_and_edges(&p_shifted).unwrap();
        assert_eq!(
            inspect_linux_elf_node_version_file_with_edges(&f_shifted, Some(&e_shifted)).as_deref(),
            Some("24.1.7")
        );
        assert_eq!(
            inspect_linux_elf_node_version_file_with_edges(&f_shifted, None).as_deref(),
            Some("24.1.7")
        );

        // 3. Fail-closed safety: missing required symbol, out-of-section release ptr,
        //    corrupted e_shoff past EOF, and truncated section table.
        let p_missing_sym = t.path().join("node-missing-sym");
        std::fs::write(
            &p_missing_sym,
            build_custom_elf(22, 23, 4, 0, 0, 0, 0, false, false),
        )
        .unwrap();
        assert!(inspect_linux_elf_node_version(&p_missing_sym).is_none());

        let p_bad_rel = t.path().join("node-bad-rel");
        std::fs::write(
            &p_bad_rel,
            build_custom_elf(22, 23, 4, 0, 0, 0, 0, true, true),
        )
        .unwrap();
        assert!(inspect_linux_elf_node_version(&p_bad_rel).is_none());

        let mut bad_shoff = build_custom_elf(22, 23, 4, 0, 0, 0, 0, true, false);
        bad_shoff[40..48].copy_from_slice(&0xffff_fff0u64.to_le_bytes());
        let p_bad_shoff = t.path().join("node-bad-shoff");
        std::fs::write(&p_bad_shoff, &bad_shoff).unwrap();
        assert!(inspect_linux_elf_node_version(&p_bad_shoff).is_none());

        let mut truncated = build_custom_elf(22, 23, 4, 0, 0, 0, 0, true, false);
        truncated.truncate(truncated.len() - 100);
        let p_trunc = t.path().join("node-trunc");
        std::fs::write(&p_trunc, &truncated).unwrap();
        assert!(inspect_linux_elf_node_version(&p_trunc).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn node_bin_cache_keys_on_path_revalidates_mutations_and_coalesces_concurrent_lookups() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::sync::atomic::Ordering;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let bin_a = root.join("bin_a");
        let bin_b = root.join("bin_b");
        let bin_sym = root.join("bin_sym");
        std::fs::create_dir_all(&bin_a).unwrap();
        std::fs::create_dir_all(&bin_b).unwrap();
        std::fs::create_dir_all(&bin_sym).unwrap();

        // Build two distinct valid native binaries (copies of current_exe with
        // different trailing bytes so size + edge_sha256 differ).
        let self_bytes = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let node_a = bin_a.join("node");
        let node_b = bin_b.join("node");
        std::fs::write(&node_a, &self_bytes).unwrap();
        let mut b_bytes = self_bytes.clone();
        b_bytes.extend_from_slice(b"VCI-BIN-B");
        std::fs::write(&node_b, &b_bytes).unwrap();
        std::fs::set_permissions(&node_a, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&node_b, std::fs::Permissions::from_mode(0o755)).unwrap();

        let adapter = VitestAdapter::new(&root);
        let env_a: ChildEnv = Some(vec![("PATH".into(), OsString::from(bin_a.as_str()))]);
        let env_b: ChildEnv = Some(vec![("PATH".into(), OsString::from(bin_b.as_str()))]);
        let future = (i64::MAX / 2, 0u32);

        // 1. Concurrent singleflight: 4 threads resolve the same PATH simultaneously
        //    and trigger exactly ONE `$PATH` scan + open + edge-read.
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let results: Vec<_> = std::thread::scope(|s| {
            let mut handles = Vec::new();
            for _ in 0..4 {
                let a = adapter.clone();
                let env = env_a.clone();
                let bar = std::sync::Arc::clone(&barrier);
                handles.push(s.spawn(move || {
                    bar.wait();
                    a.cached_resolve_node_bin(&env, Some(future), true).unwrap()
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(adapter.node_bin_cache.miss_count.load(Ordering::Relaxed), 1);
        for (id, file, edges) in &results {
            assert_eq!(id.canonical_path, node_a.as_str());
            assert!(file.is_some() && edges.is_some());
        }

        // 2. Repeated lookup on the same PATH hits the stat-validated cache (0 new misses).
        let (id_a2, _, _) = adapter
            .cached_resolve_node_bin(&env_a, Some(future), false)
            .unwrap();
        assert_eq!(id_a2, results[0].0);
        assert_eq!(adapter.node_bin_cache.miss_count.load(Ordering::Relaxed), 1);

        // 3. Changing PATH resolves bin_b (miss #2), and switching back to bin_a
        //    still hits the multi-entry cache (no extra miss).
        let (id_b, _, _) = adapter
            .cached_resolve_node_bin(&env_b, Some(future), true)
            .unwrap();
        assert_eq!(id_b.canonical_path, node_b.as_str());
        assert_ne!(id_b.edge_sha256, id_a2.edge_sha256);
        assert_eq!(adapter.node_bin_cache.miss_count.load(Ordering::Relaxed), 2);

        let (id_a3, _, _) = adapter
            .cached_resolve_node_bin(&env_a, Some(future), false)
            .unwrap();
        assert_eq!(id_a3, id_a2);
        assert_eq!(adapter.node_bin_cache.miss_count.load(Ordering::Relaxed), 2);

        // 4. In-place mutation of bin_a/node invalidates the cached entry immediately.
        let mut a_mut = self_bytes;
        a_mut.extend_from_slice(b"VCI-BIN-A-MUTATED");
        std::fs::write(&node_a, &a_mut).unwrap();
        std::fs::set_permissions(&node_a, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (id_a_mut, _, _) = adapter
            .cached_resolve_node_bin(&env_a, Some(future), false)
            .unwrap();
        assert_ne!(id_a_mut.edge_sha256, id_a2.edge_sha256);
        assert_eq!(adapter.node_bin_cache.miss_count.load(Ordering::Relaxed), 3);

        // 5. Symlink retargeting invalidates the cache immediately.
        let sym_node = bin_sym.join("node");
        std::os::unix::fs::symlink(&node_a, &sym_node).unwrap();
        let env_sym: ChildEnv = Some(vec![("PATH".into(), OsString::from(bin_sym.as_str()))]);
        let (id_s1, _, _) = adapter
            .cached_resolve_node_bin(&env_sym, Some(future), false)
            .unwrap();
        assert_eq!(id_s1.canonical_path, node_a.as_str());
        std::fs::remove_file(&sym_node).unwrap();
        std::os::unix::fs::symlink(&node_b, &sym_node).unwrap();
        let (id_s2, _, _) = adapter
            .cached_resolve_node_bin(&env_sym, Some(future), false)
            .unwrap();
        assert_eq!(id_s2.canonical_path, node_b.as_str());
        assert_ne!(id_s1.edge_sha256, id_s2.edge_sha256);

        // 6. Deleting the binary fails closed (`None`) and does not return stale data.
        std::fs::remove_file(&sym_node).unwrap();
        assert!(
            adapter
                .cached_resolve_node_bin(&env_sym, Some(future), false)
                .is_none()
        );

        // 7. Cache key tracks `cwd` iff `$PATH` (or `program`) has a relative component.
        let abs_env: ChildEnv = Some(vec![("PATH".into(), "/usr/bin:/bin".into())]);
        let rel_env: ChildEnv = Some(vec![("PATH".into(), "./bin:/usr/bin".into())]);
        let empty_comp_env: ChildEnv = Some(vec![("PATH".into(), ":/usr/bin".into())]);
        assert!(
            NodeBinCacheKey::new(OsStr::new("node"), &abs_env)
                .cwd
                .is_none()
        );
        assert!(
            NodeBinCacheKey::new(OsStr::new("node"), &rel_env)
                .cwd
                .is_some()
        );
        assert!(
            NodeBinCacheKey::new(OsStr::new("node"), &empty_comp_env)
                .cwd
                .is_some()
        );
        assert!(
            NodeBinCacheKey::new(OsStr::new("./node"), &abs_env)
                .cwd
                .is_some()
        );
        assert!(
            NodeBinCacheKey::new(OsStr::new("/usr/bin/node"), &rel_env)
                .cwd
                .is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    fn node_elf_xdg_cache_hit_invalidation_corrupt_and_bypass() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let project = base.join("proj");
        let bin_dir = base.join("bin");
        let xdg = base.join("xdg");
        let home = base.join("home");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let self_bytes = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let node_path = bin_dir.join("node");
        std::fs::write(&node_path, &self_bytes).unwrap();
        std::fs::set_permissions(&node_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env: ChildEnv = Some(vec![
            ("PATH".into(), OsString::from(bin_dir.as_str())),
            ("XDG_CACHE_HOME".into(), OsString::from(xdg.as_str())),
            ("HOME".into(), OsString::from(home.as_str())),
        ]);
        let future = (i64::MAX / 2, 0u32);

        // 1. Cold resolve misses XDG, opens binary, computes edges, and persists `node-elf-v1`.
        let a1 = VitestAdapter::new(&project);
        let r1 = a1
            .cached_resolve_node_bin_full(&env, Some(future))
            .expect("cold resolve");
        assert!(!r1.from_xdg_hit);
        assert!(r1.file.is_some() && r1.edges.is_some());
        assert_eq!(r1.cached_elf_version, None);

        a1.persist_node_elf_cache(
            &env,
            &r1.identity,
            Some(future),
            true,
            Some("22.23.4".to_owned()),
        );
        a1.flush_cache_writes();
        let cache_file = xdg.join("vci").join(NODE_ELF_CACHE_BUCKET).join(format!(
            "{}.json",
            node_elf_cache_key(node_path.as_std_path())
        ));
        assert!(cache_file.exists(), "node-elf-v1 cache file must exist");

        // 2. Fresh adapter hits `node-elf-v1` WITHOUT opening `node` (`file.is_none()`).
        let a2 = VitestAdapter::new(&project);
        let r2 = a2
            .cached_resolve_node_bin_full(&env, Some(future))
            .expect("warm XDG hit");
        assert!(r2.from_xdg_hit);
        assert!(r2.file.is_none() && r2.edges.is_none());
        assert_eq!(r2.identity, r1.identity);
        assert_eq!(r2.cached_elf_version, Some(Some("22.23.4".to_owned())));
        assert!(
            !a2.bg_writer.has_spawned_worker(),
            "warm hit must not spawn background cache writer thread"
        );

        // 3. `VCI_VITEST_PROBE_CACHE=0` bypasses `node-elf-v1` and re-opens `node`.
        let env_bypass: ChildEnv = Some(vec![
            ("PATH".into(), OsString::from(bin_dir.as_str())),
            ("XDG_CACHE_HOME".into(), OsString::from(xdg.as_str())),
            ("HOME".into(), OsString::from(home.as_str())),
            (VITEST_PROBE_CACHE_ENV.into(), "0".into()),
        ]);
        let a_bypass = VitestAdapter::new(&project);
        let r_bypass = a_bypass
            .cached_resolve_node_bin_full(&env_bypass, Some(future))
            .expect("bypass resolve");
        assert!(!r_bypass.from_xdg_hit);
        assert!(r_bypass.file.is_some());
        assert_eq!(r_bypass.cached_elf_version, None);

        // 4. Corrupt `node-elf-v1` JSON falls back cleanly to opening `node`.
        std::fs::write(&cache_file, "{not valid json").unwrap();
        let a3 = VitestAdapter::new(&project);
        let r3 = a3
            .cached_resolve_node_bin_full(&env, Some(future))
            .expect("corrupt fallback");
        assert!(!r3.from_xdg_hit);
        assert!(r3.file.is_some());
        assert_eq!(r3.identity, r1.identity);

        // Re-populate valid cache, then mutate `node` binary -> stat invalidates cache.
        a3.persist_node_elf_cache(
            &env,
            &r3.identity,
            Some(future),
            true,
            Some("22.23.4".to_owned()),
        );
        drop(a3);
        let mut mutated = self_bytes;
        mutated.extend_from_slice(b"MUTATED-NODE-BINARY");
        std::fs::write(&node_path, &mutated).unwrap();
        std::fs::set_permissions(&node_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let a4 = VitestAdapter::new(&project);
        let r4 = a4
            .cached_resolve_node_bin_full(&env, Some(future))
            .expect("mutated resolve");
        assert!(!r4.from_xdg_hit);
        assert!(r4.file.is_some());
        assert_ne!(r4.identity.edge_sha256, r1.identity.edge_sha256);
        assert_eq!(r4.cached_elf_version, None);
    }

    #[cfg(unix)]
    #[test]
    fn vitest_stat_memo_xdg_cache_hit_invalidation_corrupt_and_bypass() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let project = base.join("proj");
        let xdg = base.join("xdg");
        let home = base.join("home");
        std::fs::create_dir_all(project.join("node_modules/vitest")).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let pkg_json = project.join("package.json");
        let lockfile = project.join("package-lock.json");
        let cfg_file = project.join("vitest.config.ts");
        std::fs::write(&pkg_json, r#"{"name":"demo","private":true}"#).unwrap();
        std::fs::write(&lockfile, r#"{"name":"demo","lockfileVersion":3}"#).unwrap();
        std::fs::write(&cfg_file, "export default { test: {} };\n").unwrap();
        // Wait past the 20 ms racy-timestamp guard so flush persists entries.
        std::thread::sleep(std::time::Duration::from_millis(30));

        let env: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), OsString::from(xdg.as_str())),
            ("HOME".into(), OsString::from(home.as_str())),
        ]);
        let now = current_unix_time();

        // 1. Cold adapter hashes lockfile, package.json, config, and node_modules, then flushes memo.
        let a1 = VitestAdapter::new(&project);
        let nm_dir = project.join("node_modules");
        let (lock_check_1, _) = capture_portable_file_check_cached(
            lockfile.as_std_path(),
            &project,
            &project,
            &project,
            false,
            false,
            Some(a1.fs_cache.as_ref()),
            now,
        )
        .unwrap();
        let (cfg_check_1, cfg_bytes_1) = capture_portable_file_check_cached(
            cfg_file.as_std_path(),
            &project,
            &project,
            &project,
            false,
            true,
            Some(a1.fs_cache.as_ref()),
            now,
        )
        .unwrap();
        assert_eq!(
            cfg_bytes_1.as_deref(),
            Some(b"export default { test: {} };\n".as_slice())
        );
        let (nm_check_1, _) = capture_node_modules_dir_check_cached(
            nm_dir.as_std_path(),
            &project,
            &project,
            &project,
            Some(a1.fs_cache.as_ref()),
            now,
        )
        .unwrap();
        a1.flush_persistent_memos_if_idle(&env);
        a1.flush_cache_writes();

        let memo_path = xdg
            .join("vci")
            .join(VITEST_STAT_MEMO_BUCKET)
            .join(format!("{}.json", vitest_stat_memo_key(&project)));
        assert!(memo_path.exists(), "vitest-stat-memo-v1 file must exist");

        // 2. Fresh adapter loads `vitest-stat-memo-v1` and reuses cached entries on stat match.
        let a2 = VitestAdapter::new(&project);
        a2.ensure_stat_memo_loaded(&env);
        {
            let guard = a2.fs_cache.lock().unwrap();
            assert!(guard.files.contains_key(lockfile.as_std_path()));
            assert!(guard.files.contains_key(cfg_file.as_std_path()));
            assert!(guard.node_modules.contains_key(nm_dir.as_std_path()));
        }
        let (lock_check_2, _) = capture_portable_file_check_cached(
            lockfile.as_std_path(),
            &project,
            &project,
            &project,
            false,
            false,
            Some(a2.fs_cache.as_ref()),
            now,
        )
        .unwrap();
        let (cfg_check_2, cfg_bytes_2) = capture_portable_file_check_cached(
            cfg_file.as_std_path(),
            &project,
            &project,
            &project,
            false,
            true,
            Some(a2.fs_cache.as_ref()),
            now,
        )
        .unwrap();
        let (nm_check_2, _) = capture_node_modules_dir_check_cached(
            nm_dir.as_std_path(),
            &project,
            &project,
            &project,
            Some(a2.fs_cache.as_ref()),
            now,
        )
        .unwrap();
        assert_eq!(lock_check_2, lock_check_1);
        assert_eq!(cfg_check_2, cfg_check_1);
        assert_eq!(cfg_bytes_2, cfg_bytes_1);
        assert_eq!(nm_check_2, nm_check_1);

        // 3. Mutating `package-lock.json` invalidates its cached digest immediately.
        std::fs::write(
            &lockfile,
            r#"{"name":"demo","lockfileVersion":3,"packages":{"changed":true}}"#,
        )
        .unwrap();
        let (lock_check_mut, _) = capture_portable_file_check_cached(
            lockfile.as_std_path(),
            &project,
            &project,
            &project,
            false,
            false,
            Some(a2.fs_cache.as_ref()),
            current_unix_time(),
        )
        .unwrap();
        assert_ne!(lock_check_mut, lock_check_1);

        // 4. `VCI_VITEST_PROBE_CACHE=0` bypasses loading `vitest-stat-memo-v1`.
        let env_bypass: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), OsString::from(xdg.as_str())),
            ("HOME".into(), OsString::from(home.as_str())),
            (VITEST_PROBE_CACHE_ENV.into(), "0".into()),
        ]);
        let a_bypass = VitestAdapter::new(&project);
        a_bypass.ensure_stat_memo_loaded(&env_bypass);
        assert!(a_bypass.fs_cache.lock().unwrap().files.is_empty());

        // 5. Corrupt `vitest-stat-memo-v1` falls back cleanly with empty pre-loaded cache.
        std::fs::write(&memo_path, "{corrupt json").unwrap();
        let a_corrupt = VitestAdapter::new(&project);
        a_corrupt.ensure_stat_memo_loaded(&env);
        assert!(a_corrupt.fs_cache.lock().unwrap().files.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn bg_cache_writer_coalesces_never_downgrades_node_elf_and_joins_on_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let node_elf_dir = dir.join(NODE_ELF_CACHE_BUCKET);
        let key = "coalesce-key".to_owned();
        let stat = StatFingerprint {
            dev: 1,
            ino: 2,
            size: 3,
            mtime_sec: 100,
            mtime_nsec: 0,
            ctime_sec: 100,
            ctime_nsec: 0,
            mode: 0o100755,
        };
        let probed = NodeElfCacheEntry {
            canonical_path: "/usr/bin/node".into(),
            stat: stat.clone(),
            edge_sha256: "abc".into(),
            stable_at_write: true,
            elf_probed: true,
            elf_version: Some("22.23.4".into()),
        };
        let unprobed = NodeElfCacheEntry {
            canonical_path: "/usr/bin/node".into(),
            stat,
            edge_sha256: "abc".into(),
            stable_at_write: true,
            elf_probed: false,
            elf_version: None,
        };

        // Pre-populate queue while holding worker lock via a fresh writer so we
        // can deterministically verify in-queue coalescing and non-downgrade.
        let writer = BgCacheWriter::default();
        assert!(!writer.has_spawned_worker());
        {
            let mut guard = writer.inner.state.lock().unwrap();
            guard.queue.push_back(BgWriteJob {
                bucket: NODE_ELF_CACHE_BUCKET,
                dirs: vec![node_elf_dir.clone()],
                key: key.clone(),
                payload: BgWritePayload::NodeElf(probed.clone()),
            });
        }
        writer.enqueue(BgWriteJob {
            bucket: NODE_ELF_CACHE_BUCKET,
            dirs: vec![node_elf_dir.clone()],
            key: key.clone(),
            payload: BgWritePayload::NodeElf(unprobed),
        });
        assert!(writer.has_spawned_worker());
        // Dropping `writer` without calling `flush()` must join and persist cleanly.
        drop(writer);

        let loaded: NodeElfCacheEntry =
            read_checked_cache(std::slice::from_ref(&node_elf_dir), &key)
                .expect("persisted on drop");
        assert_eq!(loaded, probed);

        // No leftover `.tmp*` files in the bucket directory.
        let tmp_leftovers: Vec<_> = std::fs::read_dir(&node_elf_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp"))
            .collect();
        assert!(
            tmp_leftovers.is_empty(),
            "leftover tmp files: {tmp_leftovers:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn vitest_stat_memo_dirs_persistence_warm_zero_bg_threads_and_shared_bridge() {
        use std::os::unix::fs::MetadataExt as _;

        shared_fs_bridge::clear_for_test();
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let project = base.join("proj");
        let xdg = base.join("xdg");
        let home = base.join("home");
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::create_dir_all(project.join("symdir")).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let cfg_file = project.join("vitest.config.ts");
        std::fs::write(&cfg_file, "export default { test: { globals: true } };\n").unwrap();
        std::fs::write(project.join("src/a.test.ts"), "export {};\n").unwrap();
        std::os::unix::fs::symlink(
            project.join("src/a.test.ts"),
            project.join("symdir/link.test.ts"),
        )
        .unwrap();

        // Verify sized single-buffer SHA-256 hashing for <= 64 KiB and > 64 KiB files.
        for size in [40 * 1024usize, 120 * 1024usize] {
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let fpath = base.join(format!("blob_{size}.bin"));
            std::fs::write(&fpath, &payload).unwrap();
            let meta = stat_fast(fpath.as_std_path()).unwrap();
            let (got, bytes) =
                read_and_sha256_file_with_meta(fpath.as_std_path(), &meta, false).unwrap();
            assert!(bytes.is_none());
            assert_eq!(got, hex::encode(Sha256::digest(&payload)));
        }

        let env: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), OsString::from(xdg.as_str())),
            ("HOME".into(), OsString::from(home.as_str())),
        ]);
        let future = current_unix_time().map(|(s, n)| (s + 3600, n));

        // 1. Cold adapter walks project dirs and reads config, then flushes stat memo.
        let a1 = VitestAdapter::new(&project);
        let (cfg_check_1, cfg_bytes_1) = capture_portable_file_check_cached(
            cfg_file.as_std_path(),
            &project,
            &project,
            &project,
            false,
            true,
            Some(a1.fs_cache.as_ref()),
            future,
        )
        .unwrap();
        assert!(cfg_bytes_1.is_some());
        let (dirs_1, _, _) =
            capture_project_dir_checks_full(&project, Some(a1.fs_cache.as_ref()), future, None)
                .unwrap();
        // Wait past the 20 ms racy-timestamp guard so flush persists entries.
        std::thread::sleep(std::time::Duration::from_millis(30));
        a1.flush_persistent_memos_if_idle(&env);
        a1.flush_cache_writes();

        let memo_dir = xdg.join("vci").join(VITEST_STAT_MEMO_BUCKET);
        let memo_key = vitest_stat_memo_key(&project);
        let memo: VitestProjectStatMemo =
            read_checked_cache(std::slice::from_ref(&memo_dir), &memo_key)
                .expect("persisted stat memo");
        assert!(memo.dirs.contains_key(project.as_str()));
        assert!(memo.dirs.contains_key(project.join("src").as_str()));
        assert!(
            !memo.dirs.contains_key(project.join("symdir").as_str()),
            "directories containing symlinks must never be persisted in vitest-stat-memo-v1"
        );

        // 2. Clear shared bridge, then load warm adapter: warm walk must hit memo dirs
        //    without marking `stat_memo_dirty` or spawning any background writer thread,
        //    and must repopulate the shared UTF-8 & dir bridge.
        shared_fs_bridge::clear_for_test();
        let a2 = VitestAdapter::new(&project);
        a2.ensure_stat_memo_loaded(&env);
        let cfg_meta = std::fs::symlink_metadata(&cfg_file).unwrap();
        let bridged_cfg = VitestAdapter::lookup_cached_utf8_if_stat_matches(
            cfg_file.as_std_path(),
            cfg_meta.dev(),
            cfg_meta.ino(),
            cfg_meta.len(),
            cfg_meta.mtime(),
            cfg_meta.mtime_nsec(),
            cfg_meta.ctime(),
            cfg_meta.ctime_nsec(),
        )
        .expect("warm stat memo must seed shared UTF-8 bridge");
        assert_eq!(
            bridged_cfg.as_ref(),
            "export default { test: { globals: true } };\n"
        );

        let src_dir = project.join("src");
        let src_meta = std::fs::symlink_metadata(&src_dir).unwrap();
        let bridged_dir = VitestAdapter::lookup_cached_dir_if_stat_matches(
            src_dir.as_std_path(),
            src_meta.dev(),
            src_meta.ino(),
            src_meta.mtime(),
            src_meta.mtime_nsec(),
            src_meta.ctime(),
            src_meta.ctime_nsec(),
        )
        .expect("warm stat memo must seed shared dir bridge");
        assert!(
            bridged_dir
                .iter()
                .any(|(name, tag)| name == "a.test.ts" && *tag == 0)
        );

        let (cfg_check_2, _) = capture_portable_file_check_cached(
            cfg_file.as_std_path(),
            &project,
            &project,
            &project,
            false,
            true,
            Some(a2.fs_cache.as_ref()),
            future,
        )
        .unwrap();
        assert_eq!(cfg_check_2, cfg_check_1);
        let (dirs_2, _, _) =
            capture_project_dir_checks_full(&project, Some(a2.fs_cache.as_ref()), future, None)
                .unwrap();
        assert_eq!(dirs_2, dirs_1);
        a2.flush_persistent_memos_if_idle(&env);
        assert!(
            !a2.bg_writer.has_spawned_worker(),
            "warm dir/file stat-memo hits must spawn 0 background writer threads"
        );

        // 3. Mutating `vitest.config.ts` or `src/` immediately misses the shared bridge.
        std::fs::write(&cfg_file, "export default { test: { globals: false } };\n").unwrap();
        let cfg_meta_mut = std::fs::symlink_metadata(&cfg_file).unwrap();
        assert!(
            VitestAdapter::lookup_cached_utf8_if_stat_matches(
                cfg_file.as_std_path(),
                cfg_meta_mut.dev(),
                cfg_meta_mut.ino(),
                cfg_meta_mut.len(),
                cfg_meta_mut.mtime(),
                cfg_meta_mut.mtime_nsec(),
                cfg_meta_mut.ctime(),
                cfg_meta_mut.ctime_nsec(),
            )
            .is_none(),
            "mutated config must miss shared UTF-8 bridge"
        );

        std::fs::write(src_dir.join("b.test.ts"), "export {};\n").unwrap();
        let src_meta_mut = std::fs::symlink_metadata(&src_dir).unwrap();
        assert!(
            VitestAdapter::lookup_cached_dir_if_stat_matches(
                src_dir.as_std_path(),
                src_meta_mut.dev(),
                src_meta_mut.ino(),
                src_meta_mut.mtime(),
                src_meta_mut.mtime_nsec(),
                src_meta_mut.ctime(),
                src_meta_mut.ctime_nsec(),
            )
            .is_none(),
            "mutated directory must miss shared dir bridge"
        );
    }

    #[cfg(unix)]
    #[test]
    fn bucket_dir_scan_and_xdg_wave_dedup_fail_closed_on_symlinks_and_invalidate_across_waves() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let project = base.join("proj");
        let xdg = base.join("xdg");
        let decoy = base.join("decoy");
        let home = base.join("home");
        std::fs::create_dir_all(project.join(".git")).unwrap();
        std::fs::create_dir_all(xdg.join("vci")).unwrap();
        std::fs::create_dir_all(&decoy).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        // Populate a real bucket, a symlinked bucket, and a regular-file bucket
        // under `xdg/vci`, plus a symlinked fallback bucket under `.git/vci`.
        let real_bucket = xdg.join("vci").join(VITEST_LIST_CACHE_BUCKET);
        std::fs::create_dir_all(&real_bucket).unwrap();
        let sym_bucket = xdg.join("vci").join(NODE_ELF_CACHE_BUCKET);
        std::os::unix::fs::symlink(&decoy, &sym_bucket).unwrap();
        let file_bucket = xdg.join("vci").join(VITEST_TOOLS_CACHE_BUCKET);
        std::fs::write(&file_bucket, "not a dir").unwrap();

        std::fs::create_dir_all(project.join(".git/vci")).unwrap();
        let git_sym_bucket = project.join(".git/vci").join(VITEST_LIST_CACHE_BUCKET);
        std::os::unix::fs::symlink(&decoy, &git_sym_bucket).unwrap();
        let git_real_bucket = project.join(".git/vci").join(VITEST_STAT_MEMO_BUCKET);
        std::fs::create_dir_all(&git_real_bucket).unwrap();

        let env: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), OsString::from(xdg.as_str())),
            ("HOME".into(), OsString::from(home.as_str())),
        ]);
        let adapter = VitestAdapter::new(&project);

        // Wave 1: single `getdents64` scan serves all buckets, accepts real dir,
        // skips absent dir on read while keeping write target, and fails closed
        // on symlinked or regular-file buckets and symlinked `.git/vci` fallbacks.
        {
            let _wave1 = adapter.begin_snapshot_op(&env);
            let (read_list, write_list, _) = adapter
                .try_explicit_xdg_cache_dirs_rw(&env, VITEST_LIST_CACHE_BUCKET, true)
                .expect("real bucket dir must resolve");
            assert_eq!(read_list, vec![real_bucket.clone()]);
            assert!(write_list.contains(&real_bucket));

            let (read_absent, write_absent, _) = adapter
                .try_explicit_xdg_cache_dirs_rw(&env, VITEST_STAT_MEMO_BUCKET, true)
                .expect("absent bucket dir must stay writable without read dir");
            assert!(read_absent.is_empty());
            assert_eq!(
                write_absent[0],
                xdg.join("vci").join(VITEST_STAT_MEMO_BUCKET)
            );

            assert!(
                adapter
                    .try_explicit_xdg_cache_dirs_rw(&env, NODE_ELF_CACHE_BUCKET, true)
                    .is_none(),
                "symlinked XDG bucket must fail closed"
            );
            assert!(
                adapter
                    .try_explicit_xdg_cache_dirs_rw(&env, VITEST_TOOLS_CACHE_BUCKET, true)
                    .is_none(),
                "regular-file XDG bucket must fail closed"
            );

            assert!(
                !adapter.git_vci_bucket_is_readable_dir(&git_sym_bucket),
                "symlinked .git/vci bucket must fail closed"
            );
            assert!(
                adapter.git_vci_bucket_is_readable_dir(&git_real_bucket),
                "real .git/vci bucket must remain readable"
            );
        }

        // Between waves, replace the real bucket with a symlink. Wave 2 bumps
        // `snapshot_generation` and MUST observe the symlink immediately.
        std::fs::remove_dir_all(&real_bucket).unwrap();
        std::os::unix::fs::symlink(&decoy, &real_bucket).unwrap();
        {
            let _wave2 = adapter.begin_snapshot_op(&env);
            assert!(
                adapter
                    .try_explicit_xdg_cache_dirs_rw(&env, VITEST_LIST_CACHE_BUCKET, true)
                    .is_none(),
                "wave 2 must re-scan xdg/vci and fail closed on new bucket symlink"
            );
        }

        // Symlinked `xdg/vci` parent itself must fail closed (`InvalidParent`).
        let sym_xdg = base.join("sym-xdg");
        std::fs::create_dir_all(&sym_xdg).unwrap();
        std::os::unix::fs::symlink(&decoy, sym_xdg.join("vci")).unwrap();
        assert!(matches!(
            scan_bucket_parent_dir(sym_xdg.join("vci").as_std_path()),
            BucketDirScan::InvalidParent
        ));

        // Dangling symlink at `xdg/vci` must also fail closed (`InvalidParent`).
        let dangling_xdg = base.join("dangling-xdg");
        std::fs::create_dir_all(&dangling_xdg).unwrap();
        std::os::unix::fs::symlink(base.join("does-not-exist"), dangling_xdg.join("vci")).unwrap();
        assert!(matches!(
            scan_bucket_parent_dir(dangling_xdg.join("vci").as_std_path()),
            BucketDirScan::InvalidParent
        ));
    }

    #[cfg(unix)]
    #[test]
    fn getdents_dir_snapshot_config_snapshot_detection_and_symlink_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("src/__snapshots__")).unwrap();
        std::fs::create_dir_all(root.join("node_modules/vitest")).unwrap();
        std::fs::write(
            root.join("vitest.config.ts"),
            "export default { test: {} };\n",
        )
        .unwrap();
        std::fs::write(root.join("src/a.test.ts"), "export {};\n").unwrap();
        std::fs::write(
            root.join("src/__snapshots__/a.test.ts.snap"),
            "// Vitest Snapshot v1\n",
        )
        .unwrap();
        std::fs::write(
            root.join("node_modules/.package-lock.json"),
            "{\"lockfileVersion\":3}\n",
        )
        .unwrap();

        // Real project root + `src/` + `node_modules/` snapshots via Linux
        // `O_NOFOLLOW | O_DIRECTORY` + `SYS_getdents64`.
        let adapter = VitestAdapter::new(&root);
        let future = Some((i64::MAX / 2, 0u32));
        let root_snap =
            read_dir_snapshot_cached(root.as_std_path(), Some(adapter.fs_cache.as_ref()), future)
                .expect("root snapshot");
        assert!(root_snap.may_contain("vitest.config.ts"));
        assert!(!root_snap.may_contain("vite.config.ts"));
        assert!(
            root_snap
                .entries
                .iter()
                .any(|(n, k)| n == "vitest.config.ts" && *k == CachedEntryKind::File)
        );
        assert!(
            root_snap
                .entries
                .iter()
                .any(|(n, k)| n == "src" && *k == CachedEntryKind::Dir)
        );

        let src_snap = read_dir_snapshot_cached(
            root.join("src").as_std_path(),
            Some(adapter.fs_cache.as_ref()),
            future,
        )
        .expect("src snapshot");
        assert!(
            src_snap
                .entries
                .iter()
                .any(|(n, k)| n == "__snapshots__" && *k == CachedEntryKind::Dir)
        );

        // `node_modules` fast `SYS_getdents64` digest matches `node_modules_entries_digest`
        // and detects `.package-lock.json` sentinel.
        let (nm_check, nm_snap) = capture_node_modules_dir_check_cached(
            root.join("node_modules").as_std_path(),
            &root,
            &root,
            &root,
            Some(adapter.fs_cache.as_ref()),
            future,
        )
        .expect("node_modules snapshot");
        let expected_nm_digest =
            node_modules_entries_digest(root.join("node_modules").as_std_path()).unwrap();
        assert_eq!(
            nm_check,
            PortableFileCheck::Dir {
                symlink_target: None,
                entries_sha256: expected_nm_digest.clone(),
            }
        );
        assert!(
            nm_snap.as_ref().is_some_and(|s| s.may_contain_sentinel(0)),
            ".package-lock.json sentinel must be detected"
        );

        // Symlinked subdirectory must fail closed when `allow_symlink_dir == false`.
        let outside = tempfile::tempdir().unwrap();
        let sym_sub = root.join("src/sym-sub");
        std::os::unix::fs::symlink(outside.path(), &sym_sub).unwrap();
        assert!(
            read_dir_snapshot_cached_inner(
                sym_sub.as_std_path(),
                Some(adapter.fs_cache.as_ref()),
                future,
                false,
            )
            .is_none(),
            "symlinked dir must fail closed when allow_symlink_dir is false"
        );
        // Same symlinked dir succeeds when `allow_symlink_dir == true` (project root case).
        assert!(
            read_dir_snapshot_cached_inner(
                sym_sub.as_std_path(),
                Some(adapter.fs_cache.as_ref()),
                future,
                true,
            )
            .is_some(),
            "symlinked dir must still work when allow_symlink_dir is true"
        );

        // Symlinked `node_modules` falls through `O_NOFOLLOW` cleanly and records
        // its canonical `symlink_target`.
        let sym_proj = root.join("sym-proj");
        std::fs::create_dir_all(&sym_proj).unwrap();
        std::os::unix::fs::symlink(root.join("node_modules"), sym_proj.join("node_modules"))
            .unwrap();
        let (sym_nm_check, _) = capture_node_modules_dir_check_cached(
            sym_proj.join("node_modules").as_std_path(),
            &sym_proj,
            &sym_proj,
            &root,
            Some(adapter.fs_cache.as_ref()),
            future,
        )
        .expect("symlinked node_modules");
        assert_eq!(
            sym_nm_check,
            PortableFileCheck::Dir {
                symlink_target: Some(PortablePath::RepoRel("node_modules".to_owned())),
                entries_sha256: expected_nm_digest,
            }
        );

        // Wave-scoped `verified_wave` invalidates immediately across waves on mutation.
        let cfg = root.join("vitest.config.ts");
        let empty_env: ChildEnv = None;
        let check_w1 = {
            let _w1 = adapter.begin_snapshot_op(&empty_env);
            let (c1, _) = capture_portable_file_check_cached(
                cfg.as_std_path(),
                &root,
                &root,
                &root,
                true,
                true,
                Some(adapter.fs_cache.as_ref()),
                future,
            )
            .unwrap();
            let (c1_same_wave, _) = capture_portable_file_check_cached(
                cfg.as_std_path(),
                &root,
                &root,
                &root,
                true,
                true,
                Some(adapter.fs_cache.as_ref()),
                future,
            )
            .unwrap();
            assert_eq!(c1, c1_same_wave);
            c1
        };
        std::fs::write(&cfg, "export default { test: { globals: true } };\n").unwrap();
        let check_w2 = {
            let _w2 = adapter.begin_snapshot_op(&empty_env);
            capture_portable_file_check_cached(
                cfg.as_std_path(),
                &root,
                &root,
                &root,
                true,
                true,
                Some(adapter.fs_cache.as_ref()),
                future,
            )
            .unwrap()
            .0
        };
        assert_ne!(
            check_w1, check_w2,
            "new snapshot wave must re-stat and detect mutated vitest.config.ts"
        );
    }

    #[cfg(unix)]
    #[test]
    fn vitest_probe_snapshot_shared_within_wave_lazy_commondir_and_cross_wave_invalidation() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("node_modules/vitest")).unwrap();
        std::fs::create_dir_all(root.join("node_modules/vite")).unwrap();
        std::fs::write(root.join("package.json"), r#"{"name":"probe-snap-test"}"#).unwrap();
        std::fs::write(root.join("package-lock.json"), r#"{"lockfileVersion":3}"#).unwrap();
        std::fs::write(
            root.join("node_modules/vitest/package.json"),
            r#"{"name":"vitest","version":"5.0.2"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("node_modules/vite/package.json"),
            r#"{"name":"vite","version":"7.0.0"}"#,
        )
        .unwrap();
        std::fs::write(root.join("src/a.test.ts"), "export {};\n").unwrap();

        let now = current_unix_time().unwrap();
        let future = (now.0 + 3600, 0);
        let adapter = VitestAdapter::new(&root);
        let empty_env: ChildEnv = None;

        // Wave 1: 4 concurrent threads share the exact same Arc<VitestProbeSnapshot>,
        // and `cached_stop_root()` leaves `git_root_probe` in `PendingCommonDir`
        // without opening `.git/commondir`.
        let wave1_snap = {
            let _w1 = adapter.begin_snapshot_op(&empty_env);
            let snaps: Vec<Arc<VitestProbeSnapshot>> = std::thread::scope(|s| {
                let handles: Vec<_> = (0..4)
                    .map(|_| {
                        let a = &adapter;
                        s.spawn(move || a.capture_or_reuse_probe_snapshot(future).unwrap())
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            for other in &snaps[1..] {
                assert!(
                    Arc::ptr_eq(&snaps[0], other),
                    "all concurrent threads in the same wave must share one VitestProbeSnapshot"
                );
            }
            assert!(
                matches!(
                    adapter.fs_cache.lock().unwrap().git_root_probe,
                    Some(GitRootProbe::PendingCommonDir { .. })
                ),
                "stop_root/probe snapshot must keep git_root_probe lazy without reading .git/commondir"
            );
            Arc::clone(&snaps[0])
        };

        // Explicit `cached_git_repo()` upgrades `PendingCommonDir` -> `Resolved`.
        let repo = adapter
            .cached_git_repo()
            .expect("lazy git repo must resolve");
        assert_eq!(repo.root, root);
        assert_eq!(repo.common_dir, root.join(".git"));
        assert!(matches!(
            adapter.fs_cache.lock().unwrap().git_root_probe,
            Some(GitRootProbe::Resolved(_))
        ));

        // Mutate `package.json` between waves: Wave 2 MUST build a new snapshot
        // and observe the updated SHA-256.
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"probe-snap-test","version":"2.0.0"}"#,
        )
        .unwrap();
        let wave2_snap = {
            let _w2 = adapter.begin_snapshot_op(&empty_env);
            adapter.capture_or_reuse_probe_snapshot(future).unwrap()
        };
        assert!(
            !Arc::ptr_eq(&wave1_snap, &wave2_snap),
            "new wave must construct a fresh VitestProbeSnapshot"
        );
        assert_ne!(
            wave1_snap.manifest_checks, wave2_snap.manifest_checks,
            "wave 2 must detect mutated package.json"
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_checked_cache_fast_handles_small_large_corrupt_truncated_and_symlink() {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        struct TestPayload {
            tag: String,
            blob: String,
        }

        let tmp = tempfile::tempdir().unwrap();
        let dir = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let dirs = vec![dir.clone()];

        // 1. Small payload (< 16 KiB stack read fast path).
        let small = TestPayload {
            tag: "small".into(),
            blob: "hello world".into(),
        };
        write_checked_cache(&dirs, "small", &small);
        assert_eq!(
            read_checked_cache_fast::<TestPayload>(&dirs, "small"),
            Some(small.clone())
        );

        // 2. Large payload (> 32 KiB, exceeds 16 KiB stack cap -> full drain path).
        let large = TestPayload {
            tag: "large".into(),
            blob: "x".repeat(40_000),
        };
        write_checked_cache(&dirs, "large", &large);
        assert_eq!(
            read_checked_cache_fast::<TestPayload>(&dirs, "large"),
            Some(large)
        );

        // 3. Corrupt JSON / wrong version / tampered SHA-256 / empty / truncated all fail closed.
        std::fs::write(dir.join("empty.json"), b"").unwrap();
        assert_eq!(read_checked_cache_fast::<TestPayload>(&dirs, "empty"), None);

        std::fs::write(dir.join("corrupt.json"), b"{not valid json").unwrap();
        assert_eq!(
            read_checked_cache_fast::<TestPayload>(&dirs, "corrupt"),
            None
        );

        let raw_small = std::fs::read_to_string(dir.join("small.json")).unwrap();
        std::fs::write(
            dir.join("truncated.json"),
            &raw_small[..raw_small.len() / 2],
        )
        .unwrap();
        assert_eq!(
            read_checked_cache_fast::<TestPayload>(&dirs, "truncated"),
            None
        );

        let mut v: serde_json::Value = serde_json::from_str(&raw_small).unwrap();
        v["sha256"] = serde_json::Value::String("0".repeat(64));
        std::fs::write(dir.join("bad_sha.json"), serde_json::to_vec(&v).unwrap()).unwrap();
        assert_eq!(
            read_checked_cache_fast::<TestPayload>(&dirs, "bad_sha"),
            None
        );

        let mut v2: serde_json::Value = serde_json::from_str(&raw_small).unwrap();
        v2["version"] = serde_json::Value::from(PROBE_CACHE_ENVELOPE_VERSION + 1);
        std::fs::write(dir.join("bad_ver.json"), serde_json::to_vec(&v2).unwrap()).unwrap();
        assert_eq!(
            read_checked_cache_fast::<TestPayload>(&dirs, "bad_ver"),
            None
        );

        // 4. On Linux, symlinked cache entry files fail closed via `O_NOFOLLOW`.
        #[cfg(target_os = "linux")]
        {
            std::os::unix::fs::symlink(dir.join("small.json"), dir.join("sym.json")).unwrap();
            assert_eq!(
                read_checked_cache_fast::<TestPayload>(&dirs, "sym"),
                None,
                "symlinked checked-cache file must fail closed"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn fast_canonicalize_and_vci_dir_scan_parity_and_symlink_escape_rejection() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let real_dir = base.join("real/nested");
        std::fs::create_dir_all(&real_dir).unwrap();
        let link1 = base.join("link1");
        std::os::unix::fs::symlink(base.join("real"), &link1).unwrap();
        let via_link = link1.join("nested/../nested");
        let fast = fast_canonicalize_utf8(&via_link).expect("fast canonicalize must succeed");
        assert_eq!(fast, real_dir);

        // Symlinked XDG_CACHE_HOME pointing inside a git repo must be rejected by
        // `try_explicit_xdg_cache_dirs_rw`.
        let repo = base.join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join("inner_xdg/vci")).unwrap();
        let xdg_link = base.join("xdg_escape_link");
        std::os::unix::fs::symlink(repo.join("inner_xdg"), &xdg_link).unwrap();
        let env: ChildEnv = Some(vec![(
            "XDG_CACHE_HOME".into(),
            OsString::from(xdg_link.as_str()),
        )]);
        let adapter = VitestAdapter::new(&repo);
        let _wave = adapter.begin_snapshot_op(&env);
        assert!(
            adapter
                .try_explicit_xdg_cache_dirs_rw(&env, VITEST_LIST_CACHE_BUCKET, false)
                .is_none(),
            "symlinked XDG_CACHE_HOME resolving inside the git repo must be rejected"
        );
    }

    #[cfg(unix)]
    #[test]
    fn bg_cache_writer_batch_drain_and_coalesce_preserves_durability() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let writer = BgCacheWriter::default();
        let dirs = vec![dir.clone()];

        let make_elf = |probed: bool, ver: Option<&str>| NodeElfCacheEntry {
            canonical_path: "/usr/bin/node".into(),
            stat: StatFingerprint {
                dev: 1,
                ino: 2,
                size: 3,
                mtime_sec: 100,
                mtime_nsec: 0,
                ctime_sec: 100,
                ctime_nsec: 0,
                mode: 0o100755,
            },
            edge_sha256: "abc".into(),
            stable_at_write: true,
            elf_probed: probed,
            elf_version: ver.map(str::to_owned),
        };

        writer.enqueue_many([
            BgWriteJob {
                bucket: NODE_ELF_CACHE_BUCKET,
                dirs: dirs.clone(),
                key: "k1".into(),
                payload: BgWritePayload::NodeElf(make_elf(true, Some("v22.23.4"))),
            },
            // Unprobed update for same key must NOT overwrite probed entry.
            BgWriteJob {
                bucket: NODE_ELF_CACHE_BUCKET,
                dirs: dirs.clone(),
                key: "k1".into(),
                payload: BgWritePayload::NodeElf(make_elf(false, None)),
            },
            BgWriteJob {
                bucket: VITEST_NODE_CACHE_BUCKET,
                dirs: dirs.clone(),
                key: "k2".into(),
                payload: BgWritePayload::NodeVersion(NodeVersionCacheEntry {
                    node_bin: NativeBinaryIdentity {
                        canonical_path: "/usr/bin/node".into(),
                        stat: StatFingerprint {
                            dev: 1,
                            ino: 2,
                            size: 3,
                            mtime_sec: 100,
                            mtime_nsec: 0,
                            ctime_sec: 100,
                            ctime_nsec: 0,
                            mode: 0o100755,
                        },
                        edge_sha256: "abc".into(),
                    },
                    stable_at_write: true,
                    node_version: "v22.23.4".into(),
                }),
            },
        ]);
        writer.flush();

        let elf: NodeElfCacheEntry =
            read_checked_cache_fast(&dirs, "k1").expect("persisted node elf");
        assert!(elf.elf_probed);
        assert_eq!(elf.elf_version.as_deref(), Some("v22.23.4"));
        let nv: NodeVersionCacheEntry =
            read_checked_cache_fast(&dirs, "k2").expect("persisted node version");
        assert_eq!(nv.node_version, "v22.23.4");
        let tmp_leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(tmp_leftovers.is_empty(), "zero .tmp leftovers after flush");
    }

    #[test]
    fn probe_snapshot_routes_native_config_loader_and_snapshots_dir_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let vitest_dir = root.join("node_modules/vitest");
        let vite_dir = root.join("node_modules/vite");
        let src_dir = root.join("src");
        std::fs::create_dir_all(&vitest_dir).unwrap();
        std::fs::create_dir_all(&vite_dir).unwrap();
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::write(root.join("package.json"), r#"{"name":"app"}"#).unwrap();
        std::fs::write(
            vitest_dir.join("package.json"),
            r#"{"name":"vitest","version":"5.0.2"}"#,
        )
        .unwrap();
        let bin = vitest_dir.join("vitest.mjs");
        std::fs::write(&bin, "#!/usr/bin/env node\nimport './dist/cli.js'\n").unwrap();
        std::fs::write(
            vite_dir.join("package.json"),
            r#"{"name":"vite","version":"6.2.0"}"#,
        )
        .unwrap();
        let test_file = src_dir.join("a.test.ts");
        std::fs::write(&test_file, "export {};\n").unwrap();
        #[cfg(unix)]
        {
            let old = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as libc::time_t
                - 10;
            let ts = [
                libc::timespec {
                    tv_sec: old,
                    tv_nsec: 0,
                },
                libc::timespec {
                    tv_sec: old,
                    tv_nsec: 0,
                },
            ];
            let c_src = std::ffi::CString::new(src_dir.as_str()).unwrap();
            unsafe {
                assert_eq!(
                    libc::utimensat(libc::AT_FDCWD, c_src.as_ptr(), ts.as_ptr(), 0),
                    0
                );
            }
        }

        let adapter = VitestAdapter::new(&root);
        let env: ChildEnv = Some(vec![(
            "XDG_CACHE_HOME".into(),
            root.join("xdg").into_os_string(),
        )]);

        // Wave 1: capture probe snapshot + src dir snapshot without __snapshots__.
        {
            let _op = adapter.begin_snapshot_op(&env);
            let now = current_unix_time().unwrap();
            let stable_now = (now.0 + 10, 0);
            let snap = adapter
                .capture_or_reuse_probe_snapshot(stable_now)
                .expect("probe snapshot");
            assert_eq!(snap.project_dir, root);
            assert!(
                adapter
                    .fs_cache
                    .active_probe_snapshot_for(&root)
                    .is_some_and(|s| Arc::ptr_eq(&s, &snap))
            );
            assert_eq!(adapter.vitest_bin().unwrap(), bin);
            assert!(static_list::supports_native_config_loader_cached(
                &root,
                &bin,
                Some(&adapter.fs_cache),
            ));
            // Mismatched bin path must fail closed even via active snapshot.
            let fake_bin = root.join("other/vitest.mjs");
            assert!(!static_list::supports_native_config_loader_cached(
                &root,
                &fake_bin,
                Some(&adapter.fs_cache),
            ));

            // Prime src/ in VitestFsCache::dirs (stable timestamp), verify __snapshots__ absent.
            assert!(
                read_dir_snapshot_cached(
                    src_dir.as_std_path(),
                    Some(&adapter.fs_cache),
                    Some(stable_now),
                )
                .is_some()
            );
            assert_eq!(
                adapter
                    .fs_cache
                    .has_snapshots_dir_cached(&src_dir, Some(stable_now)),
                Some(false)
            );
            // snapshot_candidates still reports the canonical .snap path for Merkle parity.
            assert_eq!(
                adapter.snapshot_candidates(&test_file),
                vec![src_dir.join("__snapshots__/a.test.ts.snap")]
            );
        }

        // Between waves, create src/__snapshots__/a.test.ts.snap.
        std::fs::create_dir_all(src_dir.join("__snapshots__")).unwrap();
        std::fs::write(src_dir.join("__snapshots__/a.test.ts.snap"), "// snap\n").unwrap();

        // Wave 2: fresh read_dir sees __snapshots__ and reports Some(true).
        {
            let _op = adapter.begin_snapshot_op(&env);
            let now = current_unix_time().unwrap();
            let stable_now = (now.0 + 10, 0);
            assert!(
                read_dir_snapshot_cached(
                    src_dir.as_std_path(),
                    Some(&adapter.fs_cache),
                    Some(stable_now),
                )
                .is_some()
            );
            assert_eq!(
                adapter
                    .fs_cache
                    .has_snapshots_dir_cached(&src_dir, Some(stable_now)),
                Some(true)
            );
            assert_eq!(
                adapter.snapshot_candidates(&test_file),
                vec![src_dir.join("__snapshots__/a.test.ts.snap")]
            );
        }
    }

    #[test]
    fn fast_stat_read_and_create_dir_all_handle_symlinks_missing_and_large_files() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();

        let nested = root.join("a/b/c");
        create_dir_all_no_statx(nested.as_std_path()).unwrap();
        assert!(stat_fast(nested.as_std_path()).unwrap().is_dir());
        // Calling again on an existing directory is a clean no-op.
        create_dir_all_no_statx(nested.as_std_path()).unwrap();

        let file = nested.join("data.txt");
        std::fs::write(&file, "hello world\n").unwrap();
        assert!(create_dir_all_no_statx(file.as_std_path()).is_err());

        let lmeta = lstat_fast(file.as_std_path()).unwrap();
        assert!(lmeta.is_file() && !lmeta.is_symlink() && !lmeta.is_dir());
        assert_eq!(lmeta.len(), 12);

        let f = std::fs::File::open(file.as_std_path()).unwrap();
        let fmeta = fstat_fast(&f).unwrap();
        assert_eq!(lmeta.fingerprint(), fmeta.fingerprint());

        assert_eq!(
            read_file_to_string_fast(file.as_std_path()).unwrap(),
            "hello world\n"
        );

        let empty = nested.join("empty.txt");
        std::fs::write(&empty, "").unwrap();
        assert_eq!(read_file_to_string_fast(empty.as_std_path()).unwrap(), "");

        let big = nested.join("big.txt");
        let big_str = "x".repeat(80 * 1024);
        std::fs::write(&big, &big_str).unwrap();
        assert_eq!(
            read_file_to_string_fast(big.as_std_path()).unwrap(),
            big_str
        );

        let bad_utf8 = nested.join("bad.bin");
        std::fs::write(&bad_utf8, [0xff, 0xfe]).unwrap();
        assert_eq!(
            read_file_to_string_fast(bad_utf8.as_std_path())
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        assert_eq!(
            lstat_fast(nested.join("absent").as_std_path())
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );

        #[cfg(unix)]
        {
            let link = nested.join("link.txt");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            let lm = lstat_fast(link.as_std_path()).unwrap();
            assert!(lm.is_symlink() && !lm.is_file());
            let sm = stat_fast(link.as_std_path()).unwrap();
            assert!(sm.is_file() && !sm.is_symlink());
            assert_eq!(
                read_file_to_string_fast(link.as_std_path()).unwrap(),
                "hello world\n"
            );

            let dangling = nested.join("dangling");
            std::os::unix::fs::symlink(nested.join("does-not-exist"), &dangling).unwrap();
            assert!(lstat_fast(dangling.as_std_path()).unwrap().is_symlink());
            assert_eq!(
                stat_fast(dangling.as_std_path()).unwrap_err().kind(),
                std::io::ErrorKind::NotFound
            );

            #[cfg(target_os = "linux")]
            {
                assert!(matches!(
                    open_and_read_non_symlink_regular_linux(link.as_std_path(), true),
                    ColdRegularFileRead::Fallback
                ));
                assert!(matches!(
                    open_and_read_non_symlink_regular_linux(
                        nested.join("absent").as_std_path(),
                        true
                    ),
                    ColdRegularFileRead::Absent
                ));
            }
        }
    }

    #[test]
    fn snap_mutation_invalidates_portable_check_and_snapshot_dir_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let src = root.join("src");
        let snap_dir = src.join("__snapshots__");
        std::fs::create_dir_all(&snap_dir).unwrap();
        let snap_file = snap_dir.join("a.test.ts.snap");
        std::fs::write(&snap_file, "exports[`a 1`] = `\"v1\"`;\n").unwrap();

        let cache = VitestFsCacheSync::default();
        let now = current_unix_time().unwrap();
        let future_now = (now.0 + 10, 0);

        let (check1, bytes1) = capture_portable_file_check_cached(
            snap_file.as_std_path(),
            &root,
            &root,
            &root,
            true,
            true,
            Some(&cache),
            Some(future_now),
        )
        .unwrap();
        assert_eq!(
            bytes1.as_deref(),
            Some(b"exports[`a 1`] = `\"v1\"`;\n".as_slice())
        );

        // Mutate the .snap file (different length & content): zero-statx lstat path
        // must observe the updated fingerprint and recompute SHA-256.
        std::fs::write(&snap_file, "exports[`a 1`] = `\"v2-mutated\"`;\n").unwrap();
        let (check2, bytes2) = capture_portable_file_check_cached(
            snap_file.as_std_path(),
            &root,
            &root,
            &root,
            true,
            true,
            Some(&cache),
            Some((future_now.0 + 10, 0)),
        )
        .unwrap();
        assert_ne!(check1, check2);
        assert_eq!(
            bytes2.as_deref(),
            Some(b"exports[`a 1`] = `\"v2-mutated\"`;\n".as_slice())
        );

        // Removing the .snap file transitions PortableFileCheck to Absent.
        std::fs::remove_file(&snap_file).unwrap();
        let (check3, bytes3) = capture_portable_file_check_cached(
            snap_file.as_std_path(),
            &root,
            &root,
            &root,
            true,
            true,
            Some(&cache),
            Some((future_now.0 + 20, 0)),
        )
        .unwrap();
        assert_eq!(check3, PortableFileCheck::Absent);
        assert!(bytes3.is_none());
    }
}
