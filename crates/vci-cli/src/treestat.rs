//! Metadata snapshot of the working tree, taken before a run, used to refuse
//! attesting inputs that changed while the tests were running (including a
//! file modified and then restored: its ctime still moves).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::Metadata;

use anyhow::Result;
use camino::{Utf8Path, Utf8PathBuf};
use rayon::prelude::*;
use vci_core::{EntryKind, InputEntry};

/// Directories that are never walked (externals are represented by the
/// lockfile and package versions, git internals are not inputs). `.venv` is
/// the environment `uv run` manages (and may sync during a run); the pytest
/// collector reports what tests take from it as externals, never as paths.
const SKIP_DIRS: &[&str] = &[".git", "node_modules", ".venv"];

/// Two-component directory paths that are never walked: Bundler's
/// installed-gem directory (`vendor/bundle`, e.g. `BUNDLE_PATH=vendor/bundle`
/// / `ruby/setup-ruby`'s `bundler-cache`). Gems there are identified by
/// `Gemfile.lock` and versions, never as paths; a plain `vendor/` directory
/// (such as Go's `vendor/`, Cargo's `vendor/`, or Rails' `vendor/` load-path
/// directory) and other subdirectories such as `vendor/cache` are still walked.
const SKIP_DIR_PAIRS: &[(&str, &str)] = &[("vendor", "bundle")];

fn is_skipped_dir(parent_name: Option<&str>, name: &str) -> bool {
    SKIP_DIRS.contains(&name) || parent_name.is_some_and(|p| SKIP_DIR_PAIRS.contains(&(p, name)))
}

/// Index of the first path component in `parts` that enters a skipped
/// directory (a single-component [`SKIP_DIRS`] entry at `i`, or a
/// two-component [`SKIP_DIR_PAIRS`] entry ending at `i`).
fn first_skipped_index(parts: &[&str]) -> Option<usize> {
    let mut prev: Option<&str> = None;
    for (i, &c) in parts.iter().enumerate() {
        if is_skipped_dir(prev, c) {
            return Some(i);
        }
        prev = Some(c);
    }
    None
}

/// Whether repo-relative path `rel` is a skipped directory or lies inside one.
fn is_in_skipped_dir(rel: &str) -> bool {
    let mut prev: Option<&str> = None;
    for c in rel.split('/') {
        if is_skipped_dir(prev, c) {
            return true;
        }
        prev = Some(c);
    }
    false
}

/// The entry whose presence makes a directory other than the root a nested
/// git repository or a git worktree (a `.git` directory, or the `.git` file
/// of a linked worktree). Such a directory is never walked (what is inside
/// it is never an input), but its own metadata is recorded, so that creating
/// or removing one, or a change at its top level, is still a change. A
/// submodule of the repository (a gitlink in the index) is walked like any
/// other directory: its files can be inputs.
const GIT_ENTRY: &str = ".git";

/// Filename of a Bryan Ford Cache Directory Tag (`https://bford.info/cachedir/`).
/// A directory below the root holding a regular `CACHEDIR.TAG` file whose first
/// 43 bytes match [`CACHEDIR_TAG_SIGNATURE`] (for example Cargo's `target/`,
/// `target/vci/`, or pytest's `.pytest_cache/`) is recorded for its own
/// metadata and not walked; any manifest entry inside it fails closed as
/// [`Unverified::Untracked`].
const CACHEDIR_TAG: &str = "CACHEDIR.TAG";

/// Standardized 43-byte Bryan Ford `CACHEDIR.TAG` signature header.
const CACHEDIR_TAG_SIGNATURE: &[u8; 43] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Maximum directory depth at which even a narrow (2+ subdirectory) fanout
/// runs in parallel; deeper directories fan out only when they have at least
/// [`PARALLEL_WIDE_SUBDIRS`] subdirectories so small subtrees avoid scheduling
/// overhead.
const PARALLEL_MAX_DEPTH: usize = 3;
const PARALLEL_WIDE_SUBDIRS: usize = 4;

/// Maximum depth at which the Linux walk keeps ancestor directory fds open
/// across recursive descent (bounding open fds well below `RLIMIT_NOFILE` even
/// on pathological deeply nested trees).
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const MAX_OPEN_DIR_FD_DEPTH: usize = 48;

/// Returns `true` only when `dir/CACHEDIR.TAG` is a regular file (never a
/// symlink, directory, FIFO, or other special file) whose first 43 bytes match
/// [`CACHEDIR_TAG_SIGNATURE`]. Fails closed (`false`) on any error, mismatch,
/// or concurrent replacement.
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn has_valid_cachedir_tag(dir: &Utf8Path) -> bool {
    use std::io::Read;

    let path = dir.join(CACHEDIR_TAG);
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return false;
    };
    if !meta.file_type().is_file() || meta.len() < CACHEDIR_TAG_SIGNATURE.len() as u64 {
        return false;
    }
    let Ok(mut file) = std::fs::File::open(&path) else {
        return false;
    };
    let Ok(fmeta) = file.metadata() else {
        return false;
    };
    if !fmeta.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.dev() != meta.dev() || fmeta.ino() != meta.ino() {
            return false;
        }
    }
    let mut buf = [0u8; CACHEDIR_TAG_SIGNATURE.len()];
    file.read_exact(&mut buf).is_ok() && buf == *CACHEDIR_TAG_SIGNATURE
}

/// Current wall clock in seconds, conservatively adjusted for Linux coarse
/// filesystem timestamps (`CLOCK_REALTIME_COARSE`, ~4 ms jiffy granularity)
/// lagging behind `CLOCK_REALTIME` right after a second boundary.
fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| {
            let secs = if d.subsec_nanos() < 50_000_000 {
                d.as_secs().saturating_sub(1)
            } else {
                d.as_secs()
            };
            i64::try_from(secs).ok()
        })
        .unwrap_or(0)
}

/// Why [`TreeStat::unchanged`] cannot vouch for an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unverified {
    /// The entry is somewhere vci does not snapshot (a skipped directory,
    /// build output, a nested repository or worktree): whether it changed
    /// during the run is unknown.
    Untracked(String),
    /// The entry is not the same as before the run.
    Changed(String),
}

impl std::fmt::Display for Unverified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unverified::Untracked(r) => write!(f, "input cannot be checked for changes: {r}"),
            Unverified::Changed(r) => write!(f, "input changed during the run: {r}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StatKey {
    kind: u8,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    dev: u64,
    ino: u64,
    mode: u32,
    nlink: u64,
}

impl StatKey {
    /// Whether this metadata timestamp falls inside the racy 1-second window
    /// (or 2-second window on coarse `nsec == 0` filesystems) relative to
    /// `now_sec`. Fails closed (`true`) on non-Unix where `ctime`/`dev`/`ino`
    /// are unavailable.
    fn is_racy(&self, now_sec: i64) -> bool {
        #[cfg(unix)]
        {
            self.mtime.0 >= now_sec
                || self.ctime.0 >= now_sec
                || (self.mtime.1 == 0 && self.mtime.0.saturating_add(1) >= now_sec)
                || (self.ctime.1 == 0 && self.ctime.0.saturating_add(1) >= now_sec)
        }
        #[cfg(not(unix))]
        {
            let _ = now_sec;
            true
        }
    }
}

fn key(m: &Metadata) -> StatKey {
    let ft = m.file_type();
    let kind = if ft.is_symlink() {
        2
    } else if ft.is_dir() {
        1
    } else if ft.is_file() {
        0
    } else {
        3
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        StatKey {
            kind,
            len: m.len(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            nlink: m.nlink(),
        }
    }
    #[cfg(not(unix))]
    {
        let t = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| (d.as_secs() as i64, d.subsec_nanos() as i64))
            .unwrap_or((0, 0));
        StatKey {
            kind,
            len: m.len(),
            mtime: t,
            ctime: (0, 0),
            dev: 0,
            ino: 0,
            mode: m.permissions().readonly() as u32,
            nlink: 0,
        }
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux_io {
    use std::collections::BTreeSet;
    use std::ffi::{CString, c_char, c_int, c_long};
    use std::io::Read as _;
    use std::mem::MaybeUninit;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};

    use camino::Utf8Path;

    use super::{CACHEDIR_TAG, CACHEDIR_TAG_SIGNATURE, StatKey, key};

    #[cfg(target_arch = "x86_64")]
    const SYS_OPENAT: c_long = 257;
    #[cfg(target_arch = "aarch64")]
    const SYS_OPENAT: c_long = 56;

    #[cfg(target_arch = "x86_64")]
    const SYS_GETDENTS64: c_long = 217;
    #[cfg(target_arch = "aarch64")]
    const SYS_GETDENTS64: c_long = 61;

    #[cfg(target_arch = "x86_64")]
    const SYS_STATX: c_long = 332;
    #[cfg(target_arch = "aarch64")]
    const SYS_STATX: c_long = 291;

    pub(super) const AT_FDCWD: RawFd = -100;
    const AT_SYMLINK_NOFOLLOW: c_int = 0x100;

    const O_RDONLY: c_int = 0;
    const O_NONBLOCK: c_int = 0x0000_0800;
    const O_CLOEXEC: c_int = 0x0008_0000;
    #[cfg(target_arch = "x86_64")]
    const O_DIRECTORY: c_int = 0x0001_0000;
    #[cfg(target_arch = "x86_64")]
    const O_NOFOLLOW: c_int = 0x0002_0000;
    #[cfg(target_arch = "aarch64")]
    const O_DIRECTORY: c_int = 0x0000_4000;
    #[cfg(target_arch = "aarch64")]
    const O_NOFOLLOW: c_int = 0x0001_0000;

    const STATX_TYPE: u32 = 0x0001;
    const STATX_MODE: u32 = 0x0002;
    const STATX_NLINK: u32 = 0x0004;
    const STATX_MTIME: u32 = 0x0040;
    const STATX_CTIME: u32 = 0x0080;
    const STATX_INO: u32 = 0x0100;
    const STATX_SIZE: u32 = 0x0200;
    const STATX_REQUIRED: u32 =
        STATX_TYPE | STATX_MODE | STATX_NLINK | STATX_MTIME | STATX_CTIME | STATX_INO | STATX_SIZE;

    pub(super) const DT_UNKNOWN: u8 = 0;
    const DT_FIFO: u8 = 1;
    const DT_CHR: u8 = 2;
    const DT_DIR: u8 = 4;
    const DT_BLK: u8 = 6;
    pub(super) const DT_REG: u8 = 8;
    const DT_LNK: u8 = 10;
    const DT_SOCK: u8 = 12;
    const DT_WHT: u8 = 14;

    const ENOSYS: i32 = 38;

    #[repr(C)]
    struct StatxTimestamp {
        tv_sec: i64,
        tv_nsec: u32,
        _reserved: i32,
    }

    #[repr(C)]
    struct Statx {
        stx_mask: u32,
        stx_blksize: u32,
        stx_attributes: u64,
        stx_nlink: u32,
        stx_uid: u32,
        stx_gid: u32,
        stx_mode: u16,
        _spare0: [u16; 1],
        stx_ino: u64,
        stx_size: u64,
        stx_blocks: u64,
        stx_attributes_mask: u64,
        stx_atime: StatxTimestamp,
        stx_btime: StatxTimestamp,
        stx_ctime: StatxTimestamp,
        stx_mtime: StatxTimestamp,
        stx_rdev_major: u32,
        stx_rdev_minor: u32,
        stx_dev_major: u32,
        stx_dev_minor: u32,
        _spare_tail: [u64; 14],
    }

    const _: () = assert!(std::mem::size_of::<Statx>() == 256);

    unsafe extern "C" {
        fn syscall(number: c_long, ...) -> c_long;
    }

    #[inline]
    fn makedev(major: u32, minor: u32) -> u64 {
        let major = u64::from(major);
        let minor = u64::from(minor);
        ((major & 0x0000_0fff) << 8)
            | ((major & 0xffff_f000) << 32)
            | (minor & 0x0000_00ff)
            | ((minor & 0xffff_ff00) << 12)
    }

    #[inline]
    fn key_from_statx(stx: &Statx) -> StatKey {
        let mode = u32::from(stx.stx_mode);
        let kind = match mode & 0o170000 {
            0o120000 => 2,
            0o040000 => 1,
            0o100000 => 0,
            _ => 3,
        };
        StatKey {
            kind,
            len: stx.stx_size,
            mtime: (stx.stx_mtime.tv_sec, i64::from(stx.stx_mtime.tv_nsec)),
            ctime: (stx.stx_ctime.tv_sec, i64::from(stx.stx_ctime.tv_nsec)),
            dev: makedev(stx.stx_dev_major, stx.stx_dev_minor),
            ino: stx.stx_ino,
            mode,
            nlink: u64::from(stx.stx_nlink),
        }
    }

    /// Pass `s` as a NUL-terminated `*const c_char` using a 256-byte stack
    /// buffer for normal filenames (all Linux `NAME_MAX <= 255` entries fit
    /// with zero heap allocation), falling back to `CString` for longer paths.
    #[inline]
    fn with_cstr<R>(
        s: &str,
        f: impl FnOnce(*const c_char) -> std::io::Result<R>,
    ) -> std::io::Result<R> {
        let bytes = s.as_bytes();
        if bytes.contains(&0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "path contains interior NUL byte",
            ));
        }
        if bytes.len() < 256 {
            let mut stack = [0u8; 256];
            stack[..bytes.len()].copy_from_slice(bytes);
            f(stack.as_ptr().cast::<c_char>())
        } else {
            let cs = CString::new(bytes).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "path contains interior NUL byte",
                )
            })?;
            f(cs.as_ptr())
        }
    }

    pub(super) fn open_dir_at(
        dirfd: RawFd,
        name: &str,
        nofollow: bool,
    ) -> std::io::Result<OwnedFd> {
        let mut flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
        if nofollow {
            flags |= O_NOFOLLOW;
        }
        with_cstr(name, |ptr| {
            loop {
                // SAFETY: `dirfd` is either `AT_FDCWD` or a live open directory fd,
                // and `ptr` is a valid NUL-terminated string.
                let fd = unsafe {
                    syscall(
                        SYS_OPENAT,
                        c_long::from(dirfd),
                        ptr,
                        c_long::from(flags),
                        0 as c_long,
                    )
                };
                if fd < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                let raw = RawFd::try_from(fd)
                    .map_err(|_| std::io::Error::other("openat returned out-of-range fd"))?;
                // SAFETY: `raw` is a newly opened file descriptor owned exclusively here.
                return Ok(unsafe { OwnedFd::from_raw_fd(raw) });
            }
        })
    }

    /// Stream raw directory entries from an open directory descriptor via
    /// `SYS_getdents64` into a 16 KiB aligned uninitialized stack buffer,
    /// skipping `.` and `..`. Returning `false` from `on_entry` stops early.
    pub(super) fn read_dir_entries_fd(
        fd: RawFd,
        mut on_entry: impl FnMut(&[u8], u8) -> bool,
    ) -> std::io::Result<()> {
        let mut aligned_buf = MaybeUninit::<[u64; 2048]>::uninit();
        let buf_ptr = aligned_buf.as_mut_ptr().cast::<u8>();
        let buf_len = std::mem::size_of::<[u64; 2048]>();

        loop {
            // SAFETY: `fd` is an open directory fd and `[buf_ptr, buf_ptr + buf_len)`
            // is valid writable stack memory.
            let nread = unsafe { syscall(SYS_GETDENTS64, c_long::from(fd), buf_ptr, buf_len) };
            if nread < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if nread == 0 {
                return Ok(());
            }
            let total = usize::try_from(nread)
                .map_err(|_| std::io::Error::other("getdents64 returned negative length"))?;
            if total > buf_len {
                return Err(std::io::Error::other("getdents64 exceeded buffer length"));
            }
            // SAFETY: the kernel initialized `total` bytes into `aligned_buf`.
            let bytes = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), total) };
            let mut pos = 0usize;
            while pos < total {
                if pos + 19 > total {
                    return Err(std::io::Error::other("truncated linux_dirent64 header"));
                }
                let reclen = usize::from(u16::from_ne_bytes([bytes[pos + 16], bytes[pos + 17]]));
                if reclen < 19 || pos + reclen > total {
                    return Err(std::io::Error::other("invalid linux_dirent64 d_reclen"));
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
                if !on_entry(name, d_type) {
                    return Ok(());
                }
            }
        }
    }

    pub(super) fn stat_at_nofollow(
        dirfd: RawFd,
        name: &str,
        fallback_path: &Utf8Path,
    ) -> std::io::Result<StatKey> {
        let mut stx = MaybeUninit::<Statx>::zeroed();
        let res = with_cstr(name, |ptr| {
            loop {
                // SAFETY: `dirfd` is a valid open directory fd (or `AT_FDCWD`),
                // `ptr` is a NUL-terminated name, and `stx` points to 256 bytes of
                // writable stack memory.
                let rc = unsafe {
                    syscall(
                        SYS_STATX,
                        c_long::from(dirfd),
                        ptr,
                        c_long::from(AT_SYMLINK_NOFOLLOW),
                        c_long::from(STATX_REQUIRED),
                        stx.as_mut_ptr(),
                    )
                };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(());
            }
        });
        match res {
            Ok(()) => {
                // SAFETY: `statx` succeeded and initialized `stx`.
                let stx = unsafe { stx.assume_init() };
                if (stx.stx_mask & STATX_REQUIRED) == STATX_REQUIRED {
                    Ok(key_from_statx(&stx))
                } else {
                    std::fs::symlink_metadata(fallback_path).map(|m| key(&m))
                }
            }
            Err(err) if err.raw_os_error() == Some(ENOSYS) => {
                std::fs::symlink_metadata(fallback_path).map(|m| key(&m))
            }
            Err(err) => Err(err),
        }
    }

    /// Open `CACHEDIR.TAG` directly inside `dirfd` with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`,
    /// verify it is a regular file of at least 43 bytes via `fstat` on the open fd
    /// (zero TOCTOU, zero extra `statx`), and check [`CACHEDIR_TAG_SIGNATURE`].
    pub(super) fn has_valid_cachedir_tag_at(dirfd: RawFd) -> bool {
        let flags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
        let fd = with_cstr(CACHEDIR_TAG, |ptr| {
            loop {
                // SAFETY: `dirfd` is a live open directory fd and `ptr` is valid C string.
                let rc = unsafe {
                    syscall(
                        SYS_OPENAT,
                        c_long::from(dirfd),
                        ptr,
                        c_long::from(flags),
                        0 as c_long,
                    )
                };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return RawFd::try_from(rc)
                    .map_err(|_| std::io::Error::other("openat returned out-of-range fd"));
            }
        });
        let Ok(raw) = fd else {
            return false;
        };
        // SAFETY: `raw` is a freshly opened fd owned exclusively by `file`.
        let mut file = unsafe { std::fs::File::from_raw_fd(raw) };
        let Ok(fmeta) = file.metadata() else {
            return false;
        };
        if !fmeta.file_type().is_file() || fmeta.len() < CACHEDIR_TAG_SIGNATURE.len() as u64 {
            return false;
        }
        let mut buf = [0u8; CACHEDIR_TAG_SIGNATURE.len()];
        file.read_exact(&mut buf).is_ok() && buf == *CACHEDIR_TAG_SIGNATURE
    }

    pub(super) fn lowercase_names_at(dirfd: RawFd, name: &str) -> Option<BTreeSet<String>> {
        let fd = open_dir_at(dirfd, name, true).ok()?;
        let mut out = BTreeSet::new();
        let mut invalid_utf8 = false;
        read_dir_entries_fd(fd.as_raw_fd(), |raw, _| {
            let Ok(s) = std::str::from_utf8(raw) else {
                invalid_utf8 = true;
                return false;
            };
            out.insert(s.to_lowercase());
            true
        })
        .ok()?;
        if invalid_utf8 { None } else { Some(out) }
    }

    pub(super) fn children_now(
        dir: &Utf8Path,
        skip: &BTreeSet<String>,
    ) -> std::io::Result<BTreeSet<(String, u8)>> {
        let fd = open_dir_at(AT_FDCWD, dir.as_str(), false)?;
        let mut out = BTreeSet::new();
        let mut first_err: Option<std::io::Error> = None;
        read_dir_entries_fd(fd.as_raw_fd(), |raw, d_type| {
            let Ok(name) = std::str::from_utf8(raw) else {
                first_err = Some(std::io::Error::other("non-UTF-8 name"));
                return false;
            };
            if skip.contains(name) {
                return true;
            }
            let kind = match d_type {
                DT_REG => 0,
                DT_DIR => 1,
                DT_LNK => 2,
                DT_FIFO | DT_CHR | DT_BLK | DT_SOCK | DT_WHT => 3,
                DT_UNKNOWN => match stat_at_nofollow(fd.as_raw_fd(), name, &dir.join(name)) {
                    Ok(k) => k.kind,
                    Err(err) => {
                        first_err = Some(err);
                        return false;
                    }
                },
                _ => match stat_at_nofollow(fd.as_raw_fd(), name, &dir.join(name)) {
                    Ok(k) => k.kind,
                    Err(err) => {
                        first_err = Some(err);
                        return false;
                    }
                },
            };
            out.insert((name.to_owned(), kind));
            true
        })?;
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(out)
    }
}

pub struct TreeStat {
    root: Utf8PathBuf,
    /// Conservative Unix-second timestamp captured when the snapshot started,
    /// used to decide whether a directory's recorded metadata is strictly
    /// non-racy for absent-entry folding.
    snapshot_sec: i64,
    /// Absolute directories not walked (build output, e.g. Cargo's target
    /// dir), in addition to [`SKIP_DIRS`].
    skip: Vec<Utf8PathBuf>,
    /// The repository's checked-out submodules (absolute): walked although
    /// they hold a [`GIT_ENTRY`].
    submodules: Vec<Utf8PathBuf>,
    /// Directories below the root that hold a [`GIT_ENTRY`] and are not
    /// submodules (nested repositories, worktrees): their own metadata is
    /// recorded, they are not walked.
    nested: Vec<Utf8PathBuf>,
    /// Directories below the root that hold a valid [`CACHEDIR_TAG`] regular
    /// file (sorted): their own metadata is recorded, they are not walked.
    cachedirs: Vec<Utf8PathBuf>,
    /// Tracked directories that could not be opened or completely listed
    /// during the snapshot walk (sorted): never eligible for absent-entry
    /// folding.
    unwalked_dirs: Vec<Utf8PathBuf>,
    map: HashMap<Utf8PathBuf, StatKey>,
    /// The names in every `node_modules` directory the walk met (a real
    /// directory, not walked), lowercased; `None` when it could not be
    /// listed. What a run's absent probes directly below one are checked
    /// against ([`TreeStat::absent_below_node_modules`]).
    node_modules: BTreeMap<Utf8PathBuf, Option<BTreeSet<String>>>,
}

/// Thread-local subtree accumulator merged without locks or element copies
/// across parallel walk branches.
#[derive(Default)]
struct Subtree {
    cur: Vec<(Utf8PathBuf, StatKey)>,
    chunks: Vec<Vec<(Utf8PathBuf, StatKey)>>,
    entry_count: usize,
    nested: Vec<Utf8PathBuf>,
    cachedirs: Vec<Utf8PathBuf>,
    unwalked_dirs: Vec<Utf8PathBuf>,
    node_modules: Vec<(Utf8PathBuf, Option<BTreeSet<String>>)>,
}

impl Subtree {
    #[inline]
    fn push_entry(&mut self, path: Utf8PathBuf, key: StatKey) {
        self.cur.push((path, key));
        self.entry_count += 1;
    }

    fn extend(&mut self, other: Self) {
        self.entry_count += other.entry_count;
        if !other.cur.is_empty() {
            if self.cur.is_empty() {
                self.cur = other.cur;
            } else {
                self.chunks.push(other.cur);
            }
        }
        self.chunks.extend(other.chunks);
        self.nested.extend(other.nested);
        self.cachedirs.extend(other.cachedirs);
        self.unwalked_dirs.extend(other.unwalked_dirs);
        self.node_modules.extend(other.node_modules);
    }
}

#[inline]
fn join_child(dir: &Utf8Path, name: &str) -> Utf8PathBuf {
    #[cfg(unix)]
    {
        let base = dir.as_str();
        let mut s = String::with_capacity(base.len() + 1 + name.len());
        s.push_str(base);
        if !base.ends_with('/') {
            s.push('/');
        }
        s.push_str(name);
        Utf8PathBuf::from(s)
    }
    #[cfg(not(unix))]
    {
        dir.join(name)
    }
}

/// The names in `dir`, lowercased (a name that differs only in letter case
/// counts as the same: on a case-insensitive file system it is).
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn lowercase_names(dir: &Utf8Path) -> Option<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for ent in std::fs::read_dir(dir).ok()? {
        let name = ent.ok()?.file_name().into_string().ok()?;
        out.insert(name.to_lowercase());
    }
    Some(out)
}

/// Verify with a single `nofollow` stat (`statx` on Linux, `lstat` elsewhere)
/// that `dir` still matches its non-racy snapshot `expected` metadata
/// byte-for-byte and is non-racy at `now_sec`.
fn verify_unchanged_dir(dir: &Utf8Path, expected: &StatKey, now_sec: i64) -> bool {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    let live = linux_io::stat_at_nofollow(linux_io::AT_FDCWD, dir.as_str(), dir).ok();
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    let live = std::fs::symlink_metadata(dir).ok().map(|m| key(&m));
    live.is_some_and(|k| k.kind == 1 && k == *expected && !k.is_racy(now_sec))
}

/// Shared read-only configuration for the parallel walk of
/// [`TreeStat::snapshot_skipping`].
struct Walk<'a> {
    root: &'a Utf8Path,
    skip: &'a [Utf8PathBuf],
    submodules: &'a [Utf8PathBuf],
}

impl Walk<'_> {
    /// Lists `dir` (whose own metadata is `own`, `None` for the root, which
    /// the caller records) into `acc` and walks its subdirectories using
    /// thresholded parallel fanout. A directory other than the root (and not a
    /// checked-out submodule) holding a [`GIT_ENTRY`] or a valid
    /// [`CACHEDIR_TAG`] contributes its own entry only. An unreadable directory
    /// is recorded but not walked.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn dir(&self, dir: Utf8PathBuf, own: Option<StatKey>, depth: usize, acc: &mut Subtree) {
        self.dir_at(None, dir, own, depth, acc);
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn dir_at(
        &self,
        parent_open: Option<(std::os::fd::RawFd, &str)>,
        dir: Utf8PathBuf,
        own: Option<StatKey>,
        depth: usize,
        acc: &mut Subtree,
    ) {
        use std::os::fd::AsRawFd as _;

        if let Some(k) = own {
            acc.push_entry(dir.clone(), k);
        }
        let is_root = dir == self.root;
        let open_res = match parent_open {
            Some((pfd, child_name)) => linux_io::open_dir_at(pfd, child_name, true),
            None => linux_io::open_dir_at(linux_io::AT_FDCWD, dir.as_str(), !is_root),
        };
        let Ok(dir_fd) = open_res else {
            acc.unwalked_dirs.push(dir);
            return;
        };
        let raw_fd = dir_fd.as_raw_fd();
        let mut names = Vec::new();
        let mut has_git = false;
        let mut has_cachedir_tag = false;
        let mut incomplete = false;
        let read_res = linux_io::read_dir_entries_fd(raw_fd, |raw_name, d_type| {
            if raw_name == GIT_ENTRY.as_bytes() {
                has_git = true;
            } else if raw_name == CACHEDIR_TAG.as_bytes()
                && matches!(d_type, linux_io::DT_REG | linux_io::DT_UNKNOWN)
            {
                has_cachedir_tag = true;
            }
            if let Ok(s) = std::str::from_utf8(raw_name) {
                names.push(s.to_owned());
            } else {
                incomplete = true;
            }
            true
        });
        if read_res.is_err() {
            acc.unwalked_dirs.push(dir);
            return;
        }
        if !is_root && (has_git || has_cachedir_tag) && !self.submodules.contains(&dir) {
            if has_git {
                acc.nested.push(dir);
                return;
            }
            if has_cachedir_tag && linux_io::has_valid_cachedir_tag_at(raw_fd) {
                acc.cachedirs.push(dir);
                return;
            }
        }
        let parent_name = (!is_root).then(|| dir.file_name()).flatten();
        let mut subdirs = Vec::new();
        acc.cur.reserve(names.len());
        for name in names {
            let p = join_child(&dir, &name);
            if !self.skip.is_empty() && self.skip.contains(&p) {
                incomplete = true;
                continue;
            }
            let Ok(k) = linux_io::stat_at_nofollow(raw_fd, &name, &p) else {
                incomplete = true;
                continue;
            };
            if k.kind == 1 && !is_skipped_dir(parent_name, &name) {
                subdirs.push((name, p, k));
            } else {
                if k.kind == 1 && name == "node_modules" {
                    acc.node_modules
                        .push((p.clone(), linux_io::lowercase_names_at(raw_fd, &name)));
                }
                acc.push_entry(p, k);
            }
        }
        if incomplete {
            acc.unwalked_dirs.push(dir);
        }
        if subdirs.is_empty() {
            return;
        }
        let next_depth = depth + 1;
        let keep_fd = depth < MAX_OPEN_DIR_FD_DEPTH;
        let maybe_dir_fd = if keep_fd {
            Some(dir_fd)
        } else {
            drop(dir_fd);
            None
        };
        let parent_fd = maybe_dir_fd.as_ref().map(|f| f.as_raw_fd());
        if subdirs.len() < 2
            || (depth >= PARALLEL_MAX_DEPTH && subdirs.len() < PARALLEL_WIDE_SUBDIRS)
        {
            for (name, p, k) in subdirs {
                let open_arg = parent_fd.map(|pfd| (pfd, name.as_str()));
                self.dir_at(open_arg, p, Some(k), next_depth, acc);
            }
        } else {
            let sub = subdirs
                .into_par_iter()
                .fold(Subtree::default, |mut local, (name, p, k)| {
                    let open_arg = parent_fd.map(|pfd| (pfd, name.as_str()));
                    self.dir_at(open_arg, p, Some(k), next_depth, &mut local);
                    local
                })
                .reduce(Subtree::default, |mut a, b| {
                    a.extend(b);
                    a
                });
            acc.extend(sub);
        }
        drop(maybe_dir_fd);
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    fn dir(&self, dir: Utf8PathBuf, own: Option<StatKey>, depth: usize, acc: &mut Subtree) {
        if let Some(k) = own {
            acc.push_entry(dir.clone(), k);
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            acc.unwalked_dirs.push(dir);
            return;
        };
        let mut names = Vec::new();
        let mut has_git = false;
        let mut has_cachedir_tag = false;
        let mut incomplete = false;
        for ent in rd {
            let Ok(ent) = ent else {
                incomplete = true;
                continue;
            };
            let name = ent.file_name();
            if name == GIT_ENTRY {
                has_git = true;
            } else if name == CACHEDIR_TAG {
                has_cachedir_tag = true;
            }
            if let Ok(s) = name.into_string() {
                names.push(s);
            } else {
                incomplete = true;
            }
        }
        if dir != self.root && (has_git || has_cachedir_tag) && !self.submodules.contains(&dir) {
            if has_git {
                acc.nested.push(dir);
                return;
            }
            if has_cachedir_tag && has_valid_cachedir_tag(&dir) {
                acc.cachedirs.push(dir);
                return;
            }
        }
        let parent_name = (dir != self.root).then(|| dir.file_name()).flatten();
        let mut subdirs = Vec::new();
        acc.cur.reserve(names.len());
        for name in names {
            let p = join_child(&dir, &name);
            if !self.skip.is_empty() && self.skip.contains(&p) {
                incomplete = true;
                continue;
            }
            let Ok(m) = std::fs::symlink_metadata(&p) else {
                incomplete = true;
                continue;
            };
            let k = key(&m);
            if m.is_dir() && !is_skipped_dir(parent_name, &name) {
                subdirs.push((p, k));
            } else {
                if m.is_dir() && name == "node_modules" {
                    acc.node_modules.push((p.clone(), lowercase_names(&p)));
                }
                acc.push_entry(p, k);
            }
        }
        if incomplete {
            acc.unwalked_dirs.push(dir);
        }
        let next_depth = depth + 1;
        if subdirs.len() < 2
            || (depth >= PARALLEL_MAX_DEPTH && subdirs.len() < PARALLEL_WIDE_SUBDIRS)
        {
            for (p, k) in subdirs {
                self.dir(p, Some(k), next_depth, acc);
            }
        } else {
            let sub = subdirs
                .into_par_iter()
                .fold(Subtree::default, |mut local, (p, k)| {
                    self.dir(p, Some(k), next_depth, &mut local);
                    local
                })
                .reduce(Subtree::default, |mut a, b| {
                    a.extend(b);
                    a
                });
            acc.extend(sub);
        }
    }
}

impl TreeStat {
    pub fn snapshot(root: &Utf8Path) -> Result<Self> {
        Self::snapshot_skipping(root, &[])
    }

    /// [`Self::snapshot`] without the directories in `skip` (absolute): they
    /// are neither recorded nor walked. Directories below the root that hold
    /// a `.git` entry and are not submodules of the repository (nested
    /// repositories and git worktrees, such as agents' worktrees under the
    /// checkout: never inputs, and often most of the tree), or that hold a
    /// valid Bryan Ford `CACHEDIR.TAG` regular file (e.g. Cargo `target/` or
    /// pytest `.pytest_cache/`), are recorded for their own metadata and not
    /// walked.
    pub fn snapshot_skipping(root: &Utf8Path, skip: &[Utf8PathBuf]) -> Result<Self> {
        let _s = vci_core::span!(info, "vci.treestat.snapshot");
        Self::snapshot_with(root, skip, submodules_of(root))
    }

    fn snapshot_with(
        root: &Utf8Path,
        skip: &[Utf8PathBuf],
        submodules: Vec<Utf8PathBuf>,
    ) -> Result<Self> {
        let snapshot_sec = now_unix_secs();
        let root_key = key(&std::fs::symlink_metadata(root)?);
        let walk = Walk {
            root,
            skip,
            submodules: &submodules,
        };
        let mut sub = Subtree::default();
        walk.dir(root.to_owned(), None, 0, &mut sub);
        let mut map = HashMap::with_capacity(sub.entry_count + 1);
        map.insert(root.to_owned(), root_key);
        map.extend(sub.cur);
        for chunk in sub.chunks {
            map.extend(chunk);
        }
        let node_modules: BTreeMap<_, _> = sub.node_modules.into_iter().collect();
        let mut nested = sub.nested;
        nested.sort();
        let mut cachedirs = sub.cachedirs;
        cachedirs.sort();
        let mut unwalked_dirs = sub.unwalked_dirs;
        unwalked_dirs.sort();
        unwalked_dirs.dedup();
        Ok(Self {
            root: root.to_owned(),
            snapshot_sec,
            skip: skip.to_vec(),
            submodules,
            nested,
            cachedirs,
            unwalked_dirs,
            map,
            node_modules,
        })
    }

    /// Repo-relative paths that were added, removed or changed since the
    /// snapshot (directories vci does not walk excluded), sorted. Used where
    /// the collector cannot report writes (Go: `os.Remove`, `os.Rename`,
    /// `os.Mkdir` are not logged).
    pub fn changes(&self) -> Result<Vec<String>> {
        let _s = vci_core::span!(info, "vci.treestat.changes");
        let now = Self::snapshot_with(&self.root, &self.skip, self.submodules.clone())?;
        let rel = |p: &Utf8PathBuf| -> Option<String> {
            let r = p.strip_prefix(&self.root).ok()?.as_str();
            if is_in_skipped_dir(r) {
                return None;
            }
            Some(if r.is_empty() {
                ".".to_owned()
            } else {
                r.to_owned()
            })
        };
        let has_cachedirs = !self.cachedirs.is_empty() || !now.cachedirs.is_empty();
        let mut out: Vec<String> = Vec::new();
        for (p, k) in &now.map {
            let same = match self.map.get(p) {
                None => false,
                Some(b) if !has_cachedirs || (b.kind != 1 && k.kind != 1) => b == k,
                Some(b) => {
                    let was_cache = self.cachedirs.binary_search(p).is_ok();
                    let is_cache = now.cachedirs.binary_search(p).is_ok();
                    if was_cache != is_cache {
                        false
                    } else if was_cache {
                        b == k || (b.kind == 1 && k.kind == 1 && b.ino == k.ino && b.mode == k.mode)
                    } else {
                        b == k
                    }
                }
            };
            if !same {
                out.extend(rel(p));
            }
        }
        for p in self.map.keys() {
            if !now.map.contains_key(p) {
                out.extend(rel(p));
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// `Err(reason)` if the entry's filesystem object is not provably the
    /// same as when the snapshot was taken.
    pub fn unchanged(&self, e: &InputEntry) -> Result<(), Unverified> {
        self.unchanged_excluding(e, None)
    }

    /// Start a scoped batch verifier for checking a unit's manifest entries
    /// while the checkout is quiescent (e.g. inside `check_one` after the test
    /// runner exits). Repeated `EntryKind::Absent` probes under an unchanged,
    /// non-racy parent directory fold in 0 syscalls within the scope without
    /// caching stale directory state across independent callers or mutations.
    #[allow(dead_code)]
    pub fn check_scope(&self) -> UnchangedScope<'_> {
        UnchangedScope {
            stat: self,
            inner: UnchangedScopeInner::new(now_unix_secs()),
        }
    }

    /// [`Self::unchanged`] for a manifest whose directory listings leave out
    /// `excluded` child names (`EntryKind::Excluded` entries, such as Cargo's
    /// target directory, which the first build creates during the run, or a
    /// Rails test database with its `-journal`/`-wal`/`-shm` files, which
    /// SQLite creates and removes while the tests run). An excluded entry
    /// itself is never an input. A listing that leaves out some of its
    /// children and whose directory's own metadata changed is compared by
    /// its children instead: the same names and types, apart from the
    /// excluded ones, as before the run (what the listing's hash covers).
    pub fn unchanged_excluding(
        &self,
        e: &InputEntry,
        excluded: Option<&BTreeSet<String>>,
    ) -> Result<(), Unverified> {
        self.unchanged_excluding_in_scope(e, excluded, None)
    }

    fn unchanged_excluding_in_scope(
        &self,
        e: &InputEntry,
        excluded: Option<&BTreeSet<String>>,
        scope: Option<&mut UnchangedScopeInner>,
    ) -> Result<(), Unverified> {
        if e.kind == EntryKind::Excluded {
            return Ok(());
        }
        // Rails autoload lookups (2.6.0): a name's answer depends only on
        // the autoload directories, each checked as unchanged during the run
        // (its own metadata, as a listing's is).
        if e.kind == EntryKind::AutoloadMiss {
            return Ok(());
        }
        if e.kind == EntryKind::AutoloadDir {
            let Some(dir) = e.path.parent() else {
                return Err(Unverified::Changed(format!(
                    "{}: not an autoload directory",
                    e.path
                )));
            };
            let abs = dir.to_abs(&self.root);
            if is_in_skipped_dir(dir.as_str())
                || self.skip.iter().any(|s| abs.starts_with(s))
                || self.nested.iter().any(|n| abs.starts_with(n) && abs != *n)
                || self
                    .cachedirs
                    .iter()
                    .any(|c| abs.starts_with(c) && abs != *c)
            {
                return Err(Unverified::Untracked(format!(
                    "{dir}: inside a directory vci does not track"
                )));
            }
            let now = std::fs::symlink_metadata(&abs).ok().map(|m| key(&m));
            return match (self.map.get(&abs), now) {
                (None, None) => Ok(()),
                (Some(b), Some(n)) if *b == n => Ok(()),
                _ => Err(Unverified::Changed(format!(
                    "{dir}: modified during the run"
                ))),
            };
        }
        let rel = e.path.as_str();
        if e.kind == EntryKind::Absent
            && let Some(r) = self.absent_below_node_modules(rel)
        {
            return r;
        }
        if is_in_skipped_dir(rel) {
            return Err(Unverified::Untracked(format!(
                "{rel}: inside a directory vci does not track"
            )));
        }
        let abs = e.path.to_abs(&self.root);
        if self.skip.iter().any(|s| abs.starts_with(s)) {
            return Err(Unverified::Untracked(format!(
                "{rel}: inside build output vci does not track"
            )));
        }
        if self.nested.iter().any(|n| abs.starts_with(n) && abs != *n) {
            return Err(Unverified::Untracked(format!(
                "{rel}: inside a nested git repository or worktree vci does not track"
            )));
        }
        if self
            .cachedirs
            .iter()
            .any(|c| abs.starts_with(c) && abs != *c)
        {
            return Err(Unverified::Untracked(format!(
                "{rel}: inside a cache directory (CACHEDIR.TAG) vci does not track"
            )));
        }
        let changed = |r: String| Err(Unverified::Changed(r));
        let before = self.map.get(&abs);
        if e.kind == EntryKind::Absent {
            if before.is_some() {
                return changed(format!("{rel}: existed during the run"));
            }
            if let Some(scope) = scope
                && scope.try_fold_absent(self, &abs)
            {
                return Ok(());
            }
        }
        let now = std::fs::symlink_metadata(&abs).ok().map(|m| key(&m));
        match (e.kind, before, now) {
            (EntryKind::Absent, None, None) => Ok(()),
            (EntryKind::Absent, _, _) => changed(format!("{rel}: existed during the run")),
            (_, Some(b), Some(n)) if *b == n => Ok(()),
            // Only the type of a `Dir` entry is an input: entries added or
            // removed inside it (a cache dir pytest creates) do not matter.
            (EntryKind::Dir, Some(b), Some(n)) if b.kind == n.kind && b.ino == n.ino => Ok(()),
            (EntryKind::DirListing, Some(b), Some(n))
                if b.kind == n.kind
                    && b.ino == n.ino
                    && excluded.is_some_and(|x| !x.is_empty())
                    && self.nested.binary_search(&abs).is_err()
                    && self.cachedirs.binary_search(&abs).is_err() =>
            {
                let x = excluded.expect("checked");
                let before = self.children_before(&abs, x);
                let now = children_now(&abs, x)
                    .map_err(|err| Unverified::Changed(format!("{rel}: {err}")))?;
                if before == now {
                    Ok(())
                } else {
                    changed(format!("{rel}: modified during the run"))
                }
            }
            // Present now under this spelling but not in the snapshot: on a
            // case-insensitive file system, a path spelled with another letter
            // case than the file on disk (or a file created during the run).
            (_, None, Some(_)) => changed(format!(
                "{rel}: not found under this spelling before the run (its letter case differs from the file on disk, or it was created during the run)"
            )),
            (_, None, None) => changed(format!("{rel}: did not exist before the run")),
            _ => changed(format!("{rel}: modified during the run")),
        }
    }

    /// Whether `dir` is a walked, real, non-racy directory in the snapshot that
    /// is eligible for parent-dir absent-entry folding.
    fn foldable_parent_key(&self, dir: &Utf8Path) -> Option<&StatKey> {
        let before = self.map.get(dir)?;
        if before.kind != 1 || before.is_racy(self.snapshot_sec) {
            return None;
        }
        if dir != self.root {
            let rel = dir.strip_prefix(&self.root).ok()?;
            if is_in_skipped_dir(rel.as_str()) {
                return None;
            }
        }
        if self.skip.iter().any(|s| dir.starts_with(s)) {
            return None;
        }
        let dir_buf = dir.to_owned();
        if self.nested.binary_search(&dir_buf).is_ok()
            || self.cachedirs.binary_search(&dir_buf).is_ok()
            || self.unwalked_dirs.binary_search(&dir_buf).is_ok()
        {
            return None;
        }
        Some(before)
    }

    /// Lowercased direct child names of `dir` recorded in `self.map`.
    /// Sound only when `self.foldable_parent_key(dir).is_some()` (complete walk,
    /// no non-UTF-8/skipped/unstat-able children).
    fn direct_children_lower(&self, dir: &Utf8Path) -> BTreeSet<String> {
        let dir_s = dir.as_str();
        let mut out = BTreeSet::new();
        for p in self.map.keys() {
            let p_s = p.as_str();
            let rel = if dir_s == "/" {
                if p_s == "/" {
                    continue;
                }
                p_s.strip_prefix('/')
            } else {
                p_s.strip_prefix(dir_s).and_then(|r| r.strip_prefix('/'))
            };
            if let Some(name) = rel
                && !name.is_empty()
                && !name.contains('/')
            {
                out.insert(name.to_lowercase());
            }
        }
        out
    }
}

enum ParentFoldState {
    SeenOnce,
    VerifiedUnchanged(BTreeSet<String>),
    Unfoldable,
}

struct UnchangedScopeInner {
    now_sec: i64,
    parents: BTreeMap<Utf8PathBuf, ParentFoldState>,
    #[cfg(test)]
    folded_hits: usize,
}

impl UnchangedScopeInner {
    fn new(now_sec: i64) -> Self {
        Self {
            now_sec,
            parents: BTreeMap::new(),
            #[cfg(test)]
            folded_hits: 0,
        }
    }

    /// Attempt to prove `abs` is still absent using a verified-unchanged,
    /// non-racy ancestor directory in `stat.map` (1 `statx` + 0-syscall
    /// `stat.map` child lookup). Fails closed (`false`) on any doubt so the
    /// caller falls back to live `symlink_metadata(&abs)`.
    fn try_fold_absent(&mut self, stat: &TreeStat, abs: &Utf8Path) -> bool {
        let mut cur = abs;
        let mut ancestor_and_child: Option<(&Utf8Path, &str)> = None;
        while let Some(parent) = cur.parent() {
            if !parent.starts_with(&stat.root) {
                break;
            }
            if stat.map.contains_key(parent) {
                if let Some(child_name) = cur.file_name() {
                    ancestor_and_child = Some((parent, child_name));
                }
                break;
            }
            if parent == stat.root {
                break;
            }
            cur = parent;
        }
        let Some((dir, child_name)) = ancestor_and_child else {
            return false;
        };

        match self.parents.get(dir) {
            Some(ParentFoldState::Unfoldable) => false,
            Some(ParentFoldState::VerifiedUnchanged(lower_names)) => {
                let hit = !lower_names.contains(&child_name.to_lowercase());
                #[cfg(test)]
                if hit {
                    self.folded_hits += 1;
                }
                hit
            }
            Some(ParentFoldState::SeenOnce) => {
                let Some(expected) = stat.foldable_parent_key(dir) else {
                    self.parents
                        .insert(dir.to_owned(), ParentFoldState::Unfoldable);
                    return false;
                };
                if verify_unchanged_dir(dir, expected, self.now_sec) {
                    let lower_names = stat.direct_children_lower(dir);
                    let hit = !lower_names.contains(&child_name.to_lowercase());
                    self.parents.insert(
                        dir.to_owned(),
                        ParentFoldState::VerifiedUnchanged(lower_names),
                    );
                    #[cfg(test)]
                    if hit {
                        self.folded_hits += 1;
                    }
                    return hit;
                }
                self.parents
                    .insert(dir.to_owned(), ParentFoldState::Unfoldable);
                false
            }
            None => {
                let state = if stat.foldable_parent_key(dir).is_some() {
                    ParentFoldState::SeenOnce
                } else {
                    ParentFoldState::Unfoldable
                };
                self.parents.insert(dir.to_owned(), state);
                false
            }
        }
    }
}

/// Scoped verifier returned by [`TreeStat::check_scope`].
#[allow(dead_code)]
pub struct UnchangedScope<'a> {
    stat: &'a TreeStat,
    inner: UnchangedScopeInner,
}

#[allow(dead_code)]
impl UnchangedScope<'_> {
    pub fn unchanged(&mut self, e: &InputEntry) -> Result<(), Unverified> {
        self.unchanged_excluding(e, None)
    }

    pub fn unchanged_excluding(
        &mut self,
        e: &InputEntry,
        excluded: Option<&BTreeSet<String>>,
    ) -> Result<(), Unverified> {
        self.stat
            .unchanged_excluding_in_scope(e, excluded, Some(&mut self.inner))
    }
}

impl TreeStat {
    /// An absent entry `rel` below a `node_modules` directory (the first
    /// directory vci does not walk on its way; npm's hidden lockfile
    /// `node_modules/.package-lock.json`, which pnpm never writes and tools
    /// look for): absent before the run and absent now, as any other absent
    /// entry must be, when that can be told. It can when the first missing
    /// component of `rel` is that `node_modules` directory itself (whose
    /// parent the snapshot walked) or a name directly in it (the snapshot
    /// listed it). `None` (not vouched for: the caller refuses it as
    /// untracked) when the first missing component is deeper, inside a
    /// package, which only the package's version identifies.
    fn absent_below_node_modules(&self, rel: &str) -> Option<Result<(), Unverified>> {
        let parts: Vec<&str> = rel.split('/').collect();
        let i = first_skipped_index(&parts)?;
        if parts[i] != "node_modules" || i + 1 >= parts.len() {
            return None;
        }
        let nm = self.root.join(parts[..=i].join("/"));
        if self.skip.iter().any(|s| nm.starts_with(s))
            || self.nested.iter().any(|n| nm.starts_with(n) && nm != *n)
            || self.cachedirs.iter().any(|c| nm.starts_with(c) && nm != *c)
        {
            return None;
        }
        // The first component, from the top, that is missing now.
        let mut missing = None;
        for j in 0..parts.len() {
            let p = self.root.join(parts[..=j].join("/"));
            match std::fs::symlink_metadata(&p) {
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    missing = Some((j, p));
                    break;
                }
                Err(err) => {
                    return Some(Err(Unverified::Changed(format!("{rel}: {err}"))));
                }
            }
        }
        let Some((j, first)) = missing else {
            return Some(Err(Unverified::Changed(format!(
                "{rel}: existed during the run"
            ))));
        };
        let parent_walked = |p: &Utf8Path| {
            p.parent().is_some_and(|d| {
                d == self.root
                    || (self.map.get(d).is_some_and(|k| k.kind == 1)
                        && !self.nested.iter().any(|n| d.starts_with(n))
                        && !self.cachedirs.iter().any(|c| d.starts_with(c)))
            })
        };
        if j <= i {
            // `first` has no untracked component: the walk recorded it if
            // it existed, as every child of a directory it walked.
            if !parent_walked(&first) {
                return None;
            }
            return Some(match self.map.get(&first) {
                None => Ok(()),
                Some(_) => Err(Unverified::Changed(format!(
                    "{rel}: {} existed before the run",
                    first.strip_prefix(&self.root).unwrap_or(&first)
                ))),
            });
        }
        if j != i + 1 {
            return None;
        }
        // A name directly in the `node_modules` directory: it is the same
        // directory as before the run (not replaced) and its listing then
        // did not hold the name.
        let before = self.map.get(&nm)?;
        let now = std::fs::symlink_metadata(&nm).ok().map(|m| key(&m))?;
        if before.kind != 1 || now.kind != 1 || before.ino != now.ino {
            return Some(Err(Unverified::Changed(format!(
                "{rel}: {} was replaced during the run",
                parts[..=i].join("/")
            ))));
        }
        let names = self.node_modules.get(&nm)?.as_ref()?;
        Some(if names.contains(&parts[j].to_lowercase()) {
            Err(Unverified::Changed(format!(
                "{rel}: {} existed before the run",
                parts[..=j].join("/")
            )))
        } else {
            Ok(())
        })
    }

    /// An absent entry `rel` anywhere below a `node_modules` directory (the
    /// first directory vci does not walk on its way) that the unit's run
    /// only ever found absent (a probe, never a read, a listing, a stat or
    /// a load: what the test saw there was nothing) and that is absent now,
    /// when the manifest records it: what the manifest says is what the
    /// test saw. (Absent before the run, which the snapshot cannot tell
    /// inside a package, says nothing more: neither notices a path that
    /// came and went during the run, and the test saw it absent each time
    /// it looked.) The `build/` of a package whose prebuilt addon was
    /// loaded, recorded so that a later local build runs the file again.
    pub fn probed_absent_below_node_modules(&self, e: &InputEntry) -> bool {
        if e.kind != EntryKind::Absent {
            return false;
        }
        let rel = e.path.as_str();
        let parts: Vec<&str> = rel.split('/').collect();
        let Some(i) = first_skipped_index(&parts) else {
            return false;
        };
        if parts[i] != "node_modules" || i + 1 >= parts.len() {
            return false;
        }
        let nm = self.root.join(parts[..=i].join("/"));
        if self.skip.iter().any(|s| nm.starts_with(s))
            || self.nested.iter().any(|n| nm.starts_with(n) && nm != *n)
            || self.cachedirs.iter().any(|c| nm.starts_with(c) && nm != *c)
        {
            return false;
        }
        matches!(
            std::fs::symlink_metadata(e.path.to_abs(&self.root)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound
        )
    }

    /// Names and kinds of `dir`'s children in the snapshot, without `skip`.
    fn children_before(
        &self,
        dir: &Utf8Path,
        skip: &std::collections::BTreeSet<String>,
    ) -> std::collections::BTreeSet<(String, u8)> {
        self.map
            .iter()
            .filter(|(p, _)| p.parent() == Some(dir))
            .filter_map(|(p, k)| Some((p.file_name()?.to_owned(), k.kind)))
            .filter(|(n, _)| !skip.contains(n))
            .collect()
    }
}

/// Names and kinds of `dir`'s children now, without `skip` (nested
/// repositories and worktrees included: the snapshot records them too).
fn children_now(
    dir: &Utf8Path,
    skip: &BTreeSet<String>,
) -> std::io::Result<BTreeSet<(String, u8)>> {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        linux_io::children_now(dir, skip)
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let mut out = BTreeSet::new();
        for ent in std::fs::read_dir(dir)? {
            let ent = ent?;
            let Ok(name) = ent.file_name().into_string() else {
                return Err(std::io::Error::other("non-UTF-8 name"));
            };
            if skip.contains(&name) {
                continue;
            }
            let m = std::fs::symlink_metadata(dir.join(&name))?;
            out.insert((name, key(&m).kind));
        }
        Ok(out)
    }
}

/// The checked-out submodules of the repository whose work tree is `root`
/// (see [`vci_git::Repo::submodules`]); none when `root` is not the top of a
/// work tree or git cannot list them (they are then left out of the
/// snapshot like other nested repositories, and their files are refused as
/// inputs: fail closed).
fn submodules_of(root: &Utf8Path) -> Vec<Utf8PathBuf> {
    let Ok(repo) = vci_git::Repo::discover(root) else {
        return vec![];
    };
    if repo.root() != root {
        let canon = |p: &Utf8Path| p.canonicalize_utf8().unwrap_or_else(|_| p.to_owned());
        if canon(repo.root()) != canon(root) {
            return vec![];
        }
    }
    repo.submodules()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|d| Some(root.join(d.strip_prefix(repo.root()).ok()?)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Advance past one coarse filesystem timestamp tick (Linux ext4/tmpfs use
    /// the ~4 ms kernel jiffy for directory mtime/ctime) before mutating a
    /// directory immediately after a fast snapshot.
    fn wait_fs_tick() {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    #[test]
    fn changes_lists_added_removed_and_modified_paths() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("a/sub")).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join("a/x.txt"), "x").unwrap();
        std::fs::write(root.join("a/sub/y.txt"), "y").unwrap();
        let before = TreeStat::snapshot(&root).unwrap();
        assert!(before.changes().unwrap().is_empty());
        wait_fs_tick();
        std::fs::remove_file(root.join("a/sub/y.txt")).unwrap();
        std::fs::write(root.join("a/new.txt"), "n").unwrap();
        std::fs::write(root.join(".git/HEAD"), "ref").unwrap();
        let ch = before.changes().unwrap();
        assert!(ch.contains(&"a/sub/y.txt".to_owned()), "{ch:?}");
        assert!(ch.contains(&"a/new.txt".to_owned()), "{ch:?}");
        assert!(ch.contains(&"a".to_owned()), "{ch:?}");
        assert!(!ch.iter().any(|c| c.starts_with(".git")), "{ch:?}");
    }

    /// Regression (a package at the repository root): the first `cargo test`
    /// creates `target/` in the root during the run, which changed the root's
    /// metadata, so its listing was refused as "modified during the run"
    /// although the listing without the target dir is the same.
    #[test]
    fn a_listing_without_the_target_dir_survives_its_creation() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/lib.rs"), "x").unwrap();
        let target = root.join("target");
        let before = TreeStat::snapshot_skipping(&root, std::slice::from_ref(&target)).unwrap();
        wait_fs_tick();
        std::fs::create_dir_all(target.join("debug")).unwrap();
        let listing = InputEntry {
            path: vci_core::RepoPath::root(),
            kind: EntryKind::DirListing,
            exec: false,
            size: 1,
            hash: String::new(),
        };
        let x: std::collections::BTreeSet<String> = ["target".to_owned()].into();
        assert!(before.unchanged(&listing).is_err(), "plain check: modified");
        assert_eq!(before.unchanged_excluding(&listing, Some(&x)), Ok(()));
        // Another new name in the same directory is still a change.
        std::fs::write(root.join("new.rs"), "").unwrap();
        assert!(before.unchanged_excluding(&listing, Some(&x)).is_err());
    }

    /// A Rails test database (not a skipped directory) created, journaled
    /// and written during the run: a listing of db/ that leaves it and its
    /// siblings out is unchanged; any other new name is a change.
    #[test]
    fn a_listing_without_the_test_database_survives_its_creation() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("db")).unwrap();
        std::fs::write(root.join("db/schema.rb"), "x").unwrap();
        let before = TreeStat::snapshot(&root).unwrap();
        wait_fs_tick();
        std::fs::write(root.join("db/test.sqlite3"), "db").unwrap();
        std::fs::write(root.join("db/test.sqlite3-wal"), "").unwrap();
        std::fs::write(root.join("db/test.sqlite3-shm"), "").unwrap();
        let listing = InputEntry {
            path: vci_core::RepoPath::new("db").unwrap(),
            kind: EntryKind::DirListing,
            exec: false,
            size: 1,
            hash: String::new(),
        };
        let x: std::collections::BTreeSet<String> = [
            "test.sqlite3",
            "test.sqlite3-wal",
            "test.sqlite3-shm",
            "test.sqlite3-journal",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert!(before.unchanged(&listing).is_err(), "plain check: modified");
        assert_eq!(before.unchanged_excluding(&listing, Some(&x)), Ok(()));
        std::fs::write(root.join("db/other.sqlite3"), "").unwrap();
        assert!(before.unchanged_excluding(&listing, Some(&x)).is_err());
    }

    /// Regression: an import spelled with another letter case than the file
    /// (it resolves on a case-insensitive file system) was reported as "did
    /// not exist before the run".
    #[test]
    fn a_path_missing_from_the_snapshot_but_present_names_the_likely_cause() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::write(root.join("Foo.mjs"), "x").unwrap();
        let before = TreeStat::snapshot(&root).unwrap();
        std::fs::write(root.join("new.mjs"), "x").unwrap();
        let entry = |p: &str| InputEntry {
            path: vci_core::RepoPath::from_abs(&root, &root.join(p)).unwrap(),
            kind: EntryKind::File,
            exec: false,
            size: 1,
            hash: String::new(),
        };
        let e = before.unchanged(&entry("new.mjs")).unwrap_err().to_string();
        assert!(
            e.contains("letter case") && !e.contains("did not exist"),
            "{e}"
        );
        let e = before
            .unchanged(&entry("gone.mjs"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("did not exist before the run"), "{e}");
    }

    /// A directory below the root holding a `.git` entry (a linked
    /// worktree's `.git` file, or a nested repository's `.git` directory) is
    /// recorded but not walked; the root, which holds `.git` too, is walked.
    #[test]
    fn nested_repositories_and_worktrees_are_not_walked() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(".git/HEAD"), "ref").unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/lib.rs"), "x").unwrap();
        let wt = root.join(".claude/worktrees/agent-1");
        std::fs::create_dir_all(wt.join("src")).unwrap();
        std::fs::write(wt.join(".git"), "gitdir: ../../../.git/worktrees/agent-1").unwrap();
        std::fs::write(wt.join("src/lib.rs"), "x").unwrap();
        let sub = root.join("vendor/repo");
        std::fs::create_dir_all(sub.join(".git")).unwrap();
        std::fs::create_dir_all(sub.join("doc")).unwrap();
        std::fs::write(sub.join("doc/README"), "r").unwrap();
        let before = TreeStat::snapshot(&root).unwrap();
        for p in [
            &root,
            &root.join(".git"),
            &root.join("src/lib.rs"),
            &wt,
            &sub,
        ] {
            assert!(before.map.contains_key(p), "{p} not recorded");
        }
        assert!(
            !before
                .map
                .keys()
                .any(|p| p.strip_prefix(&wt).is_ok_and(|r| r != "")
                    || p.strip_prefix(&sub).is_ok_and(|r| r != "")),
            "{:?}",
            before.map.keys().collect::<Vec<_>>()
        );
        assert_eq!(before.nested, vec![wt.clone(), sub.clone()]);
        // Changes inside them (below their top level) are not changes of
        // the repository.
        std::fs::write(wt.join("src/lib.rs"), "changed").unwrap();
        std::fs::write(wt.join("src/new.rs"), "n").unwrap();
        std::fs::remove_file(sub.join("doc/README")).unwrap();
        assert_eq!(before.changes().unwrap(), Vec::<String>::new());
        // An entry inside one is refused with that reason; the directory
        // itself is checked like any other.
        let entry = |p: &Utf8Path, kind| InputEntry {
            path: vci_core::RepoPath::from_abs(&root, p).unwrap(),
            kind,
            exec: false,
            size: 1,
            hash: String::new(),
        };
        let e = before
            .unchanged(&entry(&wt.join("src/lib.rs"), EntryKind::File))
            .unwrap_err();
        assert!(matches!(&e, Unverified::Untracked(r) if r.contains("nested git repository")));
        assert!(
            e.to_string()
                .starts_with("input cannot be checked for changes: "),
            "{e}"
        );
        assert_eq!(before.unchanged(&entry(&wt, EntryKind::Dir)), Ok(()));
        // A listing of their parent compared by its children: a new
        // worktree is a new child, as is a new plain directory.
        let listing = entry(&root.join(".claude/worktrees"), EntryKind::DirListing);
        let x: std::collections::BTreeSet<String> = ["unrelated".to_owned()].into();
        wait_fs_tick();
        std::fs::write(root.join(".claude/worktrees/unrelated"), "").unwrap();
        assert!(before.unchanged(&listing).is_err(), "plain check: modified");
        assert_eq!(before.unchanged_excluding(&listing, Some(&x)), Ok(()));
        let wt2 = root.join(".claude/worktrees/agent-2");
        std::fs::create_dir_all(&wt2).unwrap();
        std::fs::write(wt2.join(".git"), "gitdir: x").unwrap();
        assert!(matches!(
            before.unchanged_excluding(&listing, Some(&x)),
            Err(Unverified::Changed(_))
        ));
        assert!(
            before
                .changes()
                .unwrap()
                .contains(&".claude/worktrees/agent-2".to_owned())
        );
    }

    /// Regression: a test that deletes a nested repository in its package
    /// directory (the repository root, whose listing leaves out `target`)
    /// changed the tree it ran in, but the nested repository was in neither
    /// the snapshot nor the listing compared by its children, so the unit
    /// was attested for a tree without it.
    #[test]
    fn removing_a_nested_repository_is_a_change() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/lib.rs"), "x").unwrap();
        let inner = root.join("inner");
        std::fs::create_dir_all(inner.join(".git")).unwrap();
        std::fs::write(inner.join("README"), "r").unwrap();
        let target = root.join("target");
        let before = TreeStat::snapshot_skipping(&root, std::slice::from_ref(&target)).unwrap();
        wait_fs_tick();
        std::fs::create_dir_all(target.join("debug")).unwrap();
        std::fs::remove_dir_all(&inner).unwrap();
        let listing = InputEntry {
            path: vci_core::RepoPath::root(),
            kind: EntryKind::DirListing,
            exec: false,
            size: 1,
            hash: String::new(),
        };
        let x: std::collections::BTreeSet<String> = ["target".to_owned()].into();
        assert_eq!(
            before.unchanged_excluding(&listing, Some(&x)),
            Err(Unverified::Changed(".: modified during the run".into()))
        );
        assert!(before.changes().unwrap().contains(&"inner".to_owned()));
        // Creating one is a change too.
        let before = TreeStat::snapshot_skipping(&root, std::slice::from_ref(&target)).unwrap();
        wait_fs_tick();
        std::fs::create_dir_all(inner.join(".git")).unwrap();
        assert!(before.unchanged_excluding(&listing, Some(&x)).is_err());
        assert_eq!(
            before.changes().unwrap(),
            vec![".".to_owned(), "inner".to_owned()]
        );
    }

    fn absent(rel: &str) -> InputEntry {
        InputEntry {
            path: vci_core::RepoPath::new(rel).unwrap(),
            kind: EntryKind::Absent,
            exec: false,
            size: 0,
            hash: String::new(),
        }
    }

    /// vex-web (vci 2.10.3): a library looked for npm's hidden lockfile,
    /// `node_modules/.package-lock.json`, which pnpm never writes. The
    /// absent entry was refused as inside a directory vci does not track,
    /// so the file could never be attested. Absent before the run (the
    /// snapshot lists every `node_modules` directory it meets) and absent
    /// after is what any absent entry must be.
    #[test]
    fn an_absent_name_directly_in_node_modules_is_checked() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("node_modules/.pnpm/ms@2.1.3/node_modules/ms")).unwrap();
        std::fs::write(root.join("node_modules/.modules.yaml"), "x").unwrap();
        std::fs::create_dir_all(root.join("web/node_modules/@fx")).unwrap();
        let before = TreeStat::snapshot(&root).unwrap();
        let lock = absent("node_modules/.package-lock.json");
        assert_eq!(before.unchanged(&lock), Ok(()));
        // The first missing component is the name in node_modules.
        assert_eq!(
            before.unchanged(&absent("web/node_modules/.pnpm/lock.yaml")),
            Ok(())
        );
        // ... or a node_modules directory that is not there at all.
        assert_eq!(
            before.unchanged(&absent("lib/node_modules/.package-lock.json")),
            Ok(())
        );
        // Deeper, inside a package: only its version identifies it.
        assert!(matches!(
            before.unchanged(&absent(
                "node_modules/.pnpm/ms@2.1.3/node_modules/ms/x.node"
            )),
            Err(Unverified::Untracked(_))
        ));
        // Not absent then: there before the run (whatever its letter case).
        assert!(matches!(
            before.unchanged(&absent("node_modules/.Modules.yaml/x")),
            Err(Unverified::Changed(_))
        ));
        // Not absent now: it appeared during the run.
        std::fs::write(root.join("node_modules/.package-lock.json"), "{}").unwrap();
        assert!(matches!(
            before.unchanged(&lock),
            Err(Unverified::Changed(_))
        ));
        // Created and removed again in the run's directory is as before.
        std::fs::remove_file(root.join("node_modules/.package-lock.json")).unwrap();
        assert_eq!(before.unchanged(&lock), Ok(()));
        // There before the run, removed during it.
        std::fs::write(root.join("node_modules/.yarn-state.yml"), "x").unwrap();
        let before = TreeStat::snapshot(&root).unwrap();
        std::fs::remove_file(root.join("node_modules/.yarn-state.yml")).unwrap();
        assert!(matches!(
            before.unchanged(&absent("node_modules/.yarn-state.yml")),
            Err(Unverified::Changed(_))
        ));
        // A node_modules directory replaced during the run.
        let before = TreeStat::snapshot(&root).unwrap();
        std::fs::rename(root.join("web/node_modules"), root.join("web/nm-old")).unwrap();
        std::fs::create_dir_all(root.join("web/node_modules")).unwrap();
        assert!(matches!(
            before.unchanged(&absent("web/node_modules/.package-lock.json")),
            Err(Unverified::Changed(_))
        ));
        // One created during the run, which the snapshot never listed.
        let before = TreeStat::snapshot(&root).unwrap();
        std::fs::create_dir_all(root.join("lib/node_modules")).unwrap();
        assert!(
            before
                .unchanged(&absent("lib/node_modules/.package-lock.json"))
                .is_err()
        );
        // Absent entries elsewhere vci does not walk are still refused.
        assert!(matches!(
            before.unchanged(&absent(".git/x")),
            Err(Unverified::Untracked(_))
        ));
        // And so is anything present in node_modules.
        let file = InputEntry {
            kind: EntryKind::File,
            ..absent("node_modules/.modules.yaml")
        };
        assert!(matches!(
            before.unchanged(&file),
            Err(Unverified::Untracked(_))
        ));
    }

    fn git(dir: &Utf8Path, args: &[&str]) {
        let out = std::process::Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }

    /// A submodule (a gitlink in the repository's index) is walked: its
    /// files are inputs like any other, checked like any other.
    #[test]
    fn submodules_are_walked() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("lib.go"), "package sub").unwrap();
        git(&sub, &["init", "-q"]);
        git(&sub, &["add", "."]);
        git(&sub, &["commit", "-q", "-m", "s"]);
        std::fs::write(root.join("main.go"), "package main").unwrap();
        let other = root.join("other");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("x"), "x").unwrap();
        git(&other, &["init", "-q"]);
        git(&root, &["init", "-q"]);
        // `git add` of a repository with commits records a gitlink.
        git(&root, &["add", "main.go", "sub"]);
        git(&root, &["commit", "-q", "-m", "r"]);
        let before = TreeStat::snapshot(&root).unwrap();
        assert_eq!(before.submodules, vec![sub.clone()]);
        assert_eq!(before.nested, vec![other.clone()]);
        let entry = |p: &Utf8Path| InputEntry {
            path: vci_core::RepoPath::from_abs(&root, p).unwrap(),
            kind: EntryKind::File,
            exec: false,
            size: 1,
            hash: String::new(),
        };
        assert_eq!(before.unchanged(&entry(&sub.join("lib.go"))), Ok(()));
        assert!(matches!(
            before.unchanged(&entry(&other.join("x"))),
            Err(Unverified::Untracked(_))
        ));
        assert_eq!(before.changes().unwrap(), Vec::<String>::new());
        std::fs::write(sub.join("lib.go"), "package sub // changed").unwrap();
        assert!(matches!(
            before.unchanged(&entry(&sub.join("lib.go"))),
            Err(Unverified::Changed(_))
        ));
        assert_eq!(before.changes().unwrap(), vec!["sub/lib.go".to_owned()]);
    }

    /// Bundler's `vendor/bundle` directory (at the root or below any project
    /// directory) is recorded but not walked, while Go/Cargo/Rails `vendor/`
    /// directories, `vendor/cache`, `Gemfile`/`Gemfile.lock`, and unrelated
    /// `bundle/` directories remain fully tracked.
    #[test]
    fn bundler_vendor_bundle_is_skipped_while_other_vendor_dirs_are_walked() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("vendor/bundle/ruby/3.4.0/gems/hashids-1.0.6/lib"))
            .unwrap();
        std::fs::create_dir_all(root.join("vendor/bundle/node_modules")).unwrap();
        std::fs::write(
            root.join("vendor/bundle/ruby/3.4.0/gems/hashids-1.0.6/lib/hashids.rb"),
            "class Hashids; end\n",
        )
        .unwrap();
        std::fs::write(root.join("Gemfile"), "gem 'hashids'\n").unwrap();
        std::fs::write(root.join("Gemfile.lock"), "GEM\n").unwrap();

        std::fs::create_dir_all(
            root.join("demo/rails-app/vendor/bundle/ruby/3.4.0/gems/rack-3.1.0/lib"),
        )
        .unwrap();
        std::fs::write(
            root.join("demo/rails-app/vendor/bundle/ruby/3.4.0/gems/rack-3.1.0/lib/rack.rb"),
            "module Rack; end\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("demo/rails-app/vendor/cache")).unwrap();
        std::fs::write(
            root.join("demo/rails-app/vendor/cache/rack-3.1.0.gem"),
            "gem",
        )
        .unwrap();
        std::fs::write(root.join("demo/rails-app/Gemfile"), "gem 'rack'\n").unwrap();
        std::fs::write(root.join("demo/rails-app/Gemfile.lock"), "GEM\n").unwrap();

        std::fs::create_dir_all(root.join("demo/go-app/vendor/github.com/pkg")).unwrap();
        std::fs::write(
            root.join("demo/go-app/vendor/modules.txt"),
            "# github.com/pkg v1.0.0\n",
        )
        .unwrap();
        std::fs::write(
            root.join("demo/go-app/vendor/github.com/pkg/a.go"),
            "package pkg\n",
        )
        .unwrap();

        std::fs::create_dir_all(root.join("bundle")).unwrap();
        std::fs::write(root.join("bundle/lib.rs"), "pub fn a() {}\n").unwrap();
        std::fs::create_dir_all(root.join("src/bundle")).unwrap();
        std::fs::write(root.join("src/bundle/lib.rs"), "pub fn b() {}\n").unwrap();
        std::fs::create_dir_all(root.join("vendor/lib/bundle")).unwrap();
        std::fs::write(root.join("vendor/lib/bundle/x.rb"), "X = 1\n").unwrap();

        let before = TreeStat::snapshot(&root).unwrap();

        // Both `vendor/bundle` directories themselves are recorded, never their contents.
        for vb in [
            root.join("vendor/bundle"),
            root.join("demo/rails-app/vendor/bundle"),
        ] {
            assert!(before.map.contains_key(&vb), "{vb} not recorded");
            assert!(
                !before
                    .map
                    .keys()
                    .any(|p| p.strip_prefix(&vb).is_ok_and(|r| r != "")),
                "walked inside {vb}: {:?}",
                before.map.keys().collect::<Vec<_>>()
            );
        }

        let file_entry = |rel: &str| InputEntry {
            path: vci_core::RepoPath::new(rel).unwrap(),
            kind: EntryKind::File,
            exec: false,
            size: 1,
            hash: String::new(),
        };

        // Go `vendor/`, `vendor/cache`, `Gemfile`/`Gemfile.lock`, and non-`vendor/bundle`
        // `bundle/` directories are all walked and verified.
        for rel in [
            "Gemfile",
            "Gemfile.lock",
            "demo/rails-app/Gemfile",
            "demo/rails-app/Gemfile.lock",
            "demo/rails-app/vendor/cache/rack-3.1.0.gem",
            "demo/go-app/vendor/modules.txt",
            "demo/go-app/vendor/github.com/pkg/a.go",
            "bundle/lib.rs",
            "src/bundle/lib.rs",
            "vendor/lib/bundle/x.rb",
        ] {
            assert!(before.map.contains_key(&root.join(rel)), "{rel} missing");
            assert_eq!(before.unchanged(&file_entry(rel)), Ok(()), "{rel}");
        }

        // Entries inside `vendor/bundle` fail closed as Untracked; `Excluded` stays accepted.
        for rel in [
            "vendor/bundle/ruby/3.4.0/gems/hashids-1.0.6/lib/hashids.rb",
            "demo/rails-app/vendor/bundle/ruby/3.4.0/gems/rack-3.1.0/lib/rack.rb",
        ] {
            assert!(
                matches!(
                    before.unchanged(&file_entry(rel)),
                    Err(Unverified::Untracked(_))
                ),
                "{rel}"
            );
        }
        let excluded_vb = InputEntry {
            path: vci_core::RepoPath::new("vendor/bundle").unwrap(),
            kind: EntryKind::Excluded,
            exec: false,
            size: 0,
            hash: String::new(),
        };
        assert_eq!(before.unchanged(&excluded_vb), Ok(()));

        // A `node_modules` nested under `vendor/bundle` is NOT vouched for by the
        // `node_modules` absent-entry fast path because `vendor/bundle` was not walked.
        let nested_nm = absent("vendor/bundle/node_modules/.package-lock.json");
        assert!(matches!(
            before.unchanged(&nested_nm),
            Err(Unverified::Untracked(_))
        ));
        assert!(!before.probed_absent_below_node_modules(&nested_nm));

        // Changes inside `vendor/bundle` are ignored by `changes()`.
        std::fs::write(
            root.join("vendor/bundle/ruby/3.4.0/gems/hashids-1.0.6/lib/hashids.rb"),
            "class Hashids; VERSION = 2; end\n",
        )
        .unwrap();
        std::fs::write(
            root.join("demo/rails-app/vendor/bundle/new-stamp"),
            "stamp\n",
        )
        .unwrap();
        assert_eq!(before.changes().unwrap(), Vec::<String>::new());

        // Changes to Go `vendor/`, `vendor/cache`, and `Gemfile.lock` ARE detected.
        std::fs::write(
            root.join("demo/go-app/vendor/github.com/pkg/a.go"),
            "package pkg // edited\n",
        )
        .unwrap();
        std::fs::write(root.join("demo/rails-app/Gemfile.lock"), "GEM\n  specs:\n").unwrap();
        std::fs::write(
            root.join("demo/rails-app/vendor/cache/rack-3.1.0.gem"),
            "gem-v2",
        )
        .unwrap();
        assert!(matches!(
            before.unchanged(&file_entry("demo/go-app/vendor/github.com/pkg/a.go")),
            Err(Unverified::Changed(_))
        ));
        assert!(matches!(
            before.unchanged(&file_entry("demo/rails-app/Gemfile.lock")),
            Err(Unverified::Changed(_))
        ));
        let ch = before.changes().unwrap();
        assert!(
            ch.contains(&"demo/go-app/vendor/github.com/pkg/a.go".to_owned()),
            "{ch:?}"
        );
        assert!(
            ch.contains(&"demo/rails-app/Gemfile.lock".to_owned()),
            "{ch:?}"
        );
        assert!(
            ch.contains(&"demo/rails-app/vendor/cache/rack-3.1.0.gem".to_owned()),
            "{ch:?}"
        );
        assert!(!ch.iter().any(|c| c.contains("vendor/bundle")), "{ch:?}");
    }

    /// A repository whose own root directory happens to be named `vendor`
    /// still walks a top-level `bundle/` directory (its repo-relative path is
    /// `bundle`, not `vendor/bundle`).
    #[test]
    fn root_named_vendor_still_walks_top_level_bundle_dir() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap())
            .unwrap()
            .join("vendor");
        std::fs::create_dir_all(root.join("bundle")).unwrap();
        std::fs::write(root.join("bundle/a.rs"), "pub fn a() {}\n").unwrap();
        let before = TreeStat::snapshot(&root).unwrap();
        assert!(before.map.contains_key(&root.join("bundle/a.rs")));
        let entry = InputEntry {
            path: vci_core::RepoPath::new("bundle/a.rs").unwrap(),
            kind: EntryKind::File,
            exec: false,
            size: 1,
            hash: String::new(),
        };
        assert_eq!(before.unchanged(&entry), Ok(()));
    }

    /// Valid 43-byte Bryan Ford `CACHEDIR.TAG` directories (exact 43 bytes or
    /// with trailing comments) are recorded for their own metadata and never
    /// traversed; a `CACHEDIR.TAG` at the repository root itself never prunes
    /// the root.
    #[test]
    fn valid_cachedir_tag_prunes_traversal_and_never_prunes_root() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        // A CACHEDIR.TAG at repo root must NOT prune the root.
        std::fs::write(root.join(CACHEDIR_TAG), CACHEDIR_TAG_SIGNATURE).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

        // Exact 43-byte header, no trailing newline.
        let exact = root.join("cache-exact");
        std::fs::create_dir_all(exact.join("deep/sub")).unwrap();
        std::fs::write(exact.join(CACHEDIR_TAG), CACHEDIR_TAG_SIGNATURE).unwrap();
        std::fs::write(exact.join("deep/sub/art.o"), "obj").unwrap();

        // Standard Cargo-style header with comments and an unreadable subdir.
        let cargo_target = root.join("demo/cargo-app/target/vci");
        let unreadable = cargo_target.join("debug/locked");
        std::fs::create_dir_all(&unreadable).unwrap();
        std::fs::write(
            cargo_target.join(CACHEDIR_TAG),
            format!(
                "{}\n# This file is a cache directory tag created by cargo.\n",
                std::str::from_utf8(CACHEDIR_TAG_SIGNATURE).unwrap()
            ),
        )
        .unwrap();
        std::fs::write(unreadable.join("secret.d"), "dep").unwrap();

        #[cfg(unix)]
        let _restore = {
            use std::os::unix::fs::PermissionsExt;
            struct Restore(Utf8PathBuf);
            impl Drop for Restore {
                fn drop(&mut self) {
                    let _ =
                        std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
                }
            }
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
            Restore(unreadable.clone())
        };

        let before = TreeStat::snapshot(&root).unwrap();

        // Root and normal source files are walked.
        assert!(before.map.contains_key(&root.join("src/lib.rs")));
        // Cache directories themselves are recorded in `map` and `cachedirs`.
        assert_eq!(before.cachedirs, vec![exact.clone(), cargo_target.clone()]);
        assert!(before.map.contains_key(&exact));
        assert!(before.map.contains_key(&cargo_target));
        // Zero children inside either cache dir were traversed or statted.
        for cache in [&exact, &cargo_target] {
            assert!(
                !before
                    .map
                    .keys()
                    .any(|p| p.strip_prefix(cache).is_ok_and(|r| r != "")),
                "unexpectedly traversed inside {cache}: {:?}",
                before.map.keys().collect::<Vec<_>>()
            );
        }
    }

    /// Invalid, truncated, non-regular (directory/symlink/broken symlink), or
    /// unreadable `CACHEDIR.TAG` entries must fail closed and NOT prune the
    /// containing directory.
    #[test]
    fn invalid_or_symlink_cachedir_tag_is_not_pruned() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();

        // 1. Wrong header (1 byte altered).
        let bad_sig = root.join("bad-sig");
        std::fs::create_dir_all(&bad_sig).unwrap();
        std::fs::write(
            bad_sig.join(CACHEDIR_TAG),
            b"Signature: 8a477f597d28d172789f06886806bc56\n",
        )
        .unwrap();
        std::fs::write(bad_sig.join("keep.txt"), "1").unwrap();

        // 2. Truncated (42 bytes) and empty (0 bytes).
        let trunc = root.join("truncated");
        std::fs::create_dir_all(&trunc).unwrap();
        std::fs::write(trunc.join(CACHEDIR_TAG), &CACHEDIR_TAG_SIGNATURE[..42]).unwrap();
        std::fs::write(trunc.join("keep.txt"), "2").unwrap();

        let empty = root.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        std::fs::write(empty.join(CACHEDIR_TAG), b"").unwrap();
        std::fs::write(empty.join("keep.txt"), "3").unwrap();

        // 3. Directory named CACHEDIR.TAG.
        let dir_tag = root.join("dir-tag");
        std::fs::create_dir_all(dir_tag.join(CACHEDIR_TAG)).unwrap();
        std::fs::write(dir_tag.join("keep.txt"), "4").unwrap();

        // 4. Symlink to a valid CACHEDIR.TAG file and dangling symlink.
        let valid_target = root.join("real-tag.txt");
        std::fs::write(&valid_target, CACHEDIR_TAG_SIGNATURE).unwrap();
        let sym_valid = root.join("sym-valid");
        let sym_broken = root.join("sym-broken");
        std::fs::create_dir_all(&sym_valid).unwrap();
        std::fs::create_dir_all(&sym_broken).unwrap();
        std::fs::write(sym_valid.join("keep.txt"), "5").unwrap();
        std::fs::write(sym_broken.join("keep.txt"), "6").unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&valid_target, sym_valid.join(CACHEDIR_TAG)).unwrap();
            std::os::unix::fs::symlink(root.join("does-not-exist"), sym_broken.join(CACHEDIR_TAG))
                .unwrap();
        }

        // 5. Unreadable regular file CACHEDIR.TAG (fails closed when non-root).
        let unreadable = root.join("unreadable-tag");
        std::fs::create_dir_all(&unreadable).unwrap();
        let unreadable_tag = unreadable.join(CACHEDIR_TAG);
        std::fs::write(&unreadable_tag, CACHEDIR_TAG_SIGNATURE).unwrap();
        std::fs::write(unreadable.join("keep.txt"), "7").unwrap();
        #[cfg(unix)]
        let (_restore_tag, unreadable_enforced) = {
            use std::os::unix::fs::PermissionsExt;
            struct Restore(Utf8PathBuf);
            impl Drop for Restore {
                fn drop(&mut self) {
                    let _ =
                        std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o644));
                }
            }
            std::fs::set_permissions(&unreadable_tag, std::fs::Permissions::from_mode(0o000))
                .unwrap();
            let enforced = std::fs::File::open(&unreadable_tag).is_err();
            (Restore(unreadable_tag.clone()), enforced)
        };
        #[cfg(not(unix))]
        let unreadable_enforced = false;

        let before = TreeStat::snapshot(&root).unwrap();
        let mut expected_walked = vec![&bad_sig, &trunc, &empty, &dir_tag, &sym_valid, &sym_broken];
        if unreadable_enforced {
            assert!(before.cachedirs.is_empty(), "{:?}", before.cachedirs);
            expected_walked.push(&unreadable);
        }
        for d in expected_walked {
            let f = d.join("keep.txt");
            assert!(before.map.contains_key(&f), "{f} was not walked");
            let e = InputEntry {
                path: vci_core::RepoPath::from_abs(&root, &f).unwrap(),
                kind: EntryKind::File,
                exec: false,
                size: 1,
                hash: String::new(),
            };
            assert_eq!(before.unchanged(&e), Ok(()), "{f}");
        }
        std::fs::write(sym_valid.join("keep.txt"), "edited").unwrap();
        assert!(
            before
                .changes()
                .unwrap()
                .contains(&"sym-valid/keep.txt".to_owned())
        );
    }

    /// Any manifest input claimed inside a pruned `CACHEDIR.TAG` directory
    /// fails closed as `Unverified::Untracked` (even if the tag is later
    /// removed), while `Excluded` entries stay accepted and parent directory
    /// listings still track the cache directory itself.
    #[test]
    fn manifest_inputs_inside_cachedir_fail_closed_as_untracked() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let cache = root.join("target/vci");
        std::fs::create_dir_all(cache.join("debug")).unwrap();
        std::fs::create_dir_all(cache.join("node_modules")).unwrap();
        std::fs::write(cache.join(CACHEDIR_TAG), CACHEDIR_TAG_SIGNATURE).unwrap();
        std::fs::write(cache.join("debug/a.rlib"), "rlib").unwrap();

        let before = TreeStat::snapshot(&root).unwrap();
        let entry = |rel: &str, kind| InputEntry {
            path: vci_core::RepoPath::new(rel).unwrap(),
            kind,
            exec: false,
            size: 1,
            hash: String::new(),
        };

        for (rel, kind) in [
            ("target/vci/debug/a.rlib", EntryKind::File),
            ("target/vci/CACHEDIR.TAG", EntryKind::File),
            ("target/vci/debug", EntryKind::Dir),
            ("target/vci/debug", EntryKind::DirListing),
            ("target/vci/missing.txt", EntryKind::Absent),
            ("target/vci/debug/x.rb", EntryKind::AutoloadDir),
            (
                "target/vci/node_modules/.package-lock.json",
                EntryKind::Absent,
            ),
        ] {
            let err = before.unchanged(&entry(rel, kind)).unwrap_err();
            assert!(
                matches!(&err, Unverified::Untracked(r) if r.contains("CACHEDIR.TAG") || r.contains("does not track")),
                "{rel} ({kind:?}): {err:?}"
            );
        }
        assert!(!before.probed_absent_below_node_modules(&absent(
            "target/vci/node_modules/.package-lock.json"
        )));
        // Excluded entries stay accepted.
        assert_eq!(
            before.unchanged(&entry("target/vci", EntryKind::Excluded)),
            Ok(())
        );
        // The cache directory itself as `Dir` is still verified by inode/kind.
        assert_eq!(
            before.unchanged(&entry("target/vci", EntryKind::Dir)),
            Ok(())
        );
        // A DirListing of the cache directory itself passes only while its own
        // metadata is untouched; once modified, it fails closed even with an
        // exclusion set (must NOT fall back to an incomplete `children_before`).
        let x: std::collections::BTreeSet<String> = ["stamp".to_owned()].into();
        assert_eq!(
            before.unchanged_excluding(&entry("target/vci", EntryKind::DirListing), Some(&x)),
            Ok(())
        );
        wait_fs_tick();
        std::fs::write(cache.join("stamp"), "1").unwrap();
        assert!(matches!(
            before.unchanged_excluding(&entry("target/vci", EntryKind::DirListing), Some(&x)),
            Err(Unverified::Changed(_))
        ));

        // Removing CACHEDIR.TAG during the run still keeps inner paths Untracked.
        std::fs::remove_file(cache.join(CACHEDIR_TAG)).unwrap();
        assert!(matches!(
            before.unchanged(&entry("target/vci/debug/a.rlib", EntryKind::File)),
            Err(Unverified::Untracked(_))
        ));

        // Parent DirListing still tracks the presence/removal of the cache dir.
        let parent_listing = entry("target", EntryKind::DirListing);
        let parent_x: std::collections::BTreeSet<String> = ["unrelated".to_owned()].into();
        std::fs::write(root.join("target/unrelated"), "").unwrap();
        assert_eq!(
            before.unchanged_excluding(&parent_listing, Some(&parent_x)),
            Ok(())
        );
        std::fs::remove_dir_all(&cache).unwrap();
        assert!(matches!(
            before.unchanged_excluding(&parent_listing, Some(&parent_x)),
            Err(Unverified::Changed(_))
        ));
    }

    /// `changes()` ignores writes inside an existing `CACHEDIR.TAG` directory
    /// (both nested and directly at its top level) while still reporting edits
    /// outside it as well as creating, deleting, replacing, tagging, or
    /// untagging a cache directory.
    #[test]
    fn changes_ignores_writes_inside_cachedir_and_detects_outside_and_lifecycle_edits() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let cache = root.join("demo/cargo-app/target/vci");
        std::fs::create_dir_all(cache.join("debug")).unwrap();
        std::fs::write(cache.join(CACHEDIR_TAG), CACHEDIR_TAG_SIGNATURE).unwrap();
        std::fs::write(cache.join("debug/a.o"), "1").unwrap();
        std::fs::create_dir_all(root.join("demo/go-app")).unwrap();
        std::fs::write(root.join("demo/go-app/main.go"), "package main\n").unwrap();

        let before = TreeStat::snapshot(&root).unwrap();
        assert_eq!(before.changes().unwrap(), Vec::<String>::new());

        // Deep and top-level writes inside the existing cachedir produce zero changes.
        std::fs::write(cache.join("debug/a.o"), "2").unwrap();
        std::fs::write(cache.join("debug/new.o"), "3").unwrap();
        std::fs::write(cache.join(".cargo-lock"), "").unwrap();
        assert_eq!(before.changes().unwrap(), Vec::<String>::new());

        // An edit outside the cachedir IS reported.
        std::fs::write(root.join("demo/go-app/main.go"), "package main // v2\n").unwrap();
        assert_eq!(
            before.changes().unwrap(),
            vec!["demo/go-app/main.go".to_owned()]
        );

        // Removing CACHEDIR.TAG turns it back into a tracked directory -> reported.
        let before2 = TreeStat::snapshot(&root).unwrap();
        std::fs::remove_file(cache.join(CACHEDIR_TAG)).unwrap();
        let ch = before2.changes().unwrap();
        assert!(
            ch.contains(&"demo/cargo-app/target/vci".to_owned())
                && ch.contains(&"demo/cargo-app/target/vci/debug/a.o".to_owned()),
            "{ch:?}"
        );

        // Adding CACHEDIR.TAG to a previously tracked directory -> reported.
        let before3 = TreeStat::snapshot(&root).unwrap();
        std::fs::write(cache.join(CACHEDIR_TAG), CACHEDIR_TAG_SIGNATURE).unwrap();
        let ch = before3.changes().unwrap();
        assert!(
            ch.contains(&"demo/cargo-app/target/vci".to_owned())
                && ch.contains(&"demo/cargo-app/target/vci/debug/a.o".to_owned()),
            "{ch:?}"
        );

        // Creating a brand-new cachedir during the run -> reported.
        let before4 = TreeStat::snapshot(&root).unwrap();
        let fresh = root.join("fresh-cache");
        std::fs::create_dir_all(&fresh).unwrap();
        std::fs::write(fresh.join(CACHEDIR_TAG), CACHEDIR_TAG_SIGNATURE).unwrap();
        let ch = before4.changes().unwrap();
        assert!(ch.contains(&"fresh-cache".to_owned()), "{ch:?}");

        // Deleting an existing cachedir during the run -> reported.
        let before5 = TreeStat::snapshot(&root).unwrap();
        std::fs::remove_dir_all(&fresh).unwrap();
        let ch = before5.changes().unwrap();
        assert!(ch.contains(&"fresh-cache".to_owned()), "{ch:?}");

        // Replacing an existing cachedir with a new directory (new inode) -> reported.
        #[cfg(unix)]
        {
            let before6 = TreeStat::snapshot(&root).unwrap();
            let replaced = root.join("demo/cargo-app/target/vci-old");
            std::fs::rename(&cache, &replaced).unwrap();
            std::fs::create_dir_all(&cache).unwrap();
            std::fs::write(cache.join(CACHEDIR_TAG), CACHEDIR_TAG_SIGNATURE).unwrap();
            let ch = before6.changes().unwrap();
            assert!(
                ch.contains(&"demo/cargo-app/target/vci".to_owned()),
                "{ch:?}"
            );
        }
    }

    /// Interaction between explicit `skip` directories, `CACHEDIR.TAG`
    /// directories, and nested `.git` directories.
    #[test]
    fn skip_dirs_and_cachedir_tag_interaction() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();

        // 1. A directory that is BOTH in `skip` and contains a valid CACHEDIR.TAG.
        let both = root.join("target");
        std::fs::create_dir_all(both.join("debug")).unwrap();
        std::fs::write(both.join(CACHEDIR_TAG), CACHEDIR_TAG_SIGNATURE).unwrap();
        std::fs::write(both.join("debug/bin"), "x").unwrap();

        // 2. A CACHEDIR.TAG directory containing a subdirectory listed in `skip`.
        let outer_cache = root.join("outer-cache");
        let inner_skip = outer_cache.join("vci");
        std::fs::create_dir_all(&inner_skip).unwrap();
        std::fs::write(outer_cache.join(CACHEDIR_TAG), CACHEDIR_TAG_SIGNATURE).unwrap();
        std::fs::write(inner_skip.join("out.bin"), "y").unwrap();

        // 3. A sibling CACHEDIR.TAG directory NOT in `skip`.
        let other_cache = root.join(".pytest_cache");
        std::fs::create_dir_all(other_cache.join("v")).unwrap();
        std::fs::write(other_cache.join(CACHEDIR_TAG), CACHEDIR_TAG_SIGNATURE).unwrap();
        std::fs::write(other_cache.join("v/lastfailed"), "{}").unwrap();

        // 4. A nested git repo that also has CACHEDIR.TAG keeps nested precedence.
        let nested_git = root.join("nested-repo");
        std::fs::create_dir_all(nested_git.join(".git")).unwrap();
        std::fs::write(nested_git.join(CACHEDIR_TAG), CACHEDIR_TAG_SIGNATURE).unwrap();

        let skip = vec![both.clone(), inner_skip.clone()];
        let before = TreeStat::snapshot_skipping(&root, &skip).unwrap();

        // `both` was skipped at parent level (not in map, not in cachedirs).
        assert!(!before.map.contains_key(&both));
        assert!(!before.cachedirs.contains(&both));
        // `outer_cache` and `other_cache` are pruned as cachedirs.
        assert_eq!(
            before.cachedirs,
            vec![other_cache.clone(), outer_cache.clone()]
        );
        // `nested_git` stayed in `nested`, not `cachedirs`.
        assert_eq!(before.nested, vec![nested_git.clone()]);

        let file = |rel: &str| InputEntry {
            path: vci_core::RepoPath::new(rel).unwrap(),
            kind: EntryKind::File,
            exec: false,
            size: 1,
            hash: String::new(),
        };
        assert!(matches!(
            before.unchanged(&file("target/debug/bin")),
            Err(Unverified::Untracked(_))
        ));
        assert!(matches!(
            before.unchanged(&file("outer-cache/vci/out.bin")),
            Err(Unverified::Untracked(_))
        ));
        assert!(matches!(
            before.unchanged(&file(".pytest_cache/v/lastfailed")),
            Err(Unverified::Untracked(_))
        ));

        // Writes inside any of them produce zero `changes()`.
        std::fs::write(both.join("debug/bin"), "x2").unwrap();
        std::fs::write(inner_skip.join("out.bin"), "y2").unwrap();
        std::fs::write(other_cache.join("v/lastfailed"), "{\"a\":true}").unwrap();
        assert_eq!(before.changes().unwrap(), Vec::<String>::new());
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn linux_statx_key_matches_symlink_metadata_byte_for_byte() {
        use std::os::fd::AsRawFd as _;

        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("empty.txt"), b"").unwrap();
        std::fs::write(root.join("file.txt"), b"hello world\n").unwrap();
        std::os::unix::fs::symlink(root.join("file.txt"), root.join("link_file")).unwrap();
        std::os::unix::fs::symlink(root.join("sub"), root.join("link_dir")).unwrap();
        std::os::unix::fs::symlink(root.join("no-such-target"), root.join("broken_link")).unwrap();

        let dir_fd = linux_io::open_dir_at(linux_io::AT_FDCWD, root.as_str(), false).unwrap();
        for name in [
            "sub",
            "empty.txt",
            "file.txt",
            "link_file",
            "link_dir",
            "broken_link",
        ] {
            let p = root.join(name);
            let via_std = key(&std::fs::symlink_metadata(&p).unwrap());
            let via_statx = linux_io::stat_at_nofollow(dir_fd.as_raw_fd(), name, &p).unwrap();
            assert_eq!(via_statx, via_std, "mismatch for {name}");
        }
    }

    /// Soundness of parent-dir absent-entry folding in `UnchangedScope` and
    /// cross-call mutation soundness on `TreeStat::unchanged_excluding`:
    /// - Racy (same-second) directories never fold and catch immediate child creation.
    /// - Non-racy unchanged directories fold repeated direct and nested absent probes.
    /// - Creating a direct child in a previously non-racy directory invalidates folding.
    /// - Reusing `TreeStat::unchanged` across mutations always catches new files.
    #[test]
    fn absent_entry_folding_non_racy_racy_and_mutation_soundness() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/existing.py"), "x = 1\n").unwrap();

        // 1. Freshly created directory is racy (same second as snapshot): must NOT fold,
        //    and immediate same-second child creation must be caught.
        let racy_snap = TreeStat::snapshot(&root).unwrap();
        {
            let mut scope = racy_snap.check_scope();
            assert_eq!(scope.unchanged(&absent("src/_a")), Ok(()));
            assert_eq!(scope.unchanged(&absent("src/_b")), Ok(()));
            assert_eq!(scope.unchanged(&absent("src/_c")), Ok(()));
            assert_eq!(scope.inner.folded_hits, 0, "racy dir must never fold");
            std::fs::write(root.join("src/_created_racy"), "new").unwrap();
            assert!(matches!(
                scope.unchanged(&absent("src/_created_racy")),
                Err(Unverified::Changed(_))
            ));
        }
        std::fs::remove_file(root.join("src/_created_racy")).unwrap();

        // 2. Non-racy snapshot (simulate directory older than snapshot_sec by +5s):
        //    first probe sees `src`, second verifies+lists `src` and folds,
        //    subsequent direct and nested absent probes fold with 0 syscalls.
        let mut non_racy_snap = TreeStat::snapshot(&root).unwrap();
        non_racy_snap.snapshot_sec += 5;
        let future_now = non_racy_snap.snapshot_sec + 5;
        #[cfg(unix)]
        {
            let mut scope = UnchangedScope {
                stat: &non_racy_snap,
                inner: UnchangedScopeInner::new(future_now),
            };
            assert_eq!(scope.unchanged(&absent("src/m1")), Ok(()));
            assert_eq!(scope.inner.folded_hits, 0, "first probe defers listing");
            assert_eq!(scope.unchanged(&absent("src/m2")), Ok(()));
            assert_eq!(
                scope.inner.folded_hits, 1,
                "second probe verifies and folds"
            );
            assert_eq!(scope.unchanged(&absent("src/m3")), Ok(()));
            assert_eq!(scope.unchanged(&absent("src/no_such_dir/deep.py")), Ok(()));
            assert_eq!(scope.unchanged(&absent("src/no_such_dir/other.py")), Ok(()));
            assert_eq!(scope.inner.folded_hits, 4);
            // Case-variant of an existing file (`EXISTING.PY` vs `existing.py`)
            // never folds: falls back to live `symlink_metadata`.
            let hits_before = scope.inner.folded_hits;
            let _ = scope.unchanged(&absent("src/EXISTING.PY"));
            assert_eq!(
                scope.inner.folded_hits, hits_before,
                "case-variant of existing child must never fold"
            );
            // An entry that existed before the run is always refused.
            assert!(matches!(
                scope.unchanged(&absent("src/existing.py")),
                Err(Unverified::Changed(_))
            ));
        }

        // 3. Mutating `src/` after snapshot invalidates folding in a fresh scope
        //    AND is caught across consecutive `TreeStat::unchanged` calls.
        assert_eq!(non_racy_snap.unchanged(&absent("src/p1")), Ok(()));
        wait_fs_tick();
        std::fs::write(root.join("src/p2"), "created").unwrap();
        assert!(matches!(
            non_racy_snap.unchanged(&absent("src/p2")),
            Err(Unverified::Changed(_))
        ));
        {
            let mut scope = UnchangedScope {
                stat: &non_racy_snap,
                inner: UnchangedScopeInner::new(future_now),
            };
            assert_eq!(scope.unchanged(&absent("src/still_missing_1")), Ok(()));
            assert_eq!(scope.unchanged(&absent("src/still_missing_2")), Ok(()));
            assert_eq!(
                scope.inner.folded_hits, 0,
                "modified parent dir must fail closed and never fold"
            );
            assert!(matches!(
                scope.unchanged(&absent("src/p2")),
                Err(Unverified::Changed(_))
            ));
        }
    }

    /// Absent-entry folding must fail closed on symlinked parent directories,
    /// skipped/nested/CACHEDIR.TAG parents, and unreadable directories.
    #[test]
    fn absent_entry_folding_fails_closed_on_symlinks_excluded_and_unwalked_parents() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("real_dir")).unwrap();
        std::fs::write(root.join("real_dir/a.txt"), "a").unwrap();
        std::fs::create_dir_all(root.join("skip_dir")).unwrap();
        std::fs::create_dir_all(root.join("nested_git/.git")).unwrap();
        std::fs::create_dir_all(root.join("cache_dir")).unwrap();
        std::fs::write(
            root.join("cache_dir").join(CACHEDIR_TAG),
            CACHEDIR_TAG_SIGNATURE,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("vendor/bundle")).unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("real_dir"), root.join("link_dir")).unwrap();

        let skip = vec![root.join("skip_dir")];
        let mut snap = TreeStat::snapshot_skipping(&root, &skip).unwrap();
        snap.snapshot_sec += 5;
        let future_now = snap.snapshot_sec + 5;

        let mut scope = UnchangedScope {
            stat: &snap,
            inner: UnchangedScopeInner::new(future_now),
        };

        // Skipped, nested `.git`, `CACHEDIR.TAG`, and `vendor/bundle` children stay Untracked.
        for rel in [
            "skip_dir/m1",
            "nested_git/m1",
            "cache_dir/m1",
            "vendor/bundle/m1",
        ] {
            assert!(
                matches!(scope.unchanged(&absent(rel)), Err(Unverified::Untracked(_))),
                "{rel}"
            );
        }

        // Symlinked parent directory must never fold, and creating a file through
        // the symlink target must be caught immediately.
        #[cfg(unix)]
        {
            assert_eq!(scope.unchanged(&absent("link_dir/m1")), Ok(()));
            assert_eq!(scope.unchanged(&absent("link_dir/m2")), Ok(()));
            assert_eq!(scope.unchanged(&absent("link_dir/deep/m3")), Ok(()));
            assert_eq!(scope.inner.folded_hits, 0, "symlinked parent must not fold");
            std::fs::write(root.join("real_dir/appeared"), "x").unwrap();
            assert!(matches!(
                scope.unchanged(&absent("link_dir/appeared")),
                Err(Unverified::Changed(_))
            ));
        }

        // Unwalked directory recorded in `unwalked_dirs` must never fold.
        let mut unwalked_snap = TreeStat::snapshot(&root).unwrap();
        unwalked_snap.snapshot_sec += 5;
        unwalked_snap.unwalked_dirs.push(root.join("real_dir"));
        unwalked_snap.unwalked_dirs.sort();
        let mut unwalked_scope = UnchangedScope {
            stat: &unwalked_snap,
            inner: UnchangedScopeInner::new(unwalked_snap.snapshot_sec + 5),
        };
        assert_eq!(unwalked_scope.unchanged(&absent("real_dir/u1")), Ok(()));
        assert_eq!(unwalked_scope.unchanged(&absent("real_dir/u2")), Ok(()));
        assert_eq!(unwalked_scope.unchanged(&absent("real_dir/u3")), Ok(()));
        assert_eq!(
            unwalked_scope.inner.folded_hits, 0,
            "unwalked dir must never fold"
        );
    }

    /// `Walk::dir` and `children_now` parity across empty directories, large
    /// directories (>400 entries forcing multiple 16 KiB `SYS_getdents64` buffer
    /// refills), symlinks (including symlinked dirs that must not be traversed),
    /// deep >50-level nesting (exceeding `MAX_OPEN_DIR_FD_DEPTH`), nested `.git`,
    /// and `CACHEDIR.TAG`.
    #[test]
    fn walk_dir_parity_large_empty_deep_and_symlink_trees() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();

        // Empty dir.
        let empty = root.join("empty");
        std::fs::create_dir_all(&empty).unwrap();

        // Large dir (>400 long-named files -> >20 KiB dirents -> multiple 16 KiB refills).
        let large = root.join("large");
        std::fs::create_dir_all(&large).unwrap();
        for i in 0..420 {
            let name = format!("entry_{i:04}_padding_to_force_multiple_getdents64_refills.txt");
            std::fs::write(large.join(name), "x").unwrap();
        }

        // Deep tree (>52 levels) to exercise fd-depth cap fallback cleanly.
        let mut deep = root.join("deep");
        for level in 0..54 {
            deep = deep.join(format!("d{level:02}"));
        }
        std::fs::create_dir_all(&deep).unwrap();
        let deep_leaf = deep.join("leaf.txt");
        std::fs::write(&deep_leaf, "deep").unwrap();

        // Symlinked directory (must be recorded as symlink, NOT walked).
        let target_dir = root.join("target_dir");
        std::fs::create_dir_all(&target_dir).unwrap();
        std::fs::write(target_dir.join("inside.txt"), "in").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target_dir, root.join("dir_link")).unwrap();
            std::os::unix::fs::symlink(root.join("missing_target"), root.join("dangling_link"))
                .unwrap();
        }

        // Nested `.git` and `CACHEDIR.TAG`.
        let nested_repo = root.join("nested_repo");
        std::fs::create_dir_all(nested_repo.join(".git")).unwrap();
        std::fs::write(nested_repo.join("ignored.txt"), "1").unwrap();
        let cache = root.join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join(CACHEDIR_TAG), CACHEDIR_TAG_SIGNATURE).unwrap();
        std::fs::write(cache.join("art.o"), "2").unwrap();

        let snap = TreeStat::snapshot(&root).unwrap();
        assert!(snap.map.contains_key(&empty));
        assert_eq!(snap.map[&empty].kind, 1);
        for i in 0..420 {
            let p = large.join(format!(
                "entry_{i:04}_padding_to_force_multiple_getdents64_refills.txt"
            ));
            assert!(snap.map.contains_key(&p), "missing large entry {p}");
            assert_eq!(snap.map[&p].kind, 0);
        }
        assert!(snap.map.contains_key(&deep_leaf));
        assert_eq!(snap.map[&deep_leaf].kind, 0);
        assert_eq!(snap.nested, vec![nested_repo.clone()]);
        assert_eq!(snap.cachedirs, vec![cache.clone()]);
        assert!(!snap.map.contains_key(&nested_repo.join("ignored.txt")));
        assert!(!snap.map.contains_key(&cache.join("art.o")));

        #[cfg(unix)]
        {
            assert_eq!(snap.map[&root.join("dir_link")].kind, 2);
            assert!(!snap.map.contains_key(&root.join("dir_link/inside.txt")));
            assert_eq!(snap.map[&root.join("dangling_link")].kind, 2);
        }

        // Verify `children_now` matches `children_before` on `root` (with exclusions).
        let skip_names: BTreeSet<String> = ["empty".to_owned()].into();
        let before_children = snap.children_before(&root, &skip_names);
        let now_children = children_now(&root, &skip_names).unwrap();
        assert_eq!(now_children, before_children);
    }

    #[cfg(unix)]
    #[test]
    fn cachedir_tag_symlink_and_dir_are_not_skipped_as_cachedirs() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::write(root.join("real_tag"), CACHEDIR_TAG_SIGNATURE).unwrap();

        // Directory named `CACHEDIR.TAG` must NOT suppress walking `dir_tag/`.
        std::fs::create_dir_all(root.join("dir_tag").join(CACHEDIR_TAG)).unwrap();
        std::fs::write(root.join("dir_tag/keep.txt"), "kept").unwrap();

        // Symlink named `CACHEDIR.TAG` pointing to a valid tag must NOT suppress walking `sym_tag/`.
        std::fs::create_dir_all(root.join("sym_tag")).unwrap();
        symlink(
            root.join("real_tag"),
            root.join("sym_tag").join(CACHEDIR_TAG),
        )
        .unwrap();
        std::fs::write(root.join("sym_tag/keep.txt"), "kept").unwrap();

        // Regular file `CACHEDIR.TAG` MUST suppress walking `real_cache/`.
        std::fs::create_dir_all(root.join("real_cache")).unwrap();
        std::fs::write(
            root.join("real_cache").join(CACHEDIR_TAG),
            CACHEDIR_TAG_SIGNATURE,
        )
        .unwrap();
        std::fs::write(root.join("real_cache/ignored.o"), "obj").unwrap();

        let snap = TreeStat::snapshot(&root).unwrap();
        assert_eq!(snap.cachedirs, vec![root.join("real_cache")]);
        assert!(snap.map.contains_key(&root.join("dir_tag/keep.txt")));
        assert!(snap.map.contains_key(&root.join("sym_tag/keep.txt")));
        assert!(!snap.map.contains_key(&root.join("real_cache/ignored.o")));
    }

    #[cfg(unix)]
    #[test]
    fn absent_entry_folding_fails_closed_on_non_utf8_and_skipped_siblings_and_symlink_swap() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let bad_utf8_dir = root.join("has_non_utf8");
        let skip_parent = root.join("has_skip");
        let swap_dir = root.join("swap_me");
        let swap_target = root.join("swap_target");
        std::fs::create_dir_all(&bad_utf8_dir).unwrap();
        std::fs::create_dir_all(skip_parent.join("out")).unwrap();
        std::fs::create_dir_all(&swap_dir).unwrap();
        std::fs::create_dir_all(&swap_target).unwrap();
        std::fs::write(
            bad_utf8_dir
                .as_std_path()
                .join(OsStr::from_bytes(b"bad_\xff")),
            "x",
        )
        .unwrap();
        std::fs::write(swap_target.join("created.txt"), "hi").unwrap();

        let skip = vec![skip_parent.join("out")];
        let mut snap = TreeStat::snapshot_skipping(&root, &skip).unwrap();
        snap.snapshot_sec += 5;
        let future_now = snap.snapshot_sec + 5;

        // Both `has_non_utf8` and `has_skip` must be marked incomplete and never fold.
        assert!(snap.foldable_parent_key(&bad_utf8_dir).is_none());
        assert!(snap.foldable_parent_key(&skip_parent).is_none());
        {
            let mut scope = UnchangedScope {
                stat: &snap,
                inner: UnchangedScopeInner::new(future_now),
            };
            assert_eq!(scope.unchanged(&absent("has_non_utf8/m1")), Ok(()));
            assert_eq!(scope.unchanged(&absent("has_non_utf8/m2")), Ok(()));
            assert_eq!(scope.unchanged(&absent("has_skip/m1")), Ok(()));
            assert_eq!(scope.unchanged(&absent("has_skip/m2")), Ok(()));
            assert_eq!(scope.inner.folded_hits, 0);
        }

        // Replacing a real directory with a symlink must fail closed and detect files via symlink.
        std::fs::remove_dir(&swap_dir).unwrap();
        symlink(&swap_target, &swap_dir).unwrap();
        {
            let mut scope = UnchangedScope {
                stat: &snap,
                inner: UnchangedScopeInner::new(future_now),
            };
            assert_eq!(scope.unchanged(&absent("swap_me/m1")), Ok(()));
            assert_eq!(scope.unchanged(&absent("swap_me/m2")), Ok(()));
            assert_eq!(scope.inner.folded_hits, 0);
            assert!(matches!(
                scope.unchanged(&absent("swap_me/created.txt")),
                Err(Unverified::Changed(_))
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn submodules_of_canonical_and_symlink_alias_roots_match() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        let alias = base.join("repo_alias");
        std::fs::create_dir_all(&repo).unwrap();
        let status = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .unwrap();
        assert!(status.success());
        symlink(&repo, &alias).unwrap();

        assert_eq!(submodules_of(&repo), Vec::<Utf8PathBuf>::new());
        assert_eq!(submodules_of(&alias), Vec::<Utf8PathBuf>::new());
    }

    /// Timing probe (not a check): snapshots the directory named by
    /// `VCI_TREESTAT_ROOT` and prints how long it took and how many entries it
    /// recorded. `cargo test --release -p vci-cli --lib -- --ignored
    /// --nocapture snapshot_timing`.
    #[test]
    #[ignore = "measures a real tree named by VCI_TREESTAT_ROOT"]
    fn snapshot_timing() {
        let Ok(root) = std::env::var("VCI_TREESTAT_ROOT") else {
            return;
        };
        let root = Utf8PathBuf::from(root);
        for _ in 0..2 {
            let t = std::time::Instant::now();
            let s = TreeStat::snapshot(&root).unwrap();
            eprintln!("treestat: {} entries in {:.2?}", s.map.len(), t.elapsed());
        }
    }
}
