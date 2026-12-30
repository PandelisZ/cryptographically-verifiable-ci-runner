//! Fail-closed direct rustup toolchain version inspection (`cargo -vV` and
//! `rustc -vV` parity without spawning either binary on Linux x86_64).
//!
//! When a resolved [`super::DirectToolchain`] points to a standard installed
//! stable rustup toolchain on Linux `x86_64` with no wrappers, custom flags,
//! or loader overrides, `cargo -vV` and `rustc -vV` only report static metadata
//! baked into the toolchain's manifest and ELF binaries:
//!
//! - `<sysroot>/lib/rustlib/multirust-channel-manifest.toml` (`[pkg.cargo]` and
//!   `[pkg.rustc]` versions, 9-hex short hashes, and commit dates);
//! - `<sysroot>/bin/cargo` (`.comment` rustc build stamp + unique 40-hex Cargo
//!   commit hash in `.rodata`);
//! - `<sysroot>/bin/rustc` -> `<sysroot>/lib/librustc_driver-*.so` (`.comment`
//!   stamp + unique 40-hex `/rustc/<hash>/` in `.bolt.org.rodata` / `.rodata` +
//!   `DT_NEEDED` `libLLVM.so.<M>.<m>-rust-<release>-stable`);
//! - `<sysroot>/lib/libLLVM.so.<M>.<m>-rust-<release>-stable` (`.gnu.hash`
//!   lookup of exported `LLVMGetVersion` + exact 34-byte x86_64 instruction
//!   verification for `(major, minor, patch)`, cross-checked against `M.m`).
//!
//! The three independent inspections (`multirust-channel-manifest.toml`,
//! `bin/cargo`, and `bin/rustc` -> `librustc_driver` -> `libLLVM`) run in
//! parallel inside a single `std::thread::scope`, with baseline x86_64 SSE2
//! two-byte prefix filtering and `posix_fadvise(POSIX_FADV_WILLNEED)` hints.
//! Verified results are cached in a stat-validated XDG cache keyed by
//! canonical paths and full `(dev, ino, size, mtime, ctime, mode)` stat
//! fingerprints of every inspected toolchain file.
//!
//! Every check fails closed (`None`), falling back cleanly to spawning
//! `cargo -vV` and `rustc -vV`.

use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::cache_util::read_checked_cache_with_path;
#[cfg(test)]
use crate::cache_util::write_checked_cache_returning_path;
use crate::pytest::StatFingerprint;

/// Synthesized `cargo -vV`, `rustc -vV`, and (for verified Linux x86_64
/// stable releases) sorted `rustc --print cfg` output matching the live
/// toolchain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct DirectVersions {
    pub(super) cargo_vv: String,
    pub(super) rustc_vv: String,
    /// Sorted lines matching `rustc --print cfg` with no extra flags, or
    /// `None` to fail closed and spawn `rustc --print sysroot --print cfg`.
    pub(super) plain_cfg: Option<Vec<String>>,
}

/// Canonical paths and full stat fingerprints proving a [`DirectVersions`]
/// entry matches the exact on-disk toolchain files without re-reading ELFs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct DirectVersionsProof {
    pub(super) sysroot: String,
    pub(super) toolchain_name: String,
    pub(super) host: String,
    pub(super) sysroot_stat: StatFingerprint,
    pub(super) bin_dir_stat: StatFingerprint,
    pub(super) lib_dir_stat: StatFingerprint,
    pub(super) rustlib_dir_stat: StatFingerprint,
    pub(super) manifest_path: String,
    pub(super) manifest_stat: StatFingerprint,
    pub(super) manifest_rustc_stat: StatFingerprint,
    pub(super) manifest_cargo_stat: StatFingerprint,
    pub(super) cargo_path: String,
    pub(super) cargo_stat: StatFingerprint,
    pub(super) rustc_path: String,
    pub(super) rustc_stat: StatFingerprint,
    pub(super) driver_name: String,
    pub(super) driver_path: String,
    pub(super) driver_stat: StatFingerprint,
    pub(super) llvm_name: String,
    pub(super) llvm_path: String,
    pub(super) llvm_stat: StatFingerprint,
    pub(super) rustlib_host_lib_stat: Option<StatFingerprint>,
}

/// Stat-validated XDG cache payload for [`DirectVersions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct DirectVersionsCacheEntry {
    pub(super) proof: DirectVersionsProof,
    pub(super) versions: DirectVersions,
}

pub(super) fn direct_versions_cache_key(
    sysroot: &Utf8Path,
    toolchain_name: &str,
    host: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-cargo-direct-versions-v1\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(sysroot.as_str().as_bytes());
    h.update(b"\0");
    h.update(toolchain_name.as_bytes());
    h.update(b"\0");
    h.update(host.as_bytes());
    h.update(b"\0");
    hex::encode(h.finalize())
}

/// Non-symlink directory and binary stats already collected by
/// `resolve_direct_toolchain` so `inspect_direct_toolchain_versions_with_proof_and_stats`
/// and `read_direct_versions_cache` avoid redundant `statx` calls on
/// `<sysroot>`, `<sysroot>/bin`, `<sysroot>/lib/rustlib`, `bin/cargo`, and `bin/rustc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PrecomputedDirStats {
    pub(super) sysroot_stat: StatFingerprint,
    pub(super) bin_dir_stat: StatFingerprint,
    pub(super) rustlib_dir_stat: StatFingerprint,
    pub(super) cargo_stat: Option<StatFingerprint>,
    pub(super) rustc_stat: Option<StatFingerprint>,
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub(super) fn inspect_direct_toolchain_versions(
    _sysroot: &Utf8Path,
    _toolchain_name: &str,
    _host: &str,
) -> Option<DirectVersions> {
    None
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub(super) fn inspect_direct_toolchain_versions_with_proof_and_stats(
    _sysroot: &Utf8Path,
    _toolchain_name: &str,
    _host: &str,
    _precomputed: Option<&PrecomputedDirStats>,
) -> Option<DirectVersionsCacheEntry> {
    None
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub(super) fn read_direct_versions_cache(
    _dirs: &[Utf8PathBuf],
    _sysroot: &Utf8Path,
    _toolchain_name: &str,
    _host: &str,
    _precomputed: Option<&PrecomputedDirStats>,
) -> Option<DirectVersions> {
    None
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub(super) fn write_direct_versions_cache(
    _dirs: &[Utf8PathBuf],
    _entry: &DirectVersionsCacheEntry,
) -> Option<Utf8PathBuf> {
    None
}

#[cfg(all(test, not(all(target_os = "linux", target_arch = "x86_64"))))]
pub(super) fn direct_versions_disk_open_count(_dir: &Utf8Path) -> usize {
    0
}

#[cfg(all(test, not(all(target_os = "linux", target_arch = "x86_64"))))]
pub(super) fn direct_versions_proof_check_count(_dir: &Utf8Path) -> usize {
    0
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn inspect_direct_toolchain_versions(
    sysroot: &Utf8Path,
    toolchain_name: &str,
    host: &str,
) -> Option<DirectVersions> {
    linux_x86_64::inspect_with_proof(sysroot, toolchain_name, host, None).map(|e| e.versions)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(super) fn inspect_direct_toolchain_versions_with_proof_and_stats(
    sysroot: &Utf8Path,
    toolchain_name: &str,
    host: &str,
    precomputed: Option<&PrecomputedDirStats>,
) -> Option<DirectVersionsCacheEntry> {
    linux_x86_64::inspect_with_proof(sysroot, toolchain_name, host, precomputed)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(super) fn read_direct_versions_cache(
    dirs: &[Utf8PathBuf],
    sysroot: &Utf8Path,
    toolchain_name: &str,
    host: &str,
    precomputed: Option<&PrecomputedDirStats>,
) -> Option<DirectVersions> {
    linux_x86_64::read_cache_with_stats(dirs, sysroot, toolchain_name, host, precomputed)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(super) fn write_direct_versions_cache(
    dirs: &[Utf8PathBuf],
    entry: &DirectVersionsCacheEntry,
) -> Option<Utf8PathBuf> {
    linux_x86_64::write_cache(dirs, entry)
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(super) fn direct_versions_disk_open_count(dir: &Utf8Path) -> usize {
    linux_x86_64::direct_versions_disk_open_count(dir)
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(super) fn direct_versions_proof_check_count(dir: &Utf8Path) -> usize {
    linux_x86_64::direct_versions_proof_check_count(dir)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux_x86_64 {
    use std::fs::{File, OpenOptions};
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::os::unix::io::AsRawFd as _;
    use std::path::Path;
    use std::sync::{Condvar, Mutex, OnceLock};

    use camino::{Utf8Path, Utf8PathBuf};

    use crate::cache_util::FxHashMap;

    #[cfg(test)]
    use super::write_checked_cache_returning_path;
    use super::{
        DirectVersions, DirectVersionsCacheEntry, DirectVersionsProof, PrecomputedDirStats,
        StatFingerprint, direct_versions_cache_key, read_checked_cache_with_path,
    };

    const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
    const MANIFEST_HEAD_INITIAL: usize = 512;
    const MANIFEST_HEAD_WIDEN: usize = 32 * 1024;
    /// Trailing `[pkg.rustc-dev]` / `[pkg.rustc-docs]` / `[pkg.rustfmt-preview]`
    /// section bytes that follow `[pkg.rustc]` in official rustup channel
    /// manifests (`[pkg.rustc]` sits ~65.5–66.0 KiB from EOF on 1.95–1.101 and
    /// ~44.8 KiB from EOF on 1.83).
    const MANIFEST_TAIL_SKIP_BYTES: u64 = 64 * 1024;
    /// Narrow Step 1 sub-band covering `[EOF - 68 KiB .. EOF - 64 KiB]` (1 page).
    const MANIFEST_TAIL_BAND_INITIAL: usize = 4 * 1024;
    /// Step 2a legacy tail boundary covering `[EOF - 64 KiB .. EOF - 40 KiB]`
    /// (catches older toolchains such as 1.83 where `[pkg.rustc]` sits at
    /// ~44.8 KiB from EOF).
    const MANIFEST_TAIL_LEGACY_SKIP_BYTES: u64 = 40 * 1024;
    const MANIFEST_TAIL_INITIAL: usize = 80 * 1024;
    const MANIFEST_TAIL_WIDEN: usize = 256 * 1024;
    const MANIFEST_BAND_OVERLAP: usize = 1024;
    const MAX_SHNUM: usize = 512;
    const MAX_PHNUM: usize = 128;
    const MAX_SHSTRTAB_BYTES: usize = 256 * 1024;
    const MAX_COMMENT_BYTES: usize = 64 * 1024;
    const MAX_DYNAMIC_BYTES: usize = 256 * 1024;
    const SMALL_DYNSTR_BYTES: u64 = 4096;
    const MAX_DYNSTR_ENTRY_BYTES: usize = 512;
    const MAX_DYNSTR_BATCH_BYTES: u64 = 8 * 1024;
    const MAX_CARGO_RODATA_BYTES: u64 = 32 * 1024 * 1024;
    const CARGO_RODATA_FULL_THRESHOLD: u64 = 512 * 1024;
    const CARGO_RODATA_BAND_START_PCT: u64 = 18;
    const CARGO_RODATA_BAND_END_PCT: u64 = 35;
    const CARGO_RODATA_BAND_MAX_BYTES: u64 = 640 * 1024;
    const CARGO_RODATA_STEP_BYTES: u64 = 4 * 1024;
    const CARGO_RODATA_EXPAND_HALF_BYTES: u64 = 64 * 1024;
    const CARGO_RODATA_PAGE_SIZE: u64 = 4096;
    const DRIVER_RODATA_STEP1_BYTES: usize = 4 * 1024;
    const DRIVER_RODATA_STEP2_BYTES: usize = 64 * 1024;
    const DRIVER_RODATA_SCAN_BYTES: usize = 512 * 1024;
    const RODATA_CHUNK_BYTES: usize = 1024 * 1024;

    const SHT_PROGBITS: u32 = 1;
    const SHT_DYNAMIC: u32 = 6;
    #[cfg(test)]
    const SHT_DYNSYM: u32 = 11;
    #[cfg(test)]
    const SHT_GNU_HASH: u32 = 0x6fff_fff6;
    const SHF_WRITE: u64 = 0x1;
    const SHF_ALLOC: u64 = 0x2;
    const SHF_EXECINSTR: u64 = 0x4;
    const SHF_MERGE: u64 = 0x10;
    const SHF_STRINGS: u64 = 0x20;
    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;
    const PF_X: u32 = 1;
    const PF_W: u32 = 2;
    const PF_R: u32 = 4;
    const DT_NULL: i64 = 0;
    const DT_NEEDED: i64 = 1;
    const DT_STRTAB: i64 = 5;
    const DT_SYMTAB: i64 = 6;
    const DT_STRSZ: i64 = 10;
    const DT_SYMENT: i64 = 11;
    const DT_RPATH: i64 = 15;
    const DT_RUNPATH: i64 = 29;
    const DT_GNU_HASH: i64 = 0x6fff_fef5;
    const EM_X86_64: u16 = 62;
    const ELF64_SHDR_SIZE: usize = 64;
    const ELF64_PHDR_SIZE: usize = 56;
    const ELF64_SYM_SIZE: usize = 24;
    const ELF_PAGE_SIZE: u64 = 4096;
    /// `bin/rustc` places `ehdr`, `phdrs`, and `.dynstr` (`3184..4432`) inside
    /// pages `0..1`, so a 5 KiB head read faults zero extra pages while
    /// avoiding separate `phdrs` and `.dynstr` `pread64`s.
    const RUSTC_HEAD_BYTES: usize = 5120;
    /// `libLLVM.so` keeps only page 0 hot at offset 0 (BOLT relocates `phdrs`
    /// and `.dynstr`), so keep the head read strictly within page 0.
    const LLVM_HEAD_BYTES: usize = 4096;
    /// `bin/cargo` places `ehdr` and all program headers inside page 0, so a
    /// 4 KiB head read parses `PT_LOAD` segments in one `pread64` without
    /// touching the trailing section-header table.
    const CARGO_HEAD_BYTES: usize = 4096;
    /// Maximum combined span for page-aligned `[floor_4k(shoff)..shoff+sh_len]`
    /// reads that coalesce `shdrs` + adjacent `shstrtab` with zero extra pages.
    const MAX_SHDR_COALESCE_BYTES: usize = 16 * 1024;
    /// Upper bound for page-clamped `.gnu.hash` chain read-ahead (16 u32s).
    const MAX_GNU_HASH_CHAIN_BATCH_BYTES: u64 = 64;

    #[cfg(test)]
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub(super) struct ElfPreadStats {
        pub pread_calls: usize,
        pub pread_bytes: usize,
    }

    #[cfg(test)]
    std::thread_local! {
        static ELF_PREAD_STATS: std::cell::Cell<ElfPreadStats> = const {
            std::cell::Cell::new(ElfPreadStats {
                pread_calls: 0,
                pread_bytes: 0,
            })
        };
    }

    #[cfg(test)]
    fn reset_elf_pread_stats() {
        ELF_PREAD_STATS.with(|s| s.set(ElfPreadStats::default()));
    }

    #[cfg(test)]
    fn take_elf_pread_stats() -> ElfPreadStats {
        ELF_PREAD_STATS.with(|s| s.get())
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct PkgVersion<'a> {
        semver: &'a str,
        short_hash: &'a str,
        date: &'a str,
    }

    #[derive(Debug, Clone)]
    struct ManifestData {
        cshort: String,
        cdate: String,
        rver: String,
        rshort: String,
        rdate: String,
        rustc_stamp: String,
    }

    struct ElfShdrPlan {
        #[cfg(test)]
        phoff: u64,
        #[cfg(test)]
        phentsize: u16,
        #[cfg(test)]
        phnum: u16,
        shoff: u64,
        sh_len: usize,
        shnum: u16,
        shstrndx: u16,
        read_off: u64,
        read_len: usize,
    }

    struct ElfPhdrPlan {
        phoff: u64,
        #[cfg(test)]
        phentsize: u16,
        #[cfg(test)]
        phnum: u16,
        ph_len: usize,
        head: Vec<u8>,
    }

    struct DynamicPlan {
        str_sh: Shdr,
        entries: Vec<(i64, u64)>,
        /// `(read_off, read_len, rel_base)` when `.dynstr` is small or tightly
        /// batched so the caller can `POSIX_FADV_WILLNEED` it before draining.
        prefetch: Option<(u64, usize, u64)>,
        /// Optional same-4 KiB-page window captured alongside `.dynamic` so
        /// `.dynstr` sharing that page is served with zero extra `pread64` and
        /// zero extra resident pages.
        dyn_page_win: Option<(u64, Vec<u8>)>,
    }

    #[derive(Debug, Clone, Copy)]
    struct Shdr {
        name_off: u32,
        sh_type: u32,
        sh_flags: u64,
        sh_addr: u64,
        offset: u64,
        size: u64,
        link: u32,
        entsize: u64,
    }

    #[derive(Debug, Clone, Copy)]
    struct Phdr {
        p_type: u32,
        p_flags: u32,
        offset: u64,
        vaddr: u64,
        filesz: u64,
    }

    struct Elf64 {
        file: File,
        file_len: u64,
        stat: StatFingerprint,
        #[cfg(test)]
        phoff: u64,
        #[cfg(test)]
        phentsize: u16,
        #[cfg(test)]
        phnum: u16,
        shdrs: Vec<Shdr>,
        shstrndx: u16,
        shstrtab: OnceLock<Option<Vec<u8>>>,
        head: Vec<u8>,
        /// Retained metadata read window (`shdrs`+`shstrtab` or out-of-head
        /// `phdrs`) so slices already inside that window elide duplicate
        /// `pread64` syscalls with zero extra page faults.
        tail_win: Option<(u64, Vec<u8>)>,
        load_phdrs: Vec<Phdr>,
        dyn_phdr: Option<Phdr>,
    }

    fn stat_regular_file_no_symlink(path: &Path) -> Option<StatFingerprint> {
        match super::super::stat_stamp_path_shared_direct(path) {
            super::super::WaveStampLstat::RegularFile(fp) => Some(fp),
            _ => None,
        }
    }

    fn stat_dir_no_symlink(path: &Path) -> Option<StatFingerprint> {
        match super::super::stat_stamp_path_shared_direct(path) {
            super::super::WaveStampLstat::Dir(fp) => Some(fp),
            _ => None,
        }
    }

    /// Open a regular non-symlink file atomically with `O_NOFOLLOW | O_NONBLOCK`
    /// so a symlink swap cannot bypass the check and a FIFO cannot stall open.
    /// Hints `POSIX_FADV_RANDOM` so sparse `pread64`s do not trigger speculative
    /// Minimum file size (bytes) above which `POSIX_FADV_RANDOM` suppresses
    /// kernel sequential read-ahead pages on evicted toolchain ELFs.
    const FADVISE_RANDOM_MIN_BYTES: u64 = 16_384;

    /// Open a regular non-symlink file and apply `POSIX_FADV_RANDOM` when
    /// `random_access` is requested and the file exceeds
    /// [`FADVISE_RANDOM_MIN_BYTES`]. When `pre_stat` is supplied (from a
    /// wave-owned `lstat` captured earlier in the same command, outside
    /// `VCI_PLAN_RECHECK=1`), skips the redundant `fstat` syscall while
    /// `O_NOFOLLOW | O_NONBLOCK` + subsequent ELF bounds/magic validation
    /// enforce fail-closed soundness.
    fn open_regular_file_no_symlink_with_prestat(
        path: &Path,
        random_access: bool,
        pre_stat: Option<StatFingerprint>,
    ) -> Option<(File, StatFingerprint)> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .ok()?;
        let pre_stat = pre_stat
            .or_else(|| super::super::lookup_wave_stamp_regular_file(path))
            .filter(|st| st.size >= 64);
        let had_pre = pre_stat.is_some();
        let stat =
            super::super::fstat_fd_with_mode_or_prestat(file.as_raw_fd(), pre_stat, libc::S_IFREG)?;
        if !had_pre {
            super::super::seed_wave_stamp_lstat(
                path,
                super::super::WaveStampLstat::RegularFile(stat.clone()),
            );
        }
        if random_access && stat.size > FADVISE_RANDOM_MIN_BYTES {
            fadvise_random(&file);
        }
        Some((file, stat))
    }

    #[cfg(test)]
    fn open_regular_file_no_symlink_with_fadvise(
        path: &Path,
        random_access: bool,
    ) -> Option<(File, StatFingerprint)> {
        open_regular_file_no_symlink_with_prestat(path, random_access, None)
    }

    #[cfg(test)]
    fn open_regular_file_no_symlink(path: &Path) -> Option<(File, StatFingerprint)> {
        open_regular_file_no_symlink_with_fadvise(path, true)
    }

    /// Open a regular non-symlink file without `POSIX_FADV_RANDOM` (used for
    /// non-ELF files such as `multirust-channel-manifest.toml` where `mincore`
    /// confirms ELF residency stays unaffected), forwarding any wave-cached
    /// regular-file `pre_stat` to elide `fstat`.
    fn open_regular_file_no_symlink_no_fadvise(path: &Path) -> Option<(File, StatFingerprint)> {
        let pre_stat = super::super::lookup_wave_stamp_regular_file(path);
        open_regular_file_no_symlink_with_prestat(path, false, pre_stat)
    }

    /// Open a regular non-symlink relative path under an already-open
    /// directory fd (`dir_fd`) via
    /// `openat(O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)`, forwarding an
    /// optional wave-cached `pre_stat` to elide `fstat`. Callers must verify
    /// every intermediate directory component is a non-symlink directory
    /// beforehand (`O_NOFOLLOW` protects the final component).
    fn open_regular_rel_at_no_symlink_with_prestat(
        dir_fd: std::os::unix::io::RawFd,
        rel: &str,
        full_path: &Path,
        random_access: bool,
        pre_stat: Option<StatFingerprint>,
    ) -> Option<(File, StatFingerprint)> {
        use std::os::unix::io::FromRawFd as _;

        let raw = rel.as_bytes();
        if raw.is_empty()
            || raw[0] == b'/'
            || raw.contains(&0)
            || rel
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return None;
        }
        let open_cstr = |c: &std::ffi::CStr| -> Option<File> {
            let fd = loop {
                // SAFETY: `dir_fd` is an open directory fd and `c` is NUL-terminated.
                let r = unsafe {
                    libc::openat(
                        dir_fd,
                        c.as_ptr(),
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
            Some(unsafe { File::from_raw_fd(fd) })
        };
        let file = if raw.len() < 256 {
            let mut buf = std::mem::MaybeUninit::<[u8; 256]>::uninit();
            let base = buf.as_mut_ptr().cast::<u8>();
            // SAFETY: `raw.len() < 256`, `raw` contains no NUL, and we
            // initialize `raw.len() + 1` bytes ending in NUL.
            let c = unsafe {
                std::ptr::copy_nonoverlapping(raw.as_ptr(), base, raw.len());
                *base.add(raw.len()) = 0;
                std::ffi::CStr::from_bytes_with_nul_unchecked(std::slice::from_raw_parts(
                    base,
                    raw.len() + 1,
                ))
            };
            open_cstr(c)?
        } else {
            let c = std::ffi::CString::new(raw).ok()?;
            open_cstr(&c)?
        };
        let pre_stat = pre_stat
            .or_else(|| super::super::lookup_wave_stamp_regular_file(full_path))
            .filter(|st| st.size >= 64);
        let had_pre = pre_stat.is_some();
        let stat =
            super::super::fstat_fd_with_mode_or_prestat(file.as_raw_fd(), pre_stat, libc::S_IFREG)?;
        if !had_pre {
            super::super::seed_wave_stamp_lstat(
                full_path,
                super::super::WaveStampLstat::RegularFile(stat.clone()),
            );
        }
        if random_access && stat.size > FADVISE_RANDOM_MIN_BYTES {
            fadvise_random(&file);
        }
        Some((file, stat))
    }

    /// Open a regular non-symlink direct child of an already-open directory fd
    /// (`dir_fd`) via `openat(O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)`,
    /// forwarding an optional wave-cached `pre_stat` to elide `fstat`.
    fn open_regular_file_at_no_symlink_with_prestat(
        dir_fd: std::os::unix::io::RawFd,
        name: &str,
        full_path: &Path,
        random_access: bool,
        pre_stat: Option<StatFingerprint>,
    ) -> Option<(File, StatFingerprint)> {
        if name.as_bytes().contains(&b'/') {
            return None;
        }
        open_regular_rel_at_no_symlink_with_prestat(
            dir_fd,
            name,
            full_path,
            random_access,
            pre_stat,
        )
    }

    #[cfg(test)]
    fn open_regular_file_at_no_symlink(
        dir_fd: std::os::unix::io::RawFd,
        name: &str,
        full_path: &Path,
        random_access: bool,
    ) -> Option<(File, StatFingerprint)> {
        open_regular_file_at_no_symlink_with_prestat(dir_fd, name, full_path, random_access, None)
    }

    fn fadvise_random(file: &File) {
        // SAFETY: `file` is a valid open fd; `posix_fadvise` is strictly
        // advisory and never mutates process memory or invalidates the fd.
        unsafe {
            let _ = libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_RANDOM);
        }
    }

    fn now_unix_timespec() -> Option<(i64, u32)> {
        let dur = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?;
        Some((i64::try_from(dur.as_secs()).ok()?, dur.subsec_nanos()))
    }

    /// Racy-timestamp guard for stat-keyed caching (modeled after racy-git).
    fn stat_is_stable_for_cache(st: &StatFingerprint, now: (i64, u32)) -> bool {
        let m = (st.mtime_sec, st.mtime_nsec);
        let c = (st.ctime_sec, st.ctime_nsec);
        let latest = if m >= c { m } else { c };
        if latest > now {
            return false;
        }
        if st.mtime_nsec == 0 && st.ctime_nsec == 0 {
            return now.0.saturating_sub(latest.0) >= 2;
        }
        let diff_ns = (i128::from(now.0) * 1_000_000_000 + i128::from(now.1))
            .saturating_sub(i128::from(latest.0) * 1_000_000_000 + i128::from(latest.1));
        diff_ns >= 20_000_000
    }

    fn pread_exact_raw(file: &File, offset: u64, ptr: *mut u8, len: usize) -> Option<()> {
        let fd = file.as_raw_fd();
        let mut done = 0usize;
        while done < len {
            let off = libc::off_t::try_from(offset.checked_add(done as u64)?).ok()?;
            // SAFETY: `fd` is a valid open file descriptor and `[ptr + done, ptr + len)`
            // is a valid writable buffer of `len - done` bytes.
            let r =
                unsafe { libc::pread(fd, ptr.add(done).cast::<libc::c_void>(), len - done, off) };
            if r < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return None;
            }
            let n = r as usize;
            if n == 0 {
                return None;
            }
            #[cfg(test)]
            ELF_PREAD_STATS.with(|s| {
                let mut cur = s.get();
                cur.pread_calls += 1;
                cur.pread_bytes += n;
                s.set(cur);
            });
            done += n;
        }
        Some(())
    }

    fn pread_exact(file: &File, offset: u64, buf: &mut [u8]) -> Option<()> {
        pread_exact_raw(file, offset, buf.as_mut_ptr(), buf.len())
    }

    fn pread_vec(file: &File, file_len: u64, offset: u64, len: usize) -> Option<Vec<u8>> {
        let end = offset.checked_add(len as u64)?;
        if end > file_len {
            return None;
        }
        let mut buf: Vec<u8> = Vec::with_capacity(len);
        pread_exact_raw(file, offset, buf.as_mut_ptr(), len)?;
        // SAFETY: `pread_exact_raw` initialized all `len` bytes before returning `Some(())`.
        unsafe {
            buf.set_len(len);
        }
        Some(buf)
    }

    fn pages_overlap_or_abut(off1: u64, len1: usize, off2: u64, len2: usize) -> bool {
        if len1 == 0 || len2 == 0 {
            return false;
        }
        let Some(end1) = off1.checked_add(len1 as u64) else {
            return false;
        };
        let Some(end2) = off2.checked_add(len2 as u64) else {
            return false;
        };
        let p1_start = off1 / ELF_PAGE_SIZE;
        let p1_end = (end1 - 1) / ELF_PAGE_SIZE;
        let p2_start = off2 / ELF_PAGE_SIZE;
        let p2_end = (end2 - 1) / ELF_PAGE_SIZE;
        p1_end.saturating_add(1) >= p2_start && p2_end.saturating_add(1) >= p1_start
    }

    /// Read two ELF slices, coalescing them into a single `pread64` whenever
    /// their 4 KiB page ranges overlap or strictly abut (and span at most
    /// [`MAX_SHDR_COALESCE_BYTES`]), faulting strictly zero extra pages on
    /// evicted ELFs.
    fn pread_two_coalesced_if_same_pages(
        file: &File,
        file_len: u64,
        off1: u64,
        len1: usize,
        off2: u64,
        len2: usize,
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        let end1 = off1.checked_add(len1 as u64)?;
        let end2 = off2.checked_add(len2 as u64)?;
        if end1 > file_len || end2 > file_len {
            return None;
        }
        if pages_overlap_or_abut(off1, len1, off2, len2) {
            let win_start = off1.min(off2);
            let win_end = end1.max(end2);
            if let Ok(win_len) = usize::try_from(win_end - win_start)
                && win_len <= MAX_SHDR_COALESCE_BYTES
            {
                let win = pread_vec(file, file_len, win_start, win_len)?;
                let s1 = slice_in_window(win_start, &win, off1, len1)?.to_vec();
                let s2 = slice_in_window(win_start, &win, off2, len2)?.to_vec();
                return Some((s1, s2));
            }
        }
        let b1 = pread_vec(file, file_len, off1, len1)?;
        let b2 = pread_vec(file, file_len, off2, len2)?;
        Some((b1, b2))
    }

    type CoalescedThree = (Option<Vec<u8>>, Vec<u8>, Vec<u8>);

    /// Read up to three ELF slices, coalescing any slices whose 4 KiB page
    /// ranges overlap or strictly abut (within [`MAX_SHDR_COALESCE_BYTES`])
    /// into 1–2 contiguous `pread64` windows while faulting strictly zero extra
    /// resident pages on evicted ELFs.
    fn pread_three_coalesced_if_same_pages(
        file: &File,
        file_len: u64,
        req0: Option<(u64, usize)>,
        req1: (u64, usize),
        req2: (u64, usize),
    ) -> Option<CoalescedThree> {
        let Some((off0, len0)) = req0 else {
            let (b1, b2) =
                pread_two_coalesced_if_same_pages(file, file_len, req1.0, req1.1, req2.0, req2.1)?;
            return Some((None, b1, b2));
        };
        let mut items: [(usize, u64, usize, u64); 3] = [
            (0, off0, len0, off0.checked_add(len0 as u64)?),
            (1, req1.0, req1.1, req1.0.checked_add(req1.1 as u64)?),
            (2, req2.0, req2.1, req2.0.checked_add(req2.1 as u64)?),
        ];
        for &(_, _, _, end) in &items {
            if end > file_len {
                return None;
            }
        }
        items.sort_by_key(|&(_, off, _, _)| off);
        let mut out: [Option<Vec<u8>>; 3] = [None, None, None];
        let mut idx = 0usize;
        while idx < items.len() {
            let (_, mut win_start, first_len, mut win_end) = items[idx];
            if first_len == 0 {
                out[items[idx].0] = Some(Vec::new());
                idx += 1;
                continue;
            }
            let mut end_idx = idx + 1;
            while end_idx < items.len() {
                let (_, next_off, next_len, next_end) = items[end_idx];
                if next_len == 0 {
                    break;
                }
                let cur_p_end = (win_end - 1) / ELF_PAGE_SIZE;
                let next_p_start = next_off / ELF_PAGE_SIZE;
                let merged_end = win_end.max(next_end);
                if cur_p_end.saturating_add(1) >= next_p_start
                    && usize::try_from(merged_end - win_start)
                        .is_ok_and(|wl| wl <= MAX_SHDR_COALESCE_BYTES)
                {
                    win_start = win_start.min(next_off);
                    win_end = merged_end;
                    end_idx += 1;
                } else {
                    break;
                }
            }
            let win_len = usize::try_from(win_end - win_start).ok()?;
            let win = pread_vec(file, file_len, win_start, win_len)?;
            if end_idx - idx == 1 && win_start == items[idx].1 && win_len == items[idx].2 {
                out[items[idx].0] = Some(win);
            } else {
                for &(orig, off, len, _) in &items[idx..end_idx] {
                    out[orig] = Some(slice_in_window(win_start, &win, off, len)?.to_vec());
                }
            }
            idx = end_idx;
        }
        let [b0, b1, b2] = out;
        Some((Some(b0?), b1?, b2?))
    }

    fn u16_le(b: &[u8], off: usize) -> Option<u16> {
        Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
    }

    fn u32_le(b: &[u8], off: usize) -> Option<u32> {
        Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
    }

    fn u64_le(b: &[u8], off: usize) -> Option<u64> {
        Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
    }

    fn i64_le(b: &[u8], off: usize) -> Option<i64> {
        Some(i64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
    }

    fn cstr_at(buf: &[u8], off: usize) -> Option<&str> {
        let tail = buf.get(off..)?;
        let end = tail.iter().position(|&b| b == 0)?;
        std::str::from_utf8(&tail[..end]).ok()
    }

    fn parse_ehdr(ehdr: &[u8]) -> Option<(u64, u64, u16, u16, u16, u16, u16)> {
        if ehdr.len() < 64 {
            return None;
        }
        // ELF64 little-endian x86_64.
        if &ehdr[0..4] != b"\x7fELF" || ehdr[4] != 2 || ehdr[5] != 1 {
            return None;
        }
        if u16_le(ehdr, 18)? != EM_X86_64 {
            return None;
        }
        Some((
            u64_le(ehdr, 32)?,
            u64_le(ehdr, 40)?,
            u16_le(ehdr, 54)?,
            u16_le(ehdr, 56)?,
            u16_le(ehdr, 58)?,
            u16_le(ehdr, 60)?,
            u16_le(ehdr, 62)?,
        ))
    }

    fn slice_in_window(win_off: u64, win: &[u8], off: u64, len: usize) -> Option<&[u8]> {
        let rel = usize::try_from(off.checked_sub(win_off)?).ok()?;
        let end = rel.checked_add(len)?;
        win.get(rel..end)
    }

    impl Elf64 {
        fn plan_shdrs(
            file_len: u64,
            ehdr: &[u8; 64],
            coalesce_shstrtab: bool,
        ) -> Option<ElfShdrPlan> {
            let (_phoff, shoff, _phentsize, _phnum, shentsize, shnum, shstrndx) = parse_ehdr(ehdr)?;

            if usize::from(shentsize) != ELF64_SHDR_SIZE
                || shnum == 0
                || usize::from(shnum) > MAX_SHNUM
                || shstrndx >= shnum
            {
                return None;
            }
            let sh_len = usize::from(shnum).checked_mul(ELF64_SHDR_SIZE)?;
            let sh_end = shoff.checked_add(sh_len as u64)?;
            if sh_end > file_len {
                return None;
            }

            // Coalesce `shdrs` with an immediately preceding `shstrtab` on the
            // same starting 4 KiB page (`floor_4k(shoff)`), faulting zero extra
            // resident pages on cold/evicted ELF (hits `librustc_driver` on
            // rustc 1.83/1.95/1.101 and compact ELFs). Skip coalescing for
            // `bin/cargo` when the fast path never touches `.shstrtab`.
            let page_start = shoff & !(ELF_PAGE_SIZE - 1);
            let coalesce_len = coalesce_shstrtab
                .then(|| usize::try_from(sh_end - page_start).ok())
                .flatten();
            let (read_off, read_len) = if let Some(clen) = coalesce_len
                && clen <= MAX_SHDR_COALESCE_BYTES
            {
                (page_start, clen)
            } else {
                (shoff, sh_len)
            };
            Some(ElfShdrPlan {
                #[cfg(test)]
                phoff: _phoff,
                #[cfg(test)]
                phentsize: _phentsize,
                #[cfg(test)]
                phnum: _phnum,
                shoff,
                sh_len,
                shnum,
                shstrndx,
                read_off,
                read_len,
            })
        }

        fn finish_shdrs_with_head(
            file: File,
            stat: StatFingerprint,
            plan: ElfShdrPlan,
            head: Option<Vec<u8>>,
        ) -> Option<Self> {
            let file_len = stat.size;
            let mut tail_win: Option<(u64, Vec<u8>)> = None;
            let head_vec = head.unwrap_or_default();
            let (win_off, buf): (u64, &[u8]) =
                if slice_in_window(0, &head_vec, plan.read_off, plan.read_len).is_some() {
                    (0, &head_vec)
                } else {
                    let owned_buf = pread_vec(&file, file_len, plan.read_off, plan.read_len)?;
                    tail_win = Some((plan.read_off, owned_buf));
                    (
                        plan.read_off,
                        tail_win.as_ref().map_or(&[][..], |(_, v)| v.as_slice()),
                    )
                };
            let sh_bytes = slice_in_window(win_off, buf, plan.shoff, plan.sh_len)?;
            let mut shdrs = Vec::with_capacity(usize::from(plan.shnum));
            for chunk in sh_bytes.as_chunks::<ELF64_SHDR_SIZE>().0 {
                shdrs.push(Shdr {
                    name_off: u32_le(chunk, 0)?,
                    sh_type: u32_le(chunk, 4)?,
                    sh_flags: u64_le(chunk, 8)?,
                    sh_addr: u64_le(chunk, 16)?,
                    offset: u64_le(chunk, 24)?,
                    size: u64_le(chunk, 32)?,
                    link: u32_le(chunk, 40)?,
                    entsize: u64_le(chunk, 56)?,
                });
            }
            let shstr = shdrs[usize::from(plan.shstrndx)];
            let shstr_len = usize::try_from(shstr.size).ok()?;
            if shstr_len == 0 || shstr_len > MAX_SHSTRTAB_BYTES {
                return None;
            }
            let shstrtab = OnceLock::new();
            if let Some(slice) = slice_in_window(win_off, buf, shstr.offset, shstr_len) {
                let _ = shstrtab.set(Some(slice.to_vec()));
            }
            Some(Self {
                file,
                file_len,
                stat,
                #[cfg(test)]
                phoff: plan.phoff,
                #[cfg(test)]
                phentsize: plan.phentsize,
                #[cfg(test)]
                phnum: plan.phnum,
                shdrs,
                shstrndx: plan.shstrndx,
                shstrtab,
                head: head_vec,
                tail_win,
                load_phdrs: Vec::new(),
                dyn_phdr: None,
            })
        }

        fn open_shdrs_from_open(
            file: File,
            stat: StatFingerprint,
            coalesce_shstrtab: bool,
        ) -> Option<Self> {
            let file_len = stat.size;
            if file_len < 64 {
                return None;
            }
            // Read the full page 0 (<= 4 KiB) in one `pread64`: page 0 is
            // already faulted by the 64-byte ELF header, so this touches zero
            // extra resident pages on evicted ELFs while allowing compact ELFs
            // and any page-0 sections/tables to hit `self.head` with zero extra
            // `pread64` syscalls.
            let head_len = usize::try_from(file_len.min(ELF_PAGE_SIZE)).ok()?;
            let head = pread_vec(&file, file_len, 0, head_len)?;
            let ehdr: [u8; 64] = head[..64].try_into().ok()?;
            let plan = Self::plan_shdrs(file_len, &ehdr, coalesce_shstrtab)?;
            Self::finish_shdrs_with_head(file, stat, plan, Some(head))
        }

        fn open_shdrs_with_prestat(
            path: &Path,
            coalesce_shstrtab: bool,
            pre_stat: Option<StatFingerprint>,
        ) -> Option<Self> {
            let (file, stat) = open_regular_file_no_symlink_with_prestat(path, true, pre_stat)?;
            Self::open_shdrs_from_open(file, stat, coalesce_shstrtab)
        }

        fn open_shdrs_at_with_prestat(
            dir_fd: std::os::unix::io::RawFd,
            name: &str,
            full_path: &Path,
            coalesce_shstrtab: bool,
            pre_stat: Option<StatFingerprint>,
        ) -> Option<Self> {
            let (file, stat) = open_regular_file_at_no_symlink_with_prestat(
                dir_fd, name, full_path, true, pre_stat,
            )?;
            Self::open_shdrs_from_open(file, stat, coalesce_shstrtab)
        }

        fn open_shdrs(path: &Path, coalesce_shstrtab: bool) -> Option<Self> {
            Self::open_shdrs_with_prestat(path, coalesce_shstrtab, None)
        }

        #[cfg_attr(not(test), allow(dead_code))]
        fn open(path: &Path) -> Option<Self> {
            Self::open_shdrs(path, true)
        }

        fn plan_phdrs_from_open(
            file: &File,
            file_len: u64,
            head_bytes: usize,
        ) -> Option<ElfPhdrPlan> {
            if file_len < 64 {
                return None;
            }
            let head_len = head_bytes
                .max(64)
                .min(usize::try_from(file_len).unwrap_or(usize::MAX));
            let head = pread_vec(file, file_len, 0, head_len)?;
            let (phoff, _shoff, phentsize, phnum, _shentsize, _shnum, _shstrndx) =
                parse_ehdr(&head)?;

            if usize::from(phentsize) != ELF64_PHDR_SIZE
                || phnum == 0
                || usize::from(phnum) > MAX_PHNUM
            {
                return None;
            }
            let ph_len = usize::from(phnum).checked_mul(ELF64_PHDR_SIZE)?;
            Some(ElfPhdrPlan {
                phoff,
                #[cfg(test)]
                phentsize,
                #[cfg(test)]
                phnum,
                ph_len,
                head,
            })
        }

        fn finish_phdrs(file: File, stat: StatFingerprint, plan: ElfPhdrPlan) -> Option<Self> {
            let file_len = stat.size;
            let mut tail_win: Option<(u64, Vec<u8>)> = None;
            let ph_bytes: &[u8] =
                if let Some(slice) = slice_in_window(0, &plan.head, plan.phoff, plan.ph_len) {
                    slice
                } else {
                    // Extend to the exact 4 KiB page boundaries already touched
                    // by `[phoff, phoff + ph_len)` (zero extra resident pages).
                    let ph_end = plan.phoff.checked_add(plan.ph_len as u64)?;
                    if ph_end > file_len {
                        return None;
                    }
                    let page_start = (plan.phoff / ELF_PAGE_SIZE) * ELF_PAGE_SIZE;
                    let page_end = (((ph_end.saturating_sub(1)) / ELF_PAGE_SIZE) + 1)
                        .saturating_mul(ELF_PAGE_SIZE)
                        .min(file_len);
                    let win_len = usize::try_from(page_end.checked_sub(page_start)?).ok()?;
                    let rel = usize::try_from(plan.phoff.checked_sub(page_start)?).ok()?;
                    let ph_owned = pread_vec(&file, file_len, page_start, win_len)?;
                    tail_win = Some((page_start, ph_owned));
                    tail_win
                        .as_ref()
                        .and_then(|(_, v)| v.get(rel..rel.checked_add(plan.ph_len)?))?
                };

            let mut load_phdrs = Vec::new();
            let mut dyn_phdr: Option<Phdr> = None;
            for chunk in ph_bytes.as_chunks::<ELF64_PHDR_SIZE>().0 {
                let p_type = u32_le(chunk, 0)?;
                if p_type == PT_LOAD || p_type == PT_DYNAMIC {
                    let ph = Phdr {
                        p_type,
                        p_flags: u32_le(chunk, 4)?,
                        offset: u64_le(chunk, 8)?,
                        vaddr: u64_le(chunk, 16)?,
                        filesz: u64_le(chunk, 32)?,
                    };
                    if p_type == PT_LOAD {
                        load_phdrs.push(ph);
                    } else {
                        if dyn_phdr.is_some() {
                            return None;
                        }
                        dyn_phdr = Some(ph);
                    }
                }
            }
            Some(Self {
                file,
                file_len,
                stat,
                #[cfg(test)]
                phoff: plan.phoff,
                #[cfg(test)]
                phentsize: plan.phentsize,
                #[cfg(test)]
                phnum: plan.phnum,
                shdrs: Vec::new(),
                shstrndx: 0,
                shstrtab: OnceLock::new(),
                head: plan.head,
                tail_win,
                load_phdrs,
                dyn_phdr,
            })
        }

        /// Open an ELF64 using only `ehdr` + program headers (`PT_LOAD` and
        /// `PT_DYNAMIC`), skipping `shdrs` and `shstrtab` completely.
        /// `head_bytes` caps the initial offset-0 read so callers control exact
        /// page residency (e.g. `8192` for `bin/rustc` whose `.dynstr` lives on
        /// pages `0..1`, `4096` for `libLLVM.so`).
        fn open_phdrs_with_prestat(
            path: &Path,
            head_bytes: usize,
            pre_stat: Option<StatFingerprint>,
        ) -> Option<Self> {
            let (file, stat) = open_regular_file_no_symlink_with_prestat(path, true, pre_stat)?;
            let plan = Self::plan_phdrs_from_open(&file, stat.size, head_bytes)?;
            Self::finish_phdrs(file, stat, plan)
        }

        /// Upgrade a PHDR-opened `Elf64` in place to full section headers on
        /// the already-open file descriptor, reusing `self.head` (zero
        /// duplicate `openat`, `fstat`, `fadvise64`, or offset-0 `pread64`).
        fn into_shdrs(self, coalesce_shstrtab: bool) -> Option<Self> {
            let ehdr: [u8; 64] = self.head.get(..64)?.try_into().ok()?;
            let plan = Self::plan_shdrs(self.file_len, &ehdr, coalesce_shstrtab)?;
            Self::finish_shdrs_with_head(self.file, self.stat, plan, Some(self.head))
        }

        #[cfg_attr(not(test), allow(dead_code))]
        fn open_phdrs(path: &Path, head_bytes: usize) -> Option<Self> {
            Self::open_phdrs_with_prestat(path, head_bytes, None)
        }

        fn open_phdrs_at_with_prestat(
            dir_fd: std::os::unix::io::RawFd,
            name: &str,
            full_path: &Path,
            head_bytes: usize,
            pre_stat: Option<StatFingerprint>,
        ) -> Option<Self> {
            let (file, stat) = open_regular_file_at_no_symlink_with_prestat(
                dir_fd, name, full_path, true, pre_stat,
            )?;
            let plan = Self::plan_phdrs_from_open(&file, stat.size, head_bytes)?;
            Self::finish_phdrs(file, stat, plan)
        }

        fn slice_cached(&self, offset: u64, len: usize) -> Option<&[u8]> {
            if let Some(slice) = slice_in_window(0, &self.head, offset, len) {
                return Some(slice);
            }
            if let Some((win_off, ref win)) = self.tail_win
                && let Some(slice) = slice_in_window(win_off, win, offset, len)
            {
                return Some(slice);
            }
            None
        }

        fn read_bytes_cached(&self, offset: u64, len: usize) -> Option<Vec<u8>> {
            if let Some(slice) = self.slice_cached(offset, len) {
                return Some(slice.to_vec());
            }
            pread_vec(&self.file, self.file_len, offset, len)
        }

        fn read_slice_cached(&self, offset: u64, out: &mut [u8]) -> Option<()> {
            if let Some(slice) = self.slice_cached(offset, out.len()) {
                out.copy_from_slice(slice);
                return Some(());
            }
            pread_exact(&self.file, offset, out)
        }

        /// Serve up to three ELF slices from `self.head` / `self.tail_win`
        /// with zero `pread64` syscalls, coalescing only the uncached subset
        /// whose 4 KiB page ranges overlap or strictly abut (zero extra
        /// resident pages on evicted ELFs).
        fn read_three_coalesced_cached(
            &self,
            req0: Option<(u64, usize)>,
            req1: (u64, usize),
            req2: (u64, usize),
        ) -> Option<CoalescedThree> {
            let mut out: [Option<Vec<u8>>; 3] = [None, None, None];
            let mut missing: [(usize, u64, usize, u64); 3] = [(0, 0, 0, 0); 3];
            let mut n_missing = 0usize;
            let slots: [Option<(usize, u64, usize)>; 3] = [
                req0.map(|(o, l)| (0, o, l)),
                Some((1, req1.0, req1.1)),
                Some((2, req2.0, req2.1)),
            ];
            for slot in slots.into_iter().flatten() {
                let (idx, off, len) = slot;
                let end = off.checked_add(len as u64)?;
                if end > self.file_len {
                    return None;
                }
                if len == 0 {
                    out[idx] = Some(Vec::new());
                } else if let Some(slice) = self.slice_cached(off, len) {
                    out[idx] = Some(slice.to_vec());
                } else {
                    missing[n_missing] = (idx, off, len, end);
                    n_missing += 1;
                }
            }
            if n_missing == 1 {
                let (idx, off, len, _) = missing[0];
                out[idx] = Some(pread_vec(&self.file, self.file_len, off, len)?);
            } else if n_missing == 2 {
                let (i0, o0, l0, _) = missing[0];
                let (i1, o1, l1, _) = missing[1];
                let (b0, b1) =
                    pread_two_coalesced_if_same_pages(&self.file, self.file_len, o0, l0, o1, l1)?;
                out[i0] = Some(b0);
                out[i1] = Some(b1);
            } else if n_missing == 3 {
                let (b0, b1, b2) = pread_three_coalesced_if_same_pages(
                    &self.file,
                    self.file_len,
                    Some((missing[0].1, missing[0].2)),
                    (missing[1].1, missing[1].2),
                    (missing[2].1, missing[2].2),
                )?;
                out[missing[0].0] = b0;
                out[missing[1].0] = Some(b1);
                out[missing[2].0] = Some(b2);
            }
            Some((out[0].take(), out[1].take()?, out[2].take()?))
        }

        fn read_cached_or_page_window(
            &self,
            windows: &mut Vec<(u64, Vec<u8>)>,
            offset: u64,
            min_len: usize,
            max_end: u64,
            max_window_len: u64,
            out: &mut [u8],
        ) -> Option<()> {
            if out.len() != min_len {
                return None;
            }
            if let Some(slice) = self.slice_cached(offset, min_len) {
                out.copy_from_slice(slice);
                return Some(());
            }
            for (win_off, win) in windows.iter() {
                if let Some(slice) = slice_in_window(*win_off, win, offset, min_len) {
                    out.copy_from_slice(slice);
                    return Some(());
                }
            }
            let min_end = offset.checked_add(min_len as u64)?;
            let hard_end = max_end.min(self.file_len);
            if min_end > hard_end {
                return None;
            }
            // Clamp speculative read-ahead to the end of the 4 KiB page already
            // touched by `offset` so evicted ELFs fault zero extra pages.
            let page_end = ((offset / ELF_PAGE_SIZE) + 1).saturating_mul(ELF_PAGE_SIZE);
            let target_end = hard_end
                .min(page_end)
                .min(offset.saturating_add(max_window_len))
                .max(min_end);
            let read_len = usize::try_from(target_end - offset).ok()?;
            if read_len == min_len {
                pread_exact(&self.file, offset, out)?;
                return Some(());
            }
            let buf = pread_vec(&self.file, self.file_len, offset, read_len)?;
            out.copy_from_slice(&buf[..min_len]);
            if windows.len() < 4 {
                windows.push((offset, buf));
            }
            Some(())
        }

        fn ensure_shstrtab(&self) -> Option<&[u8]> {
            self.shstrtab
                .get_or_init(|| {
                    let shstr = *self.shdrs.get(usize::from(self.shstrndx))?;
                    let shstr_len = usize::try_from(shstr.size).ok()?;
                    if shstr_len == 0 || shstr_len > MAX_SHSTRTAB_BYTES {
                        return None;
                    }
                    self.read_bytes_cached(shstr.offset, shstr_len)
                })
                .as_deref()
        }

        fn find_section_by_name(&self, name: &str) -> Option<Shdr> {
            let shstrtab = self.ensure_shstrtab()?;
            self.shdrs.iter().copied().find(|sh| {
                cstr_at(shstrtab, usize::try_from(sh.name_off).unwrap_or(usize::MAX)) == Some(name)
            })
        }

        /// Locate `bin/cargo`'s `.comment` and `.rodata` sections directly from
        /// `shdrs` without reading `.shstrtab` (saving 1 `pread64` and 1
        /// evicted page on `bin/cargo` where `.shstrtab` sits millions of bytes
        /// before `shoff`). Callers validate the exact build stamp and unique
        /// 40-hex commit hash inside the returned sections and fall back
        /// fail-closed to `.shstrtab` lookup on any miss.
        fn find_cargo_comment_and_rodata_fast(&self) -> Option<(Shdr, Shdr)> {
            let mut comment: Option<Shdr> = None;
            let mut rodata: Option<Shdr> = None;
            for &sh in &self.shdrs {
                if sh.sh_type != SHT_PROGBITS {
                    continue;
                }
                if sh.sh_flags == (SHF_MERGE | SHF_STRINGS)
                    && sh.sh_addr == 0
                    && sh.entsize == 1
                    && sh.size > 0
                    && sh.size <= MAX_COMMENT_BYTES as u64
                {
                    if comment.is_some() {
                        return None;
                    }
                    comment = Some(sh);
                } else if (sh.sh_flags & SHF_ALLOC) != 0
                    && (sh.sh_flags & (SHF_WRITE | SHF_EXECINSTR)) == 0
                    && sh.size >= 40
                    && rodata.is_none_or(|prev| sh.size > prev.size)
                {
                    rodata = Some(sh);
                }
            }
            Some((comment?, rodata?))
        }

        fn llvm_data_producer_page_range(&self) -> Option<(u64, usize)> {
            let dyn_off = self.dyn_phdr?.offset;
            let data_ph = self.load_phdrs.iter().copied().find(|ph| {
                (ph.p_flags & PF_W) != 0
                    && (ph.p_flags & PF_X) == 0
                    && ph.filesz >= 64
                    && !(dyn_off >= ph.offset && dyn_off < ph.offset.saturating_add(ph.filesz))
            })?;
            let seg_end = data_ph.offset.checked_add(data_ph.filesz)?;
            let page_start = data_ph.offset.saturating_add(512) & !(ELF_PAGE_SIZE - 1);
            let read_start = page_start.max(data_ph.offset);
            let read_end = page_start.checked_add(ELF_PAGE_SIZE)?.min(seg_end);
            let read_len = usize::try_from(read_end.checked_sub(read_start)?).ok()?;
            if read_len < 64 {
                return None;
            }
            Some((read_start, read_len))
        }

        /// Read the single 4 KiB page at the start of `libLLVM`'s writable
        /// non-RELRO `PT_LOAD` (`.data`) segment, where LLVM's static
        /// `getExpectedProducerName()::DefaultName` (`<M>.<m>.<p>-rust-<rver>-stable <40-hex>\0`)
        /// resides on modern official Rust releases (1.95–1.101). Touches at
        /// most 1 `pread64` and 1 evicted page; returns `None` to fall back
        /// fail-closed to `LLVMGetVersion` `.gnu.hash` decoding.
        fn read_llvm_data_producer_page(&self) -> Option<Vec<u8>> {
            let (read_start, read_len) = self.llvm_data_producer_page_range()?;
            pread_vec(&self.file, self.file_len, read_start, read_len)
        }

        fn read_llvm_version_fast_or_gnu_hash(
            &self,
            expected_maj: u32,
            expected_min: u32,
            release: &str,
            pre_read_data_page: Option<&[u8]>,
        ) -> Option<(u32, u32, u32)> {
            let owned_page;
            let data_page = match pre_read_data_page {
                Some(p) => Some(p),
                None => {
                    owned_page = self.read_llvm_data_producer_page();
                    owned_page.as_deref()
                }
            };
            if let Some(buf) = data_page
                && let Some(patch) =
                    parse_unique_llvm_producer_patch(buf, expected_maj, expected_min, release)
            {
                return Some((expected_maj, expected_min, patch));
            }
            let (sym_va, sym_size) = self.lookup_gnu_hash_symbol_via_phdrs("LLVMGetVersion")?;
            if sym_size < 34 {
                return None;
            }
            let code_off = vaddr_to_offset(&self.load_phdrs, sym_va, 34)?;
            let mut code = [0u8; 34];
            self.read_slice_cached(code_off, &mut code)?;
            let (llvm_maj, llvm_min, llvm_pat) = decode_llvm_get_version_x86_64(&code)?;
            if llvm_maj != expected_maj || llvm_min != expected_min {
                return None;
            }
            Some((llvm_maj, llvm_min, llvm_pat))
        }

        fn find_section_by_type(&self, sh_type: u32) -> Option<Shdr> {
            self.shdrs.iter().copied().find(|sh| sh.sh_type == sh_type)
        }

        fn read_section(&self, sh: Shdr, max_bytes: usize) -> Option<Vec<u8>> {
            let len = usize::try_from(sh.size).ok()?;
            if len > max_bytes {
                return None;
            }
            self.read_bytes_cached(sh.offset, len)
        }

        fn read_comment(&self) -> Option<Vec<u8>> {
            let sh = self.find_section_by_name(".comment")?;
            self.read_section(sh, MAX_COMMENT_BYTES)
        }

        /// Read a single NUL-terminated UTF-8 string at `str_off` within `sh`
        /// via a bounded `pread`, avoiding reading multi-MiB `.dynstr` tables.
        fn read_cstr_in_section(&self, sh: Shdr, str_off: u64) -> Option<String> {
            if str_off >= sh.size || sh.offset.checked_add(sh.size)? > self.file_len {
                return None;
            }
            let avail =
                usize::try_from((sh.size - str_off).min(MAX_DYNSTR_ENTRY_BYTES as u64)).ok()?;
            if avail == 0 {
                return None;
            }
            let abs_off = sh.offset.checked_add(str_off)?;
            if let Some(cached) = self.slice_cached(abs_off, avail) {
                let end = cached.iter().position(|&b| b == 0)?;
                return std::str::from_utf8(&cached[..end]).ok().map(str::to_owned);
            }
            let mut buf = [0u8; MAX_DYNSTR_ENTRY_BYTES];
            pread_exact(&self.file, abs_off, &mut buf[..avail])?;
            let end = buf[..avail].iter().position(|&b| b == 0)?;
            std::str::from_utf8(&buf[..end]).ok().map(str::to_owned)
        }

        fn dynamic_sections(&self) -> Option<(Shdr, Shdr)> {
            let dyn_sh = self.find_section_by_type(SHT_DYNAMIC)?;
            let str_sh = *self.shdrs.get(usize::try_from(dyn_sh.link).ok()?)?;
            if str_sh.offset.checked_add(str_sh.size)? > self.file_len {
                return None;
            }
            Some((dyn_sh, str_sh))
        }

        fn prepare_dynamic_from_bytes(str_sh: Shdr, dyn_bytes: &[u8]) -> Option<DynamicPlan> {
            let mut entries: Vec<(i64, u64)> = Vec::new();
            for chunk in dyn_bytes.as_chunks::<16>().0 {
                let tag = i64_le(chunk, 0)?;
                let val = u64_le(chunk, 8)?;
                match tag {
                    DT_NULL => break,
                    DT_NEEDED | DT_RUNPATH | DT_RPATH => entries.push((tag, val)),
                    _ => {}
                }
            }
            if entries.is_empty() {
                return Some(DynamicPlan {
                    str_sh,
                    entries,
                    prefetch: None,
                    dyn_page_win: None,
                });
            }

            let prefetch = if str_sh.size <= SMALL_DYNSTR_BYTES {
                Some((str_sh.offset, usize::try_from(str_sh.size).ok()?, 0))
            } else {
                // On large `.so`s (e.g. `librustc_driver`), all `DT_NEEDED` and
                // `DT_RUNPATH` strings typically sit in one ~350-byte span at the
                // end of `.dynstr`; batch them into one `pread` when tightly packed.
                let mut min_off = u64::MAX;
                let mut max_off = 0u64;
                for &(_, val) in &entries {
                    if val >= str_sh.size {
                        return None;
                    }
                    min_off = min_off.min(val);
                    max_off = max_off.max(val);
                }
                let span_end = max_off
                    .saturating_add(MAX_DYNSTR_ENTRY_BYTES as u64)
                    .min(str_sh.size);
                let span_len = span_end.saturating_sub(min_off);
                if span_len > 0 && span_len <= MAX_DYNSTR_BATCH_BYTES {
                    Some((
                        str_sh.offset.checked_add(min_off)?,
                        usize::try_from(span_len).ok()?,
                        min_off,
                    ))
                } else {
                    None
                }
            };
            Some(DynamicPlan {
                str_sh,
                entries,
                prefetch,
                dyn_page_win: None,
            })
        }

        /// Phase 1 of reading `.dynamic`: parse `DT_NEEDED`/`DT_RUNPATH`/`DT_RPATH`
        /// offsets and compute the single coalesced `.dynstr` read span so callers
        /// can issue `POSIX_FADV_WILLNEED` before draining `.dynstr`.
        ///
        /// When `.dynamic` and `.dynstr` share any 4 KiB page and `.dynamic` is
        /// not already cached in `head`/`tail_win`, reads the exact 4 KiB page(s)
        /// touched by `.dynamic` (zero extra resident pages) and serves `.dynstr`
        /// out of `dyn_page_win` with zero extra `pread64` when covered.
        fn prepare_dynamic(&self) -> Option<DynamicPlan> {
            let (dyn_sh, str_sh) = self.dynamic_sections()?;
            let dyn_len = usize::try_from(dyn_sh.size).ok()?;
            if dyn_len == 0 || dyn_len > MAX_DYNAMIC_BYTES {
                return None;
            }
            let dyn_end = dyn_sh.offset.checked_add(dyn_sh.size)?;
            if dyn_end > self.file_len {
                return None;
            }
            if let Some(cached) = self.slice_cached(dyn_sh.offset, dyn_len) {
                let mut plan = Self::prepare_dynamic_from_bytes(str_sh, cached)?;
                if let Some((off, len, _)) = plan.prefetch
                    && self.slice_cached(off, len).is_some()
                {
                    plan.prefetch = None;
                }
                return Some(plan);
            }
            let dyn_p0 = dyn_sh.offset / ELF_PAGE_SIZE;
            let dyn_p1 = dyn_end.saturating_sub(1) / ELF_PAGE_SIZE;
            let str_shares_page = str_sh.size > 0 && {
                let str_end = str_sh.offset.checked_add(str_sh.size)?;
                let str_p0 = str_sh.offset / ELF_PAGE_SIZE;
                let str_p1 = str_end.saturating_sub(1) / ELF_PAGE_SIZE;
                str_p0 <= dyn_p1 && dyn_p0 <= str_p1
            };
            if str_shares_page {
                let page_start = dyn_p0.saturating_mul(ELF_PAGE_SIZE);
                let page_end = (dyn_p1.saturating_add(1))
                    .saturating_mul(ELF_PAGE_SIZE)
                    .min(self.file_len);
                let win_len = usize::try_from(page_end.checked_sub(page_start)?).ok()?;
                let rel = usize::try_from(dyn_sh.offset.checked_sub(page_start)?).ok()?;
                let win = pread_vec(&self.file, self.file_len, page_start, win_len)?;
                let dyn_bytes = win.get(rel..rel.checked_add(dyn_len)?)?;
                let mut plan = Self::prepare_dynamic_from_bytes(str_sh, dyn_bytes)?;
                let win_covers_prefetch = plan.prefetch.is_some_and(|(off, len, _)| {
                    slice_in_window(page_start, &win, off, len).is_some()
                });
                if win_covers_prefetch {
                    plan.prefetch = None;
                    plan.dyn_page_win = Some((page_start, win));
                } else if plan.prefetch.is_none() {
                    plan.dyn_page_win = Some((page_start, win));
                }
                return Some(plan);
            }
            let dyn_bytes = pread_vec(&self.file, self.file_len, dyn_sh.offset, dyn_len)?;
            let mut plan = Self::prepare_dynamic_from_bytes(str_sh, &dyn_bytes)?;
            if let Some((off, len, _)) = plan.prefetch
                && self.slice_cached(off, len).is_some()
            {
                plan.prefetch = None;
            }
            Some(plan)
        }

        fn finish_dynamic_with_pre_read(
            &self,
            plan: DynamicPlan,
            pre_batch: Option<(u64, Vec<u8>)>,
        ) -> Option<(Vec<String>, Option<String>)> {
            if plan.entries.is_empty() {
                return Some((Vec::new(), None));
            }
            let str_sh = plan.str_sh;
            let dyn_page_win = plan.dyn_page_win;
            let batch_str: Option<(u64, Vec<u8>)> = match (pre_batch, plan.prefetch) {
                (Some(pre), _) => Some(pre),
                (None, Some((off, len, rel_base))) => {
                    let buf = if let Some((w_off, ref w_buf)) = dyn_page_win
                        && let Some(slice) = slice_in_window(w_off, w_buf, off, len)
                    {
                        slice.to_vec()
                    } else {
                        self.read_bytes_cached(off, len)?
                    };
                    Some((rel_base, buf))
                }
                (None, None) => None,
            };
            let read_str = |val: u64| -> Option<String> {
                if let Some((base, buf)) = &batch_str
                    && let Some(rel) = val.checked_sub(*base)
                    && let Ok(off) = usize::try_from(rel)
                    && let Some(s) = cstr_at(buf, off)
                {
                    return Some(s.to_owned());
                }
                if let Some((w_off, ref w_buf)) = dyn_page_win
                    && val < str_sh.size
                    && let Some(abs_off) = str_sh.offset.checked_add(val)
                {
                    let avail =
                        usize::try_from((str_sh.size - val).min(MAX_DYNSTR_ENTRY_BYTES as u64))
                            .ok()?;
                    if avail > 0
                        && let Some(slice) = slice_in_window(w_off, w_buf, abs_off, avail)
                        && let Some(s) = cstr_at(slice, 0)
                    {
                        return Some(s.to_owned());
                    }
                }
                self.read_cstr_in_section(str_sh, val)
            };

            let mut needed = Vec::new();
            let mut runpath: Option<String> = None;
            let mut rpath: Option<String> = None;
            for (tag, val) in plan.entries {
                match tag {
                    DT_NEEDED => needed.push(read_str(val)?),
                    DT_RUNPATH => runpath = Some(read_str(val)?),
                    DT_RPATH => rpath = Some(read_str(val)?),
                    _ => {}
                }
            }
            Some((needed, runpath.or(rpath)))
        }

        #[cfg_attr(not(test), allow(dead_code))]
        fn finish_dynamic(&self, plan: DynamicPlan) -> Option<(Vec<String>, Option<String>)> {
            self.finish_dynamic_with_pre_read(plan, None)
        }

        /// Read `DT_NEEDED` and `DT_RUNPATH`/`DT_RPATH` entries from `.dynamic`.
        #[cfg_attr(not(test), allow(dead_code))]
        fn read_dynamic(&self) -> Option<(Vec<String>, Option<String>)> {
            let plan = self.prepare_dynamic()?;
            self.finish_dynamic(plan)
        }

        /// Read `DT_NEEDED` and `DT_RUNPATH`/`DT_RPATH` entries from `PT_DYNAMIC`
        /// without reading section headers or `.shstrtab`, coalescing `PT_DYNAMIC`
        /// with any `.dynstr` bytes sharing its exact 4 KiB page(s) (zero extra
        /// resident pages on cold/evicted ELFs).
        fn read_dynamic_from_phdrs(&self) -> Option<(Vec<String>, Option<String>)> {
            let dyn_ph = self.dyn_phdr?;
            let dyn_len = usize::try_from(dyn_ph.filesz).ok()?;
            if dyn_len == 0 || dyn_len > MAX_DYNAMIC_BYTES {
                return None;
            }
            let dyn_end = dyn_ph.offset.checked_add(dyn_ph.filesz)?;
            if dyn_end > self.file_len {
                return None;
            }
            let mut dyn_page_win: Option<(u64, Vec<u8>)> = None;
            let dyn_bytes: &[u8] = if let Some(cached) = self.slice_cached(dyn_ph.offset, dyn_len) {
                cached
            } else {
                // Read the exact 4 KiB page(s) touched by `PT_DYNAMIC` so
                // `.dynstr` sharing the same page needs zero extra `pread64`
                // and zero extra resident pages.
                let page_start = (dyn_ph.offset / ELF_PAGE_SIZE) * ELF_PAGE_SIZE;
                let page_end = (((dyn_end.saturating_sub(1)) / ELF_PAGE_SIZE) + 1)
                    .saturating_mul(ELF_PAGE_SIZE)
                    .min(self.file_len);
                let win_len = usize::try_from(page_end.checked_sub(page_start)?).ok()?;
                let rel = usize::try_from(dyn_ph.offset.checked_sub(page_start)?).ok()?;
                let win = pread_vec(&self.file, self.file_len, page_start, win_len)?;
                dyn_page_win = Some((page_start, win));
                dyn_page_win
                    .as_ref()
                    .and_then(|(_, v)| v.get(rel..rel.checked_add(dyn_len)?))?
            };
            let mut entries: Vec<(i64, u64)> = Vec::new();
            let mut strtab_va: Option<u64> = None;
            let mut strsz: Option<u64> = None;
            for chunk in dyn_bytes.as_chunks::<16>().0 {
                let tag = i64_le(chunk, 0)?;
                let val = u64_le(chunk, 8)?;
                match tag {
                    DT_NULL => break,
                    DT_NEEDED | DT_RUNPATH | DT_RPATH => entries.push((tag, val)),
                    DT_STRTAB => strtab_va = Some(val),
                    DT_STRSZ => strsz = Some(val),
                    _ => {}
                }
            }
            if entries.is_empty() {
                return Some((Vec::new(), None));
            }
            let strtab_va = strtab_va?;
            let strsz = strsz?;
            let str_off = vaddr_to_offset(&self.load_phdrs, strtab_va, strsz)?;
            let str_end = str_off.checked_add(strsz)?;
            if str_end > self.file_len {
                return None;
            }

            let str_sh = Shdr {
                name_off: 0,
                sh_type: 0,
                sh_flags: 0,
                sh_addr: 0,
                offset: str_off,
                size: strsz,
                link: 0,
                entsize: 0,
            };

            let slice_from_any_win = |off: u64, len: usize| -> Option<&[u8]> {
                if let Some(s) = self.slice_cached(off, len) {
                    return Some(s);
                }
                if let Some((w_off, ref w_buf)) = dyn_page_win {
                    return slice_in_window(w_off, w_buf, off, len);
                }
                None
            };

            let head_covers_strtab = usize::try_from(strsz)
                .ok()
                .and_then(|len| slice_from_any_win(str_off, len));
            let small_str = if head_covers_strtab.is_none() && strsz <= SMALL_DYNSTR_BYTES {
                Some(pread_vec(
                    &self.file,
                    self.file_len,
                    str_off,
                    usize::try_from(strsz).ok()?,
                )?)
            } else {
                None
            };

            let batch_str: Option<(u64, Vec<u8>)> =
                if head_covers_strtab.is_none() && small_str.is_none() {
                    let mut min_off = u64::MAX;
                    let mut max_off = 0u64;
                    for &(_, val) in &entries {
                        if val >= strsz {
                            return None;
                        }
                        min_off = min_off.min(val);
                        max_off = max_off.max(val);
                    }
                    let span_end = max_off
                        .saturating_add(MAX_DYNSTR_ENTRY_BYTES as u64)
                        .min(strsz);
                    let span_len = span_end.saturating_sub(min_off);
                    if span_len > 0 && span_len <= MAX_DYNSTR_BATCH_BYTES {
                        let req_off = str_off.checked_add(min_off)?;
                        let req_len = usize::try_from(span_len).ok()?;
                        let buf = if let Some(s) = slice_from_any_win(req_off, req_len) {
                            s.to_vec()
                        } else {
                            pread_vec(&self.file, self.file_len, req_off, req_len)?
                        };
                        Some((min_off, buf))
                    } else {
                        None
                    }
                } else {
                    None
                };

            let read_str = |val: u64| -> Option<String> {
                if let Some(buf) = head_covers_strtab {
                    let off = usize::try_from(val).ok()?;
                    Some(cstr_at(buf, off)?.to_owned())
                } else if let Some(buf) = small_str.as_deref() {
                    let off = usize::try_from(val).ok()?;
                    Some(cstr_at(buf, off)?.to_owned())
                } else if let Some((base, buf)) = &batch_str
                    && let Some(rel) = val.checked_sub(*base)
                    && let Ok(off) = usize::try_from(rel)
                    && let Some(s) = cstr_at(buf, off)
                {
                    Some(s.to_owned())
                } else if val < strsz
                    && let Some(abs_off) = str_off.checked_add(val)
                    && let Ok(avail) =
                        usize::try_from((strsz - val).min(MAX_DYNSTR_ENTRY_BYTES as u64))
                    && avail > 0
                    && let Some(s) = slice_from_any_win(abs_off, avail).and_then(|b| cstr_at(b, 0))
                {
                    Some(s.to_owned())
                } else {
                    self.read_cstr_in_section(str_sh, val)
                }
            };

            let mut needed = Vec::new();
            let mut runpath: Option<String> = None;
            let mut rpath: Option<String> = None;
            for (tag, val) in entries {
                match tag {
                    DT_NEEDED => needed.push(read_str(val)?),
                    DT_RUNPATH => runpath = Some(read_str(val)?),
                    DT_RPATH => rpath = Some(read_str(val)?),
                    _ => {}
                }
            }
            Some((needed, runpath.or(rpath)))
        }

        /// Look up an exported dynamic symbol by name using `PT_DYNAMIC`
        /// (`DT_GNU_HASH`, `DT_SYMTAB`, `DT_STRTAB`) without reading section
        /// headers or `.shstrtab`, coalescing same-page spans with zero extra
        /// resident pages on cold/evicted ELFs.
        fn lookup_gnu_hash_symbol_via_phdrs(&self, name: &str) -> Option<(u64, u64)> {
            let dyn_ph = self.dyn_phdr?;
            let dyn_len = usize::try_from(dyn_ph.filesz).ok()?;
            if dyn_len == 0 || dyn_len > MAX_DYNAMIC_BYTES {
                return None;
            }
            let dyn_bytes = self.read_bytes_cached(dyn_ph.offset, dyn_len)?;
            let mut gh_va: Option<u64> = None;
            let mut symtab_va: Option<u64> = None;
            let mut syment: Option<u64> = None;
            let mut strtab_va: Option<u64> = None;
            let mut strsz: Option<u64> = None;
            for chunk in dyn_bytes.as_chunks::<16>().0 {
                let tag = i64_le(chunk, 0)?;
                let val = u64_le(chunk, 8)?;
                match tag {
                    DT_NULL => break,
                    DT_GNU_HASH => gh_va = Some(val),
                    DT_SYMTAB => symtab_va = Some(val),
                    DT_SYMENT => syment = Some(val),
                    DT_STRTAB => strtab_va = Some(val),
                    DT_STRSZ => strsz = Some(val),
                    _ => {}
                }
            }
            if syment != Some(ELF64_SYM_SIZE as u64) {
                return None;
            }
            let (gh_off, gh_seg_end) = vaddr_to_offset_and_seg_end(&self.load_phdrs, gh_va?)?;
            let (sym_off_base, mut sym_seg_end) =
                vaddr_to_offset_and_seg_end(&self.load_phdrs, symtab_va?)?;
            let strsz = strsz?;
            let dynstr_off = vaddr_to_offset(&self.load_phdrs, strtab_va?, strsz)?;
            let dynstr_end = dynstr_off.checked_add(strsz)?;
            if dynstr_end > self.file_len {
                return None;
            }
            let gh_end = gh_seg_end.min(self.file_len);
            sym_seg_end = sym_seg_end.min(self.file_len);
            if dynstr_off > sym_off_base && dynstr_off < sym_seg_end {
                sym_seg_end = dynstr_off;
            }
            let num_syms = sym_seg_end.checked_sub(sym_off_base)? / ELF64_SYM_SIZE as u64;

            let mut windows: Vec<(u64, Vec<u8>)> = Vec::with_capacity(4);
            let mut hdr = [0u8; 16];
            let hdr_window = if gh_end.saturating_sub(gh_off) <= ELF_PAGE_SIZE {
                ELF_PAGE_SIZE
            } else {
                16
            };
            self.read_cached_or_page_window(
                &mut windows,
                gh_off,
                16,
                gh_end,
                hdr_window,
                &mut hdr,
            )?;
            let nbuckets = u32_le(&hdr, 0)?;
            let symoffset = u32_le(&hdr, 4)?;
            let bloom_size = u32_le(&hdr, 8)?;
            if nbuckets == 0 || bloom_size == 0 {
                return None;
            }

            let h = gnu_hash(name.as_bytes());
            let buckets_off = gh_off
                .checked_add(16)?
                .checked_add(u64::from(bloom_size).checked_mul(8)?)?;
            let chains_off = buckets_off.checked_add(u64::from(nbuckets).checked_mul(4)?)?;
            if chains_off > gh_end {
                return None;
            }

            let bucket_off = buckets_off.checked_add(u64::from(h % nbuckets).checked_mul(4)?)?;
            let mut bbuf = [0u8; 4];
            let bucket_window = if chains_off / ELF_PAGE_SIZE == bucket_off / ELF_PAGE_SIZE {
                ELF_PAGE_SIZE
            } else {
                4
            };
            self.read_cached_or_page_window(
                &mut windows,
                bucket_off,
                4,
                gh_end,
                bucket_window,
                &mut bbuf,
            )?;
            let mut idx = u32::from_le_bytes(bbuf);
            if idx < symoffset {
                return None;
            }

            let name_bytes = name.as_bytes();
            let mut name_buf = vec![0u8; name_bytes.len().checked_add(1)?];
            let mut sym_buf = [0u8; ELF64_SYM_SIZE];
            let mut cbuf = [0u8; 4];

            for _ in 0..4096 {
                if u64::from(idx) >= num_syms {
                    return None;
                }
                let chain_off = chains_off
                    .checked_add(u64::from(idx.checked_sub(symoffset)?).checked_mul(4)?)?;
                if chain_off.checked_add(4)? > gh_end {
                    return None;
                }
                self.read_cached_or_page_window(
                    &mut windows,
                    chain_off,
                    4,
                    gh_end,
                    MAX_GNU_HASH_CHAIN_BATCH_BYTES,
                    &mut cbuf,
                )?;
                let chain = u32::from_le_bytes(cbuf);
                if (chain | 1) == (h | 1) {
                    let sym_off = sym_off_base
                        .checked_add(u64::from(idx).checked_mul(ELF64_SYM_SIZE as u64)?)?;
                    self.read_cached_or_page_window(
                        &mut windows,
                        sym_off,
                        ELF64_SYM_SIZE,
                        sym_seg_end,
                        ELF64_SYM_SIZE as u64,
                        &mut sym_buf,
                    )?;
                    let st_name = u32_le(&sym_buf, 0)?;
                    let st_shndx = u16_le(&sym_buf, 6)?;
                    if st_shndx != 0 {
                        let s_off = dynstr_off.checked_add(u64::from(st_name))?;
                        let s_end = s_off.checked_add(name_buf.len() as u64)?;
                        if s_end <= dynstr_end
                            && self
                                .read_cached_or_page_window(
                                    &mut windows,
                                    s_off,
                                    name_buf.len(),
                                    dynstr_end,
                                    name_buf.len() as u64,
                                    &mut name_buf,
                                )
                                .is_some()
                            && &name_buf[..name_bytes.len()] == name_bytes
                            && name_buf[name_bytes.len()] == 0
                        {
                            let st_value = u64_le(&sym_buf, 8)?;
                            let st_size = u64_le(&sym_buf, 16)?;
                            return Some((st_value, st_size));
                        }
                    }
                }
                if (chain & 1) != 0 {
                    return None;
                }
                idx = idx.checked_add(1)?;
            }
            None
        }

        #[cfg(test)]
        fn read_load_phdrs(&self) -> Option<Vec<Phdr>> {
            if usize::from(self.phentsize) != ELF64_PHDR_SIZE
                || self.phnum == 0
                || usize::from(self.phnum) > MAX_PHNUM
            {
                return None;
            }
            let bytes = pread_vec(
                &self.file,
                self.file_len,
                self.phoff,
                usize::from(self.phnum).checked_mul(ELF64_PHDR_SIZE)?,
            )?;
            let mut out = Vec::new();
            for chunk in bytes.as_chunks::<ELF64_PHDR_SIZE>().0 {
                let p_type = u32_le(chunk, 0)?;
                if p_type == PT_LOAD {
                    out.push(Phdr {
                        p_type,
                        p_flags: u32_le(chunk, 4)?,
                        offset: u64_le(chunk, 8)?,
                        vaddr: u64_le(chunk, 16)?,
                        filesz: u64_le(chunk, 32)?,
                    });
                }
            }
            Some(out)
        }

        /// Look up an exported dynamic symbol by name using `.gnu.hash` via
        /// same-4 KiB-page coalesced `pread` calls (zero extra resident pages).
        #[cfg(test)]
        fn lookup_gnu_hash_symbol(&self, name: &str) -> Option<(u64, u64)> {
            let gh_sh = self.find_section_by_type(SHT_GNU_HASH)?;
            let dynsym_sh = self.find_section_by_type(SHT_DYNSYM)?;
            let dynstr_sh = *self.shdrs.get(usize::try_from(dynsym_sh.link).ok()?)?;
            if dynsym_sh.entsize != ELF64_SYM_SIZE as u64 || gh_sh.size < 16 {
                return None;
            }
            let num_syms = dynsym_sh.size / ELF64_SYM_SIZE as u64;
            let gh_end = gh_sh.offset.checked_add(gh_sh.size)?;
            let dynsym_end = dynsym_sh.offset.checked_add(dynsym_sh.size)?;
            let dynstr_end = dynstr_sh.offset.checked_add(dynstr_sh.size)?;
            if gh_end > self.file_len || dynsym_end > self.file_len || dynstr_end > self.file_len {
                return None;
            }

            let mut windows: Vec<(u64, Vec<u8>)> = Vec::new();
            let mut hdr = [0u8; 16];
            self.read_cached_or_page_window(
                &mut windows,
                gh_sh.offset,
                16,
                gh_end,
                ELF_PAGE_SIZE,
                &mut hdr,
            )?;
            let nbuckets = u32_le(&hdr, 0)?;
            let symoffset = u32_le(&hdr, 4)?;
            let bloom_size = u32_le(&hdr, 8)?;
            if nbuckets == 0 || bloom_size == 0 {
                return None;
            }

            let h = gnu_hash(name.as_bytes());
            let buckets_off = gh_sh
                .offset
                .checked_add(16)?
                .checked_add(u64::from(bloom_size).checked_mul(8)?)?;
            let chains_off = buckets_off.checked_add(u64::from(nbuckets).checked_mul(4)?)?;
            if chains_off > gh_end {
                return None;
            }

            let bucket_off = buckets_off.checked_add(u64::from(h % nbuckets).checked_mul(4)?)?;
            let mut bbuf = [0u8; 4];
            self.read_cached_or_page_window(
                &mut windows,
                bucket_off,
                4,
                gh_end,
                ELF_PAGE_SIZE,
                &mut bbuf,
            )?;
            let mut idx = u32::from_le_bytes(bbuf);
            if idx < symoffset {
                return None;
            }

            let name_bytes = name.as_bytes();
            let mut name_buf = vec![0u8; name_bytes.len().checked_add(1)?];
            let mut sym_buf = [0u8; ELF64_SYM_SIZE];
            let mut cbuf = [0u8; 4];

            for _ in 0..4096 {
                if u64::from(idx) >= num_syms {
                    return None;
                }
                let chain_off = chains_off
                    .checked_add(u64::from(idx.checked_sub(symoffset)?).checked_mul(4)?)?;
                if chain_off.checked_add(4)? > gh_end {
                    return None;
                }
                self.read_cached_or_page_window(
                    &mut windows,
                    chain_off,
                    4,
                    gh_end,
                    ELF_PAGE_SIZE,
                    &mut cbuf,
                )?;
                let chain = u32::from_le_bytes(cbuf);
                if (chain | 1) == (h | 1) {
                    let sym_off = dynsym_sh
                        .offset
                        .checked_add(u64::from(idx).checked_mul(ELF64_SYM_SIZE as u64)?)?;
                    self.read_cached_or_page_window(
                        &mut windows,
                        sym_off,
                        ELF64_SYM_SIZE,
                        dynsym_end,
                        ELF_PAGE_SIZE,
                        &mut sym_buf,
                    )?;
                    let st_name = u32_le(&sym_buf, 0)?;
                    let st_shndx = u16_le(&sym_buf, 6)?;
                    if st_shndx != 0 {
                        let s_off = dynstr_sh.offset.checked_add(u64::from(st_name))?;
                        let s_end = s_off.checked_add(name_buf.len() as u64)?;
                        if s_end <= dynstr_end
                            && self
                                .read_cached_or_page_window(
                                    &mut windows,
                                    s_off,
                                    name_buf.len(),
                                    dynstr_end,
                                    ELF_PAGE_SIZE,
                                    &mut name_buf,
                                )
                                .is_some()
                            && &name_buf[..name_bytes.len()] == name_bytes
                            && name_buf[name_bytes.len()] == 0
                        {
                            let st_value = u64_le(&sym_buf, 8)?;
                            let st_size = u64_le(&sym_buf, 16)?;
                            return Some((st_value, st_size));
                        }
                    }
                }
                if (chain & 1) != 0 {
                    return None;
                }
                idx = idx.checked_add(1)?;
            }
            None
        }
    }

    fn gnu_hash(name: &[u8]) -> u32 {
        let mut h: u32 = 5381;
        for &b in name {
            h = h.wrapping_mul(33).wrapping_add(u32::from(b));
        }
        h
    }

    fn vaddr_to_offset(phdrs: &[Phdr], va: u64, len: u64) -> Option<u64> {
        let end = va.checked_add(len)?;
        for p in phdrs {
            if p.p_type != PT_LOAD {
                continue;
            }
            let seg_end = p.vaddr.checked_add(p.filesz)?;
            if va >= p.vaddr && end <= seg_end {
                return p.offset.checked_add(va - p.vaddr);
            }
        }
        None
    }

    fn vaddr_to_offset_and_seg_end(phdrs: &[Phdr], va: u64) -> Option<(u64, u64)> {
        for p in phdrs {
            if p.p_type != PT_LOAD {
                continue;
            }
            let seg_end_va = p.vaddr.checked_add(p.filesz)?;
            if va >= p.vaddr && va < seg_end_va {
                let off = p.offset.checked_add(va - p.vaddr)?;
                let seg_end_off = p.offset.checked_add(p.filesz)?;
                return Some((off, seg_end_off));
            }
        }
        None
    }

    fn is_lower_hex(b: u8) -> bool {
        b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
    }

    fn parse_digits_u32(s: &str) -> Option<u32> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u32>().ok()
    }

    fn parse_three_part_semver(s: &str) -> Option<(u32, u32, u32)> {
        let mut it = s.split('.');
        let a = parse_digits_u32(it.next()?)?;
        let b = parse_digits_u32(it.next()?)?;
        let c = parse_digits_u32(it.next()?)?;
        if it.next().is_some() {
            return None;
        }
        Some((a, b, c))
    }

    fn is_valid_date(s: &str) -> bool {
        let b = s.as_bytes();
        b.len() == 10
            && b[4] == b'-'
            && b[7] == b'-'
            && b[0..4].iter().all(u8::is_ascii_digit)
            && b[5..7].iter().all(u8::is_ascii_digit)
            && b[8..10].iter().all(u8::is_ascii_digit)
    }

    fn parse_pkg_version_str(v: &str) -> Option<PkgVersion<'_>> {
        let (semver, rest) = v.split_once(" (")?;
        let inner = rest.strip_suffix(')')?;
        let (short_hash, date) = inner.split_once(' ')?;
        if short_hash.len() != 9 || !short_hash.bytes().all(is_lower_hex) || !is_valid_date(date) {
            return None;
        }
        Some(PkgVersion {
            semver,
            short_hash,
            date,
        })
    }

    /// Find `version = "..."` inside a TOML `[pkg.<name>]` section in `text`.
    fn extract_pkg_version_from_slice<'a>(text: &'a str, header: &str) -> Option<PkgVersion<'a>> {
        let mut in_section = false;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') {
                if in_section {
                    return None;
                }
                if trimmed == header {
                    in_section = true;
                }
                continue;
            }
            if !in_section {
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("version") {
                let rest = rest.trim_start();
                let Some(rest) = rest.strip_prefix('=') else {
                    continue;
                };
                let rest = rest.trim();
                let quoted = rest.strip_prefix('"')?.strip_suffix('"')?;
                return parse_pkg_version_str(quoted);
            }
        }
        None
    }

    /// Fast byte-level `[pkg.<name>]` section lookup that avoids validating
    /// UTF-8 or splitting lines over unrelated manifest content, falling back
    /// to [`extract_pkg_version_from_slice`] when non-standard whitespace is used.
    fn extract_pkg_version_from_bytes(
        bytes: &[u8],
        header: &str,
        drop_partial_first_line: bool,
    ) -> Option<(String, String, String)> {
        let start = if drop_partial_first_line {
            bytes.iter().position(|&b| b == b'\n').map_or(0, |i| i + 1)
        } else {
            0
        };
        let slice = bytes.get(start..)?;
        let hb = header.as_bytes();
        if let Some(first) = hb.first().copied() {
            let mut pos = 0usize;
            while pos + hb.len() <= slice.len() {
                let Some(rel) =
                    super::super::exec::find_byte(&slice[pos..=slice.len() - hb.len()], first)
                else {
                    break;
                };
                pos += rel;
                if &slice[pos..pos + hb.len()] == hb {
                    // Check that `header` is the only non-whitespace token on its line.
                    let line_start = slice[..pos]
                        .iter()
                        .rposition(|&b| b == b'\n')
                        .map_or(0, |i| i + 1);
                    let line_end = slice[pos + hb.len()..]
                        .iter()
                        .position(|&b| b == b'\n')
                        .map_or(slice.len(), |i| pos + hb.len() + i);
                    let before_ok = slice[line_start..pos]
                        .iter()
                        .all(|&b| b == b' ' || b == b'\t');
                    let after_ok = slice[pos + hb.len()..line_end]
                        .iter()
                        .all(|&b| b == b' ' || b == b'\t' || b == b'\r');
                    if before_ok && after_ok {
                        // Only parse from `line_start` through the end of this
                        // section (at most 4 KiB to find the `version = "..."` line).
                        let sec_end = (line_start + 4096).min(slice.len());
                        let mut sec_bytes = &slice[line_start..sec_end];
                        while !sec_bytes.is_empty() && std::str::from_utf8(sec_bytes).is_err() {
                            sec_bytes = &sec_bytes[..sec_bytes.len() - 1];
                        }
                        if let Ok(sec_text) = std::str::from_utf8(sec_bytes)
                            && let Some(p) = extract_pkg_version_from_slice(sec_text, header)
                        {
                            return Some((
                                p.semver.to_owned(),
                                p.short_hash.to_owned(),
                                p.date.to_owned(),
                            ));
                        }
                    }
                }
                pos += 1;
            }
        }
        None
    }

    type ManifestVersionTuple = (String, String, String, String, String, String);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ManifestRustcTier {
        SmallFile,
        Step1,
        LegacyTail,
        NearEofTail,
        UpperTail,
        FullFallback,
    }

    fn manifest_step1_tail_range(len: u64) -> Option<(u64, usize)> {
        if len <= MANIFEST_TAIL_INITIAL as u64 {
            return None;
        }
        let band_start = (len - MANIFEST_TAIL_SKIP_BYTES - MANIFEST_TAIL_BAND_INITIAL as u64)
            & !(ELF_PAGE_SIZE - 1);
        let band_end = (band_start + MANIFEST_TAIL_BAND_INITIAL as u64).min(len);
        let band_len = usize::try_from(band_end - band_start).ok()?;
        Some((band_start, band_len))
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn read_manifest_versions(
        manifest_path: &Path,
    ) -> Option<(ManifestVersionTuple, StatFingerprint)> {
        let (versions, stat, _) = read_manifest_versions_with_tier(manifest_path)?;
        Some((versions, stat))
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn read_manifest_versions_with_tier(
        manifest_path: &Path,
    ) -> Option<(ManifestVersionTuple, StatFingerprint, ManifestRustcTier)> {
        let (file, stat) = open_regular_file_no_symlink_no_fadvise(manifest_path)?;
        read_manifest_versions_from_open(&file, stat)
    }

    fn read_manifest_versions_from_open(
        file: &File,
        stat: StatFingerprint,
    ) -> Option<(ManifestVersionTuple, StatFingerprint, ManifestRustcTier)> {
        let len = stat.size;
        if !(64..=MAX_MANIFEST_BYTES).contains(&len) {
            return None;
        }

        // `[pkg.cargo]` sits at byte offset ~44 of `multirust-channel-manifest.toml`.
        // Start with a 4 KiB head read and widen fail-closed to 32 KiB -> full file.
        let mut head_read = usize::try_from(len.min(MANIFEST_HEAD_INITIAL as u64)).ok()?;
        let head = pread_vec(file, len, 0, head_read)?;
        let mut cargo_ver = extract_pkg_version_from_bytes(&head, "[pkg.cargo]", false);
        if cargo_ver.is_none() && (head_read as u64) < len {
            let widen_len = usize::try_from(len.min(MANIFEST_HEAD_WIDEN as u64)).ok()?;
            if widen_len > head_read {
                let extra_start = head_read.saturating_sub(MANIFEST_BAND_OVERLAP);
                let extra = pread_vec(file, len, extra_start as u64, widen_len - extra_start)?;
                cargo_ver = extract_pkg_version_from_bytes(&extra, "[pkg.cargo]", extra_start > 0);
                head_read = widen_len;
            }
        }

        // `[pkg.rustc]` sits ~65.5–66.0 KiB from EOF on modern official
        // manifests (1.95–1.101) and ~44.8 KiB from EOF on legacy 1.83
        // (`[pkg.rustc-dev]`, `[pkg.rustc-docs]`, and `[pkg.rustfmt-preview]`
        // occupy the trailing ~40–60 KiB). On manifests > 80 KiB, probe the
        // narrow 12 KiB Step 1 sub-band `[EOF - 72 KiB .. EOF - 60 KiB]` first,
        // then widen fail-closed:
        //   Step 2a (`LegacyTail`): `[EOF - 60 KiB - overlap .. EOF - 40 KiB]`
        //   Step 2b (`NearEofTail`): `[EOF - 40 KiB - overlap .. EOF]`
        //   Step 2c (`UpperTail`): `[EOF - 256 KiB .. EOF - 72 KiB + overlap]`
        //   Step 3 (`FullFallback`): full file.
        let mut rustc_tier = ManifestRustcTier::SmallFile;
        let mut rustc_ver = if head_read as u64 == len {
            extract_pkg_version_from_bytes(&head, "[pkg.rustc]", false)
        } else if len <= MANIFEST_TAIL_INITIAL as u64 {
            extract_pkg_version_from_bytes(&head, "[pkg.rustc]", false).or_else(|| {
                let tail_off = (head_read as u64).saturating_sub(MANIFEST_BAND_OVERLAP as u64);
                let tail_len = usize::try_from(len - tail_off).ok()?;
                let tail = pread_vec(file, len, tail_off, tail_len)?;
                extract_pkg_version_from_bytes(&tail, "[pkg.rustc]", tail_off > 0)
            })
        } else {
            let (band_start, band_len) = manifest_step1_tail_range(len)?;
            let band_end = band_start + band_len as u64;
            let band = pread_vec(file, len, band_start, band_len)?;
            let mut found = extract_pkg_version_from_bytes(&band, "[pkg.rustc]", band_start > 0);
            if found.is_some() {
                rustc_tier = ManifestRustcTier::Step1;
            }
            let legacy_end = len - MANIFEST_TAIL_LEGACY_SKIP_BYTES;
            if found.is_none() && band_end < legacy_end {
                // Step 2a: `[EOF - 60 KiB - overlap .. EOF - 40 KiB]` for
                // legacy manifests (e.g. Rust 1.83 at ~44.8 KiB from EOF).
                let legacy_off = band_end.saturating_sub(MANIFEST_BAND_OVERLAP as u64);
                let legacy_len = usize::try_from(legacy_end - legacy_off).ok()?;
                let legacy = pread_vec(file, len, legacy_off, legacy_len)?;
                found = extract_pkg_version_from_bytes(&legacy, "[pkg.rustc]", legacy_off > 0);
                if found.is_some() {
                    rustc_tier = ManifestRustcTier::LegacyTail;
                }
            }
            if found.is_none() {
                // Step 2b: trailing `[EOF - 40 KiB - overlap .. EOF]` for
                // manifests whose `[pkg.rustc]` sits closer to EOF.
                let tail_off = legacy_end.saturating_sub(MANIFEST_BAND_OVERLAP as u64);
                let tail_len = usize::try_from(len - tail_off).ok()?;
                let tail = pread_vec(file, len, tail_off, tail_len)?;
                found = extract_pkg_version_from_bytes(&tail, "[pkg.rustc]", tail_off > 0);
                if found.is_some() {
                    rustc_tier = ManifestRustcTier::NearEofTail;
                }
            }
            if found.is_none() && band_start > 0 {
                // Step 2c: widened upper tail `[EOF - 256 KiB .. band_start + overlap]`.
                let widen_off = len.saturating_sub(MANIFEST_TAIL_WIDEN as u64);
                if widen_off < band_start {
                    let upper_end = (band_start + MANIFEST_BAND_OVERLAP as u64).min(len);
                    let upper_len = usize::try_from(upper_end - widen_off).ok()?;
                    let upper = pread_vec(file, len, widen_off, upper_len)?;
                    found = extract_pkg_version_from_bytes(&upper, "[pkg.rustc]", widen_off > 0);
                    if found.is_some() {
                        rustc_tier = ManifestRustcTier::UpperTail;
                    }
                }
            }
            found
        };

        if cargo_ver.is_none() || rustc_ver.is_none() {
            // Full-file fallback if a manifest orders sections differently.
            let full = pread_vec(file, len, 0, usize::try_from(len).ok()?)?;
            let text = std::str::from_utf8(&full).ok()?;
            if cargo_ver.is_none() {
                let c = extract_pkg_version_from_slice(text, "[pkg.cargo]")?;
                cargo_ver = Some((
                    c.semver.to_owned(),
                    c.short_hash.to_owned(),
                    c.date.to_owned(),
                ));
            }
            if rustc_ver.is_none() {
                let r = extract_pkg_version_from_slice(text, "[pkg.rustc]")?;
                rustc_ver = Some((
                    r.semver.to_owned(),
                    r.short_hash.to_owned(),
                    r.date.to_owned(),
                ));
                rustc_tier = ManifestRustcTier::FullFallback;
            }
        }

        let (cargo, rustc) = (cargo_ver?, rustc_ver?);
        Some((
            (cargo.0, cargo.1, cargo.2, rustc.0, rustc.1, rustc.2),
            stat,
            rustc_tier,
        ))
    }

    fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() {
            return true;
        }
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    /// Scan `slice` for every 40-byte lowercase-hex commit hash starting with
    /// the 9-byte `needle`, using baseline x86_64 SSE2 two-byte prefix
    /// filtering (`needle[0]` at `i` and `needle[8]` at `i + 8`) plus `u64`
    /// exact prefix matching. Returns `false` immediately if two distinct
    /// 40-hex candidates are observed (fail closed).
    fn scan_cargo_commit_hash_slice(
        slice: &[u8],
        needle: &[u8; 9],
        found: &mut Option<[u8; 40]>,
    ) -> bool {
        if slice.len() < 40 {
            return true;
        }
        let max_start = slice.len() - 40;
        let needle_u64 = u64::from_le_bytes(needle[0..8].try_into().unwrap());
        let first_b = needle[0];
        let last_b = needle[8];
        let mut i = 0usize;

        {
            use std::arch::x86_64::{
                _mm_and_si128, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
            };
            let ptr = slice.as_ptr();
            // SAFETY: SSE2 is baseline on `target_arch = "x86_64"`. Loop
            // invariant `i + 15 <= max_start = slice.len() - 40` guarantees
            // `i + 24 <= slice.len() - 16 < slice.len()`, so both 16-byte
            // unaligned loads at `ptr.add(i)` and `ptr.add(i + 8)` are strictly
            // in-bounds, and every set bit `pos = i + bit <= max_start` gives
            // `pos + 40 <= slice.len()`.
            unsafe {
                let v_first = _mm_set1_epi8(first_b as i8);
                let v_last = _mm_set1_epi8(last_b as i8);
                while i + 15 <= max_start {
                    let v0 = _mm_loadu_si128(ptr.add(i).cast());
                    let v8 = _mm_loadu_si128(ptr.add(i + 8).cast());
                    let eq = _mm_and_si128(_mm_cmpeq_epi8(v0, v_first), _mm_cmpeq_epi8(v8, v_last));
                    let mut mask = _mm_movemask_epi8(eq) as u32;
                    while mask != 0 {
                        let bit = mask.trailing_zeros() as usize;
                        mask &= mask - 1;
                        let pos = i + bit;
                        if u64::from_le_bytes(slice[pos..pos + 8].try_into().unwrap()) == needle_u64
                            && slice[pos + 9..pos + 40].iter().all(|&b| is_lower_hex(b))
                        {
                            let cand: [u8; 40] = slice[pos..pos + 40].try_into().unwrap();
                            match found {
                                None => *found = Some(cand),
                                Some(prev) if prev == &cand => {}
                                Some(_) => return false,
                            }
                        }
                    }
                    i += 16;
                }
            }
        }

        while i <= max_start {
            if slice[i] == first_b
                && slice[i + 8] == last_b
                && u64::from_le_bytes(slice[i..i + 8].try_into().unwrap()) == needle_u64
                && slice[i + 9..i + 40].iter().all(|&b| is_lower_hex(b))
            {
                let cand: [u8; 40] = slice[i..i + 40].try_into().unwrap();
                match found {
                    None => *found = Some(cand),
                    Some(prev) if prev == &cand => {}
                    Some(_) => return false,
                }
            }
            i += 1;
        }
        true
    }

    /// Compute the page-aligned `(rel_offset, len)` primary band inside
    /// `cargo`'s `.rodata` where the `cargo` crate's embedded 40-hex commit
    /// hash lives (~24–30% into `.rodata` across official Rust 1.83–1.101
    /// builds). Small sections (`<= CARGO_RODATA_FULL_THRESHOLD`) are scanned
    /// in full in one read.
    fn cargo_rodata_primary_band(rodata_size: u64) -> Option<(u64, usize)> {
        if !(40..=MAX_CARGO_RODATA_BYTES).contains(&rodata_size) {
            return None;
        }
        if rodata_size <= CARGO_RODATA_FULL_THRESHOLD {
            return Some((0, usize::try_from(rodata_size).ok()?));
        }
        let raw_start = (rodata_size * CARGO_RODATA_BAND_START_PCT) / 100;
        let raw_end = (rodata_size * CARGO_RODATA_BAND_END_PCT) / 100;
        let mut start = raw_start & !(CARGO_RODATA_PAGE_SIZE - 1);
        let mut end =
            (raw_end.saturating_add(CARGO_RODATA_PAGE_SIZE - 1)) & !(CARGO_RODATA_PAGE_SIZE - 1);
        end = end.min(rodata_size);
        if end.saturating_sub(start) > CARGO_RODATA_BAND_MAX_BYTES {
            let mid = (raw_start + raw_end) / 2;
            start =
                mid.saturating_sub(CARGO_RODATA_BAND_MAX_BYTES / 2) & !(CARGO_RODATA_PAGE_SIZE - 1);
            end = (start + CARGO_RODATA_BAND_MAX_BYTES).min(rodata_size);
        }
        if end.saturating_sub(start) < 40 {
            return Some((
                0,
                usize::try_from(rodata_size.min(CARGO_RODATA_BAND_MAX_BYTES)).ok()?,
            ));
        }
        Some((start, usize::try_from(end - start).ok()?))
    }

    /// Compute the tight single-page (`<= 4 KiB`, file-page-aligned) Step 1
    /// sub-band inside [`cargo_rodata_primary_band`] targeting the empirical
    /// `cargo` crate commit-hash offset across official Rust 1.83–1.101 Linux
    /// x86_64 builds.
    fn cargo_rodata_step1_band_for_offset(
        rodata_offset: u64,
        rodata_size: u64,
    ) -> Option<(u64, usize)> {
        let (band_start, band_len) = cargo_rodata_primary_band(rodata_size)?;
        let band_len_u64 = band_len as u64;
        if rodata_size <= CARGO_RODATA_FULL_THRESHOLD || band_len_u64 <= CARGO_RODATA_STEP_BYTES {
            return Some((band_start, band_len));
        }
        let band_end = band_start.checked_add(band_len_u64)?;
        let target_center = if rodata_size >= 2466 * 1024 {
            (rodata_size * 7) / 100 + 534 * 1024
        } else if rodata_size >= 1536 * 1024 {
            (rodata_size / 4).saturating_add(91 * 1024)
        } else {
            band_start + (band_end - band_start) / 2
        };
        let clamped_center = target_center.clamp(band_start, band_end.saturating_sub(1));
        let abs_target = rodata_offset.checked_add(clamped_center)?;
        let abs_page_start = abs_target & !(CARGO_RODATA_PAGE_SIZE - 1);
        let abs_band_start = rodata_offset.checked_add(band_start)?;
        let abs_band_end = rodata_offset.checked_add(band_end)?;
        let abs_start = abs_page_start.max(abs_band_start);
        let abs_end = abs_page_start
            .checked_add(CARGO_RODATA_STEP_BYTES)?
            .min(abs_band_end);
        let rel_start = abs_start.checked_sub(rodata_offset)?;
        let len = usize::try_from(abs_end.checked_sub(abs_start)?).ok()?;
        if len < 40 {
            let max_start = band_end.saturating_sub(CARGO_RODATA_STEP_BYTES);
            let start = clamped_center.min(max_start);
            let end = (start + CARGO_RODATA_STEP_BYTES).min(band_end);
            return Some((start, usize::try_from(end - start).ok()?));
        }
        Some((rel_start, len))
    }

    #[cfg(test)]
    fn cargo_rodata_step1_band(rodata_size: u64) -> Option<(u64, usize)> {
        cargo_rodata_step1_band_for_offset(0, rodata_size)
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum CargoRodataTier {
        Step1,
        PrimaryExpanded,
        FullSectionFallback,
    }

    /// Scan `rodata[range_start..range_end]` in bounded `RODATA_CHUNK_BYTES`
    /// chunks with a 39-byte carry overlap so every 40-byte window in the
    /// range is visited without re-reading bytes. Returns `Some(true)` if the
    /// range is consistent, `Some(false)` if two distinct 40-hex candidates
    /// were observed (fail closed), or `None` on bounds/I/O error.
    fn scan_cargo_rodata_range(
        elf: &Elf64,
        rodata: Shdr,
        range_start: u64,
        range_end: u64,
        needle: &[u8; 9],
        found: &mut Option<[u8; 40]>,
    ) -> Option<bool> {
        if range_end <= range_start || range_end - range_start < 40 {
            return Some(true);
        }
        const CARRY: usize = 39;
        let total = range_end - range_start;
        let alloc_len = usize::try_from(total.min(RODATA_CHUNK_BYTES as u64)).ok()? + CARRY;
        let mut buf = vec![0u8; alloc_len];
        let mut carry = 0usize;
        let mut pos = range_start;

        while pos < range_end {
            let to_read = usize::try_from((range_end - pos).min(RODATA_CHUNK_BYTES as u64)).ok()?;
            pread_exact(
                &elf.file,
                rodata.offset.checked_add(pos)?,
                &mut buf[carry..carry + to_read],
            )?;
            let valid_len = carry + to_read;
            if !scan_cargo_commit_hash_slice(&buf[..valid_len], needle, found) {
                return Some(false);
            }
            pos += to_read as u64;
            if pos < range_end {
                let keep = valid_len.min(CARRY);
                buf.copy_within(valid_len - keep..valid_len, 0);
                carry = keep;
            }
        }
        Some(true)
    }

    /// Scan `cargo`'s `.rodata` for a unique 40-hex lowercase commit hash
    /// starting with `short_hash`, starting with the tight `<= 24 KiB`
    /// Step 1 sub-band, then progressively expanding outward in `128 KiB`
    /// rings (`64 KiB` left + `64 KiB` right with 39-byte boundary overlaps)
    /// across the primary band, and finally falling back fail-closed to a
    /// full-section prefix + suffix uniqueness check if the primary band misses.
    fn find_unique_cargo_commit_hash_with_band(
        elf: &Elf64,
        rodata: Shdr,
        short_hash: &str,
        pre_read_band: Option<(u64, &[u8])>,
    ) -> Option<(String, CargoRodataTier)> {
        if rodata.size < 40
            || rodata.size > MAX_CARGO_RODATA_BYTES
            || rodata.offset.checked_add(rodata.size)? > elf.file_len
        {
            return None;
        }
        let needle: &[u8; 9] = short_hash.as_bytes().try_into().ok()?;
        let (primary_start, primary_len) = cargo_rodata_primary_band(rodata.size)?;
        let primary_end = primary_start.checked_add(primary_len as u64)?;
        if primary_end > rodata.size {
            return None;
        }
        let (step1_start, step1_len) = match pre_read_band {
            Some((s, b)) => (s, b.len()),
            None => cargo_rodata_step1_band_for_offset(rodata.offset, rodata.size)?,
        };
        let step1_end = step1_start.checked_add(step1_len as u64)?;
        if step1_end > rodata.size {
            return None;
        }

        let mut found: Option<[u8; 40]> = None;
        match pre_read_band {
            Some((_, band_buf)) => {
                if !scan_cargo_commit_hash_slice(band_buf, needle, &mut found) {
                    return None;
                }
            }
            None => {
                if !scan_cargo_rodata_range(
                    elf,
                    rodata,
                    step1_start,
                    step1_end,
                    needle,
                    &mut found,
                )? {
                    return None;
                }
            }
        }

        if let Some(bytes) = found {
            return std::str::from_utf8(&bytes)
                .ok()
                .map(|s| (s.to_owned(), CargoRodataTier::Step1));
        }

        // Step 1 missed: expand outward in progressive `<= 128 KiB` rings
        // (`64 KiB` left + `64 KiB` right) until `[primary_start, primary_end]`
        // is covered, scanning both wings of each ring so ambiguity across
        // wings fails closed immediately, with 39-byte boundary overlaps so
        // straddling hashes cannot be missed.
        const CARRY: u64 = 39;
        let expand_lo = primary_start.min(step1_start);
        let expand_hi = primary_end.max(step1_end);
        let mut covered_start = step1_start;
        let mut covered_end = step1_end;

        while covered_start > expand_lo || covered_end < expand_hi {
            let next_start = covered_start
                .saturating_sub(CARGO_RODATA_EXPAND_HALF_BYTES)
                .max(expand_lo);
            let next_end = covered_end
                .saturating_add(CARGO_RODATA_EXPAND_HALF_BYTES)
                .min(expand_hi);

            if next_start < covered_start {
                let left_end = covered_start.saturating_add(CARRY).min(rodata.size);
                if !scan_cargo_rodata_range(elf, rodata, next_start, left_end, needle, &mut found)?
                {
                    return None;
                }
            }
            if next_end > covered_end {
                let right_start = covered_end.saturating_sub(CARRY);
                if !scan_cargo_rodata_range(elf, rodata, right_start, next_end, needle, &mut found)?
                {
                    return None;
                }
            }
            covered_start = next_start;
            covered_end = next_end;

            if let Some(bytes) = found {
                return std::str::from_utf8(&bytes)
                    .ok()
                    .map(|s| (s.to_owned(), CargoRodataTier::PrimaryExpanded));
            }
        }

        // Primary band missed: fail-closed full-section fallback over the
        // uninspected prefix and suffix with 39-byte boundary overlap so a
        // 40-byte hash straddling either band edge cannot be missed.
        if covered_start > 0 {
            let prefix_end = covered_start.saturating_add(CARRY).min(rodata.size);
            if !scan_cargo_rodata_range(elf, rodata, 0, prefix_end, needle, &mut found)? {
                return None;
            }
        }
        if covered_end < rodata.size {
            let suffix_start = covered_end.saturating_sub(CARRY);
            if !scan_cargo_rodata_range(elf, rodata, suffix_start, rodata.size, needle, &mut found)?
            {
                return None;
            }
        }

        let bytes = found?;
        std::str::from_utf8(&bytes)
            .ok()
            .map(|s| (s.to_owned(), CargoRodataTier::FullSectionFallback))
    }

    #[cfg(test)]
    fn find_unique_cargo_commit_hash(
        elf: &Elf64,
        rodata: Shdr,
        short_hash: &str,
    ) -> Option<String> {
        find_unique_cargo_commit_hash_with_band(elf, rodata, short_hash, None).map(|(h, _)| h)
    }

    /// Scan a `.bolt.org.rodata` / `.rodata` buffer for every
    /// `/rustc/<40-hex>/` starting with `short_hash`, using baseline x86_64
    /// SSE2 two-byte filtering (`b'r'` at `+1` and `short_hash[8]` at `+15`)
    /// plus dual `u64` verification of the exact 16-byte `/rustc/<9-hex>`
    /// prefix. Returns `false` immediately if two distinct 40-hex candidates
    /// are observed (fail closed).
    fn scan_rustc_commit_hash_slice_into(
        buf: &[u8],
        short_bytes: &[u8; 9],
        found: &mut Option<[u8; 40]>,
    ) -> bool {
        // `/rustc/` (7) + 40 hex + `/` (1) = 48 bytes.
        if buf.len() < 48 {
            return true;
        }
        let mut prefix16 = [0u8; 16];
        prefix16[..7].copy_from_slice(b"/rustc/");
        prefix16[7..16].copy_from_slice(short_bytes);
        let p0 = u64::from_le_bytes(prefix16[0..8].try_into().unwrap());
        let p1 = u64::from_le_bytes(prefix16[8..16].try_into().unwrap());
        let b_last = short_bytes[8];
        let max_start = buf.len() - 48;

        let mut i = 0usize;

        {
            use std::arch::x86_64::{
                _mm_and_si128, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
            };
            let ptr = buf.as_ptr();
            // SAFETY: SSE2 is baseline on `target_arch = "x86_64"`. Loop
            // invariant `i + 15 <= max_start = buf.len() - 48` guarantees
            // `i + 31 <= buf.len() - 32 < buf.len()`, so both 16-byte unaligned
            // loads at `ptr.add(i + 1)` and `ptr.add(i + 15)` are strictly
            // in-bounds, and every set bit `pos = i + bit <= max_start` gives
            // `pos + 48 <= buf.len()`.
            unsafe {
                let v_r = _mm_set1_epi8(b'r' as i8);
                let v_last = _mm_set1_epi8(b_last as i8);
                while i + 15 <= max_start {
                    let v1 = _mm_loadu_si128(ptr.add(i + 1).cast());
                    let v15 = _mm_loadu_si128(ptr.add(i + 15).cast());
                    let eq = _mm_and_si128(_mm_cmpeq_epi8(v1, v_r), _mm_cmpeq_epi8(v15, v_last));
                    let mut mask = _mm_movemask_epi8(eq) as u32;
                    while mask != 0 {
                        let bit = mask.trailing_zeros() as usize;
                        mask &= mask - 1;
                        let pos = i + bit;
                        if buf[pos + 47] == b'/'
                            && u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap()) == p0
                            && u64::from_le_bytes(buf[pos + 8..pos + 16].try_into().unwrap()) == p1
                            && buf[pos + 16..pos + 47].iter().all(|&b| is_lower_hex(b))
                        {
                            let cand: [u8; 40] = buf[pos + 7..pos + 47].try_into().unwrap();
                            match found {
                                None => *found = Some(cand),
                                Some(prev) if prev == &cand => {}
                                Some(_) => return false,
                            }
                        }
                    }
                    i += 16;
                }
            }
        }

        while i <= max_start {
            if buf[i + 1] == b'r'
                && buf[i + 15] == b_last
                && buf[i + 47] == b'/'
                && u64::from_le_bytes(buf[i..i + 8].try_into().unwrap()) == p0
                && u64::from_le_bytes(buf[i + 8..i + 16].try_into().unwrap()) == p1
                && buf[i + 16..i + 47].iter().all(|&b| is_lower_hex(b))
            {
                let cand: [u8; 40] = buf[i + 7..i + 47].try_into().unwrap();
                match found {
                    None => *found = Some(cand),
                    Some(prev) if prev == &cand => {}
                    Some(_) => return false,
                }
            }
            i += 1;
        }
        true
    }

    #[cfg(test)]
    fn scan_rustc_commit_hash_slice(buf: &[u8], short_hash: &str) -> Option<String> {
        let short_bytes: &[u8; 9] = short_hash.as_bytes().try_into().ok()?;
        let mut found = None;
        if !scan_rustc_commit_hash_slice_into(buf, short_bytes, &mut found) {
            return None;
        }
        let bytes = found?;
        std::str::from_utf8(&bytes).ok().map(str::to_owned)
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum DriverRodataTier {
        Step1,
        Step2,
        Step3,
    }

    /// Clamp `librustc_driver` Step 1 `.bolt.org.rodata` / `.rodata` read to
    /// the remainder of the first 4 KiB file page when at least 1 KiB remains
    /// in that page so modern builds (where `/rustc/<40>/` sits at relative
    /// offset `0..256`) fault only 1 evicted ELF page instead of 5.
    fn driver_rodata_step1_len(rodata: Shdr, max_scan: usize) -> usize {
        let base = max_scan.min(DRIVER_RODATA_STEP1_BYTES);
        let rem_in_page = (ELF_PAGE_SIZE - (rodata.offset & (ELF_PAGE_SIZE - 1))) as usize;
        if rem_in_page >= 1024 {
            base.min(rem_in_page)
        } else {
            base
        }
    }

    /// Progressively scan `librustc_driver`'s `.bolt.org.rodata` / `.rodata`
    /// in stepped sub-bands (`<= 4 KiB` single page -> `+64 KiB` -> remaining
    /// up to `512 KiB`) with 47-byte carry overlap so `/rustc/<40-hex>/`
    /// strings straddling step boundaries are never missed and bytes are never
    /// re-read. Fails closed (`None`, triggering live `rustc -vV`) on
    /// ambiguity or miss past `512 KiB`.
    fn find_unique_rustc_commit_hash_progressive(
        elf: &Elf64,
        rodata: Shdr,
        short_hash: &str,
        pre_read_step1: Option<&[u8]>,
    ) -> Option<(String, DriverRodataTier)> {
        if rodata.size < 48 || rodata.offset.checked_add(rodata.size)? > elf.file_len {
            return None;
        }
        let short_bytes: &[u8; 9] = short_hash.as_bytes().try_into().ok()?;
        let max_scan = usize::try_from(rodata.size.min(DRIVER_RODATA_SCAN_BYTES as u64)).ok()?;
        if max_scan < 48 {
            return None;
        }
        let step1_len = match pre_read_step1 {
            Some(buf) => buf.len().min(max_scan),
            None => driver_rodata_step1_len(rodata, max_scan),
        };
        if step1_len == 0 {
            return None;
        }

        const CARRY: usize = 47;
        let mut found: Option<[u8; 40]> = None;
        let mut carry_buf = [0u8; CARRY];
        let mut carry_len: usize;

        match pre_read_step1 {
            Some(buf) => {
                let slice = &buf[..step1_len];
                if !scan_rustc_commit_hash_slice_into(slice, short_bytes, &mut found) {
                    return None;
                }
                carry_len = slice.len().min(CARRY);
                carry_buf[..carry_len].copy_from_slice(&slice[slice.len() - carry_len..]);
            }
            None => {
                let slice = pread_vec(&elf.file, elf.file_len, rodata.offset, step1_len)?;
                if !scan_rustc_commit_hash_slice_into(&slice, short_bytes, &mut found) {
                    return None;
                }
                carry_len = slice.len().min(CARRY);
                carry_buf[..carry_len].copy_from_slice(&slice[slice.len() - carry_len..]);
            }
        }

        if let Some(bytes) = found {
            return std::str::from_utf8(&bytes)
                .ok()
                .map(|s| (s.to_owned(), DriverRodataTier::Step1));
        }

        let step2_end = max_scan.min(step1_len.saturating_add(DRIVER_RODATA_STEP2_BYTES));
        let steps = [
            (step1_len, step2_end, DriverRodataTier::Step2),
            (step2_end, max_scan, DriverRodataTier::Step3),
        ];

        for (start, end, tier) in steps {
            if end <= start {
                continue;
            }
            let to_read = end - start;
            let mut buf = vec![0u8; carry_len + to_read];
            buf[..carry_len].copy_from_slice(&carry_buf[..carry_len]);
            pread_exact(
                &elf.file,
                rodata.offset.checked_add(start as u64)?,
                &mut buf[carry_len..],
            )?;
            if !scan_rustc_commit_hash_slice_into(&buf, short_bytes, &mut found) {
                return None;
            }
            if let Some(bytes) = found {
                return std::str::from_utf8(&bytes)
                    .ok()
                    .map(|s| (s.to_owned(), tier));
            }
            carry_len = buf.len().min(CARRY);
            carry_buf[..carry_len].copy_from_slice(&buf[buf.len() - carry_len..]);
        }

        None
    }

    /// Decode the exact x86_64 machine-code body of `LLVMGetVersion`
    /// (`void LLVMGetVersion(unsigned *Major, unsigned *Minor, unsigned *Patch)`):
    ///
    /// ```text
    /// 48 85 ff 74 06 c7 07 <major:u32 LE>   ; test rdi,rdi; je +6; mov dword [rdi], major
    /// 48 85 f6 74 06 c7 06 <minor:u32 LE>   ; test rsi,rsi; je +6; mov dword [rsi], minor
    /// 48 85 d2 74 06 c7 02 <patch:u32 LE>   ; test rdx,rdx; je +6; mov dword [rdx], patch
    /// c3                                    ; ret
    /// ```
    ///
    /// Fails closed (`None`) on any divergence.
    pub(super) fn decode_llvm_get_version_x86_64(code: &[u8]) -> Option<(u32, u32, u32)> {
        if code.len() < 34 {
            return None;
        }
        if code[0..7] != [0x48, 0x85, 0xff, 0x74, 0x06, 0xc7, 0x07] {
            return None;
        }
        if code[11..18] != [0x48, 0x85, 0xf6, 0x74, 0x06, 0xc7, 0x06] {
            return None;
        }
        if code[22..29] != [0x48, 0x85, 0xd2, 0x74, 0x06, 0xc7, 0x02] {
            return None;
        }
        if code[33] != 0xc3 {
            return None;
        }
        let major = u32_le(code, 7)?;
        let minor = u32_le(code, 18)?;
        let patch = u32_le(code, 29)?;
        Some((major, minor, patch))
    }

    fn is_single_filename(name: &str) -> bool {
        !name.is_empty() && !name.contains(['/', '\\', '\0']) && name != "." && name != ".."
    }

    fn parse_llvm_needed_name<'a>(needed: &'a str, release: &str) -> Option<(u32, u32, &'a str)> {
        if !is_single_filename(needed) {
            return None;
        }
        let rest = needed.strip_prefix("libLLVM.so.")?;
        let suffix = format!("-rust-{release}-stable");
        let mm = rest.strip_suffix(&suffix)?;
        let (maj_s, min_s) = mm.split_once('.')?;
        let major = parse_digits_u32(maj_s)?;
        let minor = parse_digits_u32(min_s)?;
        Some((major, minor, needed))
    }

    /// Parse LLVM's unique static producer string
    /// `\0<expected_maj>.<expected_min>.<patch>-rust-<release>-stable <40-hex>\0`
    /// from a bounded `.data` slice. Fails closed (`None`) if absent, malformed,
    /// or if two distinct patch numbers appear.
    fn parse_unique_llvm_producer_patch(
        buf: &[u8],
        expected_maj: u32,
        expected_min: u32,
        release: &str,
    ) -> Option<u32> {
        let prefix = format!("{expected_maj}.{expected_min}.");
        let suffix = format!("-rust-{release}-stable ");
        let prefix_b = prefix.as_bytes();
        let suffix_b = suffix.as_bytes();
        let min_len = 1 + prefix_b.len() + 1 + suffix_b.len() + 40 + 1;
        if buf.len() < min_len {
            return None;
        }
        let mut found: Option<u32> = None;
        let mut pos = 0usize;
        while pos + suffix_b.len() + 41 <= buf.len() {
            let Some(rel) = buf[pos..]
                .windows(suffix_b.len())
                .position(|w| w == suffix_b)
            else {
                break;
            };
            let suf_start = pos + rel;
            let rev_start = suf_start + suffix_b.len();
            pos = suf_start + 1;
            if rev_start + 41 > buf.len() {
                break;
            }
            if buf[rev_start + 40] != 0
                || !buf[rev_start..rev_start + 40]
                    .iter()
                    .all(|&b| is_lower_hex(b))
            {
                continue;
            }
            // Scan backwards up to 4 ASCII digits for `<patch>` preceded by `\0<M>.<m>.`.
            let mut pat_start = suf_start;
            while pat_start > 0 && suf_start - pat_start < 4 && buf[pat_start - 1].is_ascii_digit()
            {
                pat_start -= 1;
            }
            if pat_start == suf_start
                || pat_start < prefix_b.len() + 1
                || (suf_start - pat_start > 1 && buf[pat_start] == b'0')
            {
                continue;
            }
            let pre_start = pat_start - prefix_b.len();
            if buf[pre_start - 1] != 0 || &buf[pre_start..pat_start] != prefix_b {
                continue;
            }
            let pat_str = std::str::from_utf8(&buf[pat_start..suf_start]).ok()?;
            let Some(patch) = parse_digits_u32(pat_str) else {
                continue;
            };
            match found {
                None => found = Some(patch),
                Some(prev) if prev == patch => {}
                Some(_) => return None,
            }
        }
        found
    }

    /// Sorted `rustc --print cfg` output (no extra flags, `RUSTC_BOOTSTRAP`
    /// unset) empirically verified byte-for-byte on official Linux
    /// `x86_64-unknown-linux-gnu` releases 1.83.0, 1.95.0, and 1.96.0.
    const PLAIN_CFG_LINUX_X86_64_V1: &[&str] = &[
        "debug_assertions",
        "panic=\"unwind\"",
        "target_abi=\"\"",
        "target_arch=\"x86_64\"",
        "target_endian=\"little\"",
        "target_env=\"gnu\"",
        "target_family=\"unix\"",
        "target_feature=\"fxsr\"",
        "target_feature=\"sse\"",
        "target_feature=\"sse2\"",
        "target_has_atomic=\"16\"",
        "target_has_atomic=\"32\"",
        "target_has_atomic=\"64\"",
        "target_has_atomic=\"8\"",
        "target_has_atomic=\"ptr\"",
        "target_os=\"linux\"",
        "target_pointer_width=\"64\"",
        "target_vendor=\"unknown\"",
        "unix",
    ];

    /// Sorted `rustc --print cfg` output (no extra flags, `RUSTC_BOOTSTRAP`
    /// unset) empirically verified byte-for-byte on official Linux
    /// `x86_64-unknown-linux-gnu` releases 1.97.0 through 1.101.0 (which
    /// stabilized `target_has_atomic_primitive_alignment`).
    const PLAIN_CFG_LINUX_X86_64_V2: &[&str] = &[
        "debug_assertions",
        "panic=\"unwind\"",
        "target_abi=\"\"",
        "target_arch=\"x86_64\"",
        "target_endian=\"little\"",
        "target_env=\"gnu\"",
        "target_family=\"unix\"",
        "target_feature=\"fxsr\"",
        "target_feature=\"sse\"",
        "target_feature=\"sse2\"",
        "target_has_atomic=\"16\"",
        "target_has_atomic=\"32\"",
        "target_has_atomic=\"64\"",
        "target_has_atomic=\"8\"",
        "target_has_atomic=\"ptr\"",
        "target_has_atomic_primitive_alignment=\"16\"",
        "target_has_atomic_primitive_alignment=\"32\"",
        "target_has_atomic_primitive_alignment=\"64\"",
        "target_has_atomic_primitive_alignment=\"8\"",
        "target_has_atomic_primitive_alignment=\"ptr\"",
        "target_os=\"linux\"",
        "target_pointer_width=\"64\"",
        "target_vendor=\"unknown\"",
        "unix",
    ];

    /// Exact `(release, 40-hex commit_hash)` lookup for plain Linux
    /// `x86_64-unknown-linux-gnu` `rustc --print cfg` output. Returns `None`
    /// (failing closed to spawning `rustc --print sysroot --print cfg`) for any
    /// release/commit not empirically verified here, so future Rust releases
    /// that stabilize new `cfg` entries never diverge.
    pub(super) fn verified_linux_x86_64_plain_cfg(
        host: &str,
        release: &str,
        rustc_commit_hash: &str,
    ) -> Option<Vec<String>> {
        if host != "x86_64-unknown-linux-gnu" {
            return None;
        }
        let table = match (release, rustc_commit_hash) {
            ("1.83.0", "90b35a6239c3d8bdabc530a6a0816f7ff89a0aaf")
            | ("1.95.0", "59807616e1fa2540724bfbac14d7976d7e4a3860")
            | ("1.96.0", "ac68faa20c58cbccd01ee7208bf3b6e93a7d7f96") => PLAIN_CFG_LINUX_X86_64_V1,
            ("1.97.0", "2d8144b7880597b6e6d3dfd63a9a9efae3f533d3")
            | ("1.98.0", "88d9e12ae178fab0fb5cc050a94da85685d449ea")
            | ("1.99.0", "b940084d7eb6a299eb4bfeb8e34901bc051e7ac4")
            | ("1.100.0", "0ef1bc386059596dada8fb65b50425aab2ea637a")
            | ("1.101.0", "4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25") => PLAIN_CFG_LINUX_X86_64_V2,
            _ => return None,
        };
        Some(table.iter().map(|&s| s.to_owned()).collect())
    }

    /// Extract the lowercase hex short commit hash from an ELF `.comment`
    /// section containing `"rustc version <ver> (<short_hex> <date>)"`.
    /// Used so the `librustc_driver` worker can scan `.rodata` immediately
    /// without blocking on `multirust-channel-manifest.toml`; the caller
    /// fail-closed cross-checks that this matches `manifest.rustc_stamp` and
    /// `manifest.rshort` after joining.
    fn parse_rustc_comment_short_hash(comment: &[u8]) -> Option<String> {
        const PREFIX: &[u8] = b"rustc version ";
        let pos = comment.windows(PREFIX.len()).position(|w| w == PREFIX)?;
        let tail = &comment[pos + PREFIX.len()..];
        let open = tail.iter().position(|&b| b == b'(')?;
        let after_open = &tail[open + 1..];
        let sp = after_open.iter().position(|&b| b == b' ')?;
        let short = &after_open[..sp];
        if !(7..=16).contains(&short.len())
            || !short
                .iter()
                .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        std::str::from_utf8(short).ok().map(str::to_owned)
    }

    /// Open `lib_dir` once with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` and
    /// collect its [`StatFingerprint`] (reusing any wave-cached directory stat
    /// to elide `fstat`), handing the open fd directly to `openat` for both
    /// `librustc_driver` and `libLLVM` with zero `getdents64` syscalls.
    fn open_lib_dir_and_stat(lib_dir: &Path) -> Option<(StatFingerprint, File)> {
        let dir_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(lib_dir)
            .ok()?;
        let fd = dir_file.as_raw_fd();
        let pre = super::super::lookup_wave_stamp_dir(lib_dir);
        let had_pre = pre.is_some();
        let lib_dir_stat = super::super::fstat_fd_with_mode_or_prestat(fd, pre, libc::S_IFDIR)?;
        if !had_pre {
            super::super::seed_wave_stamp_lstat(
                lib_dir,
                super::super::WaveStampLstat::Dir(lib_dir_stat.clone()),
            );
        }
        Some((lib_dir_stat, dir_file))
    }

    #[cfg(test)]
    type LlvmDirScan = (StatFingerprint, Option<(u32, u32, String)>, File);

    /// Open `lib_dir` once with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, collect
    /// its [`StatFingerprint`] via `fstat`, and scan directory entries directly
    /// with `SYS_getdents64` (zero `fcntl`s, zero separate `statx(lib_dir)`) to
    /// speculatively locate the unique `libLLVM.so.*-rust-<rver>-stable` entry.
    #[cfg(test)]
    fn scan_lib_dir_for_llvm_and_stat(lib_dir: &Path, rver: &str) -> Option<LlvmDirScan> {
        let dir_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(lib_dir)
            .ok()?;
        let fd = dir_file.as_raw_fd();
        let pre = super::super::lookup_wave_stamp_dir(lib_dir);
        let had_pre = pre.is_some();
        let lib_dir_stat = super::super::fstat_fd_with_mode_or_prestat(fd, pre, libc::S_IFDIR)?;
        if !had_pre {
            super::super::seed_wave_stamp_lstat(
                lib_dir,
                super::super::WaveStampLstat::Dir(lib_dir_stat.clone()),
            );
        }

        let mut llvm_cand: Option<(u32, u32, String)> = None;
        let mut multiple = false;
        let mut aligned_buf = std::mem::MaybeUninit::<[u64; 8192]>::uninit();
        let buf_ptr = aligned_buf.as_mut_ptr().cast::<u8>();
        let buf_len = std::mem::size_of::<[u64; 8192]>();
        loop {
            // SAFETY: `fd` is a valid open directory fd owned by `dir_file` and
            // `[buf_ptr, buf_ptr + buf_len)` is a writable 64 KiB buffer.
            let n = unsafe { libc::syscall(libc::SYS_getdents64, fd, buf_ptr, buf_len) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                llvm_cand = None;
                break;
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
                    llvm_cand = None;
                    multiple = true;
                    break;
                }
                let raw_name = &buf[pos + 19..pos + reclen];
                if let Some(nul) = raw_name.iter().position(|&b| b == 0)
                    && let Ok(name_str) = std::str::from_utf8(&raw_name[..nul])
                    && let Some((maj, min, _)) = parse_llvm_needed_name(name_str, rver)
                {
                    if llvm_cand.is_some() {
                        multiple = true;
                        llvm_cand = None;
                        break;
                    }
                    llvm_cand = Some((maj, min, name_str.to_owned()));
                }
                pos += reclen;
            }
            if multiple {
                break;
            }
        }
        Some((lib_dir_stat, llvm_cand, dir_file))
    }

    pub(super) fn inspect_with_proof(
        sysroot: &Utf8Path,
        toolchain_name: &str,
        host: &str,
        precomputed: Option<&PrecomputedDirStats>,
    ) -> Option<DirectVersionsCacheEntry> {
        let host_suffix = format!("-{host}");
        if !sysroot.is_absolute() || !toolchain_name.ends_with(&host_suffix) {
            return None;
        }
        let key: InspectDirectKey = (
            sysroot.to_owned(),
            toolchain_name.to_owned(),
            host.to_owned(),
        );
        if let Some(cached) = inspected_direct_versions_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
        {
            if now_unix_timespec().is_some_and(|now| proof_is_stable_for_cache(&cached.proof, now))
                && verify_direct_versions_proof(
                    &cached.proof,
                    sysroot,
                    toolchain_name,
                    host,
                    precomputed,
                )
            {
                return Some(cached);
            }
            inspected_direct_versions_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
        }

        inspect_direct_single_flight().run_or_wait(key.clone(), || {
            let entry = inspect_with_proof_uncached(sysroot, toolchain_name, host, precomputed);
            if let Some(ref e) = entry
                && now_unix_timespec().is_some_and(|now| proof_is_stable_for_cache(&e.proof, now))
            {
                let mut guard = inspected_direct_versions_cache()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if guard.len() >= MAX_MEM_DIRECT_VERSIONS_ENTRIES && !guard.contains_key(&key) {
                    guard.clear();
                }
                guard.insert(key.clone(), e.clone());
            }
            entry
        })
    }

    type InspectDirectKey = (Utf8PathBuf, String, String);

    fn inspected_direct_versions_cache()
    -> &'static Mutex<FxHashMap<InspectDirectKey, DirectVersionsCacheEntry>> {
        static CACHE: OnceLock<Mutex<FxHashMap<InspectDirectKey, DirectVersionsCacheEntry>>> =
            OnceLock::new();
        CACHE.get_or_init(|| Mutex::new(FxHashMap::default()))
    }

    fn proof_is_stable_for_cache(p: &DirectVersionsProof, now: (i64, u32)) -> bool {
        stat_is_stable_for_cache(&p.sysroot_stat, now)
            && stat_is_stable_for_cache(&p.bin_dir_stat, now)
            && stat_is_stable_for_cache(&p.lib_dir_stat, now)
            && stat_is_stable_for_cache(&p.rustlib_dir_stat, now)
            && stat_is_stable_for_cache(&p.manifest_stat, now)
            && stat_is_stable_for_cache(&p.cargo_stat, now)
            && stat_is_stable_for_cache(&p.rustc_stat, now)
            && stat_is_stable_for_cache(&p.driver_stat, now)
            && stat_is_stable_for_cache(&p.llvm_stat, now)
            && stat_is_stable_for_cache(&p.manifest_rustc_stat, now)
            && stat_is_stable_for_cache(&p.manifest_cargo_stat, now)
            && p.rustlib_host_lib_stat
                .as_ref()
                .is_none_or(|st| stat_is_stable_for_cache(st, now))
    }

    enum InspectFlightState {
        Running,
        Ready(Option<Box<DirectVersionsCacheEntry>>),
        Aborted,
    }

    type InspectFlightSlot = std::sync::Arc<(Mutex<InspectFlightState>, Condvar)>;

    struct InspectSingleFlight {
        inflight: Mutex<FxHashMap<InspectDirectKey, InspectFlightSlot>>,
    }

    impl InspectSingleFlight {
        fn new() -> Self {
            Self {
                inflight: Mutex::new(FxHashMap::default()),
            }
        }

        fn run_or_wait(
            &self,
            key: InspectDirectKey,
            compute: impl FnOnce() -> Option<DirectVersionsCacheEntry>,
        ) -> Option<DirectVersionsCacheEntry> {
            let waiter = {
                let mut guard = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(slot) = guard.get(&key) {
                    Some(std::sync::Arc::clone(slot))
                } else {
                    guard.insert(
                        key.clone(),
                        std::sync::Arc::new((
                            Mutex::new(InspectFlightState::Running),
                            Condvar::new(),
                        )),
                    );
                    None
                }
            };
            if let Some(slot) = waiter {
                let (m, cv) = &*slot;
                let mut state = m.lock().unwrap_or_else(|e| e.into_inner());
                while matches!(*state, InspectFlightState::Running) {
                    state = cv.wait(state).unwrap_or_else(|e| e.into_inner());
                }
                if let InspectFlightState::Ready(val) = &*state {
                    return val.as_deref().cloned();
                }
                drop(state);
                return compute();
            }

            struct Cleanup<'a> {
                sf: &'a InspectSingleFlight,
                key: InspectDirectKey,
                completed: bool,
            }
            impl Cleanup<'_> {
                fn finish(
                    mut self,
                    value: Option<DirectVersionsCacheEntry>,
                ) -> Option<DirectVersionsCacheEntry> {
                    self.completed = true;
                    let slot = {
                        let mut guard = self.sf.inflight.lock().unwrap_or_else(|e| e.into_inner());
                        guard.remove(&self.key)
                    };
                    if let Some(slot) = slot
                        && std::sync::Arc::strong_count(&slot) > 1
                    {
                        let (m, cv) = &*slot;
                        let mut state = m.lock().unwrap_or_else(|e| e.into_inner());
                        *state = InspectFlightState::Ready(value.clone().map(Box::new));
                        drop(state);
                        cv.notify_all();
                    }
                    value
                }
            }
            impl Drop for Cleanup<'_> {
                fn drop(&mut self) {
                    if self.completed {
                        return;
                    }
                    let slot = {
                        let mut guard = self.sf.inflight.lock().unwrap_or_else(|e| e.into_inner());
                        guard.remove(&self.key)
                    };
                    if let Some(slot) = slot
                        && std::sync::Arc::strong_count(&slot) > 1
                    {
                        let (m, cv) = &*slot;
                        let mut state = m.lock().unwrap_or_else(|e| e.into_inner());
                        *state = InspectFlightState::Aborted;
                        drop(state);
                        cv.notify_all();
                    }
                }
            }
            let cleanup = Cleanup {
                sf: self,
                key,
                completed: false,
            };
            let value = compute();
            cleanup.finish(value)
        }
    }

    fn inspect_direct_single_flight() -> &'static InspectSingleFlight {
        static SF: OnceLock<InspectSingleFlight> = OnceLock::new();
        SF.get_or_init(InspectSingleFlight::new)
    }

    /// Probe `bin/cargo`'s `.comment` stamp and unique 40-hex commit hash
    /// using only ELF program headers (`ehdr + phdrs` inside page 0), skipping
    /// the section-header table completely on standard rustup toolchains.
    /// Returns `Some(commit_hash)` on verified hit, or `None` to fall back
    /// fail-closed to full `shdrs` + `.shstrtab` inspection on the same fd.
    fn try_cargo_commit_hash_from_phdrs(
        elf: &Elf64,
        rustc_stamp: &str,
        short_hash: &str,
    ) -> Option<String> {
        let needle: &[u8; 9] = short_hash.as_bytes().try_into().ok()?;
        let load0 = elf.load_phdrs.iter().find(|p| p.p_flags == PF_R)?;
        let load0_end = load0.offset.checked_add(load0.filesz)?;
        if load0.filesz < 40 || load0_end > elf.file_len {
            return None;
        }
        let comment_off = elf
            .load_phdrs
            .iter()
            .filter_map(|p| p.offset.checked_add(p.filesz))
            .max()?;
        if comment_off >= elf.file_len {
            return None;
        }
        let page_rem = ELF_PAGE_SIZE - (comment_off & (ELF_PAGE_SIZE - 1));
        let want_comment = if page_rem >= (rustc_stamp.len() as u64).saturating_add(32) {
            page_rem.min(256)
        } else {
            256
        };
        let comment_len = usize::try_from((elf.file_len - comment_off).min(want_comment)).ok()?;
        if comment_len < rustc_stamp.len() {
            return None;
        }
        let est_rel = if load0.filesz >= 6_800_000 {
            load0.filesz.checked_mul(162)? / 1000 + 1_142_000
        } else {
            load0.filesz.checked_mul(4424)? / 10_000
        };
        let est = load0.offset.checked_add(est_rel)?;
        let band_off = (est & !(ELF_PAGE_SIZE - 1)).max(load0.offset);
        if band_off >= load0_end {
            return None;
        }
        let band_len = usize::try_from(ELF_PAGE_SIZE.min(load0_end - band_off)).ok()?;
        if band_len < 40 {
            return None;
        }
        let (cargo_comment, band_buf) = match (
            slice_in_window(0, &elf.head, comment_off, comment_len),
            slice_in_window(0, &elf.head, band_off, band_len),
        ) {
            (Some(c), Some(b)) => (c.to_vec(), b.to_vec()),
            (Some(c), None) => (
                c.to_vec(),
                pread_vec(&elf.file, elf.file_len, band_off, band_len)?,
            ),
            (None, Some(b)) => (
                pread_vec(&elf.file, elf.file_len, comment_off, comment_len)?,
                b.to_vec(),
            ),
            (None, None) => pread_two_coalesced_if_same_pages(
                &elf.file,
                elf.file_len,
                comment_off,
                comment_len,
                band_off,
                band_len,
            )?,
        };
        if !bytes_contain(&cargo_comment, rustc_stamp.as_bytes()) {
            return None;
        }
        let mut found: Option<[u8; 40]> = None;
        if !scan_cargo_commit_hash_slice(&band_buf, needle, &mut found) {
            return None;
        }
        let bytes = found?;
        std::str::from_utf8(&bytes).ok().map(str::to_owned)
    }

    fn inspect_cargo_elf_for_commit_hash(
        cargo_path: &Path,
        cargo_pre_stat: Option<StatFingerprint>,
        rustc_stamp: &str,
        short_hash: &str,
    ) -> Option<(String, StatFingerprint)> {
        let phdr_elf =
            Elf64::open_phdrs_with_prestat(cargo_path, CARGO_HEAD_BYTES, cargo_pre_stat)?;
        if let Some(hash) = try_cargo_commit_hash_from_phdrs(&phdr_elf, rustc_stamp, short_hash) {
            return Some((hash, phdr_elf.stat));
        }
        let cargo_elf = phdr_elf.into_shdrs(false)?;
        let (comment_sh, rodata, used_fast) = match cargo_elf.find_cargo_comment_and_rodata_fast() {
            Some((c, r)) => (c, r, true),
            None => (
                cargo_elf.find_section_by_name(".comment")?,
                cargo_elf.find_section_by_name(".rodata")?,
                false,
            ),
        };
        let (band_start, band_len) =
            cargo_rodata_step1_band_for_offset(rodata.offset, rodata.size)?;
        let band_off = rodata.offset.checked_add(band_start)?;
        let comment_len = usize::try_from(comment_sh.size).ok()?;
        if comment_len > MAX_COMMENT_BYTES {
            return None;
        }
        let (cargo_comment, band_buf) = pread_two_coalesced_if_same_pages(
            &cargo_elf.file,
            cargo_elf.file_len,
            comment_sh.offset,
            comment_len,
            band_off,
            band_len,
        )?;
        if bytes_contain(&cargo_comment, rustc_stamp.as_bytes())
            && let Some((hash, _)) = find_unique_cargo_commit_hash_with_band(
                &cargo_elf,
                rodata,
                short_hash,
                Some((band_start, &band_buf)),
            )
        {
            Some((hash, cargo_elf.stat))
        } else {
            if !used_fast {
                return None;
            }
            let ref_comment = cargo_elf.read_comment()?;
            if !bytes_contain(&ref_comment, rustc_stamp.as_bytes()) {
                return None;
            }
            let ref_rodata = cargo_elf.find_section_by_name(".rodata")?;
            let (hash, _) =
                find_unique_cargo_commit_hash_with_band(&cargo_elf, ref_rodata, short_hash, None)?;
            Some((hash, cargo_elf.stat))
        }
    }

    fn inspect_with_proof_uncached(
        sysroot: &Utf8Path,
        toolchain_name: &str,
        host: &str,
        precomputed: Option<&PrecomputedDirStats>,
    ) -> Option<DirectVersionsCacheEntry> {
        let host_suffix = format!("-{host}");
        if !sysroot.is_absolute() || !toolchain_name.ends_with(&host_suffix) {
            return None;
        }
        let bin_dir = sysroot.join("bin");
        let lib_dir = sysroot.join("lib");
        let rustlib = lib_dir.join("rustlib");
        let manifest_path = rustlib.join("multirust-channel-manifest.toml");
        let cargo_path = bin_dir.join("cargo");
        let rustc_path = bin_dir.join("rustc");

        // Inline single-thread inspection across all 5 toolchain files,
        // avoiding two short-lived OS thread spawns (`2× clone3` + `2× getrandom`
        // + `ManifestLatch` futex/condvar), reusing one open `lib/` dir-fd for
        // `rustlib` verification, `rustlib/multirust-channel-manifest.toml`,
        // `librustc_driver`, `libLLVM`, and the three trailing `rustlib/` stat
        // proofs while staying strictly within the 18-page (`[3, 5, 7, 3]`)
        // `mincore(2)` budget:
        // 1) `lib/` (`open` + wave-shared `fstat`) + `rustlib` non-symlink proof
        //    + `rustlib/multirust-channel-manifest.toml` (`openat(lib_fd)`, 2p)
        // 2) `bin/rustc` (3p) -> `driver_name`
        // 3) `librustc_driver` (7p, `openat(lib_fd)`) + `libLLVM` (3p, `openat(lib_fd)`)
        // 4) trailing `rustlib/*` `fstatat(lib_fd)` proofs (wave-shared)
        // 5) `bin/cargo` (5p)
        let (lib_dir_stat, lib_dir_file) = open_lib_dir_and_stat(lib_dir.as_std_path())?;
        let rustlib_dir_stat = match precomputed {
            Some(p) => p.rustlib_dir_stat.clone(),
            None => match super::super::stat_stamp_path_shared_at_fd(
                lib_dir_file.as_raw_fd(),
                "rustlib",
                rustlib.as_std_path(),
            ) {
                super::super::WaveStampLstat::Dir(fp) => fp,
                _ => return None,
            },
        };

        let (m, manifest_stat) = {
            let manifest_pre_stat =
                super::super::lookup_wave_stamp_regular_file(manifest_path.as_std_path());
            let (manifest_file, manifest_open_stat) = open_regular_rel_at_no_symlink_with_prestat(
                lib_dir_file.as_raw_fd(),
                "rustlib/multirust-channel-manifest.toml",
                manifest_path.as_std_path(),
                false,
                manifest_pre_stat,
            )?;
            let ((cver, cshort, cdate, rver, rshort, rdate), manifest_stat, _) =
                read_manifest_versions_from_open(&manifest_file, manifest_open_stat)?;
            drop(manifest_file);
            let (rmaj, rmin, rpat) = parse_three_part_semver(&rver)?;
            let (cmaj, cmin, cpat) = parse_three_part_semver(&cver)?;
            if rmaj != 1 || cmaj != 0 || cmin != rmin.checked_add(1)? || cpat != rpat {
                return None;
            }
            let rustc_stamp = format!("rustc version {rver} ({rshort} {rdate})");
            (
                ManifestData {
                    cshort,
                    cdate,
                    rver,
                    rshort,
                    rdate,
                    rustc_stamp,
                },
                manifest_stat,
            )
        };

        let rustc_pre_stat = precomputed
            .and_then(|p| p.rustc_stat.clone())
            .or_else(|| super::super::lookup_wave_stamp_regular_file(rustc_path.as_std_path()));
        let rustc_elf = Elf64::open_phdrs_with_prestat(
            rustc_path.as_std_path(),
            RUSTC_HEAD_BYTES,
            rustc_pre_stat,
        )?;
        let (rustc_needed, rustc_runpath) = rustc_elf.read_dynamic_from_phdrs()?;
        if rustc_runpath.as_deref() != Some("$ORIGIN/../lib") {
            return None;
        }
        let mut drivers = rustc_needed
            .iter()
            .filter(|n| n.starts_with("librustc_driver-") && n.ends_with(".so"));
        let driver_name = drivers.next()?.clone();
        if drivers.next().is_some() || !is_single_filename(&driver_name) {
            return None;
        }
        let rustc_stat = rustc_elf.stat;
        drop(rustc_elf.file);

        let driver_path = lib_dir.join(&driver_name);
        let driver_pre_stat =
            super::super::lookup_wave_stamp_regular_file(driver_path.as_std_path());
        let driver_elf = Elf64::open_shdrs_at_with_prestat(
            lib_dir_file.as_raw_fd(),
            &driver_name,
            driver_path.as_std_path(),
            true,
            driver_pre_stat,
        )?;
        let comment_sh = driver_elf.find_section_by_name(".comment")?;
        let rodata_sh = driver_elf
            .find_section_by_name(".bolt.org.rodata")
            .or_else(|| driver_elf.find_section_by_name(".rodata"))?;
        let max_scan = usize::try_from(rodata_sh.size.min(DRIVER_RODATA_SCAN_BYTES as u64)).ok()?;
        let step1_len = driver_rodata_step1_len(rodata_sh, max_scan);
        if step1_len < 48 {
            return None;
        }
        let comment_len = usize::try_from(comment_sh.size).ok()?;
        if comment_len > MAX_COMMENT_BYTES {
            return None;
        }
        let (dyn_sh, str_sh) = driver_elf.dynamic_sections()?;
        let dyn_len = usize::try_from(dyn_sh.size).ok()?;
        if dyn_len > MAX_DYNAMIC_BYTES {
            return None;
        }
        let dyn_abuts_comment_or_rodata =
            pages_overlap_or_abut(dyn_sh.offset, dyn_len, comment_sh.offset, comment_len)
                || pages_overlap_or_abut(dyn_sh.offset, dyn_len, rodata_sh.offset, step1_len);
        let (driver_needed, driver_runpath, driver_comment, step1_buf) =
            if dyn_abuts_comment_or_rodata {
                let (dyn_bytes_opt, driver_comment, step1_buf) = driver_elf
                    .read_three_coalesced_cached(
                        Some((dyn_sh.offset, dyn_len)),
                        (comment_sh.offset, comment_len),
                        (rodata_sh.offset, step1_len),
                    )?;
                let dyn_bytes = dyn_bytes_opt?;
                let dyn_plan = Elf64::prepare_dynamic_from_bytes(str_sh, &dyn_bytes)?;
                let (needed, runpath) = driver_elf.finish_dynamic_with_pre_read(dyn_plan, None)?;
                (needed, runpath, driver_comment, step1_buf)
            } else {
                let dyn_plan = driver_elf.prepare_dynamic()?;
                let dyn_req = dyn_plan.prefetch.map(|(off, len, _)| (off, len));
                let dyn_rel_base = dyn_plan.prefetch.map(|(_, _, base)| base);
                let (dyn_batch_buf, driver_comment, step1_buf) = driver_elf
                    .read_three_coalesced_cached(
                        dyn_req,
                        (comment_sh.offset, comment_len),
                        (rodata_sh.offset, step1_len),
                    )?;
                let pre_batch = dyn_rel_base.zip(dyn_batch_buf);
                let (needed, runpath) =
                    driver_elf.finish_dynamic_with_pre_read(dyn_plan, pre_batch)?;
                (needed, runpath, driver_comment, step1_buf)
            };
        if driver_runpath.as_deref() != Some("$ORIGIN/../lib") {
            return None;
        }
        // Fail-closed cross-check between manifest and `librustc_driver` `.comment`.
        if !bytes_contain(&driver_comment, m.rustc_stamp.as_bytes()) {
            return None;
        }
        let driver_comment_short = parse_rustc_comment_short_hash(&driver_comment);
        let rustc_commit_hash = if driver_comment_short.as_deref() == Some(m.rshort.as_str()) {
            find_unique_rustc_commit_hash_progressive(
                &driver_elf,
                rodata_sh,
                &m.rshort,
                Some(&step1_buf),
            )?
            .0
        } else {
            // Fail-closed fallback if `.comment` format was unexpected.
            find_unique_rustc_commit_hash_progressive(&driver_elf, rodata_sh, &m.rshort, None)?.0
        };
        let driver_stat = driver_elf.stat;
        drop(driver_elf.file);

        let mut llvms = driver_needed
            .iter()
            .filter_map(|n| parse_llvm_needed_name(n, &m.rver));
        let (expected_llvm_maj, expected_llvm_min, llvm_name_ref) = llvms.next()?;
        if llvms.next().is_some() {
            return None;
        }
        let llvm_name = llvm_name_ref.to_owned();

        // Reuse the open `lib_dir_file` directly for the exact `DT_NEEDED`
        // `libLLVM` soname via relative `openat(lib_dir_fd, &llvm_name)`.
        let llvm_path = lib_dir.join(&llvm_name);
        let llvm_pre_stat = super::super::lookup_wave_stamp_regular_file(llvm_path.as_std_path());
        let llvm_elf = Elf64::open_phdrs_at_with_prestat(
            lib_dir_file.as_raw_fd(),
            &llvm_name,
            llvm_path.as_std_path(),
            LLVM_HEAD_BYTES,
            llvm_pre_stat,
        )?;
        let pre_page = llvm_elf
            .llvm_data_producer_page_range()
            .and_then(|(off, len)| {
                llvm_elf
                    .slice_cached(off, len)
                    .map(|s| s.to_vec())
                    .or_else(|| pread_vec(&llvm_elf.file, llvm_elf.file_len, off, len))
            });
        let (llvm_maj, llvm_min, llvm_pat) = llvm_elf.read_llvm_version_fast_or_gnu_hash(
            expected_llvm_maj,
            expected_llvm_min,
            &m.rver,
            pre_page.as_deref(),
        )?;
        if llvm_maj != expected_llvm_maj || llvm_min != expected_llvm_min {
            return None;
        }
        let llvm_stat = llvm_elf.stat;
        drop(llvm_elf.file);

        let manifest_rustc_rel = format!("rustlib/manifest-rustc-{host}");
        let manifest_rustc_stat = match super::super::stat_stamp_path_shared_at_fd(
            lib_dir_file.as_raw_fd(),
            &manifest_rustc_rel,
            rustlib.join(format!("manifest-rustc-{host}")).as_std_path(),
        ) {
            super::super::WaveStampLstat::RegularFile(fp) => fp,
            _ => return None,
        };
        let manifest_cargo_rel = format!("rustlib/manifest-cargo-{host}");
        let manifest_cargo_stat = match super::super::stat_stamp_path_shared_at_fd(
            lib_dir_file.as_raw_fd(),
            &manifest_cargo_rel,
            rustlib.join(format!("manifest-cargo-{host}")).as_std_path(),
        ) {
            super::super::WaveStampLstat::RegularFile(fp) => fp,
            _ => return None,
        };
        let rustlib_host_lib_rel = format!("rustlib/{host}/lib");
        let rustlib_host_lib_stat = match super::super::stat_stamp_path_shared_at_fd(
            lib_dir_file.as_raw_fd(),
            &rustlib_host_lib_rel,
            rustlib.join(host).join("lib").as_std_path(),
        ) {
            super::super::WaveStampLstat::Dir(fp) => Some(fp),
            _ => None,
        };
        drop(lib_dir_file);

        let (cargo_commit_hash, cargo_stat) = {
            let cargo_pre_stat = precomputed
                .and_then(|p| p.cargo_stat.clone())
                .or_else(|| super::super::lookup_wave_stamp_regular_file(cargo_path.as_std_path()));
            inspect_cargo_elf_for_commit_hash(
                cargo_path.as_std_path(),
                cargo_pre_stat,
                &m.rustc_stamp,
                &m.cshort,
            )?
        };

        let sysroot_stat = match precomputed {
            Some(p) => p.sysroot_stat.clone(),
            None => stat_dir_no_symlink(sysroot.as_std_path())?,
        };
        let bin_dir_stat = match precomputed {
            Some(p) => p.bin_dir_stat.clone(),
            None => stat_dir_no_symlink(bin_dir.as_std_path())?,
        };

        let plain_cfg = if rustlib_host_lib_stat.is_some() {
            verified_linux_x86_64_plain_cfg(host, &m.rver, &rustc_commit_hash)
        } else {
            None
        };

        let cargo_vv = format!(
            "cargo {} ({} {})\nrelease: {}\ncommit-hash: {cargo_commit_hash}\ncommit-date: {}\nhost: {host}\n",
            m.rver, m.cshort, m.cdate, m.rver, m.cdate
        );
        let rustc_vv = format!(
            "rustc {} ({} {})\nbinary: rustc\ncommit-hash: {rustc_commit_hash}\ncommit-date: {}\nhost: {host}\nrelease: {}\nLLVM version: {llvm_maj}.{llvm_min}.{llvm_pat}\n",
            m.rver, m.rshort, m.rdate, m.rdate, m.rver
        );
        let proof = DirectVersionsProof {
            sysroot: sysroot.to_string(),
            toolchain_name: toolchain_name.to_owned(),
            host: host.to_owned(),
            sysroot_stat,
            bin_dir_stat,
            lib_dir_stat,
            rustlib_dir_stat,
            manifest_path: manifest_path.into_string(),
            manifest_stat,
            manifest_rustc_stat,
            manifest_cargo_stat,
            cargo_path: cargo_path.into_string(),
            cargo_stat,
            rustc_path: rustc_path.into_string(),
            rustc_stat,
            driver_path: lib_dir.join(&driver_name).into_string(),
            driver_name,
            driver_stat,
            llvm_path: lib_dir.join(&llvm_name).into_string(),
            llvm_name,
            llvm_stat,
            rustlib_host_lib_stat,
        };
        if super::super::cargo_wave_active() || super::super::cargo_plan_snapshot_wave_active() {
            let mut batch: Vec<(std::path::PathBuf, super::super::WaveStampLstat)> =
                Vec::with_capacity(10);
            batch.push((
                sysroot.as_std_path().to_path_buf(),
                super::super::WaveStampLstat::Dir(proof.sysroot_stat.clone()),
            ));
            batch.push((
                bin_dir.as_std_path().to_path_buf(),
                super::super::WaveStampLstat::Dir(proof.bin_dir_stat.clone()),
            ));
            batch.push((
                rustlib.as_std_path().to_path_buf(),
                super::super::WaveStampLstat::Dir(proof.rustlib_dir_stat.clone()),
            ));
            batch.push((
                std::path::PathBuf::from(&proof.manifest_path),
                super::super::WaveStampLstat::RegularFile(proof.manifest_stat.clone()),
            ));
            batch.push((
                std::path::PathBuf::from(&proof.cargo_path),
                super::super::WaveStampLstat::RegularFile(proof.cargo_stat.clone()),
            ));
            batch.push((
                std::path::PathBuf::from(&proof.rustc_path),
                super::super::WaveStampLstat::RegularFile(proof.rustc_stat.clone()),
            ));
            batch.push((
                std::path::PathBuf::from(&proof.driver_path),
                super::super::WaveStampLstat::RegularFile(proof.driver_stat.clone()),
            ));
            batch.push((
                std::path::PathBuf::from(&proof.llvm_path),
                super::super::WaveStampLstat::RegularFile(proof.llvm_stat.clone()),
            ));
            super::super::seed_wave_stamp_lstats_batch(&batch);
        }
        Some(DirectVersionsCacheEntry {
            proof,
            versions: DirectVersions {
                cargo_vv,
                rustc_vv,
                plain_cfg,
            },
        })
    }

    const MAX_MEM_DIRECT_VERSIONS_ENTRIES: usize = 32;

    #[derive(Clone)]
    struct MemDirectVersionsEntry {
        cache_path: Utf8PathBuf,
        cache_stat: StatFingerprint,
        entry: DirectVersionsCacheEntry,
    }

    type MemDirectVersionsKey = (Vec<Utf8PathBuf>, String);

    fn mem_direct_versions_cache()
    -> &'static Mutex<FxHashMap<MemDirectVersionsKey, MemDirectVersionsEntry>> {
        static CACHE: OnceLock<Mutex<FxHashMap<MemDirectVersionsKey, MemDirectVersionsEntry>>> =
            OnceLock::new();
        CACHE.get_or_init(|| Mutex::new(FxHashMap::default()))
    }

    fn verify_direct_versions_proof(
        p: &DirectVersionsProof,
        sysroot: &Utf8Path,
        toolchain_name: &str,
        host: &str,
        precomputed: Option<&PrecomputedDirStats>,
    ) -> bool {
        if p.sysroot != sysroot.as_str()
            || p.toolchain_name != toolchain_name
            || p.host != host
            || !is_single_filename(&p.driver_name)
            || !is_single_filename(&p.llvm_name)
        {
            return false;
        }

        let bin_dir = sysroot.join("bin");
        let lib_dir = sysroot.join("lib");
        let rustlib = lib_dir.join("rustlib");
        let manifest_path = rustlib.join("multirust-channel-manifest.toml");
        let cargo_path = bin_dir.join("cargo");
        let rustc_path = bin_dir.join("rustc");
        let driver_path = lib_dir.join(&p.driver_name);
        let llvm_path = lib_dir.join(&p.llvm_name);

        if p.manifest_path != manifest_path.as_str()
            || p.cargo_path != cargo_path.as_str()
            || p.rustc_path != rustc_path.as_str()
            || p.driver_path != driver_path.as_str()
            || p.llvm_path != llvm_path.as_str()
        {
            return false;
        }

        let sysroot_ok = match precomputed {
            Some(pre) => pre.sysroot_stat == p.sysroot_stat,
            None => stat_dir_no_symlink(sysroot.as_std_path()).as_ref() == Some(&p.sysroot_stat),
        };
        let bin_ok = match precomputed {
            Some(pre) => pre.bin_dir_stat == p.bin_dir_stat,
            None => stat_dir_no_symlink(bin_dir.as_std_path()).as_ref() == Some(&p.bin_dir_stat),
        };
        let rustlib_ok = match precomputed {
            Some(pre) => pre.rustlib_dir_stat == p.rustlib_dir_stat,
            None => {
                stat_dir_no_symlink(rustlib.as_std_path()).as_ref() == Some(&p.rustlib_dir_stat)
            }
        };
        let cargo_ok = match precomputed.and_then(|pre| pre.cargo_stat.as_ref()) {
            Some(st) => st == &p.cargo_stat,
            None => {
                stat_regular_file_no_symlink(cargo_path.as_std_path()).as_ref()
                    == Some(&p.cargo_stat)
            }
        };
        let rustc_ok = match precomputed.and_then(|pre| pre.rustc_stat.as_ref()) {
            Some(st) => st == &p.rustc_stat,
            None => {
                stat_regular_file_no_symlink(rustc_path.as_std_path()).as_ref()
                    == Some(&p.rustc_stat)
            }
        };

        sysroot_ok
            && bin_ok
            && rustlib_ok
            && cargo_ok
            && rustc_ok
            && stat_dir_no_symlink(lib_dir.as_std_path()).as_ref() == Some(&p.lib_dir_stat)
            && stat_regular_file_no_symlink(manifest_path.as_std_path()).as_ref()
                == Some(&p.manifest_stat)
            && stat_regular_file_no_symlink(
                rustlib.join(format!("manifest-rustc-{host}")).as_std_path(),
            )
            .as_ref()
                == Some(&p.manifest_rustc_stat)
            && stat_regular_file_no_symlink(
                rustlib.join(format!("manifest-cargo-{host}")).as_std_path(),
            )
            .as_ref()
                == Some(&p.manifest_cargo_stat)
            && stat_regular_file_no_symlink(driver_path.as_std_path()).as_ref()
                == Some(&p.driver_stat)
            && stat_regular_file_no_symlink(llvm_path.as_std_path()).as_ref() == Some(&p.llvm_stat)
            && stat_dir_no_symlink(rustlib.join(host).join("lib").as_std_path())
                == p.rustlib_host_lib_stat
    }

    fn direct_versions_proof_is_stable(p: &DirectVersionsProof, now: (i64, u32)) -> bool {
        let all_stats = [
            &p.sysroot_stat,
            &p.bin_dir_stat,
            &p.lib_dir_stat,
            &p.rustlib_dir_stat,
            &p.manifest_stat,
            &p.manifest_rustc_stat,
            &p.manifest_cargo_stat,
            &p.cargo_stat,
            &p.rustc_stat,
            &p.driver_stat,
            &p.llvm_stat,
        ];
        !all_stats
            .iter()
            .any(|st| !stat_is_stable_for_cache(st, now))
            && !p
                .rustlib_host_lib_stat
                .as_ref()
                .is_some_and(|st| !stat_is_stable_for_cache(st, now))
    }

    fn store_mem_direct_versions(
        dirs: &[Utf8PathBuf],
        key: String,
        cache_path: Utf8PathBuf,
        cache_stat: StatFingerprint,
        entry: DirectVersionsCacheEntry,
    ) {
        let map_key = (dirs.to_vec(), key);
        let mut guard = mem_direct_versions_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_MEM_DIRECT_VERSIONS_ENTRIES && !guard.contains_key(&map_key) {
            guard.clear();
        }
        guard.insert(
            map_key,
            MemDirectVersionsEntry {
                cache_path,
                cache_stat,
                entry,
            },
        );
    }

    #[cfg(test)]
    pub(super) fn read_cache(
        dirs: &[Utf8PathBuf],
        sysroot: &Utf8Path,
        toolchain_name: &str,
        host: &str,
    ) -> Option<DirectVersions> {
        read_cache_with_stats(dirs, sysroot, toolchain_name, host, None)
    }

    #[derive(serde::Deserialize)]
    struct DirectVersionsEnvelope {
        version: u32,
        sha256: String,
        payload: String,
    }

    #[cfg(test)]
    fn direct_versions_disk_opens_map() -> &'static Mutex<FxHashMap<Utf8PathBuf, usize>> {
        static MAP: OnceLock<Mutex<FxHashMap<Utf8PathBuf, usize>>> = OnceLock::new();
        MAP.get_or_init(|| Mutex::new(FxHashMap::default()))
    }

    #[cfg(test)]
    fn direct_versions_proof_checks_map() -> &'static Mutex<FxHashMap<Utf8PathBuf, usize>> {
        static MAP: OnceLock<Mutex<FxHashMap<Utf8PathBuf, usize>>> = OnceLock::new();
        MAP.get_or_init(|| Mutex::new(FxHashMap::default()))
    }

    #[cfg(test)]
    pub(super) fn direct_versions_disk_open_count(dir: &Utf8Path) -> usize {
        direct_versions_disk_opens_map()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(dir)
            .copied()
            .unwrap_or(0)
    }

    #[cfg(test)]
    pub(super) fn direct_versions_proof_check_count(dir: &Utf8Path) -> usize {
        direct_versions_proof_checks_map()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(dir)
            .copied()
            .unwrap_or(0)
    }

    /// Read a checked `DirectVersionsCacheEntry` in one `openat(O_NOFOLLOW)` +
    /// `fstat` + single stack-buffer `read`, reusing the `fstat` fingerprint so
    /// warm reads do not issue a duplicate `statx` or trailing `read() -> 0`.
    fn read_checked_direct_versions_with_stat(
        dirs: &[Utf8PathBuf],
        key: &str,
    ) -> Option<(
        DirectVersionsCacheEntry,
        Utf8PathBuf,
        Option<StatFingerprint>,
    )> {
        // Inside an active wave (or recheck, which bypasses the in-memory
        // cache), elide `fstat` via bounded `< 32 KiB` `pread64` (keeping
        // `fstat` only outside waves so `mem_direct_versions_cache` still
        // populates).
        read_checked_direct_versions_with_opt_stat(
            dirs,
            key,
            !super::super::cargo_wave_active() && !super::super::cargo_wave_recheck_active(),
        )
    }

    fn read_checked_direct_versions_with_opt_stat(
        dirs: &[Utf8PathBuf],
        key: &str,
        need_stat: bool,
    ) -> Option<(
        DirectVersionsCacheEntry,
        Utf8PathBuf,
        Option<StatFingerprint>,
    )> {
        use sha2::{Digest as _, Sha256};

        let fname = format!("{key}.json");
        for dir in dirs {
            #[cfg(test)]
            {
                let mut counts = direct_versions_disk_opens_map()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *counts.entry(dir.clone()).or_insert(0) += 1;
            }
            let path = dir.join(&fname);
            let mut file = match OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path.as_std_path())
            {
                Ok(f) => f,
                Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                    if let Some((entry, p)) = read_checked_cache_with_path::<DirectVersionsCacheEntry>(
                        std::slice::from_ref(dir),
                        key,
                    ) {
                        return Some((entry, p, None));
                    }
                    continue;
                }
                Err(_) => continue,
            };
            let pre_stat = need_stat
                .then(|| super::super::lookup_wave_stamp_regular_file(path.as_std_path()))
                .flatten();
            let Ok((bytes, stat)) = super::super::read_opened_regular_fd_fast_with_prestat(
                &mut file, need_stat, pre_stat,
            ) else {
                continue;
            };
            let Ok(env) = serde_json::from_slice::<DirectVersionsEnvelope>(&bytes) else {
                continue;
            };
            if env.version != crate::cache_util::PROBE_CACHE_ENVELOPE_VERSION {
                continue;
            }
            let actual = hex::encode(Sha256::digest(env.payload.as_bytes()));
            if actual != env.sha256 {
                continue;
            }
            if let Ok(entry) = serde_json::from_str::<DirectVersionsCacheEntry>(&env.payload) {
                return Some((entry, path, stat));
            }
        }
        None
    }

    pub(super) fn read_cache_with_stats(
        dirs: &[Utf8PathBuf],
        sysroot: &Utf8Path,
        toolchain_name: &str,
        host: &str,
        precomputed: Option<&PrecomputedDirStats>,
    ) -> Option<DirectVersions> {
        if !sysroot.is_absolute() || dirs.is_empty() {
            return None;
        }
        let key = direct_versions_cache_key(sysroot, toolchain_name, host);
        let map_key = (dirs.to_vec(), key.clone());
        let mem_candidate = {
            let guard = mem_direct_versions_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.get(&map_key).cloned()
        };
        if let Some(cached) = mem_candidate {
            let file_ok = now_unix_timespec().is_some_and(|now| {
                stat_regular_file_no_symlink(cached.cache_path.as_std_path())
                    .is_some_and(|st| st == cached.cache_stat && stat_is_stable_for_cache(&st, now))
            });
            #[cfg(test)]
            if file_ok && let Some(dir) = dirs.first() {
                let mut counts = direct_versions_proof_checks_map()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *counts.entry(dir.clone()).or_insert(0) += 1;
            }
            if file_ok
                && verify_direct_versions_proof(
                    &cached.entry.proof,
                    sysroot,
                    toolchain_name,
                    host,
                    precomputed,
                )
            {
                return Some(cached.entry.versions);
            }
            let mut guard = mem_direct_versions_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.remove(&map_key);
        }

        let (entry, cache_path, cache_stat) = read_checked_direct_versions_with_stat(dirs, &key)?;
        #[cfg(test)]
        if let Some(dir) = cache_path.parent() {
            let mut counts = direct_versions_proof_checks_map()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *counts.entry(dir.to_owned()).or_insert(0) += 1;
        }
        if !verify_direct_versions_proof(&entry.proof, sysroot, toolchain_name, host, precomputed) {
            return None;
        }
        if let Some(now) = now_unix_timespec()
            && direct_versions_proof_is_stable(&entry.proof, now)
            && let Some(cache_stat) = cache_stat
            && stat_is_stable_for_cache(&cache_stat, now)
        {
            store_mem_direct_versions(dirs, key, cache_path, cache_stat, entry.clone());
        }
        Some(entry.versions)
    }

    pub(super) fn write_cache(
        dirs: &[Utf8PathBuf],
        entry: &DirectVersionsCacheEntry,
    ) -> Option<Utf8PathBuf> {
        if dirs.is_empty() {
            return None;
        }
        let now = now_unix_timespec()?;
        let p = &entry.proof;
        if !direct_versions_proof_is_stable(p, now) {
            return None;
        }
        let key = direct_versions_cache_key(Utf8Path::new(&p.sysroot), &p.toolchain_name, &p.host);
        let written = super::super::write_checked_cache_wave_fast_dirs(dirs, &key, entry)?;
        let mut guard = mem_direct_versions_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|(_, k), v| k != &key && v.cache_path != written);
        Some(written)
    }

    #[cfg(test)]
    pub(super) fn inspect(
        sysroot: &Utf8Path,
        toolchain_name: &str,
        host: &str,
    ) -> Option<DirectVersions> {
        inspect_with_proof(sysroot, toolchain_name, host, None).map(|e| e.versions)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::process::Command;

        #[test]
        fn live_rustup_toolchains_match_cargo_vv_and_rustc_vv_byte_for_byte() {
            let rustup_home = std::env::var_os("RUSTUP_HOME")
                .map(std::path::PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".rustup"))
                });
            let Some(tc_root) = rustup_home.map(|h| h.join("toolchains")) else {
                eprintln!("SKIPPED: RUSTUP_HOME not found");
                return;
            };
            let Ok(rd) = std::fs::read_dir(&tc_root) else {
                eprintln!("SKIPPED: {tc_root:?} unreadable");
                return;
            };
            let host = "x86_64-unknown-linux-gnu";
            let mut checked = 0usize;
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if !name.ends_with(&format!("-{host}")) {
                    continue;
                }
                let Ok(sysroot) = Utf8PathBuf::from_path_buf(ent.path()) else {
                    continue;
                };
                if !sysroot.join("bin/rustc").is_file() || !sysroot.join("bin/cargo").is_file() {
                    continue;
                }
                // Only `stable-<host>` and numeric `<X.Y.Z>-<host>` toolchains are expected to return Some.
                let prefix = name.strip_suffix(&format!("-{host}")).unwrap();
                if prefix != "stable" && parse_three_part_semver(prefix).is_none() {
                    continue;
                }

                let live_rustc = Command::new(sysroot.join("bin/rustc").as_str())
                    .arg("-vV")
                    .output()
                    .unwrap();
                assert!(live_rustc.status.success());
                let live_rustc_vv = String::from_utf8(live_rustc.stdout).unwrap();

                let live_cargo = Command::new(sysroot.join("bin/cargo").as_str())
                    .arg("-vV")
                    .output()
                    .unwrap();
                assert!(live_cargo.status.success());
                let live_cargo_vv = String::from_utf8(live_cargo.stdout).unwrap();

                let direct = inspect(&sysroot, &name, host)
                    .unwrap_or_else(|| panic!("expected direct inspection to succeed for {name}"));

                assert_eq!(
                    direct.rustc_vv, live_rustc_vv,
                    "rustc -vV mismatch for {name}"
                );
                let live_ckv = super::super::super::parse_vv_kv(&live_cargo_vv);
                let direct_ckv = super::super::super::parse_vv_kv(&direct.cargo_vv);
                for k in ["release", "commit-hash", "commit-date", "host"] {
                    assert_eq!(
                        direct_ckv.get(k),
                        live_ckv.get(k),
                        "cargo -vV field {k} mismatch for {name}"
                    );
                }
                assert_eq!(
                    direct.cargo_vv.lines().next(),
                    live_cargo_vv.lines().next(),
                    "cargo -vV banner mismatch for {name}"
                );

                // Verify `rustc --print sysroot --print cfg` parity on every installed toolchain.
                let live_syscfg = Command::new(sysroot.join("bin/rustc").as_str())
                    .args(["--print", "sysroot", "--print", "cfg"])
                    .env_remove("RUSTC_BOOTSTRAP")
                    .output()
                    .unwrap();
                assert!(live_syscfg.status.success());
                let live_syscfg_text = String::from_utf8(live_syscfg.stdout).unwrap();
                let (live_sysroot, live_cfg) =
                    super::super::super::parse_sysroot_and_cfg(&live_syscfg_text)
                        .expect("parse live sysroot+cfg");
                assert_eq!(
                    super::super::super::canonical(&sysroot),
                    live_sysroot,
                    "sysroot mismatch for {name}"
                );
                let live_rkv = super::super::super::parse_vv_kv(&live_rustc_vv);
                let rel = live_rkv.get("release").map(String::as_str).unwrap_or("");
                let commit = live_rkv
                    .get("commit-hash")
                    .map(String::as_str)
                    .unwrap_or("");
                if matches!(
                    rel,
                    "1.83.0"
                        | "1.95.0"
                        | "1.96.0"
                        | "1.97.0"
                        | "1.98.0"
                        | "1.99.0"
                        | "1.100.0"
                        | "1.101.0"
                ) {
                    let direct_cfg = direct.plain_cfg.as_ref().unwrap_or_else(|| {
                        panic!("expected verified plain_cfg for {name} (release {rel}, commit {commit})")
                    });
                    assert_eq!(
                        direct_cfg, &live_cfg,
                        "rustc --print cfg mismatch for {name} (release {rel})"
                    );
                } else if let Some(direct_cfg) = &direct.plain_cfg {
                    assert_eq!(
                        direct_cfg, &live_cfg,
                        "rustc --print cfg mismatch for {name} (release {rel})"
                    );
                }
                checked += 1;
            }
            assert!(
                checked >= 1,
                "expected at least one installed stable x86_64 toolchain"
            );
        }

        #[test]
        fn verified_plain_cfg_tables_are_sorted_and_fail_closed() {
            assert!(PLAIN_CFG_LINUX_X86_64_V1.windows(2).all(|w| w[0] < w[1]));
            assert!(PLAIN_CFG_LINUX_X86_64_V2.windows(2).all(|w| w[0] < w[1]));
            // Unknown future release -> fail closed.
            assert_eq!(
                verified_linux_x86_64_plain_cfg(
                    "x86_64-unknown-linux-gnu",
                    "1.102.0",
                    "0000000000000000000000000000000000000000",
                ),
                None
            );
            // Known release with mismatched commit hash -> fail closed.
            assert_eq!(
                verified_linux_x86_64_plain_cfg(
                    "x86_64-unknown-linux-gnu",
                    "1.101.0",
                    "0000000000000000000000000000000000000000",
                ),
                None
            );
            // Non-x86_64 or non-Linux host -> fail closed.
            assert_eq!(
                verified_linux_x86_64_plain_cfg(
                    "aarch64-unknown-linux-gnu",
                    "1.101.0",
                    "4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25",
                ),
                None
            );
            assert_eq!(
                verified_linux_x86_64_plain_cfg(
                    "x86_64-apple-darwin",
                    "1.101.0",
                    "4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25",
                ),
                None
            );
        }

        #[test]
        fn decode_llvm_get_version_rejects_tampered_machine_code() {
            let mut valid = [
                0x48, 0x85, 0xff, 0x74, 0x06, 0xc7, 0x07, 22, 0, 0, 0, // major = 22
                0x48, 0x85, 0xf6, 0x74, 0x06, 0xc7, 0x06, 1, 0, 0, 0, // minor = 1
                0x48, 0x85, 0xd2, 0x74, 0x06, 0xc7, 0x02, 0, 0, 0, 0, // patch = 0
                0xc3,
            ];
            assert_eq!(decode_llvm_get_version_x86_64(&valid), Some((22, 1, 0)));
            valid[33] = 0x90; // nop instead of ret -> fail closed
            assert_eq!(decode_llvm_get_version_x86_64(&valid), None);
            assert_eq!(decode_llvm_get_version_x86_64(&valid[..33]), None);
        }

        #[test]
        fn inspect_fails_closed_on_missing_or_tampered_sysroot() {
            let tmp = tempfile::tempdir().unwrap();
            let root = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
            let host = "x86_64-unknown-linux-gnu";
            let tc = format!("1.95.0-{host}");
            // Empty sysroot -> None.
            assert!(inspect(&root, &tc, host).is_none());

            // Non-matching host suffix -> None.
            assert!(inspect(&root, "1.95.0-aarch64-unknown-linux-gnu", host).is_none());

            // Manifest with beta/nightly or mismatched cargo minor -> None.
            std::fs::create_dir_all(root.join("lib/rustlib")).unwrap();
            std::fs::write(root.join(format!("lib/rustlib/manifest-rustc-{host}")), "").unwrap();
            std::fs::write(root.join(format!("lib/rustlib/manifest-cargo-{host}")), "").unwrap();
            std::fs::write(
                root.join("lib/rustlib/multirust-channel-manifest.toml"),
                "[pkg.cargo]\nversion = \"0.95.0 (f2d3ce0bd 2026-03-21)\"\n[pkg.rustc]\nversion = \"1.95.0 (59807616e 2026-04-14)\"\n",
            )
            .unwrap();
            assert!(inspect(&root, &tc, host).is_none());

            std::fs::write(
                root.join("lib/rustlib/multirust-channel-manifest.toml"),
                "[pkg.cargo]\nversion = \"0.96.0-nightly (f2d3ce0bd 2026-03-21)\"\n[pkg.rustc]\nversion = \"1.95.0-nightly (59807616e 2026-04-14)\"\n",
            )
            .unwrap();
            assert!(inspect(&root, &tc, host).is_none());
        }

        #[test]
        fn simd_cargo_commit_hash_scanner_handles_all_alignments_ambiguity_and_boundaries() {
            let needle: &[u8; 9] = b"f2d3ce0bd";
            let h1 = b"f2d3ce0bd1111111111111111111111111111111";
            let h2 = b"f2d3ce0bd2222222222222222222222222222222";
            let upper = b"f2d3ce0bd111111111111111111111111111111A";
            let non_hex = b"f2d3ce0bd111111111111111111111111111111g";

            // Single hash at every alignment 0..32 (covers SIMD body + scalar tail).
            for pad in 0..32 {
                let mut buf = vec![b'x'; pad];
                buf.extend_from_slice(h1);
                buf.extend_from_slice(&[b'y'; 20]);
                let mut found = None;
                assert!(scan_cargo_commit_hash_slice(&buf, needle, &mut found));
                assert_eq!(found, Some(*h1), "alignment pad={pad}");
            }

            // Duplicate identical hash -> still unique.
            let mut dup = vec![b'a'; 17];
            dup.extend_from_slice(h1);
            dup.extend_from_slice(b"---");
            dup.extend_from_slice(h1);
            let mut found = None;
            assert!(scan_cargo_commit_hash_slice(&dup, needle, &mut found));
            assert_eq!(found, Some(*h1));

            // Two distinct hashes with same 9-hex prefix -> fail closed (returns false).
            let mut ambig = vec![b'z'; 5];
            ambig.extend_from_slice(h1);
            ambig.extend_from_slice(b"___");
            ambig.extend_from_slice(h2);
            let mut found = None;
            assert!(!scan_cargo_commit_hash_slice(&ambig, needle, &mut found));

            // Uppercase / non-hex / truncated -> rejected.
            for bad in [upper.as_slice(), non_hex.as_slice(), &h1[..39]] {
                let mut buf = vec![b'0'; 19];
                buf.extend_from_slice(bad);
                let mut found = None;
                assert!(scan_cargo_commit_hash_slice(&buf, needle, &mut found));
                assert_eq!(found, None);
            }

            // Chunk-boundary carry: hash straddling `RODATA_CHUNK_BYTES` at multiple offsets.
            let tmp = tempfile::tempdir().unwrap();
            let fake_path = tmp.path().join("fake-cargo");
            for offset_before_boundary in [1usize, 9, 20, 39] {
                let mut data = vec![b'.'; RODATA_CHUNK_BYTES + 128];
                let pos = RODATA_CHUNK_BYTES - offset_before_boundary;
                data[pos..pos + 40].copy_from_slice(h1);
                std::fs::write(&fake_path, &data).unwrap();
                let (file, stat) = open_regular_file_no_symlink(&fake_path).unwrap();
                let elf = Elf64 {
                    file,
                    file_len: data.len() as u64,
                    stat,
                    phoff: 0,
                    phentsize: 0,
                    phnum: 0,
                    shdrs: Vec::new(),
                    shstrndx: 0,
                    shstrtab: OnceLock::new(),
                    head: Vec::new(),
                    tail_win: None,
                    load_phdrs: Vec::new(),
                    dyn_phdr: None,
                };
                let rodata = Shdr {
                    name_off: 0,
                    sh_type: 1,
                    sh_flags: 0,
                    sh_addr: 0,
                    offset: 0,
                    size: data.len() as u64,
                    link: 0,
                    entsize: 0,
                };
                assert_eq!(
                    find_unique_cargo_commit_hash(&elf, rodata, "f2d3ce0bd").as_deref(),
                    Some(std::str::from_utf8(h1).unwrap()),
                    "straddle offset_before_boundary={offset_before_boundary}"
                );
            }
        }

        #[test]
        fn cargo_rodata_band_scan_hit_fallback_boundaries_and_uniqueness() {
            let short = "f2d3ce0bd";
            let h1 = b"f2d3ce0bd1111111111111111111111111111111";
            let h2 = b"f2d3ce0bd2222222222222222222222222222222";
            let h1_str = std::str::from_utf8(h1).unwrap();
            let tmp = tempfile::tempdir().unwrap();
            let fake_path = tmp.path().join("fake-cargo-band");

            let run_case = |data: &[u8]| -> Option<(String, CargoRodataTier)> {
                std::fs::write(&fake_path, data).unwrap();
                let (file, stat) = open_regular_file_no_symlink(&fake_path).unwrap();
                let elf = Elf64 {
                    file,
                    file_len: data.len() as u64,
                    stat,
                    phoff: 0,
                    phentsize: 0,
                    phnum: 0,
                    shdrs: Vec::new(),
                    shstrndx: 0,
                    shstrtab: OnceLock::new(),
                    head: Vec::new(),
                    tail_win: None,
                    load_phdrs: Vec::new(),
                    dyn_phdr: None,
                };
                let rodata = Shdr {
                    name_off: 0,
                    sh_type: 1,
                    sh_flags: 0,
                    sh_addr: 0,
                    offset: 0,
                    size: data.len() as u64,
                    link: 0,
                    entsize: 0,
                };
                find_unique_cargo_commit_hash_with_band(&elf, rodata, short, None)
            };

            let total_len = 2 * 1024 * 1024 + 256 * 1024; // 2.25 MiB (like real cargo)
            let (band_start_u64, band_len) = cargo_rodata_primary_band(total_len as u64).unwrap();
            let band_start = band_start_u64 as usize;
            let band_end = band_start + band_len;
            let (step1_start_u64, step1_len) = cargo_rodata_step1_band(total_len as u64).unwrap();
            let step1_start = step1_start_u64 as usize;
            let step1_end = step1_start + step1_len;
            assert!(band_start > 100_000);
            assert!(band_len < total_len / 4);
            assert!(step1_start > band_start);
            assert!(step1_end < band_end);
            assert_eq!(step1_len, CARGO_RODATA_STEP_BYTES as usize);
            assert!(band_end + RODATA_CHUNK_BYTES + 128 < total_len);

            // 1. Unique hash inside Step 1 sub-band -> fast-path Step1 hit.
            let mut data = vec![b'.'; total_len];
            let step1_mid = step1_start + step1_len / 2;
            data[step1_mid..step1_mid + 40].copy_from_slice(h1);
            assert_eq!(
                run_case(&data),
                Some((h1_str.to_owned(), CargoRodataTier::Step1))
            );

            // Duplicate identical hash inside Step 1 -> still unique Step1 hit.
            data[step1_start + 16..step1_start + 56].copy_from_slice(h1);
            assert_eq!(
                run_case(&data),
                Some((h1_str.to_owned(), CargoRodataTier::Step1))
            );

            // 2. Two distinct hashes inside Step 1 -> fail closed immediately.
            data[step1_end - 80..step1_end - 40].copy_from_slice(h2);
            assert_eq!(run_case(&data), None);

            // 3. Step 1 miss -> progressive outward ring hit inside primary band
            // (left wing, right wing, outer primary band, and Step 1 boundary straddles).
            for pos in [
                step1_start - 1024,
                step1_end + 1024,
                band_start + 16,
                band_end - 80,
                step1_start - 15,
                step1_end - 15,
            ] {
                let mut ring = vec![b'.'; total_len];
                ring[pos..pos + 40].copy_from_slice(h1);
                assert_eq!(
                    run_case(&ring),
                    Some((h1_str.to_owned(), CargoRodataTier::PrimaryExpanded)),
                    "ring hit at {pos}"
                );
            }

            // Cross-wing ambiguity inside progressive expansion ring -> fail closed.
            let mut ring_ambig = vec![b'.'; total_len];
            ring_ambig[step1_start - 1024..step1_start - 984].copy_from_slice(h1);
            ring_ambig[step1_end + 1024..step1_end + 1064].copy_from_slice(h2);
            assert_eq!(run_case(&ring_ambig), None);

            // 4. Primary band miss -> prefix fallback hit.
            let mut prefix_only = vec![b'.'; total_len];
            prefix_only[1234..1274].copy_from_slice(h1);
            assert_eq!(
                run_case(&prefix_only),
                Some((h1_str.to_owned(), CargoRodataTier::FullSectionFallback))
            );

            // 5. Primary band miss -> suffix fallback hit (including straddling a 1 MiB chunk boundary).
            let mut suffix_only = vec![b'.'; total_len];
            let suffix_start = band_end - 39;
            let chunk_edge = suffix_start + RODATA_CHUNK_BYTES - 17;
            suffix_only[chunk_edge..chunk_edge + 40].copy_from_slice(h1);
            assert_eq!(
                run_case(&suffix_only),
                Some((h1_str.to_owned(), CargoRodataTier::FullSectionFallback))
            );

            // 6. Hash straddling `band_start` and `band_end` boundaries -> caught by 39-byte overlap.
            for straddle in [band_start - 15, band_end - 15] {
                let mut s = vec![b'.'; total_len];
                s[straddle..straddle + 40].copy_from_slice(h1);
                assert_eq!(
                    run_case(&s),
                    Some((h1_str.to_owned(), CargoRodataTier::FullSectionFallback)),
                    "straddle at {straddle}"
                );
            }

            // 7. Cross-region fallback ambiguity (h1 in prefix, h2 in suffix) -> fail closed.
            let mut cross_ambig = vec![b'.'; total_len];
            cross_ambig[512..552].copy_from_slice(h1);
            cross_ambig[total_len - 512..total_len - 472].copy_from_slice(h2);
            assert_eq!(run_case(&cross_ambig), None);

            // 8. Live installed rustup `cargo` binaries hit the narrow Step 1 sub-band directly.
            let rustup_home = std::env::var_os("RUSTUP_HOME")
                .map(std::path::PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".rustup"))
                });
            if let Some(tc_root) = rustup_home.map(|h| h.join("toolchains"))
                && let Ok(rd) = std::fs::read_dir(&tc_root)
            {
                let host = "x86_64-unknown-linux-gnu";
                for ent in rd.flatten() {
                    let name = ent.file_name().to_string_lossy().into_owned();
                    if !name.ends_with(&format!("-{host}")) {
                        continue;
                    }
                    let cargo_bin = ent.path().join("bin/cargo");
                    if !cargo_bin.is_file() {
                        continue;
                    }
                    let out = Command::new(&cargo_bin).arg("-vV").output().unwrap();
                    if !out.status.success() {
                        continue;
                    }
                    let vv = String::from_utf8(out.stdout).unwrap();
                    let kv = super::super::super::parse_vv_kv(&vv);
                    let Some(commit) = kv.get("commit-hash") else {
                        continue;
                    };
                    if commit.len() != 40 {
                        continue;
                    }
                    let elf = Elf64::open(&cargo_bin).unwrap();
                    let rodata = elf.find_section_by_name(".rodata").unwrap();
                    let (got, tier) =
                        find_unique_cargo_commit_hash_with_band(&elf, rodata, &commit[..9], None)
                            .unwrap_or_else(|| panic!("expected commit hash in {cargo_bin:?}"));
                    assert_eq!(&got, commit);
                    assert_eq!(
                        tier,
                        CargoRodataTier::Step1,
                        "expected Step 1 (<=24 KiB) .rodata sub-band hit for {name} ({cargo_bin:?})"
                    );
                }
            }
        }

        #[test]
        fn driver_rodata_progressive_scan_hits_fallbacks_boundaries_and_ambiguity() {
            let short = "59807616e";
            let h1 = "59807616e1111111111111111111111111111111";
            let h2 = "59807616e2222222222222222222222222222222";
            let pat1 = format!("/rustc/{h1}/");
            let pat2 = format!("/rustc/{h2}/");
            let tmp = tempfile::tempdir().unwrap();
            let fake_path = tmp.path().join("fake-driver-rodata");

            let run_case = |data: &[u8]| -> Option<(String, DriverRodataTier)> {
                std::fs::write(&fake_path, data).unwrap();
                let (file, stat) = open_regular_file_no_symlink(&fake_path).unwrap();
                let elf = Elf64 {
                    file,
                    file_len: data.len() as u64,
                    stat,
                    phoff: 0,
                    phentsize: 0,
                    phnum: 0,
                    shdrs: Vec::new(),
                    shstrndx: 0,
                    shstrtab: OnceLock::new(),
                    head: Vec::new(),
                    tail_win: None,
                    load_phdrs: Vec::new(),
                    dyn_phdr: None,
                };
                let rodata = Shdr {
                    name_off: 0,
                    sh_type: 1,
                    sh_flags: 0,
                    sh_addr: 0,
                    offset: 0,
                    size: data.len() as u64,
                    link: 0,
                    entsize: 0,
                };
                let step1_len = data.len().min(DRIVER_RODATA_STEP1_BYTES);
                let step1 = pread_vec(&elf.file, elf.file_len, 0, step1_len).unwrap();
                let res_pre =
                    find_unique_rustc_commit_hash_progressive(&elf, rodata, short, Some(&step1));
                let res_direct =
                    find_unique_rustc_commit_hash_progressive(&elf, rodata, short, None);
                assert_eq!(res_pre, res_direct);
                res_pre
            };

            let total_len = DRIVER_RODATA_SCAN_BYTES + 64 * 1024;
            let step1_end = DRIVER_RODATA_STEP1_BYTES;
            let step2_end = DRIVER_RODATA_STEP1_BYTES + DRIVER_RODATA_STEP2_BYTES;

            // 1. Unique hit inside Step 1 (`0..64 KiB`).
            let mut s1 = vec![b'.'; total_len];
            s1[195..195 + pat1.len()].copy_from_slice(pat1.as_bytes());
            assert_eq!(
                run_case(&s1),
                Some((h1.to_owned(), DriverRodataTier::Step1))
            );

            // Ambiguity inside Step 1 -> fail closed.
            s1[2048..2048 + pat2.len()].copy_from_slice(pat2.as_bytes());
            assert_eq!(run_case(&s1), None);

            // 2. Miss in Step 1 -> hit in Step 2 (`64..192 KiB`), including boundary straddles.
            for pos in [
                step1_end - 47,
                step1_end - 17,
                step1_end - 1,
                step1_end + 512,
            ] {
                let mut s2 = vec![b'.'; total_len];
                s2[pos..pos + pat1.len()].copy_from_slice(pat1.as_bytes());
                assert_eq!(
                    run_case(&s2),
                    Some((h1.to_owned(), DriverRodataTier::Step2)),
                    "step2 pos={pos}"
                );
            }

            // Ambiguity inside Step 2 -> fail closed.
            let mut s2_ambig = vec![b'.'; total_len];
            s2_ambig[step1_end + 100..step1_end + 100 + pat1.len()]
                .copy_from_slice(pat1.as_bytes());
            s2_ambig[step2_end - 100..step2_end - 100 + pat2.len()]
                .copy_from_slice(pat2.as_bytes());
            assert_eq!(run_case(&s2_ambig), None);

            // 3. Miss in Step 1+2 -> hit in Step 3 (`192..512 KiB`), including boundary straddles.
            for pos in [step2_end - 47, step2_end - 13, step2_end + 1024] {
                let mut s3 = vec![b'.'; total_len];
                s3[pos..pos + pat1.len()].copy_from_slice(pat1.as_bytes());
                assert_eq!(
                    run_case(&s3),
                    Some((h1.to_owned(), DriverRodataTier::Step3)),
                    "step3 pos={pos}"
                );
            }

            // Ambiguity inside Step 3 -> fail closed.
            let mut s3_ambig = vec![b'.'; total_len];
            s3_ambig[step2_end + 100..step2_end + 100 + pat1.len()]
                .copy_from_slice(pat1.as_bytes());
            s3_ambig[DRIVER_RODATA_SCAN_BYTES - 100..DRIVER_RODATA_SCAN_BYTES - 100 + pat2.len()]
                .copy_from_slice(pat2.as_bytes());
            assert_eq!(run_case(&s3_ambig), None);

            // 4. Hash past `DRIVER_RODATA_SCAN_BYTES` (512 KiB) -> fail closed (`None` -> live `rustc -vV`).
            let mut past = vec![b'.'; total_len];
            past[DRIVER_RODATA_SCAN_BYTES + 128..DRIVER_RODATA_SCAN_BYTES + 128 + pat1.len()]
                .copy_from_slice(pat1.as_bytes());
            assert_eq!(run_case(&past), None);

            // 5. Live installed rustup `librustc_driver-*.so` hits Step 1 (`16 KiB`)
            // on modern toolchains (1.90+) and Step 1 or Step 2 (`<=80 KiB`) on older ones.
            let rustup_home = std::env::var_os("RUSTUP_HOME")
                .map(std::path::PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".rustup"))
                });
            if let Some(tc_root) = rustup_home.map(|h| h.join("toolchains"))
                && let Ok(rd) = std::fs::read_dir(&tc_root)
            {
                let host = "x86_64-unknown-linux-gnu";
                for ent in rd.flatten() {
                    let name = ent.file_name().to_string_lossy().into_owned();
                    if !name.ends_with(&format!("-{host}")) {
                        continue;
                    }
                    let rustc_bin = ent.path().join("bin/rustc");
                    if !rustc_bin.is_file() {
                        continue;
                    }
                    let out = Command::new(&rustc_bin).arg("-vV").output().unwrap();
                    if !out.status.success() {
                        continue;
                    }
                    let vv = String::from_utf8(out.stdout).unwrap();
                    let kv = super::super::super::parse_vv_kv(&vv);
                    let Some(commit) = kv.get("commit-hash") else {
                        continue;
                    };
                    if commit.len() != 40 {
                        continue;
                    }
                    let minor: Option<u32> = kv
                        .get("release")
                        .and_then(|r| r.split('.').nth(1))
                        .and_then(|m| m.parse().ok());
                    let rustc_elf = Elf64::open(&rustc_bin).unwrap();
                    let (needed, _) = rustc_elf.read_dynamic().unwrap();
                    let Some(drv_name) = needed
                        .into_iter()
                        .find(|n| n.starts_with("librustc_driver-") && n.ends_with(".so"))
                    else {
                        continue;
                    };
                    let drv_elf = Elf64::open(&ent.path().join("lib").join(drv_name)).unwrap();
                    let rodata = drv_elf
                        .find_section_by_name(".bolt.org.rodata")
                        .or_else(|| drv_elf.find_section_by_name(".rodata"))
                        .unwrap();
                    let (got, tier) = find_unique_rustc_commit_hash_progressive(
                        &drv_elf,
                        rodata,
                        &commit[..9],
                        None,
                    )
                    .unwrap_or_else(|| panic!("expected rustc commit hash for {name}"));
                    assert_eq!(&got, commit);
                    if minor.is_some_and(|m| m >= 90) {
                        assert_eq!(
                            tier,
                            DriverRodataTier::Step1,
                            "expected Step 1 (<=16 KiB) driver .rodata hit for {name}"
                        );
                    } else {
                        assert!(
                            matches!(tier, DriverRodataTier::Step1 | DriverRodataTier::Step2),
                            "expected Step 1 or Step 2 (<=80 KiB) driver .rodata hit for {name}, got {tier:?}"
                        );
                    }
                }
            }
        }

        #[test]
        fn manifest_narrow_step1_and_fail_closed_widening_tiers() {
            let tmp = tempfile::tempdir().unwrap();
            let manifest_path = tmp.path().join("multirust-channel-manifest.toml");
            let total_len: usize = 512 * 1024;
            let cargo_sec = b"manifest-version = \"2\"\n\n[pkg.cargo]\nversion = \"1.95.0 (c78a21d47 2026-04-10)\"\n";
            let rustc_sec = b"\n[pkg.rustc]\nversion = \"1.95.0 (59807616e 2026-04-14)\"\n";
            let expected = (
                "1.95.0".to_owned(),
                "c78a21d47".to_owned(),
                "2026-04-10".to_owned(),
                "1.95.0".to_owned(),
                "59807616e".to_owned(),
                "2026-04-14".to_owned(),
            );

            let run_at_tail_offset = |from_eof: usize| -> ManifestRustcTier {
                let mut buf = vec![b'#'; total_len];
                for chunk in buf.chunks_mut(80) {
                    if let Some(last) = chunk.last_mut() {
                        *last = b'\n';
                    }
                }
                buf[..cargo_sec.len()].copy_from_slice(cargo_sec);
                let pos = total_len - from_eof;
                buf[pos..pos + rustc_sec.len()].copy_from_slice(rustc_sec);
                std::fs::write(&manifest_path, &buf).unwrap();
                let (got, _, tier) = read_manifest_versions_with_tier(&manifest_path)
                    .unwrap_or_else(|| panic!("expected manifest match at from_eof={from_eof}"));
                assert_eq!(got, expected, "mismatch at from_eof={from_eof}");
                tier
            };

            // Step 1 (`[EOF - 68 KiB .. EOF - 64 KiB]`): modern 1.95-1.101 range (~65.5-66.0 KiB).
            assert_eq!(run_at_tail_offset(66 * 1024), ManifestRustcTier::Step1);
            assert_eq!(run_at_tail_offset(65 * 1024), ManifestRustcTier::Step1);

            // Boundary straddle across `EOF - 64 KiB` widens cleanly into Step 2a (`LegacyTail`).
            assert_eq!(
                run_at_tail_offset(64 * 1024 + 8),
                ManifestRustcTier::LegacyTail
            );
            // Step 2a (`[EOF - 64 KiB .. EOF - 40 KiB]`): legacy 1.83 range (~44.8 KiB).
            assert_eq!(run_at_tail_offset(45 * 1024), ManifestRustcTier::LegacyTail);

            // Boundary straddle across `EOF - 40 KiB` & near-EOF widen into Step 2b (`NearEofTail`).
            assert_eq!(
                run_at_tail_offset(40 * 1024 + 8),
                ManifestRustcTier::NearEofTail
            );
            assert_eq!(run_at_tail_offset(8 * 1024), ManifestRustcTier::NearEofTail);

            // Boundary straddle across `EOF - 68 KiB` & upper tail widen into Step 2c (`UpperTail`).
            assert_eq!(
                run_at_tail_offset(68 * 1024 + 12),
                ManifestRustcTier::UpperTail
            );
            assert_eq!(run_at_tail_offset(160 * 1024), ManifestRustcTier::UpperTail);

            // Past 256 KiB from EOF falls back fail-closed to Step 3 (`FullFallback`).
            assert_eq!(
                run_at_tail_offset(400 * 1024),
                ManifestRustcTier::FullFallback
            );

            // Live installed rustup toolchains: 1.90+ hit Step 1 (`12 KiB`), older hit Step 1 or LegacyTail.
            let rustup_home = std::env::var_os("RUSTUP_HOME")
                .map(std::path::PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".rustup"))
                });
            if let Some(tc_root) = rustup_home.map(|h| h.join("toolchains"))
                && let Ok(rd) = std::fs::read_dir(&tc_root)
            {
                let host = "x86_64-unknown-linux-gnu";
                for ent in rd.flatten() {
                    let name = ent.file_name().to_string_lossy().into_owned();
                    if !name.ends_with(&format!("-{host}")) {
                        continue;
                    }
                    let mp = ent
                        .path()
                        .join("lib/rustlib/multirust-channel-manifest.toml");
                    if !mp.is_file() {
                        continue;
                    }
                    let (vers, _, tier) = read_manifest_versions_with_tier(&mp)
                        .unwrap_or_else(|| panic!("expected manifest versions for {name}"));
                    let minor: Option<u32> = vers.3.split('.').nth(1).and_then(|m| m.parse().ok());
                    if minor.is_some_and(|m| m >= 90) {
                        assert_eq!(
                            tier,
                            ManifestRustcTier::Step1,
                            "expected Step 1 (12 KiB) manifest band hit for {name}"
                        );
                    } else {
                        assert!(
                            matches!(
                                tier,
                                ManifestRustcTier::Step1 | ManifestRustcTier::LegacyTail
                            ),
                            "expected Step 1 or LegacyTail manifest hit for {name}, got {tier:?}"
                        );
                    }
                }
            }
        }

        #[test]
        fn simd_rustc_commit_hash_scanner_handles_all_alignments_and_ambiguity() {
            let short = "59807616e";
            let h1 = "59807616e1111111111111111111111111111111";
            let h2 = "59807616e2222222222222222222222222222222";
            let pat1 = format!("/rustc/{h1}/");
            let pat2 = format!("/rustc/{h2}/");

            for pad in 0..32 {
                let mut buf = vec![b'q'; pad];
                buf.extend_from_slice(pat1.as_bytes());
                buf.extend_from_slice(&[b'r'; 20]);
                assert_eq!(
                    scan_rustc_commit_hash_slice(&buf, short).as_deref(),
                    Some(h1),
                    "alignment pad={pad}"
                );
            }

            // Duplicate identical `/rustc/<h1>/` -> accepted.
            let mut dup = vec![b'x'; 13];
            dup.extend_from_slice(pat1.as_bytes());
            dup.extend_from_slice(b"src/lib.rs\0");
            dup.extend_from_slice(pat1.as_bytes());
            assert_eq!(
                scan_rustc_commit_hash_slice(&dup, short).as_deref(),
                Some(h1)
            );

            // Two distinct `/rustc/<h>/` hashes -> fail closed (`None`).
            let mut ambig = vec![b'x'; 7];
            ambig.extend_from_slice(pat1.as_bytes());
            ambig.extend_from_slice(b"\0");
            ambig.extend_from_slice(pat2.as_bytes());
            assert_eq!(scan_rustc_commit_hash_slice(&ambig, short), None);

            // Missing trailing `/` or uppercase hex -> rejected.
            let no_slash = format!("xxx/rustc/{h1}xxx");
            assert_eq!(
                scan_rustc_commit_hash_slice(no_slash.as_bytes(), short),
                None
            );
            let upper = format!("xxx/rustc/{}A/xxx", &h1[..39]);
            assert_eq!(scan_rustc_commit_hash_slice(upper.as_bytes(), short), None);
        }

        #[test]
        fn read_manifest_versions_widens_head_and_tail_fail_closed() {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("multirust-channel-manifest.toml");
            let cargo_sec = "[pkg.cargo]\nversion = \"1.95.0 (f2d3ce0bd 2026-03-21)\"\n";
            let rustc_sec = "[pkg.rustc]\nversion = \"1.95.0 (59807616e 2026-04-14)\"\n";

            // Case 1: Official-style layout (cargo in first 4 KiB, rustc in
            // narrow Step 1 sub-band `[EOF - 76 KiB .. EOF - 40 KiB]`).
            let mut m = String::new();
            m.push_str("manifest-version = \"2\"\n");
            m.push_str(cargo_sec);
            m.push_str(&"# padding\n".repeat(12_000)); // ~120 KiB middle
            m.push_str(rustc_sec);
            m.push_str(&"# tail\n".repeat(8_000)); // ~56 KiB after [pkg.rustc]
            std::fs::write(&path, &m).unwrap();
            let ((cv, ch, cd, rv, rh, rd), _) = read_manifest_versions(&path).unwrap();
            assert_eq!(
                (cv.as_str(), ch.as_str(), cd.as_str()),
                ("1.95.0", "f2d3ce0bd", "2026-03-21")
            );
            assert_eq!(
                (rv.as_str(), rh.as_str(), rd.as_str()),
                ("1.95.0", "59807616e", "2026-04-14")
            );

            // Case 1b: Trailing-40 KiB fallback (rustc near EOF, plus straddling
            // both the `EOF - 40 KiB` and `EOF - 76 KiB` sub-band edges).
            for tail_bytes in [
                14 * 1024usize,
                MANIFEST_TAIL_SKIP_BYTES as usize - 20,
                MANIFEST_TAIL_SKIP_BYTES as usize + MANIFEST_TAIL_BAND_INITIAL - 20,
            ] {
                let mut ms = String::new();
                ms.push_str("manifest-version = \"2\"\n");
                ms.push_str(cargo_sec);
                ms.push_str(&"# padding\n".repeat(12_000));
                ms.push_str(rustc_sec);
                ms.push_str(&"x".repeat(tail_bytes));
                std::fs::write(&path, &ms).unwrap();
                let (got, _) = read_manifest_versions(&path).unwrap();
                assert_eq!(
                    got,
                    (
                        cv.clone(),
                        ch.clone(),
                        cd.clone(),
                        rv.clone(),
                        rh.clone(),
                        rd.clone()
                    ),
                    "tail_bytes={tail_bytes}"
                );
            }

            // Case 1c: Small manifest (`<= 80 KiB`, both `<= 4 KiB` and `4..80 KiB`).
            for mid_lines in [10usize, 3_000] {
                let mut small = String::new();
                small.push_str("manifest-version = \"2\"\n");
                small.push_str(cargo_sec);
                small.push_str(&"# mid\n".repeat(mid_lines));
                small.push_str(rustc_sec);
                std::fs::write(&path, &small).unwrap();
                let (got, _) = read_manifest_versions(&path).unwrap();
                assert_eq!(
                    got,
                    (
                        cv.clone(),
                        ch.clone(),
                        cd.clone(),
                        rv.clone(),
                        rh.clone(),
                        rd.clone()
                    ),
                    "mid_lines={mid_lines}"
                );
            }

            // Case 2: Widened head (> 4 KiB, < 32 KiB) + widened tail (> 80 KiB, < 256 KiB).
            let mut m2 = String::new();
            m2.push_str(&"# headpad\n".repeat(800)); // ~8 KiB before [pkg.cargo]
            m2.push_str(cargo_sec);
            m2.push_str(&"# midpad\n".repeat(5_000));
            m2.push_str(rustc_sec);
            m2.push_str(&"# tailpad\n".repeat(12_000)); // ~120 KiB after [pkg.rustc]
            std::fs::write(&path, &m2).unwrap();
            let ((cv2, ch2, cd2, rv2, rh2, rd2), _) = read_manifest_versions(&path).unwrap();
            assert_eq!(
                (cv2, ch2, cd2, rv2, rh2, rd2),
                (
                    cv.clone(),
                    ch.clone(),
                    cd.clone(),
                    rv.clone(),
                    rh.clone(),
                    rd.clone()
                )
            );

            // Case 3: Full-file fallback (cargo past 32 KiB, rustc past 256 KiB from EOF).
            let mut m3 = String::new();
            m3.push_str(&"# bighead\n".repeat(5_000)); // ~50 KiB before [pkg.cargo]
            m3.push_str(cargo_sec);
            m3.push_str(rustc_sec);
            m3.push_str(&"# bigtail\n".repeat(30_000)); // ~300 KiB after [pkg.rustc]
            std::fs::write(&path, &m3).unwrap();
            let ((cv3, ch3, cd3, rv3, rh3, rd3), _) = read_manifest_versions(&path).unwrap();
            assert_eq!((cv3, ch3, cd3, rv3, rh3, rd3), (cv, ch, cd, rv, rh, rd));

            // Case 4: Symlink manifest -> fails closed.
            let link = tmp.path().join("manifest-link.toml");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(read_manifest_versions(&link).is_none());
        }

        #[test]
        fn direct_versions_cache_roundtrip_and_invalidation() {
            let rustup_home = std::env::var_os("RUSTUP_HOME")
                .map(std::path::PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".rustup"))
                });
            let Some(tc_root) = rustup_home.map(|h| h.join("toolchains")) else {
                return;
            };
            if !tc_root.is_dir() {
                return;
            }
            let host = "x86_64-unknown-linux-gnu";
            let mut checked = 0usize;
            for ent in std::fs::read_dir(&tc_root).unwrap().flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if !name.ends_with(host)
                    || !(name.starts_with("stable-")
                        || name.as_bytes().first().is_some_and(u8::is_ascii_digit))
                {
                    continue;
                }
                let sysroot = Utf8PathBuf::from_path_buf(ent.path()).unwrap();
                let Some(entry) = inspect_with_proof(&sysroot, &name, host, None) else {
                    continue;
                };
                let tmp = tempfile::tempdir().unwrap();
                let cache_dir = Utf8PathBuf::from_path_buf(tmp.path().join("cache")).unwrap();
                let dirs = vec![cache_dir.clone()];

                // Cold miss before write.
                assert!(read_cache(&dirs, &sysroot, &name, host).is_none());

                // Write and verify warm hit matches byte-for-byte.
                write_cache(&dirs, &entry);
                let hit = read_cache(&dirs, &sysroot, &name, host)
                    .unwrap_or_else(|| panic!("expected warm cache hit for {name}"));
                assert_eq!(hit, entry.versions);

                // Wrong toolchain_name or host misses.
                assert!(
                    read_cache(&dirs, &sysroot, "other-x86_64-unknown-linux-gnu", host).is_none()
                );
                assert!(read_cache(&dirs, &sysroot, &name, "aarch64-unknown-linux-gnu").is_none());

                // Tampered cache file fails closed (SHA-256 envelope check).
                let key = direct_versions_cache_key(&sysroot, &name, host);
                let file_path = cache_dir.join(format!("{key}.json"));
                let raw = std::fs::read_to_string(&file_path).unwrap();
                let tampered = raw.replacen("rustc ", "rustc!", 1);
                assert_ne!(tampered, raw);
                std::fs::write(&file_path, tampered).unwrap();
                assert!(read_cache(&dirs, &sysroot, &name, host).is_none());

                // Build a fake sysroot to verify stat & symlink invalidation without mutating rustup.
                let fake_sysroot =
                    Utf8PathBuf::from_path_buf(tmp.path().join("fake-sysroot")).unwrap();
                let bin_dir = fake_sysroot.join("bin");
                let lib_dir = fake_sysroot.join("lib");
                let rustlib_dir = lib_dir.join("rustlib");
                let host_lib_dir = rustlib_dir.join(host).join("lib");
                std::fs::create_dir_all(&bin_dir).unwrap();
                std::fs::create_dir_all(&host_lib_dir).unwrap();
                let manifest_path = rustlib_dir.join("multirust-channel-manifest.toml");
                let r_man = rustlib_dir.join(format!("manifest-rustc-{host}"));
                let c_man = rustlib_dir.join(format!("manifest-cargo-{host}"));
                let f_cargo = bin_dir.join("cargo");
                let f_rustc = bin_dir.join("rustc");
                let f_drv = lib_dir.join("librustc_driver-test.so");
                let f_llvm = lib_dir.join("libLLVM.so.test");
                for p in [
                    &manifest_path,
                    &r_man,
                    &c_man,
                    &f_cargo,
                    &f_rustc,
                    &f_drv,
                    &f_llvm,
                ] {
                    std::fs::write(p, b"stub").unwrap();
                }
                let fake_entry = DirectVersionsCacheEntry {
                    versions: entry.versions.clone(),
                    proof: DirectVersionsProof {
                        sysroot: fake_sysroot.to_string(),
                        toolchain_name: name.clone(),
                        host: host.to_owned(),
                        sysroot_stat: stat_dir_no_symlink(fake_sysroot.as_std_path()).unwrap(),
                        bin_dir_stat: stat_dir_no_symlink(bin_dir.as_std_path()).unwrap(),
                        lib_dir_stat: stat_dir_no_symlink(lib_dir.as_std_path()).unwrap(),
                        rustlib_dir_stat: stat_dir_no_symlink(rustlib_dir.as_std_path()).unwrap(),
                        manifest_path: manifest_path.to_string(),
                        manifest_stat: stat_regular_file_no_symlink(manifest_path.as_std_path())
                            .unwrap(),
                        manifest_rustc_stat: stat_regular_file_no_symlink(r_man.as_std_path())
                            .unwrap(),
                        manifest_cargo_stat: stat_regular_file_no_symlink(c_man.as_std_path())
                            .unwrap(),
                        cargo_path: f_cargo.to_string(),
                        cargo_stat: stat_regular_file_no_symlink(f_cargo.as_std_path()).unwrap(),
                        rustc_path: f_rustc.to_string(),
                        rustc_stat: stat_regular_file_no_symlink(f_rustc.as_std_path()).unwrap(),
                        driver_name: "librustc_driver-test.so".to_owned(),
                        driver_path: f_drv.to_string(),
                        driver_stat: stat_regular_file_no_symlink(f_drv.as_std_path()).unwrap(),
                        llvm_name: "libLLVM.so.test".to_owned(),
                        llvm_path: f_llvm.to_string(),
                        llvm_stat: stat_regular_file_no_symlink(f_llvm.as_std_path()).unwrap(),
                        rustlib_host_lib_stat: Some(
                            stat_dir_no_symlink(host_lib_dir.as_std_path()).unwrap(),
                        ),
                    },
                };
                // Write directly via `write_checked_cache_returning_path` (bypassing stability sleep on fresh tempdir files).
                let fake_key = direct_versions_cache_key(&fake_sysroot, &name, host);
                assert!(
                    write_checked_cache_returning_path(&dirs, &fake_key, &fake_entry).is_some()
                );
                reset_elf_pread_stats();
                assert_eq!(
                    read_cache(&dirs, &fake_sysroot, &name, host),
                    Some(entry.versions.clone())
                );
                assert_eq!(
                    take_elf_pread_stats(),
                    ElfPreadStats::default(),
                    "warm direct-versions cache hit must perform zero ELF preads"
                );
                // Corrupt/truncated JSON fails closed cleanly.
                let fake_cache_file = cache_dir.join(format!("{fake_key}.json"));
                std::fs::write(&fake_cache_file, b"{truncated-json").unwrap();
                assert!(read_cache(&dirs, &fake_sysroot, &name, host).is_none());
                assert!(
                    write_checked_cache_returning_path(&dirs, &fake_key, &fake_entry).is_some()
                );
                assert_eq!(
                    read_cache(&dirs, &fake_sysroot, &name, host),
                    Some(entry.versions.clone())
                );
                // Modifying `multirust-channel-manifest.toml` invalidates immediately.
                std::fs::write(&manifest_path, b"modified-manifest").unwrap();
                assert!(read_cache(&dirs, &fake_sysroot, &name, host).is_none());
                let mut refreshed = fake_entry.clone();
                refreshed.proof.manifest_stat =
                    stat_regular_file_no_symlink(manifest_path.as_std_path()).unwrap();
                assert!(write_checked_cache_returning_path(&dirs, &fake_key, &refreshed).is_some());
                assert_eq!(
                    read_cache(&dirs, &fake_sysroot, &name, host),
                    Some(entry.versions.clone())
                );
                // Modifying `lib/libLLVM.so.test` invalidates immediately.
                std::fs::write(&f_llvm, b"modified-llvm").unwrap();
                assert!(read_cache(&dirs, &fake_sysroot, &name, host).is_none());
                refreshed.proof.llvm_stat =
                    stat_regular_file_no_symlink(f_llvm.as_std_path()).unwrap();
                assert!(write_checked_cache_returning_path(&dirs, &fake_key, &refreshed).is_some());
                assert_eq!(
                    read_cache(&dirs, &fake_sysroot, &name, host),
                    Some(entry.versions.clone())
                );
                // Modifying `bin/cargo` size/mtime invalidates immediately.
                std::fs::write(&f_cargo, b"modified-cargo-binary").unwrap();
                assert!(read_cache(&dirs, &fake_sysroot, &name, host).is_none());

                // Replacing `bin/cargo` with a symlink also fails closed.
                std::fs::remove_file(&f_cargo).unwrap();
                std::os::unix::fs::symlink(&f_rustc, &f_cargo).unwrap();
                assert!(read_cache(&dirs, &fake_sysroot, &name, host).is_none());

                checked += 1;
            }
            assert!(checked >= 1);
        }

        #[test]
        fn coalesced_elf_phdrs_and_gnu_hash_parity_on_installed_toolchains() {
            let rustup_home = std::env::var_os("RUSTUP_HOME")
                .map(std::path::PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".rustup"))
                });
            let Some(tc_root) = rustup_home.map(|h| h.join("toolchains")) else {
                return;
            };
            let Ok(rd) = std::fs::read_dir(&tc_root) else {
                return;
            };
            let host = "x86_64-unknown-linux-gnu";
            let mut checked = 0usize;
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if !name.ends_with(&format!("-{host}")) {
                    continue;
                }
                let prefix = name.strip_suffix(&format!("-{host}")).unwrap();
                if prefix != "stable" && parse_three_part_semver(prefix).is_none() {
                    continue;
                }
                let rustc_bin = ent.path().join("bin/rustc");
                if !rustc_bin.is_file() {
                    continue;
                }

                // 1. `bin/rustc`: `open_phdrs` + `read_dynamic_from_phdrs` == section path in <= 3 preads (2 on official toolchains).
                reset_elf_pread_stats();
                let rustc_fast = Elf64::open_phdrs(&rustc_bin, RUSTC_HEAD_BYTES).unwrap();
                let fast_dyn = rustc_fast.read_dynamic_from_phdrs().unwrap();
                let rustc_stats = take_elf_pread_stats();
                assert!(
                    rustc_stats.pread_calls <= 3,
                    "expected <= 3 preads for bin/rustc on {name}, got {:?}",
                    rustc_stats
                );

                let rustc_ref = Elf64::open(&rustc_bin).unwrap();
                let ref_dyn = rustc_ref.read_dynamic().unwrap();
                assert_eq!(
                    fast_dyn, ref_dyn,
                    "bin/rustc dynamic parity mismatch on {name}"
                );

                // 2. `librustc_driver`: `Elf64::open` coalesces `shdrs + shstrtab` into 2 preads.
                let drv_name = fast_dyn
                    .0
                    .iter()
                    .find(|n| n.starts_with("librustc_driver-") && n.ends_with(".so"))
                    .unwrap();
                let drv_path = ent.path().join("lib").join(drv_name);
                reset_elf_pread_stats();
                let drv_elf = Elf64::open(&drv_path).unwrap();
                let drv_open_stats = take_elf_pread_stats();
                assert!(
                    drv_open_stats.pread_calls <= 2,
                    "expected coalesced shdrs+shstrtab (<= 2 preads) in Elf64::open for {drv_name} on {name}, got {:?}",
                    drv_open_stats
                );
                let (drv_needed, _) = drv_elf.read_dynamic().unwrap();
                let llvm_name = drv_needed
                    .iter()
                    .find(|n| n.starts_with("libLLVM"))
                    .unwrap();
                let llvm_path = ent.path().join("lib").join(llvm_name);

                // 3. `libLLVM.so`: `open_phdrs` + `lookup_gnu_hash_symbol_via_phdrs` == section path, <= 9 preads.
                reset_elf_pread_stats();
                let llvm_fast = Elf64::open_phdrs(&llvm_path, LLVM_HEAD_BYTES).unwrap();
                let fast_sym = llvm_fast
                    .lookup_gnu_hash_symbol_via_phdrs("LLVMGetVersion")
                    .unwrap();
                let fast_code_off = vaddr_to_offset(&llvm_fast.load_phdrs, fast_sym.0, 34).unwrap();
                let mut fast_code = [0u8; 34];
                llvm_fast
                    .read_slice_cached(fast_code_off, &mut fast_code)
                    .unwrap();
                let fast_ver = decode_llvm_get_version_x86_64(&fast_code).unwrap();
                let llvm_stats = take_elf_pread_stats();
                assert!(
                    llvm_stats.pread_calls <= 9,
                    "expected <= 9 preads for BOLT libLLVM on {name}, got {:?}",
                    llvm_stats
                );

                let llvm_ref = Elf64::open(&llvm_path).unwrap();
                let ref_sym = llvm_ref.lookup_gnu_hash_symbol("LLVMGetVersion").unwrap();
                let ref_phdrs = llvm_ref.read_load_phdrs().unwrap();
                let ref_code_off = vaddr_to_offset(&ref_phdrs, ref_sym.0, 34).unwrap();
                let mut ref_code = [0u8; 34];
                pread_exact(&llvm_ref.file, ref_code_off, &mut ref_code).unwrap();
                let ref_ver = decode_llvm_get_version_x86_64(&ref_code).unwrap();
                assert_eq!(
                    fast_sym, ref_sym,
                    "LLVMGetVersion sym parity mismatch on {name}"
                );
                assert_eq!(
                    fast_ver, ref_ver,
                    "LLVMGetVersion version parity mismatch on {name}"
                );

                checked += 1;
            }
            assert!(checked >= 1);
        }

        #[test]
        fn coalesced_elf_compact_synthetic_gnu_hash_pread_budget_and_fail_closed() {
            // Build a compact synthetic ELF64 x86_64 shared object containing
            // PT_LOAD + PT_DYNAMIC + .gnu.hash (with a chain collision before
            // `LLVMGetVersion`) + .dynsym + .dynstr + LLVMGetVersion machine code
            // plus section headers & .shstrtab for reference parity.
            let mut img = vec![0u8; 8192];
            let put_u16 =
                |b: &mut [u8], o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
            let put_u32 =
                |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
            let put_u64 =
                |b: &mut [u8], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
            let put_i64 =
                |b: &mut [u8], o: usize, v: i64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());

            // Offsets within page 0 (0..4096), code on page 1 (4096..4130), shstrtab+shdrs near 4300.
            let phoff = 64usize;
            let dyn_off = 256usize;
            let dyn_size = 16 * 8usize;
            let gh_off = 512usize;
            let dynsym_off = 640usize;
            let dynstr_off = 800usize;
            let code_off = 4096usize;
            let shstr_off = 4200usize;
            let shoff = 4352usize;

            // .dynstr: \0 + "other_sym\0" + "LLVMGetVersion\0"
            let mut dynstr = Vec::new();
            dynstr.push(0);
            let other_name_off = dynstr.len() as u32;
            dynstr.extend_from_slice(b"other_sym\0");
            let llvm_name_off = dynstr.len() as u32;
            dynstr.extend_from_slice(b"LLVMGetVersion\0");
            img[dynstr_off..dynstr_off + dynstr.len()].copy_from_slice(&dynstr);

            // .dynsym: 3 symbols (0: undef, 1: other_sym, 2: LLVMGetVersion)
            // sym 1
            let s1 = dynsym_off + ELF64_SYM_SIZE;
            put_u32(&mut img, s1, other_name_off);
            put_u16(&mut img, s1 + 6, 1);
            put_u64(&mut img, s1 + 8, code_off as u64 + 64);
            put_u64(&mut img, s1 + 16, 16);
            // sym 2: LLVMGetVersion
            let s2 = dynsym_off + 2 * ELF64_SYM_SIZE;
            put_u32(&mut img, s2, llvm_name_off);
            put_u16(&mut img, s2 + 6, 1);
            put_u64(&mut img, s2 + 8, code_off as u64);
            put_u64(&mut img, s2 + 16, 34);

            // .gnu.hash: nbuckets=1, symoffset=1, bloom_size=1, bloom_shift=0, bucket[0]=1
            // chain[0] (sym 1) has non-matching hash & low bit 0; chain[1] (sym 2) matches LLVMGetVersion | 1.
            let h_llvm = gnu_hash(b"LLVMGetVersion");
            put_u32(&mut img, gh_off, 1); // nbuckets
            put_u32(&mut img, gh_off + 4, 1); // symoffset
            put_u32(&mut img, gh_off + 8, 1); // bloom_size
            put_u32(&mut img, gh_off + 12, 0); // bloom_shift
            put_u64(&mut img, gh_off + 16, u64::MAX); // bloom[0]
            put_u32(&mut img, gh_off + 24, 1); // bucket[0] = sym 1
            put_u32(&mut img, gh_off + 28, (h_llvm ^ 0x10) & !1); // chain[0] (collision step)
            put_u32(&mut img, gh_off + 32, h_llvm | 1); // chain[1] (end of chain)
            let gh_size = 36u64;

            // PT_DYNAMIC entries
            let dyn_entries: [(i64, u64); 6] = [
                (DT_GNU_HASH, gh_off as u64),
                (DT_SYMTAB, dynsym_off as u64),
                (DT_SYMENT, ELF64_SYM_SIZE as u64),
                (DT_STRTAB, dynstr_off as u64),
                (DT_STRSZ, dynstr.len() as u64),
                (DT_NULL, 0),
            ];
            for (i, &(tag, val)) in dyn_entries.iter().enumerate() {
                put_i64(&mut img, dyn_off + i * 16, tag);
                put_u64(&mut img, dyn_off + i * 16 + 8, val);
            }

            // Program headers: PT_LOAD (covers 0..4200, va == off) and PT_DYNAMIC.
            put_u32(&mut img, phoff, PT_LOAD);
            put_u64(&mut img, phoff + 8, 0);
            put_u64(&mut img, phoff + 16, 0);
            put_u64(&mut img, phoff + 32, 4200);
            let ph1 = phoff + ELF64_PHDR_SIZE;
            put_u32(&mut img, ph1, PT_DYNAMIC);
            put_u64(&mut img, ph1 + 8, dyn_off as u64);
            put_u64(&mut img, ph1 + 16, dyn_off as u64);
            put_u64(&mut img, ph1 + 32, dyn_size as u64);

            // Code bytes for LLVMGetVersion (22.1.3)
            let code_bytes: [u8; 34] = [
                0x48, 0x85, 0xff, 0x74, 0x06, 0xc7, 0x07, 22, 0, 0, 0, 0x48, 0x85, 0xf6, 0x74,
                0x06, 0xc7, 0x06, 1, 0, 0, 0, 0x48, 0x85, 0xd2, 0x74, 0x06, 0xc7, 0x02, 3, 0, 0, 0,
                0xc3,
            ];
            img[code_off..code_off + 34].copy_from_slice(&code_bytes);

            // .shstrtab + 5 section headers (0: null, 1: .gnu.hash, 2: .dynsym, 3: .dynstr, 4: .shstrtab)
            let shstr = b"\0.gnu.hash\0.dynsym\0.dynstr\0.shstrtab\0";
            img[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);
            let write_shdr = |b: &mut [u8],
                              idx: usize,
                              name: u32,
                              ty: u32,
                              off: u64,
                              sz: u64,
                              link: u32,
                              ent: u64| {
                let o = shoff + idx * ELF64_SHDR_SIZE;
                put_u32(b, o, name);
                put_u32(b, o + 4, ty);
                put_u64(b, o + 24, off);
                put_u64(b, o + 32, sz);
                put_u32(b, o + 40, link);
                put_u64(b, o + 56, ent);
            };
            write_shdr(&mut img, 1, 1, SHT_GNU_HASH, gh_off as u64, gh_size, 2, 0);
            write_shdr(
                &mut img,
                2,
                11,
                SHT_DYNSYM,
                dynsym_off as u64,
                (3 * ELF64_SYM_SIZE) as u64,
                3,
                ELF64_SYM_SIZE as u64,
            );
            write_shdr(
                &mut img,
                3,
                19,
                3,
                dynstr_off as u64,
                dynstr.len() as u64,
                0,
                0,
            );
            write_shdr(
                &mut img,
                4,
                27,
                3,
                shstr_off as u64,
                shstr.len() as u64,
                0,
                0,
            );

            // ELF64 header
            img[0..4].copy_from_slice(b"\x7fELF");
            img[4] = 2; // ELFCLASS64
            img[5] = 1; // ELFDATA2LSB
            put_u16(&mut img, 18, EM_X86_64);
            put_u64(&mut img, 32, phoff as u64);
            put_u64(&mut img, 40, shoff as u64);
            put_u16(&mut img, 54, ELF64_PHDR_SIZE as u16);
            put_u16(&mut img, 56, 2); // phnum
            put_u16(&mut img, 58, ELF64_SHDR_SIZE as u16);
            put_u16(&mut img, 60, 5); // shnum
            put_u16(&mut img, 62, 4); // shstrndx

            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("libLLVM.so.compact");
            std::fs::write(&path, &img).unwrap();

            // Coalesced PHDR path must match section path in <= 3 preads (2: head + code).
            reset_elf_pread_stats();
            let fast = Elf64::open_phdrs(&path, LLVM_HEAD_BYTES).unwrap();
            let fast_sym = fast
                .lookup_gnu_hash_symbol_via_phdrs("LLVMGetVersion")
                .unwrap();
            let off = vaddr_to_offset(&fast.load_phdrs, fast_sym.0, 34).unwrap();
            let mut got_code = [0u8; 34];
            fast.read_slice_cached(off, &mut got_code).unwrap();
            let stats = take_elf_pread_stats();
            assert!(
                stats.pread_calls <= 3,
                "compact ELF GNU hash + code lookup must use <= 3 preads, got {:?}",
                stats
            );
            assert_eq!(decode_llvm_get_version_x86_64(&got_code), Some((22, 1, 3)));
            assert!(
                fast.lookup_gnu_hash_symbol_via_phdrs("NoSuchSymbol")
                    .is_none()
            );

            let reference = Elf64::open(&path).unwrap();
            assert_eq!(
                fast_sym,
                reference.lookup_gnu_hash_symbol("LLVMGetVersion").unwrap()
            );

            // Fail-closed: symlink rejected by O_NOFOLLOW.
            let sym_path = tmp.path().join("libLLVM.so.symlink");
            std::os::unix::fs::symlink(&path, &sym_path).unwrap();
            assert!(Elf64::open_phdrs(&sym_path, LLVM_HEAD_BYTES).is_none());

            // Fail-closed: wrong DT_SYMENT.
            let mut bad_syment = img.clone();
            put_u64(&mut bad_syment, dyn_off + 2 * 16 + 8, 16);
            let bad_path = tmp.path().join("libLLVM.so.bad_syment");
            std::fs::write(&bad_path, &bad_syment).unwrap();
            let bad_elf = Elf64::open_phdrs(&bad_path, LLVM_HEAD_BYTES).unwrap();
            assert!(
                bad_elf
                    .lookup_gnu_hash_symbol_via_phdrs("LLVMGetVersion")
                    .is_none()
            );
        }

        #[test]
        fn driver_rodata_page_clamped_step1_handles_unaligned_offset_and_straddle() {
            let short = "59807616e";
            let h1 = "59807616e1111111111111111111111111111111";
            let pat1 = format!("/rustc/{h1}/");
            let tmp = tempfile::tempdir().unwrap();
            let fake_path = tmp.path().join("fake-driver-unaligned");

            let ro_off: u64 = 2048;
            let ro_len: usize = 16 * 1024;
            let rodata = Shdr {
                name_off: 0,
                sh_type: 1,
                sh_flags: 0,
                sh_addr: 0,
                offset: ro_off,
                size: ro_len as u64,
                link: 0,
                entsize: 0,
            };
            // Offset 2048 has 2048 bytes left in page 0 -> Step 1 clamps to 2048 B (1 page).
            assert_eq!(driver_rodata_step1_len(rodata, ro_len), 2048);

            // Offset 3584 has only 512 B (< 1024 B) left in page 0 -> uses full 4 KiB Step 1.
            let near_end = Shdr {
                offset: 3584,
                ..rodata
            };
            assert_eq!(
                driver_rodata_step1_len(near_end, ro_len),
                DRIVER_RODATA_STEP1_BYTES
            );

            // Hit inside the clamped 2048 B page 0 -> Step 1 with <= 2048 B pread.
            let mut img = vec![b'.'; ro_off as usize + ro_len];
            img[ro_off as usize + 195..ro_off as usize + 195 + pat1.len()]
                .copy_from_slice(pat1.as_bytes());
            std::fs::write(&fake_path, &img).unwrap();
            let (file, stat) = open_regular_file_no_symlink(&fake_path).unwrap();
            let elf = Elf64 {
                file,
                file_len: img.len() as u64,
                stat,
                phoff: 0,
                phentsize: 0,
                phnum: 0,
                shdrs: Vec::new(),
                shstrndx: 0,
                shstrtab: OnceLock::new(),
                head: Vec::new(),
                tail_win: None,
                load_phdrs: Vec::new(),
                dyn_phdr: None,
            };
            reset_elf_pread_stats();
            let got = find_unique_rustc_commit_hash_progressive(&elf, rodata, short, None);
            let stats = take_elf_pread_stats();
            assert_eq!(got, Some((h1.to_owned(), DriverRodataTier::Step1)));
            assert_eq!(stats.pread_calls, 1);
            assert_eq!(stats.pread_bytes, 2048);

            // Straddling the clamped 2048 B boundary -> caught cleanly by Step 2 overlap.
            let mut straddle = vec![b'.'; ro_off as usize + ro_len];
            straddle[ro_off as usize + 2030..ro_off as usize + 2030 + pat1.len()]
                .copy_from_slice(pat1.as_bytes());
            std::fs::write(&fake_path, &straddle).unwrap();
            let (file2, stat2) = open_regular_file_no_symlink(&fake_path).unwrap();
            let elf2 = Elf64 {
                file: file2,
                file_len: straddle.len() as u64,
                stat: stat2,
                phoff: 0,
                phentsize: 0,
                phnum: 0,
                shdrs: Vec::new(),
                shstrndx: 0,
                shstrtab: OnceLock::new(),
                head: Vec::new(),
                tail_win: None,
                load_phdrs: Vec::new(),
                dyn_phdr: None,
            };
            assert_eq!(
                find_unique_rustc_commit_hash_progressive(&elf2, rodata, short, None),
                Some((h1.to_owned(), DriverRodataTier::Step2))
            );
        }

        #[test]
        fn llvm_data_producer_fast_path_parity_pread_budget_and_fail_closed() {
            let valid =
                b"\0\x0022.1.2-rust-1.95.0-stable 1cb4e3833c1919c2e6fb579a23ac0e2b22587b7e\0";
            assert_eq!(
                parse_unique_llvm_producer_patch(valid, 22, 1, "1.95.0"),
                Some(2)
            );
            // Missing leading NUL, missing trailing NUL, uppercase/non-hex rev, wrong release/maj/min,
            // leading-zero patch, or conflicting duplicate patches must all fail closed (`None`).
            assert_eq!(
                parse_unique_llvm_producer_patch(&valid[2..], 22, 1, "1.95.0"),
                None
            );
            assert_eq!(
                parse_unique_llvm_producer_patch(&valid[..valid.len() - 1], 22, 1, "1.95.0"),
                None
            );
            assert_eq!(
                parse_unique_llvm_producer_patch(
                    b"\x0022.1.2-rust-1.95.0-stable 1CB4e3833c1919c2e6fb579a23ac0e2b22587b7e\0",
                    22,
                    1,
                    "1.95.0"
                ),
                None
            );
            assert_eq!(
                parse_unique_llvm_producer_patch(valid, 22, 1, "1.96.0"),
                None
            );
            assert_eq!(
                parse_unique_llvm_producer_patch(valid, 22, 2, "1.95.0"),
                None
            );
            assert_eq!(
                parse_unique_llvm_producer_patch(
                    b"\x0022.1.02-rust-1.95.0-stable 1cb4e3833c1919c2e6fb579a23ac0e2b22587b7e\0",
                    22,
                    1,
                    "1.95.0"
                ),
                None
            );
            let dup_conflict = b"\x0022.1.2-rust-1.95.0-stable 1cb4e3833c1919c2e6fb579a23ac0e2b22587b7e\x0022.1.3-rust-1.95.0-stable 1cb4e3833c1919c2e6fb579a23ac0e2b22587b7e\0";
            assert_eq!(
                parse_unique_llvm_producer_patch(dup_conflict, 22, 1, "1.95.0"),
                None
            );

            // Live parity across every installed official Linux x86_64 stable rustup toolchain.
            let rustup_home = std::env::var_os("RUSTUP_HOME")
                .map(std::path::PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".rustup"))
                });
            let Some(toolchains_dir) = rustup_home.map(|h| h.join("toolchains")) else {
                return;
            };
            let Ok(rd) = std::fs::read_dir(&toolchains_dir) else {
                return;
            };
            let mut checked = 0usize;
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if !name.ends_with("-x86_64-unknown-linux-gnu") {
                    continue;
                }
                let manifest_path = ent
                    .path()
                    .join("lib/rustlib/multirust-channel-manifest.toml");
                let Some(((_, _, _, rver, _, _), _)) = read_manifest_versions(&manifest_path)
                else {
                    continue;
                };
                if parse_three_part_semver(&rver).is_none() {
                    continue;
                }
                let rustc_path = ent.path().join("bin/rustc");
                let Some(rustc_elf) = Elf64::open_phdrs(&rustc_path, RUSTC_HEAD_BYTES) else {
                    continue;
                };
                let Some((rustc_needed, _)) = rustc_elf.read_dynamic_from_phdrs() else {
                    continue;
                };
                let Some(drv_name) = rustc_needed
                    .iter()
                    .find(|n| n.starts_with("librustc_driver-") && n.ends_with(".so"))
                else {
                    continue;
                };
                let drv_elf = Elf64::open(&ent.path().join("lib").join(drv_name)).unwrap();
                let (drv_needed, _) = drv_elf.read_dynamic().unwrap();
                let Some((exp_maj, exp_min, llvm_name)) = drv_needed
                    .iter()
                    .find_map(|n| parse_llvm_needed_name(n, &rver))
                else {
                    continue;
                };
                let llvm_path = ent.path().join("lib").join(llvm_name);

                reset_elf_pread_stats();
                let llvm_fast = Elf64::open_phdrs(&llvm_path, LLVM_HEAD_BYTES).unwrap();
                let got_ver = llvm_fast
                    .read_llvm_version_fast_or_gnu_hash(exp_maj, exp_min, &rver, None)
                    .unwrap();
                let stats = take_elf_pread_stats();

                let llvm_ref = Elf64::open(&llvm_path).unwrap();
                let ref_sym = llvm_ref.lookup_gnu_hash_symbol("LLVMGetVersion").unwrap();
                let ref_phdrs = llvm_ref.read_load_phdrs().unwrap();
                let ref_code_off = vaddr_to_offset(&ref_phdrs, ref_sym.0, 34).unwrap();
                let mut ref_code = [0u8; 34];
                pread_exact(&llvm_ref.file, ref_code_off, &mut ref_code).unwrap();
                let ref_ver = decode_llvm_get_version_x86_64(&ref_code).unwrap();
                assert_eq!(got_ver, ref_ver, "libLLVM version mismatch on {name}");
                if llvm_fast
                    .read_llvm_data_producer_page()
                    .and_then(|b| parse_unique_llvm_producer_patch(&b, exp_maj, exp_min, &rver))
                    .is_some()
                {
                    assert!(
                        stats.pread_calls <= 3,
                        "expected <= 3 pread64s on libLLVM .data fast path for {name}, got {:?}",
                        stats
                    );
                }
                checked += 1;
            }
            assert!(checked >= 1);
        }

        #[test]
        fn cargo_shstrtab_free_fast_path_parity_and_pread_budget() {
            let rustup_home = std::env::var_os("RUSTUP_HOME")
                .map(std::path::PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".rustup"))
                });
            let Some(toolchains_dir) = rustup_home.map(|h| h.join("toolchains")) else {
                return;
            };
            let Ok(rd) = std::fs::read_dir(&toolchains_dir) else {
                return;
            };
            let mut checked = 0usize;
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if !name.ends_with("-x86_64-unknown-linux-gnu") {
                    continue;
                }
                let manifest_path = ent
                    .path()
                    .join("lib/rustlib/multirust-channel-manifest.toml");
                let Some(((_, cshort, _, rver, rshort, rdate), _)) =
                    read_manifest_versions(&manifest_path)
                else {
                    continue;
                };
                if parse_three_part_semver(&rver).is_none() {
                    continue;
                }
                let cargo_path = ent.path().join("bin/cargo");
                let stamp = format!("rustc version {rver} ({rshort} {rdate})");

                reset_elf_pread_stats();
                let elf = Elf64::open(&cargo_path).unwrap();
                let (fast_comment_sh, fast_rodata_sh) =
                    elf.find_cargo_comment_and_rodata_fast().unwrap();
                let (band_start, band_len) =
                    cargo_rodata_step1_band_for_offset(fast_rodata_sh.offset, fast_rodata_sh.size)
                        .unwrap();
                let fast_comment = elf
                    .read_section(fast_comment_sh, MAX_COMMENT_BYTES)
                    .unwrap();
                let band_buf = pread_vec(
                    &elf.file,
                    elf.file_len,
                    fast_rodata_sh.offset + band_start,
                    band_len,
                )
                .unwrap();
                assert!(bytes_contain(&fast_comment, stamp.as_bytes()));
                let (fast_hash, tier) = find_unique_cargo_commit_hash_with_band(
                    &elf,
                    fast_rodata_sh,
                    &cshort,
                    Some((band_start, &band_buf)),
                )
                .unwrap();
                let stats = take_elf_pread_stats();
                assert!(
                    elf.shstrtab.get().is_none(),
                    "fast cargo path must not load .shstrtab on {name}"
                );
                assert_eq!(
                    tier,
                    CargoRodataTier::Step1,
                    "expected 1-page Step1 hit on {name}"
                );
                assert!(
                    stats.pread_calls <= 4,
                    "expected <= 4 preads on bin/cargo fast path for {name}, got {:?}",
                    stats
                );

                let ref_comment_sh = elf.find_section_by_name(".comment").unwrap();
                let ref_rodata_sh = elf.find_section_by_name(".rodata").unwrap();
                assert_eq!(fast_comment_sh.offset, ref_comment_sh.offset);
                assert_eq!(fast_comment_sh.size, ref_comment_sh.size);
                assert_eq!(fast_rodata_sh.offset, ref_rodata_sh.offset);
                assert_eq!(fast_rodata_sh.size, ref_rodata_sh.size);
                let (ref_hash, _) =
                    find_unique_cargo_commit_hash_with_band(&elf, ref_rodata_sh, &cshort, None)
                        .unwrap();
                assert_eq!(fast_hash, ref_hash, "cargo commit hash mismatch on {name}");
                checked += 1;
            }
            assert!(checked >= 1);
        }

        #[test]
        fn parse_rustc_comment_short_hash_handles_valid_and_malformed_inputs() {
            assert_eq!(
                parse_rustc_comment_short_hash(
                    b"rustc version 1.95.0 (59807616e 2026-04-14)\0Linker: LLD 22.1.0\0"
                )
                .as_deref(),
                Some("59807616e")
            );
            assert_eq!(
                parse_rustc_comment_short_hash(
                    b"GCC: (GNU) 9.5.0\0rustc version 1.101.0 (4fe83d837 2026-12-22)\0"
                )
                .as_deref(),
                Some("4fe83d837")
            );
            assert_eq!(parse_rustc_comment_short_hash(b"GCC: (GNU) 9.5.0\0"), None);
            assert_eq!(
                parse_rustc_comment_short_hash(b"rustc version 1.95.0 (NOTHEX!! 2026-04-14)\0"),
                None
            );
            assert_eq!(
                parse_rustc_comment_short_hash(b"rustc version 1.95.0 (123 2026-04-14)\0"),
                None
            );
        }

        #[test]
        fn inspect_with_proof_precomputed_dir_stats_matches_fresh_stats_byte_for_byte() {
            let rustup_home = std::env::var_os("RUSTUP_HOME")
                .map(std::path::PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".rustup"))
                });
            let Some(tc_dir) = rustup_home.map(|h| h.join("toolchains")) else {
                return;
            };
            let Ok(rd) = std::fs::read_dir(&tc_dir) else {
                return;
            };
            let host = "x86_64-unknown-linux-gnu";
            let mut checked = 0usize;
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if !name.ends_with(host) || !ent.path().join("bin/cargo").is_file() {
                    continue;
                }
                let sysroot = Utf8PathBuf::from_path_buf(ent.path()).unwrap();
                let pre = PrecomputedDirStats {
                    sysroot_stat: stat_dir_no_symlink(sysroot.as_std_path()).unwrap(),
                    bin_dir_stat: stat_dir_no_symlink(sysroot.join("bin").as_std_path()).unwrap(),
                    rustlib_dir_stat: stat_dir_no_symlink(
                        sysroot.join("lib/rustlib").as_std_path(),
                    )
                    .unwrap(),
                    cargo_stat: stat_regular_file_no_symlink(
                        sysroot.join("bin/cargo").as_std_path(),
                    ),
                    rustc_stat: stat_regular_file_no_symlink(
                        sysroot.join("bin/rustc").as_std_path(),
                    ),
                };
                let fresh = inspect_with_proof(&sysroot, &name, host, None).unwrap();
                let reused = inspect_with_proof(&sysroot, &name, host, Some(&pre)).unwrap();
                assert_eq!(
                    serde_json::to_vec(&fresh).unwrap(),
                    serde_json::to_vec(&reused).unwrap(),
                    "precomputed DirStats must yield byte-identical proof & versions on {name}"
                );

                // Warm XDG cache validation with PrecomputedDirStats must hit
                // when stats match and fail closed when cargo/rustc stats differ.
                let cache_tmp = tempfile::tempdir().unwrap();
                let cache_dir = Utf8PathBuf::from_path_buf(cache_tmp.path().to_path_buf()).unwrap();
                write_cache(std::slice::from_ref(&cache_dir), &reused);
                let hit = read_cache_with_stats(
                    std::slice::from_ref(&cache_dir),
                    &sysroot,
                    &name,
                    host,
                    Some(&pre),
                )
                .expect("matching PrecomputedDirStats must hit warm direct-versions cache");
                assert_eq!(hit, reused.versions);

                let mut bad_cargo = pre.clone();
                bad_cargo.cargo_stat.as_mut().unwrap().size += 1;
                assert!(
                    read_cache_with_stats(
                        std::slice::from_ref(&cache_dir),
                        &sysroot,
                        &name,
                        host,
                        Some(&bad_cargo),
                    )
                    .is_none(),
                    "mismatched precomputed cargo_stat must invalidate warm cache hit"
                );

                let mut bad_rustc = pre.clone();
                bad_rustc.rustc_stat.as_mut().unwrap().size += 1;
                assert!(
                    read_cache_with_stats(&[cache_dir], &sysroot, &name, host, Some(&bad_rustc),)
                        .is_none(),
                    "mismatched precomputed rustc_stat must invalidate warm cache hit"
                );
                checked += 1;
            }
            assert!(checked >= 1);
        }

        #[test]
        fn scan_lib_dir_for_llvm_and_stat_handles_unique_multiple_and_symlink() {
            let tmp = tempfile::tempdir().unwrap();
            let lib_dir = tmp.path().join("lib");
            std::fs::create_dir_all(&lib_dir).unwrap();
            std::fs::write(lib_dir.join("libLLVM.so.22.1-rust-1.95.0-stable"), b"").unwrap();
            let (st, cand, _dir_file) = scan_lib_dir_for_llvm_and_stat(&lib_dir, "1.95.0").unwrap();
            assert_eq!(st, stat_dir_no_symlink(&lib_dir).unwrap());
            assert_eq!(
                cand,
                Some((22, 1, "libLLVM.so.22.1-rust-1.95.0-stable".to_owned()))
            );

            // Second matching LLVM shared library must fail closed (`cand == None`).
            std::fs::write(lib_dir.join("libLLVM.so.21.1-rust-1.95.0-stable"), b"").unwrap();
            let (_, cand_multi, _) = scan_lib_dir_for_llvm_and_stat(&lib_dir, "1.95.0").unwrap();
            assert_eq!(cand_multi, None);

            // Symlinked `lib/` directory must fail closed (`None`).
            let sym_lib = tmp.path().join("lib-sym");
            std::os::unix::fs::symlink(&lib_dir, &sym_lib).unwrap();
            assert!(scan_lib_dir_for_llvm_and_stat(&sym_lib, "1.95.0").is_none());
        }

        #[test]
        fn toolchain_wave_lstat_sharing_stat_free_direct_versions_and_32k_lib_scan() {
            let tmp = tempfile::tempdir().unwrap();
            let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
            let ws1 = root.join("ws1");
            let ws2 = root.join("ws2");
            let sysroot = root.join("sysroot");
            let lib_dir = sysroot.join("lib");
            let cache_dir = root.join("cache");
            std::fs::create_dir_all(&ws1).unwrap();
            std::fs::create_dir_all(&ws2).unwrap();
            std::fs::create_dir_all(&lib_dir).unwrap();
            std::fs::create_dir_all(&cache_dir).unwrap();

            // Populate >700 distractor `.so` entries (>24 KiB dirents, crossing old 4 KiB/16 KiB)
            // plus one matching LLVM library to exercise 32 KiB uninit `getdents64`.
            for i in 0..720 {
                std::fs::write(lib_dir.join(format!("libnoise_{i:04}_padding.so")), b"").unwrap();
            }
            let llvm_name = "libLLVM.so.22.1-rust-1.95.0-stable";
            let llvm_path = lib_dir.join(llvm_name);
            std::fs::write(&llvm_path, b"elf").unwrap();

            let (lib_st, cand, _lib_dir_f) =
                scan_lib_dir_for_llvm_and_stat(lib_dir.as_std_path(), "1.95.0")
                    .expect("32 KiB lib dir scan must succeed");
            assert_eq!(cand, Some((22, 1, llvm_name.to_owned())));

            // Seed a valid DirectVersionsCacheEntry on disk.
            let dummy_stat = StatFingerprint {
                dev: 1,
                ino: 2,
                size: 3,
                mtime_sec: 100,
                mtime_nsec: 0,
                ctime_sec: 100,
                ctime_nsec: 0,
                mode: 0o100644,
            };
            let entry = DirectVersionsCacheEntry {
                versions: DirectVersions {
                    cargo_vv: "cargo 1.96.0\n".to_owned(),
                    rustc_vv: "rustc 1.95.0\n".to_owned(),
                    plain_cfg: None,
                },
                proof: DirectVersionsProof {
                    sysroot: sysroot.to_string(),
                    toolchain_name: "1.95.0-x86_64-unknown-linux-gnu".to_owned(),
                    host: "x86_64-unknown-linux-gnu".to_owned(),
                    sysroot_stat: dummy_stat.clone(),
                    bin_dir_stat: dummy_stat.clone(),
                    lib_dir_stat: dummy_stat.clone(),
                    rustlib_dir_stat: dummy_stat.clone(),
                    manifest_path: sysroot
                        .join("lib/rustlib/multirust-channel-manifest.toml")
                        .to_string(),
                    manifest_stat: dummy_stat.clone(),
                    manifest_rustc_stat: dummy_stat.clone(),
                    manifest_cargo_stat: dummy_stat.clone(),
                    cargo_path: sysroot.join("bin/cargo").to_string(),
                    cargo_stat: dummy_stat.clone(),
                    rustc_path: sysroot.join("bin/rustc").to_string(),
                    rustc_stat: dummy_stat.clone(),
                    driver_name: "librustc_driver-test.so".to_owned(),
                    driver_path: lib_dir.join("librustc_driver-test.so").to_string(),
                    driver_stat: dummy_stat.clone(),
                    llvm_name: llvm_name.to_owned(),
                    llvm_path: llvm_path.to_string(),
                    llvm_stat: dummy_stat.clone(),
                    rustlib_host_lib_stat: Some(dummy_stat),
                },
            };
            let key =
                direct_versions_cache_key(&sysroot, &entry.proof.toolchain_name, &entry.proof.host);
            let written = write_cache(std::slice::from_ref(&cache_dir), &entry).unwrap();
            assert!(written.exists());

            // Explicit `need_stat = true` returns `Some(stat)` for mem-cache population;
            // `need_stat = false` uses stat-free `<32 KiB` `pread64` (`stat == None`).
            let (out_entry, _, out_stat) = read_checked_direct_versions_with_opt_stat(
                std::slice::from_ref(&cache_dir),
                &key,
                true,
            )
            .expect("cache read with need_stat=true must succeed");
            assert_eq!(out_entry.versions, entry.versions);
            assert!(
                out_stat.is_some(),
                "need_stat=true must return StatFingerprint"
            );

            // Inside an active wave, `read_checked_direct_versions_with_stat` uses stat-free `<32 KiB`
            // `pread64` (`stat == None`) and `stat_*_no_symlink` shares sysroot lstats across workspaces.
            let wave_env = Some(vec![
                ("RUSTUP_HOME".into(), root.join("rustup").as_str().into()),
                ("CARGO_HOME".into(), root.join("cargo").as_str().into()),
            ]);
            {
                let _g1 = crate::cargo::CargoWaveGuard::enter(
                    &ws1,
                    std::ffi::OsStr::new("cargo"),
                    &wave_env,
                );
                let _g2 = crate::cargo::CargoWaveGuard::enter(
                    &ws2,
                    std::ffi::OsStr::new("cargo"),
                    &wave_env,
                );
                crate::cargo::register_wave_sysroot_for(&ws1, sysroot.as_std_path());

                let (wave_entry, _, wave_stat) =
                    read_checked_direct_versions_with_stat(std::slice::from_ref(&cache_dir), &key)
                        .expect("cache read inside wave must succeed");
                assert_eq!(wave_entry.versions, entry.versions);
                assert!(
                    wave_stat.is_none(),
                    "inside active wave must elide fstat via stat-free pread64"
                );

                let f_st = stat_regular_file_no_symlink(llvm_path.as_std_path()).unwrap();
                let d_st = stat_dir_no_symlink(lib_dir.as_std_path()).unwrap();
                assert_eq!(d_st, lib_st);
                assert_eq!(f_st.size, 3);
                assert!(
                    crate::cargo::cargo_probe_wave().contains_stamp_lstat(llvm_path.as_std_path())
                );
                assert!(
                    crate::cargo::cargo_probe_wave().contains_stamp_lstat(lib_dir.as_std_path())
                );

                // Symlink under sysroot must still fail closed (`None`).
                let sym = lib_dir.join("libLLVM-link.so");
                std::os::unix::fs::symlink(llvm_path.as_std_path(), sym.as_std_path()).unwrap();
                assert!(stat_regular_file_no_symlink(sym.as_std_path()).is_none());
            }

            // Dropping all wave guards evicts sysroot lstats immediately.
            assert!(
                !crate::cargo::cargo_probe_wave().contains_stamp_lstat(llvm_path.as_std_path())
            );
            assert!(!crate::cargo::cargo_probe_wave().contains_stamp_lstat(lib_dir.as_std_path()));
        }

        #[test]
        fn open_regular_file_no_fadvise_and_lib_dir_fd_handoff_preserve_manifest_and_elf_checks() {
            use std::os::unix::fs::symlink;
            use std::os::unix::io::AsRawFd as _;

            let tmp = tempfile::tempdir().unwrap();
            let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
            let lib_dir = root.join("lib");
            std::fs::create_dir_all(&lib_dir).unwrap();

            let manifest = root.join("multirust-channel-manifest.toml");
            std::fs::write(&manifest, b"manifest-body").unwrap();
            let llvm_name = "libLLVM.so.22.1-rust-1.95.0-stable";
            let llvm_file = lib_dir.join(llvm_name);
            std::fs::write(&llvm_file, b"\x7fELFstub").unwrap();
            let sym_manifest = root.join("sym-manifest.toml");
            symlink(manifest.as_std_path(), sym_manifest.as_std_path()).unwrap();
            let sym_llvm = lib_dir.join("libLLVM.so.sym");
            symlink(llvm_file.as_std_path(), sym_llvm.as_std_path()).unwrap();

            // `open_regular_file_no_symlink_no_fadvise` reads regular files and rejects symlinks/dirs.
            let (_mf, m_stat) =
                open_regular_file_no_symlink_no_fadvise(manifest.as_std_path()).unwrap();
            assert_eq!(m_stat.size, b"manifest-body".len() as u64);
            assert!(open_regular_file_no_symlink_no_fadvise(sym_manifest.as_std_path()).is_none());
            assert!(open_regular_file_no_symlink_no_fadvise(lib_dir.as_std_path()).is_none());

            // `scan_lib_dir_for_llvm_and_stat` hands off open `lib_dir` fd into `open_regular_file_at_no_symlink`.
            let (_lib_st, cand, lib_dir_file) =
                scan_lib_dir_for_llvm_and_stat(lib_dir.as_std_path(), "1.95.0").unwrap();
            assert_eq!(cand, Some((22, 1, llvm_name.to_owned())));
            let (_lf, l_stat) = open_regular_file_at_no_symlink(
                lib_dir_file.as_raw_fd(),
                llvm_name,
                llvm_file.as_std_path(),
                true,
            )
            .unwrap();
            assert_eq!(l_stat.size, b"\x7fELFstub".len() as u64);

            // Symlink and traversal names must fail closed via `openat(O_NOFOLLOW)` + slash rejection.
            assert!(
                open_regular_file_at_no_symlink(
                    lib_dir_file.as_raw_fd(),
                    "libLLVM.so.sym",
                    sym_llvm.as_std_path(),
                    true,
                )
                .is_none()
            );
            assert!(
                open_regular_file_at_no_symlink(
                    lib_dir_file.as_raw_fd(),
                    "../multirust-channel-manifest.toml",
                    manifest.as_std_path(),
                    true,
                )
                .is_none()
            );
        }

        #[test]
        fn elf_pread_two_coalesced_same_and_adjacent_pages_preserves_disjoint_pages() {
            let tmp = tempfile::tempdir().unwrap();
            let p = tmp.path().join("blob.elf");
            let mut data = vec![0u8; 16_384];
            data[100..112].copy_from_slice(b"HELLO_PAGE_0");
            data[2000..2012].copy_from_slice(b"ALSO__PAGE_0");
            data[4100..4112].copy_from_slice(b"ADJAC_PAGE_1");
            data[12300..12312].copy_from_slice(b"FAR___PAGE_3");
            std::fs::write(&p, &data).unwrap();
            let file = File::open(&p).unwrap();
            let flen = data.len() as u64;

            // Same 4 KiB page -> coalesced into 1 pread64.
            ELF_PREAD_STATS.with(|s| s.set(ElfPreadStats::default()));
            let (a, b) = pread_two_coalesced_if_same_pages(&file, flen, 100, 12, 2000, 12).unwrap();
            assert_eq!(a, b"HELLO_PAGE_0");
            assert_eq!(b, b"ALSO__PAGE_0");
            assert_eq!(ELF_PREAD_STATS.with(|s| s.get().pread_calls), 1);

            // Strictly contiguous pages (page 0 + page 1) -> coalesced into 1 pread64.
            ELF_PREAD_STATS.with(|s| s.set(ElfPreadStats::default()));
            let (a, b) =
                pread_two_coalesced_if_same_pages(&file, flen, 2000, 12, 4100, 12).unwrap();
            assert_eq!(a, b"ALSO__PAGE_0");
            assert_eq!(b, b"ADJAC_PAGE_1");
            assert_eq!(ELF_PREAD_STATS.with(|s| s.get().pread_calls), 1);

            // Disjoint non-adjacent pages (page 0 + page 3) -> 2 pread64s, never faulting pages 1..2.
            ELF_PREAD_STATS.with(|s| s.set(ElfPreadStats::default()));
            let (a, b) =
                pread_two_coalesced_if_same_pages(&file, flen, 100, 12, 12300, 12).unwrap();
            assert_eq!(a, b"HELLO_PAGE_0");
            assert_eq!(b, b"FAR___PAGE_3");
            assert_eq!(ELF_PREAD_STATS.with(|s| s.get().pread_calls), 2);

            // Out-of-bounds fails closed.
            assert!(pread_two_coalesced_if_same_pages(&file, flen, 100, 12, flen, 4).is_none());
        }

        #[test]
        fn elf_open_shdrs_compact_page0_coalesces_into_single_pread_and_accepts_prestat() {
            let tmp = tempfile::tempdir().unwrap();
            let p = tmp.path().join("compact.elf");
            // Build a valid minimal 64-bit x86_64 ELF fitting inside page 0 (<= 4096 B):
            // [0..64): ehdr, [64..80): .shstrtab, [80..208): 2 shdrs (NULL + .shstrtab).
            let shstrtab = b"\0.shstrtab\0";
            let shoff: u64 = 80;
            let mut elf = vec![0u8; 80 + 2 * ELF64_SHDR_SIZE];
            elf[0..4].copy_from_slice(b"\x7fELF");
            elf[4] = 2; // ELFCLASS64
            elf[5] = 1; // ELFDATA2LSB
            elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
            elf[40..48].copy_from_slice(&shoff.to_le_bytes());
            elf[58..60].copy_from_slice(&(ELF64_SHDR_SIZE as u16).to_le_bytes());
            elf[60..62].copy_from_slice(&2u16.to_le_bytes()); // shnum = 2
            elf[62..64].copy_from_slice(&1u16.to_le_bytes()); // shstrndx = 1
            elf[64..64 + shstrtab.len()].copy_from_slice(shstrtab);
            // Section 1 (.shstrtab) header at offset 80 + 64 = 144.
            let s1 = 80 + ELF64_SHDR_SIZE;
            elf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes()); // name_off = 1
            elf[s1 + 24..s1 + 32].copy_from_slice(&64u64.to_le_bytes()); // offset = 64
            elf[s1 + 32..s1 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
            std::fs::write(&p, &elf).unwrap();

            let pre_fp = crate::cache_util::stat_fingerprint_from_meta(
                &std::fs::symlink_metadata(&p).unwrap(),
            );
            ELF_PREAD_STATS.with(|s| s.set(ElfPreadStats::default()));
            let parsed = Elf64::open_shdrs_with_prestat(&p, true, Some(pre_fp.clone()))
                .expect("compact page-0 ELF must parse cleanly");
            assert_eq!(parsed.stat, pre_fp);
            assert_eq!(
                ELF_PREAD_STATS.with(|s| s.get().pread_calls),
                1,
                "compact <=4 KiB ELF must coalesce ehdr + shdrs + shstrtab into 1 pread64"
            );
            assert!(parsed.find_section_by_name(".shstrtab").is_some());
        }

        #[test]
        fn pread_three_coalesced_and_open_lib_dir_at_prestat_parity_and_symlink_fail_closed() {
            let tmp = tempfile::tempdir().unwrap();
            // 1) `pread_three_coalesced_if_same_pages` coalesces same/adjacent 4 KiB
            //    pages into 1–2 `pread64`s while never coalescing distant pages.
            let data_path = tmp.path().join("blob.bin");
            let mut blob = vec![0u8; 32_768];
            for (i, b) in blob.iter_mut().enumerate() {
                *b = ((i * 31) ^ (i >> 4)) as u8;
            }
            std::fs::write(&data_path, &blob).unwrap();
            let file = File::open(&data_path).unwrap();
            let flen = blob.len() as u64;

            // All 3 slices on pages 0..=1 (strictly abutting) -> 1 `pread64`.
            ELF_PREAD_STATS.with(|s| s.set(ElfPreadStats::default()));
            let (b0, b1, b2) = pread_three_coalesced_if_same_pages(
                &file,
                flen,
                Some((4120, 48)),
                (16, 64),
                (3900, 128),
            )
            .unwrap();
            assert_eq!(ELF_PREAD_STATS.with(|s| s.get().pread_calls), 1);
            assert_eq!(b0.unwrap(), &blob[4120..4168]);
            assert_eq!(b1, &blob[16..80]);
            assert_eq!(b2, &blob[3900..4028]);

            // Two abutting (pages 0..=1) + one distant (page 7) -> 2 `pread64`s.
            ELF_PREAD_STATS.with(|s| s.set(ElfPreadStats::default()));
            let (b0, b1, b2) = pread_three_coalesced_if_same_pages(
                &file,
                flen,
                Some((28_672 + 12, 32)),
                (100, 50),
                (4096 + 20, 40),
            )
            .unwrap();
            assert_eq!(ELF_PREAD_STATS.with(|s| s.get().pread_calls), 2);
            assert_eq!(b0.unwrap(), &blob[28_684..28_716]);
            assert_eq!(b1, &blob[100..150]);
            assert_eq!(b2, &blob[4116..4156]);

            // Three distant pages (0, 3, 7) -> 3 `pread64`s (zero extra pages faulted).
            ELF_PREAD_STATS.with(|s| s.set(ElfPreadStats::default()));
            let (b0, b1, b2) = pread_three_coalesced_if_same_pages(
                &file,
                flen,
                Some((0, 16)),
                (12_288, 16),
                (28_672, 16),
            )
            .unwrap();
            assert_eq!(ELF_PREAD_STATS.with(|s| s.get().pread_calls), 3);
            assert_eq!(b0.unwrap(), &blob[0..16]);
            assert_eq!(b1, &blob[12_288..12_304]);
            assert_eq!(b2, &blob[28_672..28_688]);

            // Out-of-bounds fails closed.
            assert!(
                pread_three_coalesced_if_same_pages(
                    &file,
                    flen,
                    Some((flen - 4, 16)),
                    (0, 8),
                    (8, 8),
                )
                .is_none()
            );

            // 2) `open_lib_dir_and_stat` + `open_shdrs_at_with_prestat` reuse the
            //    open `lib/` fd with zero `getdents64` and reject symlinks fail-closed.
            let lib_dir = tmp.path().join("lib");
            std::fs::create_dir_all(&lib_dir).unwrap();
            let sym_lib = tmp.path().join("lib-link");
            std::os::unix::fs::symlink(&lib_dir, &sym_lib).unwrap();
            assert!(
                open_lib_dir_and_stat(&sym_lib).is_none(),
                "symlinked lib dir must fail closed"
            );

            let elf_name = "librustc_driver-test.so";
            let elf_path = lib_dir.join(elf_name);
            let shstrtab = b"\0.shstrtab\0";
            let shoff: u64 = 80;
            let mut elf = vec![0u8; 80 + 2 * ELF64_SHDR_SIZE];
            elf[0..4].copy_from_slice(b"\x7fELF");
            elf[4] = 2;
            elf[5] = 1;
            elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
            elf[40..48].copy_from_slice(&shoff.to_le_bytes());
            elf[58..60].copy_from_slice(&(ELF64_SHDR_SIZE as u16).to_le_bytes());
            elf[60..62].copy_from_slice(&2u16.to_le_bytes());
            elf[62..64].copy_from_slice(&1u16.to_le_bytes());
            elf[64..64 + shstrtab.len()].copy_from_slice(shstrtab);
            let s1 = 80 + ELF64_SHDR_SIZE;
            elf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
            elf[s1 + 24..s1 + 32].copy_from_slice(&64u64.to_le_bytes());
            elf[s1 + 32..s1 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
            std::fs::write(&elf_path, &elf).unwrap();
            let sym_elf = lib_dir.join("librustc_driver-sym.so");
            std::os::unix::fs::symlink(&elf_path, &sym_elf).unwrap();

            let (lib_stat, lib_file) = open_lib_dir_and_stat(&lib_dir).unwrap();
            assert_eq!(
                lib_stat,
                crate::cache_util::stat_fingerprint_from_meta(
                    &std::fs::symlink_metadata(&lib_dir).unwrap()
                )
            );
            let pre_fp = crate::cache_util::stat_fingerprint_from_meta(
                &std::fs::symlink_metadata(&elf_path).unwrap(),
            );
            let parsed_at = Elf64::open_shdrs_at_with_prestat(
                lib_file.as_raw_fd(),
                elf_name,
                &elf_path,
                true,
                Some(pre_fp.clone()),
            )
            .expect("open_shdrs_at_with_prestat must parse regular ELF");
            assert_eq!(parsed_at.stat, pre_fp);
            assert!(parsed_at.find_section_by_name(".shstrtab").is_some());
            assert!(
                Elf64::open_shdrs_at_with_prestat(
                    lib_file.as_raw_fd(),
                    "librustc_driver-sym.so",
                    &sym_elf,
                    true,
                    None,
                )
                .is_none(),
                "symlinked ELF under lib_dir must fail closed via O_NOFOLLOW"
            );
        }

        #[test]
        fn open_regular_rel_at_no_symlink_with_prestat_validates_rel_paths_and_reuses_lib_fd() {
            use std::os::unix::io::AsRawFd as _;

            let tmp = tempfile::tempdir().unwrap();
            let lib_dir = tmp.path().join("lib");
            let rustlib = lib_dir.join("rustlib");
            std::fs::create_dir_all(&rustlib).unwrap();
            let manifest = rustlib.join("multirust-channel-manifest.toml");
            std::fs::write(&manifest, b"manifest-version = \"2\"\n").unwrap();
            let sym_manifest = rustlib.join("manifest-sym.toml");
            std::os::unix::fs::symlink(&manifest, &sym_manifest).unwrap();

            let (_, lib_file) = open_lib_dir_and_stat(&lib_dir).unwrap();
            let expected_fp = crate::cache_util::stat_fingerprint_from_meta(
                &std::fs::symlink_metadata(&manifest).unwrap(),
            );

            // Relative path under open lib dir succeeds with and without pre_stat.
            let (f1, s1) = open_regular_rel_at_no_symlink_with_prestat(
                lib_file.as_raw_fd(),
                "rustlib/multirust-channel-manifest.toml",
                &manifest,
                false,
                None,
            )
            .expect("relative manifest open without pre_stat must succeed");
            assert_eq!(s1, expected_fp);
            drop(f1);

            let (f2, s2) = open_regular_rel_at_no_symlink_with_prestat(
                lib_file.as_raw_fd(),
                "rustlib/multirust-channel-manifest.toml",
                &manifest,
                false,
                Some(expected_fp.clone()),
            )
            .expect("relative manifest open with pre_stat must succeed");
            assert_eq!(s2, expected_fp);
            drop(f2);

            // Symlink final component fails closed via O_NOFOLLOW.
            assert!(
                open_regular_rel_at_no_symlink_with_prestat(
                    lib_file.as_raw_fd(),
                    "rustlib/manifest-sym.toml",
                    &sym_manifest,
                    false,
                    None,
                )
                .is_none()
            );

            // Unsafe relative paths fail closed before any openat.
            for bad in [
                "",
                "/etc/passwd",
                "rustlib/../rustlib/multirust-channel-manifest.toml",
                "./rustlib/multirust-channel-manifest.toml",
                "rustlib//multirust-channel-manifest.toml",
                "rustlib/bad\0name",
            ] {
                assert!(
                    open_regular_rel_at_no_symlink_with_prestat(
                        lib_file.as_raw_fd(),
                        bad,
                        &manifest,
                        false,
                        None,
                    )
                    .is_none(),
                    "bad rel path {bad:?} must fail closed"
                );
            }
        }

        #[test]
        fn cargo_phdr_first_matches_shdrs_reduces_preads_and_falls_back_fail_closed() {
            let rustup_home = std::env::var_os("RUSTUP_HOME")
                .map(std::path::PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".rustup"))
                });
            let Some(toolchains_dir) = rustup_home.map(|h| h.join("toolchains")) else {
                return;
            };
            let Ok(rd) = std::fs::read_dir(&toolchains_dir) else {
                return;
            };
            let mut checked = 0usize;
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if !name.ends_with("-x86_64-unknown-linux-gnu") {
                    continue;
                }
                let manifest_path = ent
                    .path()
                    .join("lib/rustlib/multirust-channel-manifest.toml");
                let Some(((_, cshort, _, rver, rshort, rdate), _)) =
                    read_manifest_versions(&manifest_path)
                else {
                    continue;
                };
                if parse_three_part_semver(&rver).is_none() {
                    continue;
                }
                let cargo_path = ent.path().join("bin/cargo");
                let stamp = format!("rustc version {rver} ({rshort} {rdate})");

                reset_elf_pread_stats();
                let (phdr_hash, _) =
                    inspect_cargo_elf_for_commit_hash(&cargo_path, None, &stamp, &cshort)
                        .expect("PHDR-first bin/cargo inspection must succeed");
                let stats = take_elf_pread_stats();
                assert!(
                    stats.pread_calls <= 3,
                    "expected <= 3 pread64s on PHDR-first bin/cargo path for {name}, got {:?}",
                    stats
                );

                // Cross-check exact equality against full section-header reference path.
                let ref_elf = Elf64::open(&cargo_path).unwrap();
                let ref_comment = ref_elf.read_comment().unwrap();
                assert!(bytes_contain(&ref_comment, stamp.as_bytes()));
                let ref_rodata = ref_elf.find_section_by_name(".rodata").unwrap();
                let (ref_hash, _) =
                    find_unique_cargo_commit_hash_with_band(&ref_elf, ref_rodata, &cshort, None)
                        .unwrap();
                assert_eq!(phdr_hash, ref_hash, "PHDR-first hash mismatch on {name}");

                // Mismatched stamp or short hash must fail closed (never false-positive).
                assert!(
                    inspect_cargo_elf_for_commit_hash(
                        &cargo_path,
                        None,
                        "rustc version 0.0.0 (000000000 1970-01-01)",
                        &cshort,
                    )
                    .is_none()
                );
                assert!(
                    inspect_cargo_elf_for_commit_hash(&cargo_path, None, &stamp, "fffffffff")
                        .is_none()
                );
                checked += 1;
            }
            assert!(checked >= 1);

            // Synthetic ELF where `.comment` is placed after a padding gap past
            // `max(PT_LOAD)` so PHDR-first misses and `into_shdrs` succeeds on
            // the same open fd without re-opening.
            let td = tempfile::tempdir().unwrap();
            let synth = td.path().join("synth-cargo");
            let stamp = "rustc version 1.95.0 (59807616e 2026-04-14)";
            let full_hash = "59807616e0123456789abcdef0123456789abcde";
            let cshort = &full_hash[..9];

            let mut bytes = vec![0u8; 64 * 1024];
            // ELF64 header
            bytes[0..4].copy_from_slice(b"\x7fELF");
            bytes[4] = 2; // 64-bit
            bytes[5] = 1; // LE
            bytes[6] = 1;
            bytes[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
            bytes[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
            bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
            let phoff: u64 = 64;
            let shoff: u64 = 48 * 1024;
            bytes[32..40].copy_from_slice(&phoff.to_le_bytes());
            bytes[40..48].copy_from_slice(&shoff.to_le_bytes());
            bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
            bytes[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
            bytes[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum = 1
            bytes[58..60].copy_from_slice(&(ELF64_SHDR_SIZE as u16).to_le_bytes());
            bytes[60..62].copy_from_slice(&4u16.to_le_bytes()); // shnum = 4 (null, .rodata, .comment, .shstrtab)
            bytes[62..64].copy_from_slice(&3u16.to_le_bytes()); // shstrndx = 3

            // One PT_LOAD (PF_R) covering [0..16 KiB)
            let p0 = phoff as usize;
            bytes[p0..p0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            bytes[p0 + 4..p0 + 8].copy_from_slice(&PF_R.to_le_bytes());
            bytes[p0 + 8..p0 + 16].copy_from_slice(&0u64.to_le_bytes());
            bytes[p0 + 16..p0 + 24].copy_from_slice(&0u64.to_le_bytes());
            bytes[p0 + 32..p0 + 40].copy_from_slice(&(16 * 1024u64).to_le_bytes());
            bytes[p0 + 40..p0 + 48].copy_from_slice(&(16 * 1024u64).to_le_bytes());

            // `.rodata` at [8 KiB..12 KiB) containing `full_hash`
            let ro_off: usize = 8 * 1024;
            let ro_sz: usize = 4 * 1024;
            bytes[ro_off + 200..ro_off + 200 + full_hash.len()]
                .copy_from_slice(full_hash.as_bytes());

            // `.comment` intentionally placed at 24 KiB (8 KiB past `max(PT_LOAD)` = 16 KiB)
            // so `try_cargo_commit_hash_from_phdrs` returns `None` and exercises `into_shdrs`.
            let cm_off: usize = 24 * 1024;
            bytes[cm_off..cm_off + stamp.len()].copy_from_slice(stamp.as_bytes());
            let cm_sz: usize = stamp.len() + 1;

            // `.shstrtab` at 32 KiB
            let str_off: usize = 32 * 1024;
            let shstr = b"\0.rodata\0.comment\0.shstrtab\0";
            bytes[str_off..str_off + shstr.len()].copy_from_slice(shstr);

            let write_shdr = |buf: &mut [u8],
                              idx: usize,
                              name_off: u32,
                              sh_type: u32,
                              flags: u64,
                              off: u64,
                              sz: u64| {
                let s = shoff as usize + idx * ELF64_SHDR_SIZE;
                buf[s..s + 4].copy_from_slice(&name_off.to_le_bytes());
                buf[s + 4..s + 8].copy_from_slice(&sh_type.to_le_bytes());
                buf[s + 8..s + 16].copy_from_slice(&flags.to_le_bytes());
                buf[s + 16..s + 24].copy_from_slice(&off.to_le_bytes());
                buf[s + 24..s + 32].copy_from_slice(&off.to_le_bytes());
                buf[s + 32..s + 40].copy_from_slice(&sz.to_le_bytes());
            };
            write_shdr(
                &mut bytes,
                1,
                1,
                SHT_PROGBITS,
                SHF_ALLOC,
                ro_off as u64,
                ro_sz as u64,
            );
            write_shdr(
                &mut bytes,
                2,
                9,
                SHT_PROGBITS,
                SHF_MERGE | SHF_STRINGS,
                cm_off as u64,
                cm_sz as u64,
            );
            write_shdr(&mut bytes, 3, 18, 3, 0, str_off as u64, shstr.len() as u64);

            std::fs::write(&synth, &bytes).unwrap();
            let phdr_only = Elf64::open_phdrs_with_prestat(&synth, CARGO_HEAD_BYTES, None).unwrap();
            assert!(
                try_cargo_commit_hash_from_phdrs(&phdr_only, stamp, cshort).is_none(),
                "relocated .comment must miss PHDR fast path"
            );
            let (fallback_hash, _) = inspect_cargo_elf_for_commit_hash(&synth, None, stamp, cshort)
                .expect("into_shdrs fallback must recover relocated .comment");
            assert_eq!(fallback_hash, full_hash);
        }

        #[test]
        fn read_checked_direct_versions_elides_fstat_under_recheck() {
            let _snap = crate::cache_util::TestPlanSnapshotWaveGuard::enter();
            let td = tempfile::tempdir().unwrap();
            let root = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
            let ws = root.join("ws");
            let bucket = root.join("bucket");
            let sysroot = root.join("sysroot");
            let lib_dir = sysroot.join("lib");
            std::fs::create_dir_all(&ws).unwrap();
            std::fs::create_dir_all(&bucket).unwrap();
            std::fs::create_dir_all(&lib_dir).unwrap();

            let dummy_stat = StatFingerprint {
                dev: 1,
                ino: 2,
                size: 3,
                mtime_sec: 1_700_000_000,
                mtime_nsec: 0,
                ctime_sec: 1_700_000_000,
                ctime_nsec: 0,
                mode: 0o100644,
            };
            let entry = DirectVersionsCacheEntry {
                versions: DirectVersions {
                    cargo_vv: "cargo 1.95.0".to_owned(),
                    rustc_vv: "rustc 1.95.0".to_owned(),
                    plain_cfg: None,
                },
                proof: DirectVersionsProof {
                    sysroot: sysroot.to_string(),
                    toolchain_name: "1.95.0-x86_64-unknown-linux-gnu".to_owned(),
                    host: "x86_64-unknown-linux-gnu".to_owned(),
                    sysroot_stat: dummy_stat.clone(),
                    bin_dir_stat: dummy_stat.clone(),
                    lib_dir_stat: dummy_stat.clone(),
                    rustlib_dir_stat: dummy_stat.clone(),
                    manifest_path: sysroot
                        .join("lib/rustlib/multirust-channel-manifest.toml")
                        .to_string(),
                    manifest_stat: dummy_stat.clone(),
                    manifest_rustc_stat: dummy_stat.clone(),
                    manifest_cargo_stat: dummy_stat.clone(),
                    cargo_path: sysroot.join("bin/cargo").to_string(),
                    cargo_stat: dummy_stat.clone(),
                    rustc_path: sysroot.join("bin/rustc").to_string(),
                    rustc_stat: dummy_stat.clone(),
                    driver_name: "librustc_driver-test.so".to_owned(),
                    driver_path: lib_dir.join("librustc_driver-test.so").to_string(),
                    driver_stat: dummy_stat.clone(),
                    llvm_name: "libLLVM.so.22.1-rust-1.95.0-stable".to_owned(),
                    llvm_path: lib_dir
                        .join("libLLVM.so.22.1-rust-1.95.0-stable")
                        .to_string(),
                    llvm_stat: dummy_stat.clone(),
                    rustlib_host_lib_stat: Some(dummy_stat),
                },
            };
            let key =
                direct_versions_cache_key(&sysroot, &entry.proof.toolchain_name, &entry.proof.host);
            let written = write_cache(std::slice::from_ref(&bucket), &entry)
                .expect("write_cache must succeed");
            assert!(written.exists());

            // Verify `need_stat = true` collects `stat` deterministically
            // (other parallel test threads may transiently hold a process-wide
            // `CargoWaveGuard`, so calling `read_checked_direct_versions_with_opt_stat`
            // directly avoids cross-test wave races).
            let (got_with_stat, _, st_with_stat) = read_checked_direct_versions_with_opt_stat(
                std::slice::from_ref(&bucket),
                &key,
                true,
            )
            .expect("cache read with need_stat=true must succeed");
            assert_eq!(got_with_stat.versions, entry.versions);
            assert!(st_with_stat.is_some());

            // Under `VCI_PLAN_RECHECK=1`, `fstat` is elided (`stat == None`).
            let recheck_env: crate::ChildEnv = Some(vec![("VCI_PLAN_RECHECK".into(), "1".into())]);
            let _rg = crate::cargo::CargoWaveGuard::enter(
                &ws,
                std::ffi::OsStr::new("cargo"),
                &recheck_env,
            );
            let (got_recheck, _, st_recheck) =
                read_checked_direct_versions_with_stat(std::slice::from_ref(&bucket), &key)
                    .expect("cache read under recheck must succeed");
            assert_eq!(got_recheck.versions, entry.versions);
            assert!(
                st_recheck.is_none(),
                "VCI_PLAN_RECHECK=1 must elide fstat on bounded direct-versions cache read"
            );
        }

        #[test]
        fn elf_pages_overlap_or_abut_and_dynamic_from_bytes_coalescing_parity() {
            // 1) `pages_overlap_or_abut` strictly requires same or abutting 4 KiB pages
            //    (zero extra resident pages faulted on evicted ELFs).
            assert!(pages_overlap_or_abut(100, 64, 2000, 64)); // same page 0
            assert!(pages_overlap_or_abut(3900, 100, 4096, 128)); // abutting pages 0 & 1
            assert!(!pages_overlap_or_abut(100, 64, 8192, 64)); // gap page 1 -> disjoint
            assert!(!pages_overlap_or_abut(100, 0, 100, 64)); // empty slice

            // 2) `prepare_dynamic_from_bytes` + `pread_three_coalesced_if_same_pages`
            //    coalesces abutting `.dynamic`, `.comment`, and `.rodata` into 1 `pread64`
            //    with exact byte parity against uncoalesced reads.
            let td = tempfile::tempdir().unwrap();
            let p = td.path().join("dyn-coalesce.bin");
            let mut img = vec![0u8; 32_768];
            let dyn_off = 4096u64;
            let dyn_entries: [(i64, u64); 3] = [(DT_RUNPATH, 1), (DT_NEEDED, 16), (DT_NULL, 0)];
            for (i, (tag, val)) in dyn_entries.iter().enumerate() {
                let o = dyn_off as usize + i * 16;
                img[o..o + 8].copy_from_slice(&tag.to_le_bytes());
                img[o + 8..o + 16].copy_from_slice(&val.to_le_bytes());
            }
            let comment_off = 8192u64;
            let comment_bytes = b"rustc version 1.95.0 (59807616e 2026-04-14)\0";
            img[comment_off as usize..comment_off as usize + comment_bytes.len()]
                .copy_from_slice(comment_bytes);
            let rodata_off = 8320u64;
            let rodata_bytes = b"59807616e0000000000000000000000000000000\0";
            img[rodata_off as usize..rodata_off as usize + rodata_bytes.len()]
                .copy_from_slice(rodata_bytes);
            let dynstr_off = 20_480u64;
            let dynstr_bytes = b"\0$ORIGIN/../lib\0libLLVM.so.22.1-rust-1.95.0-stable\0";
            img[dynstr_off as usize..dynstr_off as usize + dynstr_bytes.len()]
                .copy_from_slice(dynstr_bytes);
            std::fs::write(&p, &img).unwrap();

            let file = File::open(&p).unwrap();
            let flen = img.len() as u64;
            reset_elf_pread_stats();
            let (dyn_opt, c_got, r_got) = pread_three_coalesced_if_same_pages(
                &file,
                flen,
                Some((dyn_off, 48)),
                (comment_off, comment_bytes.len()),
                (rodata_off, rodata_bytes.len()),
            )
            .expect("coalesced read must succeed");
            let stats = take_elf_pread_stats();
            assert_eq!(
                stats.pread_calls, 1,
                "abutting .dynamic (page 1) + .comment/.rodata (page 2) must coalesce into 1 pread64"
            );
            assert_eq!(c_got.as_slice(), comment_bytes);
            assert_eq!(r_got.as_slice(), rodata_bytes);

            let str_sh = Shdr {
                name_off: 0,
                sh_type: 3,
                sh_flags: 0,
                sh_addr: 0,
                offset: dynstr_off,
                size: dynstr_bytes.len() as u64,
                link: 0,
                entsize: 0,
            };
            let plan = Elf64::prepare_dynamic_from_bytes(str_sh, &dyn_opt.unwrap())
                .expect("prepare_dynamic_from_bytes must parse DT_RUNPATH and DT_NEEDED");
            assert_eq!(plan.entries, vec![(DT_RUNPATH, 1), (DT_NEEDED, 16)]);
            assert_eq!(plan.prefetch, Some((dynstr_off, dynstr_bytes.len(), 0)));
        }

        #[test]
        fn elf64_tail_win_and_read_three_coalesced_cached_elide_preads_without_extra_pages() {
            let tmp = tempfile::tempdir().unwrap();
            let p = tmp.path().join("cached-win.elf");
            let mut img = vec![0u8; 32 * 1024];
            let head_slice = b"HEAD_SLICE_PAGE0";
            img[128..128 + head_slice.len()].copy_from_slice(head_slice);
            let tail_off = 24 * 1024u64;
            let tail_slice = b"TAIL_WIN_SLICE_P6";
            img[tail_off as usize + 64..tail_off as usize + 64 + tail_slice.len()]
                .copy_from_slice(tail_slice);
            let p2_off = 8 * 1024u64 + 100;
            let p2_slice = b"UNCACHED_P2_SLICE";
            img[p2_off as usize..p2_off as usize + p2_slice.len()].copy_from_slice(p2_slice);
            let p3_off = 12 * 1024u64 + 20;
            let p3_slice = b"ABUTTING_P3_SLICE";
            img[p3_off as usize..p3_off as usize + p3_slice.len()].copy_from_slice(p3_slice);
            std::fs::write(&p, &img).unwrap();

            let (file, stat) = open_regular_file_no_symlink(&p).unwrap();
            let elf = Elf64 {
                file,
                file_len: img.len() as u64,
                stat,
                phoff: 0,
                phentsize: 0,
                phnum: 0,
                shdrs: Vec::new(),
                shstrndx: 0,
                shstrtab: OnceLock::new(),
                head: img[..4096].to_vec(),
                tail_win: Some((
                    tail_off,
                    img[tail_off as usize..tail_off as usize + 4096].to_vec(),
                )),
                load_phdrs: Vec::new(),
                dyn_phdr: None,
            };

            // 1) All 3 slices served from `head` + `tail_win` -> strictly 0 `pread64`.
            reset_elf_pread_stats();
            let (s0, s1, s2) = elf
                .read_three_coalesced_cached(
                    Some((128, head_slice.len())),
                    (tail_off + 64, tail_slice.len()),
                    (128, head_slice.len()),
                )
                .unwrap();
            assert_eq!(take_elf_pread_stats().pread_calls, 0);
            assert_eq!(s0.as_deref(), Some(head_slice.as_slice()));
            assert_eq!(s1.as_slice(), tail_slice);
            assert_eq!(s2.as_slice(), head_slice);

            // 2) 1 cached (`tail_win`) + 2 uncached abutting pages (p2 + p3) -> strictly 1 `pread64`.
            reset_elf_pread_stats();
            let (s0, s1, s2) = elf
                .read_three_coalesced_cached(
                    Some((tail_off + 64, tail_slice.len())),
                    (p2_off, p2_slice.len()),
                    (p3_off, p3_slice.len()),
                )
                .unwrap();
            assert_eq!(take_elf_pread_stats().pread_calls, 1);
            assert_eq!(s0.as_deref(), Some(tail_slice.as_slice()));
            assert_eq!(s1.as_slice(), p2_slice);
            assert_eq!(s2.as_slice(), p3_slice);
        }

        #[test]
        fn elf64_same_page_dynamic_dynstr_and_page0_shdrs_coalesce_preads_without_extra_pages() {
            let tmp = tempfile::tempdir().unwrap();
            let p = tmp.path().join("same-page-dyn.elf");

            // Build a 16 KiB ELF64 image (> 4 KiB) with:
            // - Page 0: ehdr + `.comment` (at offset 0x100)
            // - Page 2 (offset 8192): PT_DYNAMIC / `.dynamic` at 8192 + `.dynstr` at 8448 (same 4 KiB page!)
            // - Page 3 (offset 12288): phdrs (at 12288) + shdrs + shstrtab (at 12544)
            let mut img = vec![0u8; 16 * 1024];
            let comment_off = 0x100u64;
            let comment_bytes = b"rustc version 1.95.0 (test)\0";
            img[comment_off as usize..comment_off as usize + comment_bytes.len()]
                .copy_from_slice(comment_bytes);

            let dyn_off = 8192u64;
            let dynstr_off = 8448u64;
            let dynstr_bytes = b"\0libfoo.so.1\0$ORIGIN/../lib\0";
            img[dynstr_off as usize..dynstr_off as usize + dynstr_bytes.len()]
                .copy_from_slice(dynstr_bytes);
            let mut dyn_entries = Vec::new();
            for (tag, val) in [
                (DT_NEEDED, 1u64),
                (DT_RUNPATH, 13u64),
                (DT_STRTAB, dynstr_off),
                (DT_STRSZ, dynstr_bytes.len() as u64),
                (DT_NULL, 0u64),
            ] {
                dyn_entries.extend_from_slice(&tag.to_le_bytes());
                dyn_entries.extend_from_slice(&val.to_le_bytes());
            }
            img[dyn_off as usize..dyn_off as usize + dyn_entries.len()]
                .copy_from_slice(&dyn_entries);

            let phoff = 12288u64;
            let write_phdr = |buf: &mut [u8], off: usize, p_type: u32, foff: u64, fsz: u64| {
                buf[off..off + 4].copy_from_slice(&p_type.to_le_bytes());
                buf[off + 4..off + 8].copy_from_slice(&4u32.to_le_bytes());
                buf[off + 8..off + 16].copy_from_slice(&foff.to_le_bytes());
                buf[off + 16..off + 24].copy_from_slice(&foff.to_le_bytes());
                buf[off + 32..off + 40].copy_from_slice(&fsz.to_le_bytes());
                buf[off + 40..off + 48].copy_from_slice(&fsz.to_le_bytes());
            };
            let img_len = img.len() as u64;
            write_phdr(&mut img, phoff as usize, PT_LOAD, 0, img_len);
            write_phdr(
                &mut img,
                phoff as usize + ELF64_PHDR_SIZE,
                PT_DYNAMIC,
                dyn_off,
                dyn_entries.len() as u64,
            );

            let shstr_off = 12544u64;
            let shstr_bytes = b"\0.shstrtab\0.comment\0.dynamic\0.dynstr\0";
            img[shstr_off as usize..shstr_off as usize + shstr_bytes.len()]
                .copy_from_slice(shstr_bytes);
            let shoff = 12608u64;
            let write_shdr = |buf: &mut [u8],
                              idx: usize,
                              name: u32,
                              sh_type: u32,
                              foff: u64,
                              sz: u64,
                              link: u32| {
                let off = shoff as usize + idx * ELF64_SHDR_SIZE;
                buf[off..off + 4].copy_from_slice(&name.to_le_bytes());
                buf[off + 4..off + 8].copy_from_slice(&sh_type.to_le_bytes());
                buf[off + 24..off + 32].copy_from_slice(&foff.to_le_bytes());
                buf[off + 32..off + 40].copy_from_slice(&sz.to_le_bytes());
                buf[off + 40..off + 44].copy_from_slice(&link.to_le_bytes());
            };
            write_shdr(&mut img, 1, 1, 3, shstr_off, shstr_bytes.len() as u64, 0);
            write_shdr(
                &mut img,
                2,
                11,
                1,
                comment_off,
                comment_bytes.len() as u64,
                0,
            );
            write_shdr(
                &mut img,
                3,
                20,
                SHT_DYNAMIC,
                dyn_off,
                dyn_entries.len() as u64,
                4,
            );
            write_shdr(&mut img, 4, 29, 3, dynstr_off, dynstr_bytes.len() as u64, 0);

            // ELF64 header
            img[0..4].copy_from_slice(b"\x7fELF");
            img[4] = 2; // 64-bit
            img[5] = 1; // little-endian
            img[6] = 1; // EV_CURRENT
            img[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
            img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
            img[32..40].copy_from_slice(&phoff.to_le_bytes());
            img[40..48].copy_from_slice(&shoff.to_le_bytes());
            img[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
            img[56..58].copy_from_slice(&2u16.to_le_bytes());
            img[58..60].copy_from_slice(&(ELF64_SHDR_SIZE as u16).to_le_bytes());
            img[60..62].copy_from_slice(&5u16.to_le_bytes());
            img[62..64].copy_from_slice(&1u16.to_le_bytes());
            std::fs::write(&p, &img).unwrap();

            // 1) `open_shdrs` on >4 KiB ELF caches full page 0 in `head` (0 extra pread64 for page-0 `.comment`)
            //    and `prepare_dynamic` + `finish_dynamic` coalesce same-page `.dynamic` + `.dynstr` into 1 pread64.
            reset_elf_pread_stats();
            let sh_elf = Elf64::open_shdrs(&p, true).unwrap();
            let open_calls = take_elf_pread_stats().pread_calls;
            assert_eq!(
                open_calls, 2,
                "page-0 head + coalesced shstrtab/shdrs = 2 preads"
            );

            reset_elf_pread_stats();
            let comment_sh = sh_elf.find_section_by_name(".comment").unwrap();
            let c_bytes = sh_elf.read_section(comment_sh, 256).unwrap();
            assert_eq!(c_bytes, comment_bytes);
            assert_eq!(
                take_elf_pread_stats().pread_calls,
                0,
                "page-0 section must hit head with 0 pread64"
            );

            reset_elf_pread_stats();
            let plan = sh_elf.prepare_dynamic().unwrap();
            assert!(
                plan.prefetch.is_none(),
                "same-page .dynstr must be served from dyn_page_win with no prefetch"
            );
            let (needed, runpath) = sh_elf.finish_dynamic(plan).unwrap();
            assert_eq!(
                take_elf_pread_stats().pread_calls,
                1,
                "same-page .dynamic + .dynstr must coalesce into 1 pread64"
            );
            assert_eq!(needed, vec!["libfoo.so.1".to_owned()]);
            assert_eq!(runpath.as_deref(), Some("$ORIGIN/../lib"));

            // 2) `open_phdrs` with `phoff` on page 3 populates same-page `tail_win`,
            //    and `read_dynamic_from_phdrs` coalesces page-2 PT_DYNAMIC + `.dynstr` into 1 pread64.
            reset_elf_pread_stats();
            let ph_elf = Elf64::open_phdrs(&p, 4096).unwrap();
            assert_eq!(take_elf_pread_stats().pread_calls, 2);
            assert!(
                ph_elf.slice_cached(shstr_off, shstr_bytes.len()).is_some(),
                "finish_phdrs must cache same-page tail_win without extra pages"
            );

            reset_elf_pread_stats();
            let (ph_needed, ph_runpath) = ph_elf.read_dynamic_from_phdrs().unwrap();
            assert_eq!(
                take_elf_pread_stats().pread_calls,
                1,
                "same-page PT_DYNAMIC + .dynstr must coalesce into 1 pread64"
            );
            assert_eq!(ph_needed, vec!["libfoo.so.1".to_owned()]);
            assert_eq!(ph_runpath.as_deref(), Some("$ORIGIN/../lib"));
        }

        use camino::Utf8PathBuf;
    }
}
