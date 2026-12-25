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
//! Every check fails closed (`None`), falling back cleanly to spawning
//! `cargo -vV` and `rustc -vV`.

use camino::Utf8Path;

/// Synthesized `cargo -vV`, `rustc -vV`, and (for verified Linux x86_64
/// stable releases) sorted `rustc --print cfg` output matching the live
/// toolchain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DirectVersions {
    pub(super) cargo_vv: String,
    pub(super) rustc_vv: String,
    /// Sorted lines matching `rustc --print cfg` with no extra flags, or
    /// `None` to fail closed and spawn `rustc --print sysroot --print cfg`.
    pub(super) plain_cfg: Option<Vec<String>>,
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub(super) fn inspect_direct_toolchain_versions(
    _sysroot: &Utf8Path,
    _toolchain_name: &str,
    _host: &str,
) -> Option<DirectVersions> {
    None
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(super) fn inspect_direct_toolchain_versions(
    sysroot: &Utf8Path,
    toolchain_name: &str,
    host: &str,
) -> Option<DirectVersions> {
    linux_x86_64::inspect(sysroot, toolchain_name, host)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux_x86_64 {
    use std::fs::File;
    use std::os::unix::fs::FileExt;
    use std::path::Path;

    use camino::Utf8Path;

    use super::DirectVersions;

    const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
    const MANIFEST_HEAD_BYTES: usize = 16 * 1024;
    const MANIFEST_TAIL_BYTES: usize = 256 * 1024;
    const MAX_SHNUM: usize = 512;
    const MAX_PHNUM: usize = 128;
    const MAX_SHSTRTAB_BYTES: usize = 256 * 1024;
    const MAX_COMMENT_BYTES: usize = 64 * 1024;
    const MAX_DYNAMIC_BYTES: usize = 256 * 1024;
    const SMALL_DYNSTR_BYTES: u64 = 4096;
    const MAX_DYNSTR_ENTRY_BYTES: usize = 512;
    const MAX_CARGO_RODATA_BYTES: u64 = 32 * 1024 * 1024;
    const DRIVER_RODATA_SCAN_BYTES: usize = 512 * 1024;
    const RODATA_CHUNK_BYTES: usize = 256 * 1024;

    const SHT_DYNAMIC: u32 = 6;
    const SHT_DYNSYM: u32 = 11;
    const SHT_GNU_HASH: u32 = 0x6fff_fff6;
    const PT_LOAD: u32 = 1;
    const DT_NULL: i64 = 0;
    const DT_NEEDED: i64 = 1;
    const DT_RPATH: i64 = 15;
    const DT_RUNPATH: i64 = 29;
    const EM_X86_64: u16 = 62;
    const ELF64_SHDR_SIZE: usize = 64;
    const ELF64_PHDR_SIZE: usize = 56;
    const ELF64_SYM_SIZE: usize = 24;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct PkgVersion<'a> {
        semver: &'a str,
        short_hash: &'a str,
        date: &'a str,
    }

    #[derive(Debug, Clone, Copy)]
    struct Shdr {
        name_off: u32,
        sh_type: u32,
        offset: u64,
        size: u64,
        link: u32,
        entsize: u64,
    }

    #[derive(Debug, Clone, Copy)]
    struct Phdr {
        p_type: u32,
        offset: u64,
        vaddr: u64,
        filesz: u64,
    }

    struct Elf64 {
        file: File,
        file_len: u64,
        phoff: u64,
        phentsize: u16,
        phnum: u16,
        shdrs: Vec<Shdr>,
        shstrtab: Vec<u8>,
    }

    fn is_regular_file_no_symlink(path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
    }

    fn is_dir_no_symlink(path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir())
    }

    fn pread_exact(file: &File, offset: u64, buf: &mut [u8]) -> Option<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let n = file
                .read_at(&mut buf[done..], offset.checked_add(done as u64)?)
                .ok()?;
            if n == 0 {
                return None;
            }
            done += n;
        }
        Some(())
    }

    fn pread_vec(file: &File, file_len: u64, offset: u64, len: usize) -> Option<Vec<u8>> {
        let end = offset.checked_add(len as u64)?;
        if end > file_len {
            return None;
        }
        let mut buf = vec![0u8; len];
        pread_exact(file, offset, &mut buf)?;
        Some(buf)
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

    impl Elf64 {
        fn open(path: &Path) -> Option<Self> {
            if !is_regular_file_no_symlink(path) {
                return None;
            }
            let file = File::open(path).ok()?;
            let file_len = file.metadata().ok()?.len();
            if file_len < 64 {
                return None;
            }
            let mut ehdr = [0u8; 64];
            pread_exact(&file, 0, &mut ehdr)?;
            // ELF64 little-endian x86_64.
            if &ehdr[0..4] != b"\x7fELF" || ehdr[4] != 2 || ehdr[5] != 1 {
                return None;
            }
            if u16_le(&ehdr, 18)? != EM_X86_64 {
                return None;
            }
            let phoff = u64_le(&ehdr, 32)?;
            let shoff = u64_le(&ehdr, 40)?;
            let phentsize = u16_le(&ehdr, 54)?;
            let phnum = u16_le(&ehdr, 56)?;
            let shentsize = u16_le(&ehdr, 58)?;
            let shnum = u16_le(&ehdr, 60)?;
            let shstrndx = u16_le(&ehdr, 62)?;

            if usize::from(shentsize) != ELF64_SHDR_SIZE
                || shnum == 0
                || usize::from(shnum) > MAX_SHNUM
                || shstrndx >= shnum
            {
                return None;
            }
            let sh_bytes = pread_vec(
                &file,
                file_len,
                shoff,
                usize::from(shnum).checked_mul(ELF64_SHDR_SIZE)?,
            )?;
            let mut shdrs = Vec::with_capacity(usize::from(shnum));
            for chunk in sh_bytes.as_chunks::<ELF64_SHDR_SIZE>().0 {
                shdrs.push(Shdr {
                    name_off: u32_le(chunk, 0)?,
                    sh_type: u32_le(chunk, 4)?,
                    offset: u64_le(chunk, 24)?,
                    size: u64_le(chunk, 32)?,
                    link: u32_le(chunk, 40)?,
                    entsize: u64_le(chunk, 56)?,
                });
            }
            let shstr = shdrs[usize::from(shstrndx)];
            let shstr_len = usize::try_from(shstr.size).ok()?;
            if shstr_len == 0 || shstr_len > MAX_SHSTRTAB_BYTES {
                return None;
            }
            let shstrtab = pread_vec(&file, file_len, shstr.offset, shstr_len)?;
            Some(Self {
                file,
                file_len,
                phoff,
                phentsize,
                phnum,
                shdrs,
                shstrtab,
            })
        }

        fn find_section_by_name(&self, name: &str) -> Option<Shdr> {
            self.shdrs.iter().copied().find(|sh| {
                cstr_at(
                    &self.shstrtab,
                    usize::try_from(sh.name_off).unwrap_or(usize::MAX),
                ) == Some(name)
            })
        }

        fn find_section_by_type(&self, sh_type: u32) -> Option<Shdr> {
            self.shdrs.iter().copied().find(|sh| sh.sh_type == sh_type)
        }

        fn read_section(&self, sh: Shdr, max_bytes: usize) -> Option<Vec<u8>> {
            let len = usize::try_from(sh.size).ok()?;
            if len > max_bytes {
                return None;
            }
            pread_vec(&self.file, self.file_len, sh.offset, len)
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
            let mut buf = [0u8; MAX_DYNSTR_ENTRY_BYTES];
            pread_exact(
                &self.file,
                sh.offset.checked_add(str_off)?,
                &mut buf[..avail],
            )?;
            let end = buf[..avail].iter().position(|&b| b == 0)?;
            std::str::from_utf8(&buf[..end]).ok().map(str::to_owned)
        }

        /// Read `DT_NEEDED` and `DT_RUNPATH`/`DT_RPATH` entries from `.dynamic`.
        fn read_dynamic(&self) -> Option<(Vec<String>, Option<String>)> {
            let dyn_sh = self.find_section_by_type(SHT_DYNAMIC)?;
            let str_sh = *self.shdrs.get(usize::try_from(dyn_sh.link).ok()?)?;
            let dyn_bytes = self.read_section(dyn_sh, MAX_DYNAMIC_BYTES)?;
            let small_str = if str_sh.size <= SMALL_DYNSTR_BYTES {
                Some(self.read_section(str_sh, SMALL_DYNSTR_BYTES as usize)?)
            } else {
                None
            };
            let read_str = |val: u64| -> Option<String> {
                if let Some(buf) = small_str.as_deref() {
                    let off = usize::try_from(val).ok()?;
                    Some(cstr_at(buf, off)?.to_owned())
                } else {
                    self.read_cstr_in_section(str_sh, val)
                }
            };

            let mut needed = Vec::new();
            let mut runpath: Option<String> = None;
            let mut rpath: Option<String> = None;
            for chunk in dyn_bytes.as_chunks::<16>().0 {
                let tag = i64_le(chunk, 0)?;
                let val = u64_le(chunk, 8)?;
                match tag {
                    DT_NULL => break,
                    DT_NEEDED => {
                        needed.push(read_str(val)?);
                    }
                    DT_RUNPATH => {
                        runpath = Some(read_str(val)?);
                    }
                    DT_RPATH => {
                        rpath = Some(read_str(val)?);
                    }
                    _ => {}
                }
            }
            Some((needed, runpath.or(rpath)))
        }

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
                        offset: u64_le(chunk, 8)?,
                        vaddr: u64_le(chunk, 16)?,
                        filesz: u64_le(chunk, 32)?,
                    });
                }
            }
            Some(out)
        }

        /// Look up an exported dynamic symbol by name using `.gnu.hash` via
        /// targeted `pread` calls (only ~200 bytes read even on 200 MiB `.so`s).
        fn lookup_gnu_hash_symbol(&self, name: &str) -> Option<(u64, u64)> {
            let gh_sh = self.find_section_by_type(SHT_GNU_HASH)?;
            let dynsym_sh = self.find_section_by_type(SHT_DYNSYM)?;
            let dynstr_sh = *self.shdrs.get(usize::try_from(dynsym_sh.link).ok()?)?;
            if dynsym_sh.entsize != ELF64_SYM_SIZE as u64 || gh_sh.size < 16 {
                return None;
            }
            let num_syms = dynsym_sh.size / ELF64_SYM_SIZE as u64;

            let mut hdr = [0u8; 16];
            pread_exact(&self.file, gh_sh.offset, &mut hdr)?;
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
            let gh_end = gh_sh.offset.checked_add(gh_sh.size)?;
            if chains_off > gh_end || gh_end > self.file_len {
                return None;
            }

            let bucket_off = buckets_off.checked_add(u64::from(h % nbuckets).checked_mul(4)?)?;
            let mut bbuf = [0u8; 4];
            pread_exact(&self.file, bucket_off, &mut bbuf)?;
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
                pread_exact(&self.file, chain_off, &mut cbuf)?;
                let chain = u32::from_le_bytes(cbuf);
                if (chain | 1) == (h | 1) {
                    let sym_off = dynsym_sh
                        .offset
                        .checked_add(u64::from(idx).checked_mul(ELF64_SYM_SIZE as u64)?)?;
                    pread_exact(&self.file, sym_off, &mut sym_buf)?;
                    let st_name = u32_le(&sym_buf, 0)?;
                    let st_shndx = u16_le(&sym_buf, 6)?;
                    if st_shndx != 0 {
                        let s_off = dynstr_sh.offset.checked_add(u64::from(st_name))?;
                        let s_end = s_off.checked_add(name_buf.len() as u64)?;
                        if s_end <= dynstr_sh.offset.checked_add(dynstr_sh.size)?
                            && pread_exact(&self.file, s_off, &mut name_buf).is_some()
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

    fn read_manifest_versions(
        manifest_path: &Path,
    ) -> Option<(String, String, String, String, String, String)> {
        if !is_regular_file_no_symlink(manifest_path) {
            return None;
        }
        let file = File::open(manifest_path).ok()?;
        let len = file.metadata().ok()?.len();
        if !(64..=MAX_MANIFEST_BYTES).contains(&len) {
            return None;
        }

        // `[pkg.cargo]` sits near the top of `multirust-channel-manifest.toml`.
        let head_len = usize::try_from(len.min(MANIFEST_HEAD_BYTES as u64)).ok()?;
        let head = pread_vec(&file, len, 0, head_len)?;
        let head_str = std::str::from_utf8(&head)
            .ok()
            .or_else(|| std::str::from_utf8(&head[..head.len().saturating_sub(4)]).ok());
        let cargo_from_head = head_str
            .and_then(|s| extract_pkg_version_from_slice(s, "[pkg.cargo]"))
            .map(|p| {
                (
                    p.semver.to_owned(),
                    p.short_hash.to_owned(),
                    p.date.to_owned(),
                )
            });

        // `[pkg.rustc]` sits near the tail of `multirust-channel-manifest.toml`.
        let tail_len = usize::try_from(len.min(MANIFEST_TAIL_BYTES as u64)).ok()?;
        let tail_off = len - tail_len as u64;
        let tail = pread_vec(&file, len, tail_off, tail_len)?;
        // Advance past any partial UTF-8 character/line at the start of the tail slice.
        let tail_start = if tail_off == 0 {
            0
        } else {
            tail.iter().position(|&b| b == b'\n').map_or(0, |i| i + 1)
        };
        let rustc_from_tail = std::str::from_utf8(&tail[tail_start..])
            .ok()
            .and_then(|s| extract_pkg_version_from_slice(s, "[pkg.rustc]"))
            .map(|p| {
                (
                    p.semver.to_owned(),
                    p.short_hash.to_owned(),
                    p.date.to_owned(),
                )
            });

        let (cargo, rustc) = match (cargo_from_head, rustc_from_tail) {
            (Some(c), Some(r)) => (c, r),
            _ => {
                // Full-file fallback if a manifest orders sections differently.
                let full = pread_vec(&file, len, 0, usize::try_from(len).ok()?)?;
                let text = std::str::from_utf8(&full).ok()?;
                let c = extract_pkg_version_from_slice(text, "[pkg.cargo]")?;
                let r = extract_pkg_version_from_slice(text, "[pkg.rustc]")?;
                (
                    (
                        c.semver.to_owned(),
                        c.short_hash.to_owned(),
                        c.date.to_owned(),
                    ),
                    (
                        r.semver.to_owned(),
                        r.short_hash.to_owned(),
                        r.date.to_owned(),
                    ),
                )
            }
        };
        Some((cargo.0, cargo.1, cargo.2, rustc.0, rustc.1, rustc.2))
    }

    fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() {
            return true;
        }
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    /// Scan `cargo`'s `.rodata` in bounded chunks for a unique 40-hex lowercase
    /// commit hash starting with `short_hash` (not bounded by ASCII hex chars).
    fn find_unique_cargo_commit_hash(elf: &Elf64, short_hash: &str) -> Option<String> {
        let rodata = elf.find_section_by_name(".rodata")?;
        if rodata.size < 40
            || rodata.size > MAX_CARGO_RODATA_BYTES
            || rodata.offset.checked_add(rodata.size)? > elf.file_len
        {
            return None;
        }
        let needle = short_hash.as_bytes();
        if needle.len() != 9 {
            return None;
        }

        let mut found: Option<[u8; 40]> = None;
        let overlap = 41usize;
        let mut buf = vec![0u8; RODATA_CHUNK_BYTES + overlap];
        let mut pos: u64 = 0;

        while pos < rodata.size {
            let chunk_start = pos.saturating_sub(overlap as u64);
            let chunk_end = (pos + RODATA_CHUNK_BYTES as u64).min(rodata.size);
            let chunk_len = usize::try_from(chunk_end - chunk_start).ok()?;
            pread_exact(
                &elf.file,
                rodata.offset.checked_add(chunk_start)?,
                &mut buf[..chunk_len],
            )?;
            let slice = &buf[..chunk_len];
            let first_b = needle[0];
            let last_b = needle[8];
            let mut i = 0usize;
            while i + 40 <= slice.len() {
                let Some(rel) =
                    super::super::exec::find_byte(&slice[i..=slice.len() - 40], first_b)
                else {
                    break;
                };
                i += rel;
                if slice[i + 8] == last_b
                    && &slice[i..i + 9] == needle
                    && slice[i + 9..i + 40].iter().all(|&b| is_lower_hex(b))
                {
                    let cand: [u8; 40] = slice[i..i + 40].try_into().ok()?;
                    match &found {
                        None => found = Some(cand),
                        Some(prev) if prev == &cand => {}
                        Some(_) => return None,
                    }
                }
                i += 1;
            }
            pos = chunk_end;
        }

        let bytes = found?;
        std::str::from_utf8(&bytes).ok().map(str::to_owned)
    }

    /// Scan `librustc_driver-*.so`'s `.bolt.org.rodata` (else `.rodata`) prefix
    /// for a unique `/rustc/<40-hex>/` starting with `short_hash`.
    fn find_unique_rustc_commit_hash(elf: &Elf64, short_hash: &str) -> Option<String> {
        let sh = elf
            .find_section_by_name(".bolt.org.rodata")
            .or_else(|| elf.find_section_by_name(".rodata"))?;
        let scan_len = usize::try_from(sh.size.min(DRIVER_RODATA_SCAN_BYTES as u64)).ok()?;
        let needle = format!("/rustc/{short_hash}");
        let nb = needle.as_bytes();
        // `/rustc/` (7) + 40 hex + `/` (1) = 48 bytes.
        if scan_len < 48 {
            return None;
        }
        let buf = pread_vec(&elf.file, elf.file_len, sh.offset, scan_len)?;
        let mut found: Option<[u8; 40]> = None;
        let mut i = 0usize;
        while i + 48 <= buf.len() {
            let Some(rel) = super::super::exec::find_byte(&buf[i..=buf.len() - 48], b'/') else {
                break;
            };
            i += rel;
            if buf[i + 1] == b'r' && &buf[i..i + nb.len()] == nb {
                let hash_start = i + 7;
                let hash_end = hash_start + 40;
                if buf[hash_end] == b'/'
                    && buf[hash_start..hash_end].iter().all(|&b| is_lower_hex(b))
                {
                    let cand: [u8; 40] = buf[hash_start..hash_end].try_into().ok()?;
                    match &found {
                        None => found = Some(cand),
                        Some(prev) if prev == &cand => {}
                        Some(_) => return None,
                    }
                }
            }
            i += 1;
        }
        let bytes = found?;
        std::str::from_utf8(&bytes).ok().map(str::to_owned)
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

    pub(super) fn inspect(
        sysroot: &Utf8Path,
        toolchain_name: &str,
        host: &str,
    ) -> Option<DirectVersions> {
        let host_suffix = format!("-{host}");
        if !toolchain_name.ends_with(&host_suffix) {
            return None;
        }
        let rustlib = sysroot.join("lib/rustlib");
        if !is_regular_file_no_symlink(rustlib.join(format!("manifest-rustc-{host}")).as_std_path())
            || !is_regular_file_no_symlink(
                rustlib.join(format!("manifest-cargo-{host}")).as_std_path(),
            )
        {
            return None;
        }

        let (cver, cshort, cdate, rver, rshort, rdate) = read_manifest_versions(
            rustlib
                .join("multirust-channel-manifest.toml")
                .as_std_path(),
        )?;
        // Stable numeric release `1.Y.Z` paired with Cargo package `0.(Y+1).Z`.
        let (rmaj, rmin, rpat) = parse_three_part_semver(&rver)?;
        let (cmaj, cmin, cpat) = parse_three_part_semver(&cver)?;
        if rmaj != 1 || cmaj != 0 || cmin != rmin.checked_add(1)? || cpat != rpat {
            return None;
        }

        let rustc_stamp = format!("rustc version {rver} ({rshort} {rdate})");

        // 1) Inspect `<sysroot>/bin/cargo`.
        let cargo_elf = Elf64::open(sysroot.join("bin/cargo").as_std_path())?;
        let cargo_comment = cargo_elf.read_comment()?;
        if !bytes_contain(&cargo_comment, rustc_stamp.as_bytes()) {
            return None;
        }
        let cargo_commit_hash = find_unique_cargo_commit_hash(&cargo_elf, &cshort)?;

        // 2) Inspect `<sysroot>/bin/rustc` -> `lib/librustc_driver-*.so`.
        let rustc_elf = Elf64::open(sysroot.join("bin/rustc").as_std_path())?;
        let (rustc_needed, rustc_runpath) = rustc_elf.read_dynamic()?;
        if rustc_runpath.as_deref() != Some("$ORIGIN/../lib") {
            return None;
        }
        let mut drivers = rustc_needed
            .iter()
            .filter(|n| n.starts_with("librustc_driver-") && n.ends_with(".so"));
        let driver_name = drivers.next()?;
        if drivers.next().is_some() || !is_single_filename(driver_name) {
            return None;
        }

        let driver_elf = Elf64::open(sysroot.join("lib").join(driver_name).as_std_path())?;
        let driver_comment = driver_elf.read_comment()?;
        if !bytes_contain(&driver_comment, rustc_stamp.as_bytes()) {
            return None;
        }
        let (driver_needed, driver_runpath) = driver_elf.read_dynamic()?;
        if driver_runpath.as_deref() != Some("$ORIGIN/../lib") {
            return None;
        }
        let mut llvms = driver_needed
            .iter()
            .filter_map(|n| parse_llvm_needed_name(n, &rver));
        let (expected_llvm_maj, expected_llvm_min, llvm_name) = llvms.next()?;
        if llvms.next().is_some() {
            return None;
        }
        let rustc_commit_hash = find_unique_rustc_commit_hash(&driver_elf, &rshort)?;

        // 3) Inspect `<sysroot>/lib/libLLVM.so.<M>.<m>-rust-<rver>-stable`.
        let llvm_elf = Elf64::open(sysroot.join("lib").join(llvm_name).as_std_path())?;
        let (sym_va, sym_size) = llvm_elf.lookup_gnu_hash_symbol("LLVMGetVersion")?;
        if sym_size < 34 {
            return None;
        }
        let phdrs = llvm_elf.read_load_phdrs()?;
        let code_off = vaddr_to_offset(&phdrs, sym_va, 34)?;
        let mut code = [0u8; 34];
        pread_exact(&llvm_elf.file, code_off, &mut code)?;
        let (llvm_maj, llvm_min, llvm_pat) = decode_llvm_get_version_x86_64(&code)?;
        if llvm_maj != expected_llvm_maj || llvm_min != expected_llvm_min {
            return None;
        }

        let plain_cfg = if is_dir_no_symlink(rustlib.join(host).join("lib").as_std_path()) {
            verified_linux_x86_64_plain_cfg(host, &rver, &rustc_commit_hash)
        } else {
            None
        };

        let cargo_vv = format!(
            "cargo {rver} ({cshort} {cdate})\nrelease: {rver}\ncommit-hash: {cargo_commit_hash}\ncommit-date: {cdate}\nhost: {host}\n"
        );
        let rustc_vv = format!(
            "rustc {rver} ({rshort} {rdate})\nbinary: rustc\ncommit-hash: {rustc_commit_hash}\ncommit-date: {rdate}\nhost: {host}\nrelease: {rver}\nLLVM version: {llvm_maj}.{llvm_min}.{llvm_pat}\n"
        );
        Some(DirectVersions {
            cargo_vv,
            rustc_vv,
            plain_cfg,
        })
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

        use camino::Utf8PathBuf;
    }
}
