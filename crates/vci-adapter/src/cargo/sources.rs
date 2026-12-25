//! Checks that the sources of external crates a unit built are what
//! `Cargo.lock` pins.
//!
//! An external crate is recorded as `version source checksum`, but cargo
//! compiles whatever is in `$CARGO_HOME`: an extracted registry crate or a
//! git checkout edited in place is built as if it were the pinned version
//! (cargo never re-checks them). So when a unit is attested:
//!
//! * a registry crate's extracted directory must equal its downloaded
//!   `.crate` archive (`$CARGO_HOME/registry/cache/<index>/<name>-<version>.crate`),
//!   whose SHA-256 must be the `Cargo.lock` checksum;
//! * a git dependency's checkout must be clean (`git status`, ignored and
//!   untracked files included) at the locked commit;
//! * any other location (a directory or local-registry source replacement
//!   outside the repository) cannot be verified and refuses the unit.
//!
//! Crates vendored inside the repository are hashed file by file instead.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::pytest::{read_checked_cache, write_checked_cache};

/// Files cargo itself writes into an extracted crate or a checkout.
const CARGO_MARKERS: &[&str] = &[".cargo-ok"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum ArchiveEntry {
    Dir,
    File { size: u64, sha256: String },
    Symlink { target: String },
}

/// Content-addressed tree manifest of an extracted `.crate` archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ArchiveTree {
    /// Relative paths (sorted) inside `<name>-<version>/` -> entry descriptor.
    entries: BTreeMap<String, ArchiveEntry>,
    /// Directory relative path ("" for root) -> sorted direct child names.
    dirs: BTreeMap<String, BTreeSet<String>>,
}

fn build_archive_tree(root: &Utf8Path) -> Option<ArchiveTree> {
    let mut entries: BTreeMap<String, ArchiveEntry> = BTreeMap::new();
    let mut dirs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut stack: Vec<Utf8PathBuf> = vec![Utf8PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let cur = root.join(&rel);
        let mut children = BTreeSet::new();
        for ent in cur.read_dir_utf8().ok()? {
            let ent = ent.ok()?;
            children.insert(ent.file_name().to_owned());
        }
        for name in &children {
            let child_rel = if rel.as_str().is_empty() {
                Utf8PathBuf::from(name)
            } else {
                rel.join(name)
            };
            let abs = root.join(&child_rel);
            let meta = std::fs::symlink_metadata(&abs).ok()?;
            let ft = meta.file_type();
            let entry = if ft.is_dir() {
                stack.push(child_rel.clone());
                ArchiveEntry::Dir
            } else if ft.is_symlink() {
                let target = std::fs::read_link(&abs).ok()?.to_str()?.to_owned();
                ArchiveEntry::Symlink { target }
            } else if ft.is_file() {
                let bytes = std::fs::read(&abs).ok()?;
                ArchiveEntry::File {
                    size: meta.len(),
                    sha256: hex::encode(Sha256::digest(&bytes)),
                }
            } else {
                return None;
            };
            entries.insert(child_rel.into_string(), entry);
        }
        dirs.insert(rel.into_string(), children);
    }
    Some(ArchiveTree { entries, dirs })
}

fn verify_dir_against_tree(tree: &ArchiveTree, actual: &Utf8Path) -> Result<(), String> {
    let mut stack: Vec<Utf8PathBuf> = vec![Utf8PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let a_dir = actual.join(&rel);
        let want = tree
            .dirs
            .get(rel.as_str())
            .ok_or_else(|| format!("missing archive directory listing for {rel}"))?;
        let mut have: BTreeSet<String> = a_dir
            .read_dir_utf8()
            .map_err(|e| format!("listing {a_dir}: {e}"))?
            .map(|x| x.map(|x| x.file_name().to_owned()))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("listing {a_dir}: {e}"))?;
        if rel.as_str().is_empty() {
            have.retain(|n| !CARGO_MARKERS.contains(&n.as_str()) || want.contains(n));
        }
        if let Some(extra) = have.difference(want).next() {
            return Err(format!("{} is not in the archive", rel.join(extra)));
        }
        if let Some(missing) = want.difference(&have).next() {
            return Err(format!("{} is missing", rel.join(missing)));
        }
        for n in want {
            let r = if rel.as_str().is_empty() {
                Utf8PathBuf::from(n)
            } else {
                rel.join(n)
            };
            let a = actual.join(&r);
            let am = std::fs::symlink_metadata(&a).map_err(|x| format!("{a}: {x}"))?;
            let at = am.file_type();
            let expected = tree
                .entries
                .get(r.as_str())
                .ok_or_else(|| format!("missing archive entry for {r}"))?;
            match expected {
                ArchiveEntry::Dir if at.is_dir() => stack.push(r),
                ArchiveEntry::Symlink { target } if at.is_symlink() => {
                    let got = std::fs::read_link(&a)
                        .ok()
                        .and_then(|p| p.to_str().map(str::to_owned));
                    if got.as_deref() != Some(target.as_str()) {
                        return Err(format!("{r}: another symlink target"));
                    }
                }
                ArchiveEntry::File { size, sha256 } if at.is_file() => {
                    let same = am.len() == *size
                        && hex::encode(Sha256::digest(
                            std::fs::read(&a).map_err(|x| format!("{a}: {x}"))?,
                        )) == *sha256;
                    if !same {
                        return Err(format!("{r} was modified"));
                    }
                }
                _ => return Err(format!("{r} has another file type")),
            }
        }
    }
    Ok(())
}

/// Verify an extracted registry crate at `src_dir` against its archive.
#[cfg(test)]
pub(crate) fn verify_registry(
    src_dir: &Utf8Path,
    name: &str,
    version: &str,
    checksum: &str,
) -> Result<(), String> {
    verify_registry_cached(src_dir, name, version, checksum, &[])
}

/// Verify an extracted registry crate at `src_dir` against its archive,
/// caching the immutable archive tree manifest by `.crate` SHA-256 checksum
/// in `cache_dirs` so repeated runs do not re-spawn `tar -xzf` while still
/// verifying both the archive checksum and every file in `src_dir` live.
pub(crate) fn verify_registry_cached(
    src_dir: &Utf8Path,
    name: &str,
    version: &str,
    checksum: &str,
    cache_dirs: &[Utf8PathBuf],
) -> Result<(), String> {
    let _s = vci_core::span!(
        info,
        "vci.cargo.verify_registry",
        crate_name = name.to_owned()
    );
    let dir_name = format!("{name}-{version}");
    let not_extracted = || {
        format!(
            "{name} {version} is built from {src_dir}, which is not an extracted registry crate ($CARGO_HOME/registry/src/<index>/{dir_name}); a source replacement outside the repository cannot be verified against Cargo.lock (vendor it inside the repository, where it is hashed)"
        )
    };
    if src_dir.file_name() != Some(dir_name.as_str()) {
        return Err(not_extracted());
    }
    let index = src_dir.parent().ok_or_else(not_extracted)?;
    let src_root = index.parent().ok_or_else(not_extracted)?;
    if src_root.file_name() != Some("src") {
        return Err(not_extracted());
    }
    let registry = src_root.parent().ok_or_else(not_extracted)?;
    let crate_file = registry
        .join("cache")
        .join(index.file_name().ok_or_else(not_extracted)?)
        .join(format!("{dir_name}.crate"));
    if checksum.is_empty() {
        return Err(format!(
            "{name} {version}: Cargo.lock has no checksum to verify {src_dir} against"
        ));
    }
    let bytes = std::fs::read(&crate_file).map_err(|e| {
        format!("{name} {version}: cannot read {crate_file} to verify {src_dir}: {e}")
    })?;
    let got = hex::encode(Sha256::digest(&bytes));
    if got != checksum {
        return Err(format!(
            "{name} {version}: {crate_file} has SHA-256 {got}, Cargo.lock pins {checksum}"
        ));
    }
    if !cache_dirs.is_empty()
        && let Some(tree) = read_checked_cache::<ArchiveTree>(cache_dirs, checksum)
    {
        return verify_dir_against_tree(&tree, src_dir)
            .map_err(|e| format!("{name} {version}: {src_dir} differs from {crate_file}: {e}"));
    }
    if let Some(tree) = crate_archive::build_archive_tree_from_crate_bytes(&bytes, &dir_name) {
        if !cache_dirs.is_empty() {
            write_checked_cache(cache_dirs, checksum, &tree);
        }
        return verify_dir_against_tree(&tree, src_dir)
            .map_err(|e| format!("{name} {version}: {src_dir} differs from {crate_file}: {e}"));
    }
    let tmp = tempfile::Builder::new()
        .prefix("vci-crate-")
        .tempdir()
        .map_err(|e| format!("{name} {version}: temp dir: {e}"))?;
    let tmp_p = Utf8Path::from_path(tmp.path()).ok_or("non-UTF-8 temp dir")?;
    let out = Command::new("tar")
        .arg("-xzf")
        .arg(crate_file.as_str())
        .arg("-C")
        .arg(tmp_p.as_str())
        .output()
        .map_err(|e| format!("{name} {version}: running tar to verify {src_dir}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{name} {version}: tar -xzf {crate_file} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let extracted = tmp_p.join(&dir_name);
    if !cache_dirs.is_empty()
        && let Some(tree) = build_archive_tree(&extracted)
    {
        write_checked_cache(cache_dirs, checksum, &tree);
        return verify_dir_against_tree(&tree, src_dir)
            .map_err(|e| format!("{name} {version}: {src_dir} differs from {crate_file}: {e}"));
    }
    compare_trees(&extracted, src_dir)
        .map_err(|e| format!("{name} {version}: {src_dir} differs from {crate_file}: {e}"))
}

/// Mirror a verified [`ArchiveTree`] entry from `src_dirs` into `dst_dir` when
/// not already present there (e.g. from XDG cache into
/// `<target_dir>/.vci-receipts/v1/crates/` so a subsequent run with an empty
/// `XDG_CACHE_HOME` verifies `$CARGO_HOME` registry crates without spawning
/// `tar -xzf`).
pub(crate) fn mirror_crate_tree_cache(
    src_dirs: &[Utf8PathBuf],
    dst_dir: &Utf8Path,
    checksum: &str,
) {
    if checksum.is_empty() || src_dirs.is_empty() {
        return;
    }
    if dst_dir.join(format!("{checksum}.json")).is_file() {
        return;
    }
    let Some(tree) = read_checked_cache::<ArchiveTree>(src_dirs, checksum) else {
        return;
    };
    write_checked_cache(&[dst_dir.to_owned()], checksum, &tree);
}

/// `actual` has exactly the entries of `expected` (same types, file bytes
/// and link targets), apart from cargo's own marker files at the top.
fn compare_trees(expected: &Utf8Path, actual: &Utf8Path) -> Result<(), String> {
    let mut stack: Vec<Utf8PathBuf> = vec![Utf8PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let e_dir = expected.join(&rel);
        let a_dir = actual.join(&rel);
        let names = |d: &Utf8Path| -> Result<std::collections::BTreeSet<String>, String> {
            d.read_dir_utf8()
                .map_err(|e| format!("listing {d}: {e}"))?
                .map(|x| x.map(|x| x.file_name().to_owned()))
                .collect::<Result<_, _>>()
                .map_err(|e| format!("listing {d}: {e}"))
        };
        let want = names(&e_dir)?;
        let mut have = names(&a_dir)?;
        if rel.as_str().is_empty() {
            have.retain(|n| !CARGO_MARKERS.contains(&n.as_str()) || want.contains(n));
        }
        if let Some(extra) = have.difference(&want).next() {
            return Err(format!("{} is not in the archive", rel.join(extra)));
        }
        if let Some(missing) = want.difference(&have).next() {
            return Err(format!("{} is missing", rel.join(missing)));
        }
        for n in want {
            let r = rel.join(&n);
            let (e, a) = (expected.join(&r), actual.join(&r));
            let em = std::fs::symlink_metadata(&e).map_err(|x| format!("{e}: {x}"))?;
            let am = std::fs::symlink_metadata(&a).map_err(|x| format!("{a}: {x}"))?;
            let (et, at) = (em.file_type(), am.file_type());
            if et.is_dir() && at.is_dir() {
                stack.push(r);
            } else if et.is_symlink() && at.is_symlink() {
                if std::fs::read_link(&e).ok() != std::fs::read_link(&a).ok() {
                    return Err(format!("{r}: another symlink target"));
                }
            } else if et.is_file() && at.is_file() {
                let same = em.len() == am.len()
                    && std::fs::read(&e).map_err(|x| format!("{e}: {x}"))?
                        == std::fs::read(&a).map_err(|x| format!("{a}: {x}"))?;
                if !same {
                    return Err(format!("{r} was modified"));
                }
            } else {
                return Err(format!("{r} has another file type"));
            }
        }
    }
    Ok(())
}

fn git(dir: &Utf8Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir.as_str())
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .output()
        .map_err(|e| format!("running git in {dir}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {} in {dir} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Verify the git checkout holding `pkg_dir` against the locked source
/// (`git+<url>?<ref>#<commit>`).
pub(crate) fn verify_git(
    pkg_dir: &Utf8Path,
    name: &str,
    locked_source: &str,
) -> Result<(), String> {
    let Some((_, rev)) = locked_source.rsplit_once('#') else {
        return Err(format!("{name}: no locked commit in {locked_source}"));
    };
    let top = git(pkg_dir, &["rev-parse", "--show-toplevel"])
        .map_err(|e| format!("{name}: {pkg_dir} is not a git checkout: {e}"))?;
    let top = Utf8PathBuf::from(top.trim());
    let head = git(&top, &["rev-parse", "HEAD"])?;
    if head.trim() != rev {
        return Err(format!(
            "{name}: the checkout {top} is at {}, Cargo.lock pins {rev}",
            head.trim()
        ));
    }
    let status = git(
        &top,
        &[
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
            "--ignored=matching",
        ],
    )?;
    let dirty: Vec<&str> = status
        .lines()
        .filter(|l| {
            let path = l.get(3..).unwrap_or("");
            !CARGO_MARKERS.contains(&path)
        })
        .collect();
    if !dirty.is_empty() {
        return Err(format!(
            "{name}: the checkout {top} differs from commit {rev} ({})",
            dirty.iter().take(5).copied().collect::<Vec<_>>().join(", ")
        ));
    }
    Ok(())
}

/// Pure-Rust streaming RFC 1952 (gzip) + RFC 1951 (DEFLATE) + POSIX USTAR /
/// GNU LongName / PAX `.crate` archive verifier producing an [`ArchiveTree`]
/// directly from already-loaded `.crate` bytes without spawning `tar`/`gzip`
/// or touching disk. Returns `None` (fail closed to `tar -xzf`) on any
/// unsupported tar construct, path anomaly, duplicate overwrite, or corrupt
/// archive.
mod crate_archive {
    use std::collections::{BTreeMap, BTreeSet};

    use sha2::{Digest, Sha256};

    use super::{ArchiveEntry, ArchiveTree};

    const PRIMARY_BITS: u32 = 10;
    const PRIMARY_SIZE: usize = 1 << PRIMARY_BITS;
    const MAX_META_BYTES: usize = 64 * 1024;

    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    const fn make_crc32_tables() -> [[u32; 256]; 4] {
        let mut tables = [[0u32; 256]; 4];
        let mut i = 0usize;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 {
                    0xedb8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
                k += 1;
            }
            tables[0][i] = c;
            i += 1;
        }
        let mut t = 1usize;
        while t < 4 {
            let mut j = 0usize;
            while j < 256 {
                let prev = tables[t - 1][j];
                tables[t][j] = tables[0][(prev & 0xff) as usize] ^ (prev >> 8);
                j += 1;
            }
            t += 1;
        }
        tables
    }

    const CRC32_TABLES: [[u32; 256]; 4] = make_crc32_tables();

    fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
        crc = !crc;
        let (chunks, rem) = data.as_chunks::<4>();
        for &ch in chunks {
            let w = crc ^ u32::from_le_bytes(ch);
            crc = CRC32_TABLES[3][(w & 0xff) as usize]
                ^ CRC32_TABLES[2][((w >> 8) & 0xff) as usize]
                ^ CRC32_TABLES[1][((w >> 16) & 0xff) as usize]
                ^ CRC32_TABLES[0][(w >> 24) as usize];
        }
        for &b in rem {
            crc = CRC32_TABLES[0][((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
        }
        !crc
    }

    #[inline(always)]
    fn reverse_bits(mut v: u32, bits: u32) -> u32 {
        let mut r = 0u32;
        for _ in 0..bits {
            r = (r << 1) | (v & 1);
            v >>= 1;
        }
        r
    }

    struct BitReader<'a> {
        data: &'a [u8],
        pos: usize,
        bitbuf: u64,
        bitcnt: u32,
    }

    impl<'a> BitReader<'a> {
        fn new(data: &'a [u8], pos: usize) -> Self {
            Self {
                data,
                pos,
                bitbuf: 0,
                bitcnt: 0,
            }
        }

        #[inline(always)]
        fn fill(&mut self) {
            if self.pos + 8 <= self.data.len() {
                if self.bitcnt == 0 {
                    self.bitbuf =
                        u64::from_le_bytes(self.data[self.pos..self.pos + 8].try_into().unwrap());
                    self.pos += 8;
                    self.bitcnt = 64;
                } else if self.bitcnt <= 56 {
                    let word =
                        u64::from_le_bytes(self.data[self.pos..self.pos + 8].try_into().unwrap());
                    let bytes = (64 - self.bitcnt) >> 3;
                    let add_bits = bytes << 3;
                    let mask = (1u64 << add_bits) - 1;
                    self.bitbuf |= (word & mask) << self.bitcnt;
                    self.pos += bytes as usize;
                    self.bitcnt += add_bits;
                }
                return;
            }
            while self.bitcnt <= 56 && self.pos < self.data.len() {
                self.bitbuf |= u64::from(self.data[self.pos]) << self.bitcnt;
                self.bitcnt += 8;
                self.pos += 1;
            }
        }

        #[inline(always)]
        fn read_bits(&mut self, n: u32) -> Option<u32> {
            if n == 0 {
                return Some(0);
            }
            if self.bitcnt < n {
                self.fill();
                if self.bitcnt < n {
                    return None;
                }
            }
            let val = (self.bitbuf & ((1u64 << n) - 1)) as u32;
            self.bitbuf >>= n;
            self.bitcnt -= n;
            Some(val)
        }

        fn align_and_rewind(&mut self) {
            let drop_bits = self.bitcnt & 7;
            self.bitbuf >>= drop_bits;
            self.bitcnt -= drop_bits;
            let buffered_bytes = (self.bitcnt / 8) as usize;
            self.pos -= buffered_bytes;
            self.bitbuf = 0;
            self.bitcnt = 0;
        }

        fn read_aligned_slice(&mut self, len: usize) -> Option<&'a [u8]> {
            let end = self.pos.checked_add(len)?;
            let slice = self.data.get(self.pos..end)?;
            self.pos = end;
            Some(slice)
        }
    }

    struct HuffTable {
        primary: [u16; PRIMARY_SIZE],
        count: [u16; 16],
        first_code: [u32; 16],
        first_sym: [u16; 16],
        syms: [u16; 288],
        max_bits: u32,
    }

    impl HuffTable {
        fn build(lengths: &[u8], allow_empty: bool) -> Option<Self> {
            if lengths.len() > 288 {
                return None;
            }
            let mut count = [0u16; 16];
            let mut total = 0usize;
            for &len in lengths {
                if len > 15 {
                    return None;
                }
                if len > 0 {
                    count[len as usize] += 1;
                    total += 1;
                }
            }
            if total == 0 {
                if allow_empty {
                    return Some(Self {
                        primary: [0; PRIMARY_SIZE],
                        count,
                        first_code: [0; 16],
                        first_sym: [0; 16],
                        syms: [0; 288],
                        max_bits: 0,
                    });
                }
                return None;
            }
            let mut left: i32 = 1;
            for &cnt in &count[1..=15] {
                left <<= 1;
                left -= i32::from(cnt);
                if left < 0 {
                    return None;
                }
            }
            let mut first_code = [0u32; 16];
            let mut first_sym = [0u16; 16];
            let mut code = 0u32;
            let mut sym_off = 0u16;
            let mut max_bits = 0u32;
            for bits in 1..=15 {
                first_code[bits] = code;
                first_sym[bits] = sym_off;
                if count[bits] > 0 {
                    max_bits = bits as u32;
                }
                code = (code + u32::from(count[bits])) << 1;
                sym_off += count[bits];
            }
            let mut syms = [0u16; 288];
            let mut primary = [0u16; PRIMARY_SIZE];
            let mut next_sym = first_sym;
            let mut next_code = first_code;
            for (sym, &len) in lengths.iter().enumerate() {
                if len == 0 {
                    continue;
                }
                let b = len as usize;
                syms[next_sym[b] as usize] = sym as u16;
                next_sym[b] += 1;
                let c = next_code[b];
                next_code[b] += 1;
                if b <= PRIMARY_BITS as usize {
                    let rev = reverse_bits(c, u32::from(len)) as usize;
                    let step = 1usize << b;
                    let packed = ((sym as u16) << 4) | u16::from(len);
                    let mut slot = rev;
                    while slot < PRIMARY_SIZE {
                        primary[slot] = packed;
                        slot += step;
                    }
                }
            }
            Some(Self {
                primary,
                count,
                first_code,
                first_sym,
                syms,
                max_bits,
            })
        }

        #[inline(always)]
        fn decode(&self, br: &mut BitReader<'_>) -> Option<u16> {
            if self.max_bits == 0 {
                return None;
            }
            if br.bitcnt < self.max_bits {
                br.fill();
            }
            let entry = self.primary[(br.bitbuf & ((PRIMARY_SIZE - 1) as u64)) as usize];
            if entry != 0 {
                let len = u32::from(entry & 0xf);
                if br.bitcnt < len {
                    return None;
                }
                br.bitbuf >>= len;
                br.bitcnt -= len;
                return Some(entry >> 4);
            }
            let mut code = 0u32;
            for len in 1..=self.max_bits as usize {
                let bit = br.read_bits(1)?;
                code = (code << 1) | bit;
                let cnt = u32::from(self.count[len]);
                let first = self.first_code[len];
                if code >= first && code - first < cnt {
                    let idx = self.first_sym[len] as usize + (code - first) as usize;
                    return Some(self.syms[idx]);
                }
            }
            None
        }
    }

    struct Window {
        buf: Box<[u8; 32768]>,
        pos: usize,
        flushed: usize,
        total_out: u64,
        crc: u32,
    }

    impl Window {
        fn new() -> Self {
            Self {
                buf: Box::new([0u8; 32768]),
                pos: 0,
                flushed: 0,
                total_out: 0,
                crc: 0,
            }
        }

        fn reset(&mut self) {
            self.pos = 0;
            self.flushed = 0;
            self.total_out = 0;
            self.crc = 0;
        }

        fn flush(&mut self, sink: &mut TarSink<'_>) -> Option<()> {
            if self.pos > self.flushed {
                let slice = &self.buf[self.flushed..self.pos];
                self.crc = crc32_update(self.crc, slice);
                sink.write(slice)?;
                self.flushed = self.pos;
            }
            if self.pos == 32768 {
                self.pos = 0;
                self.flushed = 0;
            }
            Some(())
        }

        #[inline(always)]
        fn push_byte(&mut self, b: u8, sink: &mut TarSink<'_>) -> Option<()> {
            self.buf[self.pos] = b;
            self.pos += 1;
            self.total_out += 1;
            if self.pos == 32768 {
                self.flush(sink)?;
            }
            Some(())
        }

        fn push_slice(&mut self, mut src: &[u8], sink: &mut TarSink<'_>) -> Option<()> {
            while !src.is_empty() {
                let avail = 32768 - self.pos;
                let n = avail.min(src.len());
                self.buf[self.pos..self.pos + n].copy_from_slice(&src[..n]);
                self.pos += n;
                self.total_out += n as u64;
                src = &src[n..];
                if self.pos == 32768 {
                    self.flush(sink)?;
                }
            }
            Some(())
        }

        fn copy_match(&mut self, len: usize, dist: usize, sink: &mut TarSink<'_>) -> Option<()> {
            if dist == 0 || dist > 32768 || (dist as u64) > self.total_out {
                return None;
            }
            if self.pos >= dist && self.pos + len <= 32768 && dist >= len {
                let start = self.pos - dist;
                self.buf.copy_within(start..start + len, self.pos);
                self.pos += len;
                self.total_out += len as u64;
                if self.pos == 32768 {
                    self.flush(sink)?;
                }
                return Some(());
            }
            let mut src = self.pos.wrapping_sub(dist) & 0x7fff;
            for _ in 0..len {
                let b = self.buf[src];
                src = (src + 1) & 0x7fff;
                self.buf[self.pos] = b;
                self.pos += 1;
                self.total_out += 1;
                if self.pos == 32768 {
                    self.flush(sink)?;
                }
            }
            Some(())
        }
    }

    fn fixed_tables() -> Option<(HuffTable, HuffTable)> {
        let mut lit = [0u8; 288];
        lit[0..=143].fill(8);
        lit[144..=255].fill(9);
        lit[256..=279].fill(7);
        lit[280..=287].fill(8);
        let dist = [5u8; 32];
        Some((
            HuffTable::build(&lit, false)?,
            HuffTable::build(&dist, false)?,
        ))
    }

    fn read_dynamic_tables(br: &mut BitReader<'_>) -> Option<(HuffTable, HuffTable)> {
        let hlit = br.read_bits(5)? as usize + 257;
        let hdist = br.read_bits(5)? as usize + 1;
        let hclen = br.read_bits(4)? as usize + 4;
        if hlit > 286 || hdist > 30 {
            return None;
        }
        let mut cl_lens = [0u8; 19];
        for &idx in &CL_ORDER[..hclen] {
            cl_lens[idx] = br.read_bits(3)? as u8;
        }
        let cl_table = HuffTable::build(&cl_lens, false)?;
        let total = hlit + hdist;
        let mut lens = [0u8; 286 + 30];
        let mut i = 0usize;
        while i < total {
            let sym = cl_table.decode(br)?;
            match sym {
                0..=15 => {
                    lens[i] = sym as u8;
                    i += 1;
                }
                16 => {
                    if i == 0 {
                        return None;
                    }
                    let prev = lens[i - 1];
                    let rep = br.read_bits(2)? as usize + 3;
                    if i + rep > total {
                        return None;
                    }
                    lens[i..i + rep].fill(prev);
                    i += rep;
                }
                17 => {
                    let rep = br.read_bits(3)? as usize + 3;
                    if i + rep > total {
                        return None;
                    }
                    lens[i..i + rep].fill(0);
                    i += rep;
                }
                18 => {
                    let rep = br.read_bits(7)? as usize + 11;
                    if i + rep > total {
                        return None;
                    }
                    lens[i..i + rep].fill(0);
                    i += rep;
                }
                _ => return None,
            }
        }
        if lens[256] == 0 {
            return None;
        }
        let lit_table = HuffTable::build(&lens[..hlit], false)?;
        let dist_table = HuffTable::build(&lens[hlit..total], true)?;
        Some((lit_table, dist_table))
    }

    fn inflate_member(
        data: &[u8],
        start: usize,
        window: &mut Window,
        sink: &mut TarSink<'_>,
    ) -> Option<usize> {
        let hdr = data.get(start..start + 10)?;
        if hdr[0] != 0x1f || hdr[1] != 0x8b || hdr[2] != 8 {
            return None;
        }
        let flg = hdr[3];
        if flg & 0xe0 != 0 {
            return None;
        }
        let mut pos = start + 10;
        if flg & 0x04 != 0 {
            let xlen = u16::from_le_bytes(data.get(pos..pos + 2)?.try_into().ok()?) as usize;
            pos = pos.checked_add(2)?.checked_add(xlen)?;
            if pos > data.len() {
                return None;
            }
        }
        if flg & 0x08 != 0 {
            let rel = data.get(pos..)?.iter().position(|&b| b == 0)?;
            pos += rel + 1;
        }
        if flg & 0x10 != 0 {
            let rel = data.get(pos..)?.iter().position(|&b| b == 0)?;
            pos += rel + 1;
        }
        if flg & 0x02 != 0 {
            let expected_hcrc = u16::from_le_bytes(data.get(pos..pos + 2)?.try_into().ok()?);
            let actual_hcrc = (crc32_update(0, &data[start..pos]) & 0xffff) as u16;
            if actual_hcrc != expected_hcrc {
                return None;
            }
            pos += 2;
        }

        window.reset();
        let mut br = BitReader::new(data, pos);
        let mut fixed: Option<(HuffTable, HuffTable)> = None;

        loop {
            let bfinal = br.read_bits(1)?;
            let btype = br.read_bits(2)?;
            match btype {
                0 => {
                    br.align_and_rewind();
                    let raw = br.read_aligned_slice(4)?;
                    let len = u16::from_le_bytes([raw[0], raw[1]]);
                    let nlen = u16::from_le_bytes([raw[2], raw[3]]);
                    if len != !nlen {
                        return None;
                    }
                    let block = br.read_aligned_slice(usize::from(len))?;
                    window.push_slice(block, sink)?;
                }
                1 | 2 => {
                    let dynamic_pair;
                    let (lit_table, dist_table) = if btype == 1 {
                        if fixed.is_none() {
                            fixed = Some(fixed_tables()?);
                        }
                        let (l, d) = fixed.as_ref()?;
                        (l, d)
                    } else {
                        dynamic_pair = read_dynamic_tables(&mut br)?;
                        (&dynamic_pair.0, &dynamic_pair.1)
                    };
                    loop {
                        let sym = lit_table.decode(&mut br)?;
                        if sym < 256 {
                            window.push_byte(sym as u8, sink)?;
                        } else if sym == 256 {
                            break;
                        } else {
                            let len_idx = usize::from(sym) - 257;
                            if len_idx >= LEN_BASE.len() {
                                return None;
                            }
                            let extra_l = br.read_bits(u32::from(LEN_EXTRA[len_idx]))? as usize;
                            let length = usize::from(LEN_BASE[len_idx]) + extra_l;
                            let dist_sym = usize::from(dist_table.decode(&mut br)?);
                            if dist_sym >= DIST_BASE.len() {
                                return None;
                            }
                            let extra_d = br.read_bits(u32::from(DIST_EXTRA[dist_sym]))? as usize;
                            let dist = usize::from(DIST_BASE[dist_sym]) + extra_d;
                            window.copy_match(length, dist, sink)?;
                        }
                    }
                }
                _ => return None,
            }
            if bfinal != 0 {
                break;
            }
        }

        window.flush(sink)?;
        br.align_and_rewind();
        let trailer = br.read_aligned_slice(8)?;
        let expected_crc = u32::from_le_bytes(trailer[0..4].try_into().ok()?);
        let expected_isize = u32::from_le_bytes(trailer[4..8].try_into().ok()?);
        if window.crc != expected_crc || (window.total_out as u32) != expected_isize {
            return None;
        }
        Some(br.pos)
    }

    #[derive(Default)]
    struct PaxOverrides {
        path: Option<String>,
        linkpath: Option<String>,
        size: Option<u64>,
    }

    enum MetaKind {
        GnuLongName,
        GnuLongLink,
        PaxFile,
        PaxGlobal,
    }

    enum TarState {
        Header {
            filled: usize,
            zero_blocks: usize,
        },
        FileData {
            rel_path: String,
            size: u64,
            remaining: u64,
            pad: usize,
            hasher: Sha256,
        },
        MetaData {
            kind: MetaKind,
            buf: Vec<u8>,
            remaining: usize,
            pad: usize,
        },
        SkipPad {
            remaining: usize,
        },
        Eof,
    }

    struct TarSink<'a> {
        dir_name: &'a str,
        hdr_buf: [u8; 512],
        state: TarState,
        entries: BTreeMap<String, ArchiveEntry>,
        dirs: BTreeMap<String, BTreeSet<String>>,
        saw_root: bool,
        gnu_long_name: Option<String>,
        gnu_long_link: Option<String>,
        pax_file: PaxOverrides,
        pax_global: PaxOverrides,
    }

    fn cstr_utf8(field: &[u8]) -> Option<&str> {
        let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
        std::str::from_utf8(&field[..end]).ok()
    }

    fn parse_tar_u64(field: &[u8]) -> Option<u64> {
        if field.is_empty() {
            return None;
        }
        if field[0] & 0x80 != 0 {
            if field[0] & 0x40 != 0 {
                return None;
            }
            let mut val: u128 = u128::from(field[0] & 0x7f);
            for &b in &field[1..] {
                val = (val << 8) | u128::from(b);
                if val > u128::from(u64::MAX) {
                    return None;
                }
            }
            return Some(val as u64);
        }
        let s = cstr_utf8(field)?.trim_matches(|c| c == ' ' || c == '\0');
        if s.is_empty() {
            return Some(0);
        }
        let mut val = 0u64;
        for b in s.bytes() {
            if !(b'0'..=b'7').contains(&b) {
                return None;
            }
            val = val.checked_mul(8)?.checked_add(u64::from(b - b'0'))?;
        }
        Some(val)
    }

    fn verify_tar_checksum(hdr: &[u8; 512]) -> bool {
        let Some(expected) = parse_tar_u64(&hdr[148..156]) else {
            return false;
        };
        let mut unsigned_sum = 0u64;
        let mut signed_sum = 0i64;
        for (i, &b) in hdr.iter().enumerate() {
            let eff = if (148..156).contains(&i) { b' ' } else { b };
            unsigned_sum += u64::from(eff);
            signed_sum += i64::from(eff as i8);
        }
        expected == unsigned_sum || (signed_sum >= 0 && expected == signed_sum as u64)
    }

    fn parse_pax_records(data: &[u8], out: &mut PaxOverrides) -> Option<()> {
        let mut pos = 0usize;
        while pos < data.len() {
            let sp_rel = data[pos..].iter().position(|&b| b == b' ')?;
            if sp_rel == 0 {
                return None;
            }
            let len_str = std::str::from_utf8(&data[pos..pos + sp_rel]).ok()?;
            let rec_len: usize = len_str.parse().ok()?;
            if rec_len <= sp_rel + 2 || pos.checked_add(rec_len)? > data.len() {
                return None;
            }
            let rec = &data[pos..pos + rec_len];
            if *rec.last()? != b'\n' {
                return None;
            }
            let body = std::str::from_utf8(&rec[sp_rel + 1..rec_len - 1]).ok()?;
            let (key, val) = body.split_once('=')?;
            if key.starts_with("GNU.sparse.") {
                return None;
            }
            match key {
                "hdrcharset" if val != "ISO-IR 10646 2000 UTF-8" => return None,
                "path" => out.path = Some(val.to_owned()),
                "linkpath" => out.linkpath = Some(val.to_owned()),
                "size" => out.size = Some(val.parse::<u64>().ok()?),
                _ => {}
            }
            pos += rec_len;
        }
        Some(())
    }

    impl<'a> TarSink<'a> {
        fn new(dir_name: &'a str) -> Self {
            Self {
                dir_name,
                hdr_buf: [0u8; 512],
                state: TarState::Header {
                    filled: 0,
                    zero_blocks: 0,
                },
                entries: BTreeMap::new(),
                dirs: BTreeMap::new(),
                saw_root: false,
                gnu_long_name: None,
                gnu_long_link: None,
                pax_file: PaxOverrides::default(),
                pax_global: PaxOverrides::default(),
            }
        }

        fn has_pending_file_meta(&self) -> bool {
            self.gnu_long_name.is_some()
                || self.gnu_long_link.is_some()
                || self.pax_file.path.is_some()
                || self.pax_file.linkpath.is_some()
                || self.pax_file.size.is_some()
        }

        /// Normalize a tar entry path under `self.dir_name`, returning `Some("")`
        /// for the root `<dir_name>` entry itself or `Some("a/b/c")` for a child.
        /// Fails closed (`None`) on absolute paths, `..`, `.` segments, empty
        /// segments (`//`), NULs, backslashes, or entries outside `<dir_name>`.
        fn normalize_rel_path(&self, raw: &str) -> Option<String> {
            if raw.is_empty() || raw.contains('\0') || raw.starts_with('/') {
                return None;
            }
            let mut s = raw;
            while let Some(rest) = s.strip_prefix("./") {
                s = rest;
            }
            while let Some(rest) = s.strip_suffix('/') {
                s = rest;
            }
            if s.is_empty() {
                return None;
            }
            let mut parts = s.split('/');
            let first = parts.next()?;
            if first != self.dir_name {
                return None;
            }
            let mut rel = String::new();
            for comp in parts {
                if comp.is_empty() || comp == "." || comp == ".." {
                    return None;
                }
                if !rel.is_empty() {
                    rel.push('/');
                }
                rel.push_str(comp);
            }
            Some(rel)
        }

        fn ensure_parent_dirs(&mut self, rel: &str) -> Option<String> {
            self.saw_root = true;
            self.dirs.entry(String::new()).or_default();
            let mut parent = String::new();
            let mut parts = rel.split('/').peekable();
            while let Some(comp) = parts.next() {
                if parts.peek().is_none() {
                    return Some(parent);
                }
                let child = if parent.is_empty() {
                    comp.to_owned()
                } else {
                    format!("{parent}/{comp}")
                };
                match self.entries.get(&child) {
                    Some(ArchiveEntry::Dir) => {}
                    Some(_) => return None,
                    None => {
                        self.entries.insert(child.clone(), ArchiveEntry::Dir);
                    }
                }
                self.dirs
                    .entry(parent.clone())
                    .or_default()
                    .insert(comp.to_owned());
                self.dirs.entry(child.clone()).or_default();
                parent = child;
            }
            None
        }

        fn record_dir(&mut self, rel: &str) -> Option<()> {
            self.saw_root = true;
            self.dirs.entry(String::new()).or_default();
            if rel.is_empty() {
                return Some(());
            }
            let parent = self.ensure_parent_dirs(rel)?;
            let leaf = rel.rsplit_once('/').map_or(rel, |(_, l)| l);
            match self.entries.get(rel) {
                Some(ArchiveEntry::Dir) => {}
                Some(_) => return None,
                None => {
                    self.entries.insert(rel.to_owned(), ArchiveEntry::Dir);
                }
            }
            self.dirs.entry(parent).or_default().insert(leaf.to_owned());
            self.dirs.entry(rel.to_owned()).or_default();
            Some(())
        }

        fn record_leaf(&mut self, rel: String, entry: ArchiveEntry) -> Option<()> {
            if rel.is_empty() {
                return None;
            }
            let parent = self.ensure_parent_dirs(&rel)?;
            if self.entries.contains_key(&rel) {
                return None;
            }
            let leaf = rel.rsplit_once('/').map_or(rel.as_str(), |(_, l)| l);
            self.dirs.entry(parent).or_default().insert(leaf.to_owned());
            self.entries.insert(rel, entry);
            Some(())
        }

        fn handle_header(&mut self, zero_blocks: usize) -> Option<TarState> {
            let hdr = &self.hdr_buf;
            if hdr.iter().all(|&b| b == 0) {
                if self.has_pending_file_meta() {
                    return None;
                }
                let zb = zero_blocks + 1;
                return Some(if zb >= 2 {
                    TarState::Eof
                } else {
                    TarState::Header {
                        filled: 0,
                        zero_blocks: zb,
                    }
                });
            }
            if zero_blocks > 0 || !verify_tar_checksum(hdr) {
                return None;
            }

            let typeflag = hdr[156];
            let hdr_size = parse_tar_u64(&hdr[124..136])?;

            match typeflag {
                b'L' | b'K' | b'x' | b'g' => {
                    let sz = usize::try_from(hdr_size).ok()?;
                    if sz > MAX_META_BYTES {
                        return None;
                    }
                    let pad = (512 - (sz % 512)) % 512;
                    let kind = match typeflag {
                        b'L' => MetaKind::GnuLongName,
                        b'K' => MetaKind::GnuLongLink,
                        b'x' => MetaKind::PaxFile,
                        b'g' => MetaKind::PaxGlobal,
                        _ => unreachable!(),
                    };
                    if sz == 0 {
                        self.apply_meta(kind, &[])?;
                        return Some(TarState::Header {
                            filled: 0,
                            zero_blocks: 0,
                        });
                    }
                    return Some(TarState::MetaData {
                        kind,
                        buf: Vec::with_capacity(sz),
                        remaining: sz,
                        pad,
                    });
                }
                _ => {}
            }

            let pax_file = std::mem::take(&mut self.pax_file);
            let gnu_name = self.gnu_long_name.take();
            let gnu_link = self.gnu_long_link.take();

            let size = pax_file.size.or(self.pax_global.size).unwrap_or(hdr_size);

            let raw_path = if let Some(p) = pax_file.path {
                p
            } else if let Some(p) = gnu_name {
                p
            } else if let Some(p) = &self.pax_global.path {
                p.clone()
            } else {
                let name = cstr_utf8(&hdr[0..100])?;
                let is_ustar = &hdr[257..263] == b"ustar\0";
                let prefix = if is_ustar {
                    cstr_utf8(&hdr[345..500])?
                } else {
                    ""
                };
                if prefix.is_empty() {
                    name.to_owned()
                } else {
                    format!("{prefix}/{name}")
                }
            };

            let link_field = if typeflag == b'2' {
                Some(cstr_utf8(&hdr[157..257])?.to_owned())
            } else {
                None
            };

            let rel = self.normalize_rel_path(&raw_path)?;
            let pad = ((512 - (size % 512)) % 512) as usize;

            match typeflag {
                b'5' => {
                    if size != 0 {
                        return None;
                    }
                    self.record_dir(&rel)?;
                    Some(TarState::Header {
                        filled: 0,
                        zero_blocks: 0,
                    })
                }
                b'0' | b'\0' if raw_path.ends_with('/') && size == 0 => {
                    self.record_dir(&rel)?;
                    Some(TarState::Header {
                        filled: 0,
                        zero_blocks: 0,
                    })
                }
                b'0' | b'\0' => {
                    if size == 0 {
                        let sha256 = hex::encode(Sha256::digest([]));
                        self.record_leaf(rel, ArchiveEntry::File { size: 0, sha256 })?;
                        Some(TarState::Header {
                            filled: 0,
                            zero_blocks: 0,
                        })
                    } else {
                        Some(TarState::FileData {
                            rel_path: rel,
                            size,
                            remaining: size,
                            pad,
                            hasher: Sha256::new(),
                        })
                    }
                }
                b'2' => {
                    if size != 0 {
                        return None;
                    }
                    let target = if let Some(l) = pax_file.linkpath {
                        l
                    } else if let Some(l) = gnu_link {
                        l
                    } else if let Some(l) = &self.pax_global.linkpath {
                        l.clone()
                    } else {
                        link_field?
                    };
                    if target.is_empty() || target.contains('\0') {
                        return None;
                    }
                    self.record_leaf(rel, ArchiveEntry::Symlink { target })?;
                    Some(TarState::Header {
                        filled: 0,
                        zero_blocks: 0,
                    })
                }
                _ => None,
            }
        }

        fn apply_meta(&mut self, kind: MetaKind, bytes: &[u8]) -> Option<()> {
            match kind {
                MetaKind::GnuLongName => {
                    let s = cstr_utf8(bytes)?;
                    self.gnu_long_name = Some(s.to_owned());
                    Some(())
                }
                MetaKind::GnuLongLink => {
                    let s = cstr_utf8(bytes)?;
                    self.gnu_long_link = Some(s.to_owned());
                    Some(())
                }
                MetaKind::PaxFile => parse_pax_records(bytes, &mut self.pax_file),
                MetaKind::PaxGlobal => parse_pax_records(bytes, &mut self.pax_global),
            }
        }

        fn write(&mut self, mut data: &[u8]) -> Option<()> {
            while !data.is_empty() {
                match &mut self.state {
                    TarState::Header {
                        filled,
                        zero_blocks,
                    } => {
                        let need = 512 - *filled;
                        let n = need.min(data.len());
                        self.hdr_buf[*filled..*filled + n].copy_from_slice(&data[..n]);
                        *filled += n;
                        data = &data[n..];
                        if *filled == 512 {
                            let zb = *zero_blocks;
                            self.state = self.handle_header(zb)?;
                        }
                    }
                    TarState::FileData {
                        remaining,
                        pad,
                        hasher,
                        ..
                    } => {
                        let n = (*remaining).min(data.len() as u64) as usize;
                        hasher.update(&data[..n]);
                        *remaining -= n as u64;
                        data = &data[n..];
                        if *remaining == 0 {
                            let pad_len = *pad;
                            let prev = std::mem::replace(
                                &mut self.state,
                                if pad_len > 0 {
                                    TarState::SkipPad { remaining: pad_len }
                                } else {
                                    TarState::Header {
                                        filled: 0,
                                        zero_blocks: 0,
                                    }
                                },
                            );
                            if let TarState::FileData {
                                rel_path,
                                size,
                                hasher,
                                ..
                            } = prev
                            {
                                let sha256 = hex::encode(hasher.finalize());
                                self.record_leaf(rel_path, ArchiveEntry::File { size, sha256 })?;
                            }
                        }
                    }
                    TarState::MetaData {
                        buf,
                        remaining,
                        pad,
                        ..
                    } => {
                        let n = (*remaining).min(data.len());
                        buf.extend_from_slice(&data[..n]);
                        *remaining -= n;
                        data = &data[n..];
                        if *remaining == 0 {
                            let pad_len = *pad;
                            let prev = std::mem::replace(
                                &mut self.state,
                                if pad_len > 0 {
                                    TarState::SkipPad { remaining: pad_len }
                                } else {
                                    TarState::Header {
                                        filled: 0,
                                        zero_blocks: 0,
                                    }
                                },
                            );
                            if let TarState::MetaData { kind, buf, .. } = prev {
                                self.apply_meta(kind, &buf)?;
                            }
                        }
                    }
                    TarState::SkipPad { remaining } => {
                        let n = (*remaining).min(data.len());
                        *remaining -= n;
                        data = &data[n..];
                        if *remaining == 0 {
                            self.state = TarState::Header {
                                filled: 0,
                                zero_blocks: 0,
                            };
                        }
                    }
                    TarState::Eof => {
                        if data.iter().any(|&b| b != 0) {
                            return None;
                        }
                        data = &[];
                    }
                }
            }
            Some(())
        }

        fn finish(self) -> Option<ArchiveTree> {
            if !self.saw_root || self.has_pending_file_meta() {
                return None;
            }
            match self.state {
                TarState::Eof | TarState::Header { filled: 0, .. } => Some(ArchiveTree {
                    entries: self.entries,
                    dirs: self.dirs,
                }),
                _ => None,
            }
        }
    }

    pub(super) fn build_archive_tree_from_crate_bytes(
        bytes: &[u8],
        dir_name: &str,
    ) -> Option<ArchiveTree> {
        if bytes.len() < 18 || dir_name.is_empty() {
            return None;
        }
        let mut window = Window::new();
        let mut sink = TarSink::new(dir_name);
        let mut pos = 0usize;
        while pos < bytes.len() {
            pos = inflate_member(bytes, pos, &mut window, &mut sink)?;
        }
        sink.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar_available() -> bool {
        Command::new("tar").arg("--version").output().is_ok()
    }

    /// Regression: an extracted registry crate edited in `$CARGO_HOME` was
    /// attested as the version Cargo.lock pins.
    #[test]
    fn registry_crates_must_match_their_archive_and_checksum() {
        if !tar_available() {
            eprintln!("SKIPPED: tar is not installed");
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let home = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let pkg = home.join("pkg/foo-1.0.0");
        std::fs::create_dir_all(pkg.join("src")).unwrap();
        std::fs::write(pkg.join("Cargo.toml"), "[package]\nname = \"foo\"\n").unwrap();
        std::fs::write(pkg.join("src/lib.rs"), "pub fn f() -> u8 { 1 }\n").unwrap();
        let cache = home.join("registry/cache/index.example-1");
        std::fs::create_dir_all(&cache).unwrap();
        let crate_file = cache.join("foo-1.0.0.crate");
        let st = Command::new("tar")
            .arg("-czf")
            .arg(crate_file.as_str())
            .arg("-C")
            .arg(home.join("pkg").as_str())
            .arg("foo-1.0.0")
            .status()
            .unwrap();
        assert!(st.success());
        let sum = hex::encode(Sha256::digest(std::fs::read(&crate_file).unwrap()));
        let src = home.join("registry/src/index.example-1/foo-1.0.0");
        std::fs::create_dir_all(src.parent().unwrap()).unwrap();
        let st = Command::new("cp")
            .arg("-R")
            .arg(pkg.as_str())
            .arg(src.as_str())
            .status()
            .unwrap();
        assert!(st.success());
        std::fs::write(src.join(".cargo-ok"), "{\"v\":1}").unwrap();
        assert_eq!(verify_registry(&src, "foo", "1.0.0", &sum), Ok(()));
        let wrong = "0".repeat(64);
        assert!(
            verify_registry(&src, "foo", "1.0.0", &wrong)
                .unwrap_err()
                .contains("SHA-256")
        );
        std::fs::write(src.join("src/lib.rs"), "pub fn f() -> u8 { 2 }\n").unwrap();
        let e = verify_registry(&src, "foo", "1.0.0", &sum).unwrap_err();
        assert!(e.contains("src/lib.rs was modified"), "{e}");
        std::fs::write(src.join("src/lib.rs"), "pub fn f() -> u8 { 1 }\n").unwrap();
        std::fs::write(src.join("src/extra.rs"), "").unwrap();
        let e = verify_registry(&src, "foo", "1.0.0", &sum).unwrap_err();
        assert!(e.contains("src/extra.rs is not in the archive"), "{e}");
        std::fs::remove_file(src.join("src/extra.rs")).unwrap();
        assert_eq!(verify_registry(&src, "foo", "1.0.0", &sum), Ok(()));
        // A directory that is not an extracted registry crate (a source
        // replacement) cannot be verified.
        let e = verify_registry(&pkg, "foo", "1.0.0", &sum).unwrap_err();
        assert!(e.contains("source replacement"), "{e}");

        // Cached archive tree: populates cache on first call and catches
        // every modification on cached calls.
        let cache_dir = home.join("tree-cache");
        let cache_slice = std::slice::from_ref(&cache_dir);
        assert_eq!(
            verify_registry_cached(&src, "foo", "1.0.0", &sum, cache_slice),
            Ok(())
        );
        assert!(cache_dir.join(format!("{sum}.json")).is_file());
        assert_eq!(
            verify_registry_cached(&src, "foo", "1.0.0", &sum, cache_slice),
            Ok(())
        );
        std::fs::write(src.join("src/lib.rs"), "pub fn f() -> u8 { 9 }\n").unwrap();
        let e = verify_registry_cached(&src, "foo", "1.0.0", &sum, cache_slice).unwrap_err();
        assert!(e.contains("src/lib.rs was modified"), "{e}");
        std::fs::write(src.join("src/lib.rs"), "pub fn f() -> u8 { 1 }\n").unwrap();
        std::fs::write(src.join("src/extra.rs"), "").unwrap();
        let e = verify_registry_cached(&src, "foo", "1.0.0", &sum, cache_slice).unwrap_err();
        assert!(e.contains("src/extra.rs is not in the archive"), "{e}");
        std::fs::remove_file(src.join("src/extra.rs")).unwrap();
        assert_eq!(
            verify_registry_cached(&src, "foo", "1.0.0", &sum, cache_slice),
            Ok(())
        );

        // Mirroring into an in-target cache dir allows live verification with
        // an empty XDG cache dir while still catching source tampering.
        let in_target = home.join("in-target-crates");
        mirror_crate_tree_cache(cache_slice, &in_target, &sum);
        assert!(in_target.join(format!("{sum}.json")).is_file());
        let empty_xdg = home.join("empty-xdg");
        let combined = [empty_xdg, in_target];
        assert_eq!(
            verify_registry_cached(&src, "foo", "1.0.0", &sum, &combined),
            Ok(())
        );
        std::fs::write(src.join("src/lib.rs"), "pub fn f() -> u8 { 7 }\n").unwrap();
        let e = verify_registry_cached(&src, "foo", "1.0.0", &sum, &combined).unwrap_err();
        assert!(e.contains("src/lib.rs was modified"), "{e}");
        std::fs::write(src.join("src/lib.rs"), "pub fn f() -> u8 { 1 }\n").unwrap();
    }

    #[test]
    fn inproc_crate_archive_matches_tar_across_ustar_gnu_pax_and_multi_member_gzip() {
        if !tar_available() {
            eprintln!("SKIPPED: tar is not installed");
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let home = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let dir_name = "bar-2.3.4";
        let pkg = home.join("pkg").join(dir_name);
        let deep_sub = format!("{}/{}/{}", "a".repeat(55), "b".repeat(55), "c".repeat(55));
        std::fs::create_dir_all(pkg.join("src")).unwrap();
        std::fs::create_dir_all(pkg.join("empty_dir")).unwrap();
        std::fs::create_dir_all(pkg.join(&deep_sub)).unwrap();
        std::fs::write(pkg.join("Cargo.toml"), "[package]\nname = \"bar\"\n").unwrap();
        std::fs::write(pkg.join("empty.txt"), "").unwrap();
        // >64 KiB repetitive + pseudorandom payload to exercise DEFLATE window wrap-around,
        // LZ77 back-references, dynamic Huffman, and multi-block streams.
        let mut big = Vec::with_capacity(96 * 1024);
        let mut x: u32 = 0x1234_5678;
        for i in 0..96 * 1024 {
            if i % 256 < 128 {
                big.push((i % 37) as u8);
            } else {
                x = x.wrapping_mul(1664525).wrapping_add(1013904223);
                big.push((x >> 24) as u8);
            }
        }
        std::fs::write(pkg.join("src/big.bin"), &big).unwrap();
        std::fs::write(
            pkg.join(&deep_sub)
                .join(format!("{}.rs", "longfile".repeat(15))),
            "pub const X: usize = 42;\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("Cargo.toml", pkg.join("short_link")).unwrap();
            let long_target = format!("{}/{}/Cargo.toml", "d".repeat(60), "e".repeat(60));
            std::os::unix::fs::symlink(&long_target, pkg.join("long_link")).unwrap();
        }

        // Compare `tar --format=gnu` (GNU LongName/LongLink) and `tar --format=posix` (PAX).
        for fmt in ["gnu", "posix"] {
            let crate_file = home.join(format!("{dir_name}-{fmt}.crate"));
            let out = Command::new("tar")
                .arg(format!("--format={fmt}"))
                .arg("-czf")
                .arg(crate_file.as_str())
                .arg("-C")
                .arg(home.join("pkg").as_str())
                .arg(dir_name)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "tar --format={fmt} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let bytes = std::fs::read(&crate_file).unwrap();
            let inproc = crate_archive::build_archive_tree_from_crate_bytes(&bytes, dir_name)
                .unwrap_or_else(|| panic!("in-process parser returned None for format={fmt}"));

            let ext_tmp = tempfile::tempdir().unwrap();
            let ext_root = Utf8Path::from_path(ext_tmp.path()).unwrap();
            let st = Command::new("tar")
                .arg("-xzf")
                .arg(crate_file.as_str())
                .arg("-C")
                .arg(ext_root.as_str())
                .status()
                .unwrap();
            assert!(st.success());
            let from_tar = build_archive_tree(&ext_root.join(dir_name)).unwrap();
            assert_eq!(inproc, from_tar, "ArchiveTree mismatch for format={fmt}");
        }

        // POSIX USTAR archive (prefix + name <= 255 bytes, no >100-char single component).
        let ustar_pkg = home.join("ustar_pkg").join(dir_name);
        let ustar_sub = format!("{}/{}", "p".repeat(60), "q".repeat(50));
        std::fs::create_dir_all(ustar_pkg.join(&ustar_sub)).unwrap();
        std::fs::write(ustar_pkg.join(&ustar_sub).join("lib.rs"), "pub fn u() {}\n").unwrap();
        let ustar_tar = home.join("ustar.tar");
        let st = Command::new("tar")
            .arg("--format=ustar")
            .arg("-cf")
            .arg(ustar_tar.as_str())
            .arg("-C")
            .arg(home.join("ustar_pkg").as_str())
            .arg(dir_name)
            .status()
            .unwrap();
        assert!(st.success());
        let raw_tar = std::fs::read(&ustar_tar).unwrap();
        // Build a 2-member concatenated gzip stream from two halves of the USTAR tar.
        let mid = raw_tar.len() / 2;
        let gzip_bytes = |chunk: &[u8]| -> Vec<u8> {
            use std::io::Write as _;
            let mut child = Command::new("gzip")
                .arg("-c")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(chunk).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            out.stdout
        };
        let mut multi_gz = gzip_bytes(&raw_tar[..mid]);
        multi_gz.extend_from_slice(&gzip_bytes(&raw_tar[mid..]));
        let inproc_multi = crate_archive::build_archive_tree_from_crate_bytes(&multi_gz, dir_name)
            .expect("multi-member USTAR gzip should parse");
        let from_disk = build_archive_tree(&ustar_pkg).unwrap();
        assert_eq!(inproc_multi, from_disk);
    }

    #[test]
    fn inproc_crate_archive_fails_closed_on_corruption_and_exotic_entries() {
        if !tar_available() {
            eprintln!("SKIPPED: tar is not installed");
            return;
        }
        let make_tar_header = |name: &str, typeflag: u8, size: u64, linkname: &str| -> [u8; 512] {
            let mut h = [0u8; 512];
            h[..name.len()].copy_from_slice(name.as_bytes());
            h[100..108].copy_from_slice(b"0000644\0");
            h[108..116].copy_from_slice(b"0000000\0");
            h[116..124].copy_from_slice(b"0000000\0");
            let sz = format!("{size:011o}\0");
            h[124..136].copy_from_slice(sz.as_bytes());
            h[136..148].copy_from_slice(b"00000000000\0");
            h[148..156].fill(b' ');
            h[156] = typeflag;
            h[157..157 + linkname.len()].copy_from_slice(linkname.as_bytes());
            h[257..263].copy_from_slice(b"ustar\0");
            h[263..265].copy_from_slice(b"00");
            let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
            let cksum = format!("{sum:06o}\0 ");
            h[148..156].copy_from_slice(cksum.as_bytes());
            h
        };
        let gzip_tar = |tar_bytes: &[u8]| -> Vec<u8> {
            use std::io::Write as _;
            let mut child = Command::new("gzip")
                .arg("-c")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(tar_bytes).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            out.stdout
        };

        // 1. Valid minimal tar works in-process, corrupted CRC fails closed.
        let mut valid_tar = Vec::new();
        valid_tar.extend_from_slice(&make_tar_header("pkg-1.0.0/a.txt", b'0', 3, ""));
        let mut block = [0u8; 512];
        block[..3].copy_from_slice(b"abc");
        valid_tar.extend_from_slice(&block);
        valid_tar.extend_from_slice(&[0u8; 1024]);
        let mut gz = gzip_tar(&valid_tar);
        assert!(crate_archive::build_archive_tree_from_crate_bytes(&gz, "pkg-1.0.0").is_some());
        let last = gz.len() - 5;
        gz[last] ^= 0xff; // flip CRC32 byte
        assert!(crate_archive::build_archive_tree_from_crate_bytes(&gz, "pkg-1.0.0").is_none());

        // 2. Hardlink ('1') -> returns None (fail closed to tar).
        let mut hardlink_tar = Vec::new();
        hardlink_tar.extend_from_slice(&make_tar_header("pkg-1.0.0/a.txt", b'0', 0, ""));
        hardlink_tar.extend_from_slice(&make_tar_header(
            "pkg-1.0.0/b.txt",
            b'1',
            0,
            "pkg-1.0.0/a.txt",
        ));
        hardlink_tar.extend_from_slice(&[0u8; 1024]);
        assert!(
            crate_archive::build_archive_tree_from_crate_bytes(
                &gzip_tar(&hardlink_tar),
                "pkg-1.0.0"
            )
            .is_none()
        );

        // 3. Duplicate file overwrite -> returns None (fail closed to tar).
        let mut dup_tar = Vec::new();
        dup_tar.extend_from_slice(&make_tar_header("pkg-1.0.0/a.txt", b'0', 0, ""));
        dup_tar.extend_from_slice(&make_tar_header("pkg-1.0.0/a.txt", b'0', 0, ""));
        dup_tar.extend_from_slice(&[0u8; 1024]);
        assert!(
            crate_archive::build_archive_tree_from_crate_bytes(&gzip_tar(&dup_tar), "pkg-1.0.0")
                .is_none()
        );

        // 4. Path traversal (`..`) and outside-root entries -> return None.
        for bad_path in ["pkg-1.0.0/../escape", "/etc/passwd", "other-1.0.0/a.txt"] {
            let mut bad_tar = Vec::new();
            bad_tar.extend_from_slice(&make_tar_header(bad_path, b'0', 0, ""));
            bad_tar.extend_from_slice(&[0u8; 1024]);
            assert!(
                crate_archive::build_archive_tree_from_crate_bytes(
                    &gzip_tar(&bad_tar),
                    "pkg-1.0.0"
                )
                .is_none(),
                "expected None for {bad_path}"
            );
        }

        // 5. Bad tar header checksum -> returns None.
        let mut bad_cksum = valid_tar.clone();
        bad_cksum[0] ^= 0x01;
        assert!(
            crate_archive::build_archive_tree_from_crate_bytes(&gzip_tar(&bad_cksum), "pkg-1.0.0")
                .is_none()
        );

        // 6. Real crates.io `.crate` archives in `$CARGO_HOME/registry/cache` (when present)
        // match `tar -xzf` + `build_archive_tree` 100% identically.
        if let Some(cargo_home) = std::env::var_os("CARGO_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".cargo"))
            })
        {
            let cache_root = cargo_home.join("registry/cache");
            if let Ok(indices) = std::fs::read_dir(&cache_root) {
                let mut checked = 0usize;
                for idx in indices.flatten() {
                    let Ok(files) = std::fs::read_dir(idx.path()) else {
                        continue;
                    };
                    for f in files.flatten() {
                        let p = f.path();
                        if p.extension().and_then(|s| s.to_str()) != Some("crate") {
                            continue;
                        }
                        let Some(dir_name) = p.file_stem().and_then(|s| s.to_str()) else {
                            continue;
                        };
                        let bytes = std::fs::read(&p).unwrap();
                        let Some(inproc) =
                            crate_archive::build_archive_tree_from_crate_bytes(&bytes, dir_name)
                        else {
                            continue;
                        };
                        let ext_tmp = tempfile::tempdir().unwrap();
                        let ext_root = Utf8Path::from_path(ext_tmp.path()).unwrap();
                        let st = Command::new("tar")
                            .arg("-xzf")
                            .arg(&p)
                            .arg("-C")
                            .arg(ext_root.as_str())
                            .status()
                            .unwrap();
                        assert!(st.success());
                        let from_tar = build_archive_tree(&ext_root.join(dir_name)).unwrap();
                        assert_eq!(inproc, from_tar, "ArchiveTree mismatch on real crate {p:?}");
                        checked += 1;
                        if checked >= 12 {
                            break;
                        }
                    }
                    if checked >= 12 {
                        break;
                    }
                }
            }
        }
    }

    #[test]
    fn git_checkouts_must_be_clean_at_the_locked_commit() {
        if Command::new("git").arg("--version").output().is_err() {
            eprintln!("SKIPPED: git is not installed");
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let d = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let g = |args: &[&str]| {
            let st = Command::new("git")
                .arg("-C")
                .arg(d.as_str())
                .args(args)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(
                st.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&st.stderr)
            );
            String::from_utf8_lossy(&st.stdout).trim().to_owned()
        };
        g(&["init", "-q"]);
        std::fs::create_dir_all(d.join("gd/src")).unwrap();
        std::fs::write(d.join("gd/src/lib.rs"), "pub fn f() {}\n").unwrap();
        g(&["add", "-A"]);
        g(&[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@e",
            "commit",
            "-q",
            "-m",
            "x",
        ]);
        let rev = g(&["rev-parse", "HEAD"]);
        std::fs::write(d.join(".cargo-ok"), "").unwrap();
        let src = format!("git+file:///x?branch=main#{rev}");
        let pkg = d.join("gd");
        assert_eq!(verify_git(&pkg, "gd", &src), Ok(()));
        assert!(
            verify_git(
                &pkg,
                "gd",
                "git+file:///x#0000000000000000000000000000000000000000"
            )
            .unwrap_err()
            .contains("pins")
        );
        std::fs::write(d.join("gd/src/lib.rs"), "pub fn f() { panic!() }\n").unwrap();
        assert!(
            verify_git(&pkg, "gd", &src)
                .unwrap_err()
                .contains("differs")
        );
        g(&["checkout", "-q", "--", "gd/src/lib.rs"]);
        std::fs::write(d.join("gd/src/new.rs"), "").unwrap();
        assert!(
            verify_git(&pkg, "gd", &src)
                .unwrap_err()
                .contains("gd/src/new.rs")
        );
    }
}
