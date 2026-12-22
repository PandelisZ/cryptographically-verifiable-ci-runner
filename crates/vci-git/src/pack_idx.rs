//! Read object ids from a Git pack index without spawning `git verify-pack`.
//!
//! Prefetch counts how many wanted blobs landed in pack indexes this fetch
//! added. `git verify-pack -v` answers that by walking the pack as well as
//! the index, about 8 ms per listing of a 100-blob prefetch pack. The index
//! already names every object id. A truncated or unknown index returns
//! `None`, and the caller falls back to `git verify-pack`.

use camino::Utf8Path;

const IDX_V2_MAGIC: &[u8; 4] = b"\xfftOc";

/// Object ids named by `path`, lowercase hex, or `None` when the file is
/// not a pack index of hash length `hash_len` bytes (20 for SHA-1, 32 for
/// SHA-256).
pub fn oids(path: &Utf8Path, hash_len: usize) -> Option<Vec<String>> {
    if hash_len != 20 && hash_len != 32 {
        return None;
    }
    let bytes = std::fs::read(path.as_std_path()).ok()?;
    parse(&bytes, hash_len)
}

fn parse(bytes: &[u8], hash_len: usize) -> Option<Vec<String>> {
    if bytes.len() >= 8 && bytes.starts_with(IDX_V2_MAGIC) {
        let version = u32::from_be_bytes(bytes[4..8].try_into().ok()?);
        if version != 2 {
            return None;
        }
        parse_fanout(bytes, 8, hash_len)
    } else {
        parse_fanout(bytes, 0, hash_len)
    }
}

fn parse_fanout(bytes: &[u8], fanout_at: usize, hash_len: usize) -> Option<Vec<String>> {
    let fanout_end = fanout_at.checked_add(256 * 4)?;
    if bytes.len() < fanout_end {
        return None;
    }
    let n = u32::from_be_bytes(bytes[fanout_end - 4..fanout_end].try_into().ok()?) as usize;
    if n == 0 {
        return Some(Vec::new());
    }
    if !fits(bytes.len(), fanout_end, n, fanout_at == 8, hash_len) {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    if fanout_at == 8 {
        // Version 2: object ids sit in a contiguous table after the fanout.
        let table_end = fanout_end.checked_add(n.checked_mul(hash_len)?)?;
        if bytes.len() < table_end {
            return None;
        }
        for i in 0..n {
            let start = fanout_end + i * hash_len;
            out.push(hex(&bytes[start..start + hash_len]));
        }
    } else {
        // Version 1: each entry is a 4-byte offset then the object id.
        let entry = 4 + hash_len;
        let table_end = fanout_end.checked_add(n.checked_mul(entry)?)?;
        if bytes.len() < table_end {
            return None;
        }
        for i in 0..n {
            let start = fanout_end + i * entry + 4;
            out.push(hex(&bytes[start..start + hash_len]));
        }
    }
    Some(out)
}

fn fits(file_len: usize, table_at: usize, n: usize, v2: bool, hash_len: usize) -> bool {
    let per = if v2 { hash_len + 8 } else { 4 + hash_len };
    let Some(min) = n
        .checked_mul(per)
        .and_then(|body| body.checked_add(2 * hash_len))
        .and_then(|body| body.checked_add(table_at))
    else {
        return false;
    };
    file_len >= min && (file_len - min) % 8 == 0
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v2_sha1(oids: &[[u8; 20]]) -> Vec<u8> {
        let n = oids.len();
        let mut out = Vec::new();
        out.extend_from_slice(IDX_V2_MAGIC);
        out.extend_from_slice(&2u32.to_be_bytes());
        let mut fanout = [0u32; 256];
        for oid in oids {
            for slot in fanout.iter_mut().skip(oid[0] as usize) {
                *slot += 1;
            }
        }
        for f in fanout {
            out.extend_from_slice(&f.to_be_bytes());
        }
        for oid in oids {
            out.extend_from_slice(oid);
        }
        out.extend(std::iter::repeat(0u8).take(n * 8));
        out.extend_from_slice(&[0u8; 40]);
        out
    }

    #[test]
    fn reads_sha1_v2_object_ids() {
        let a = [0x11u8; 20];
        let b = [0xabu8; 20];
        let bytes = v2_sha1(&[a, b]);
        let got = parse(&bytes, 20).expect("parsed");
        assert_eq!(got, vec![hex(&a), hex(&b)]);
    }

    #[test]
    fn rejects_truncated_index() {
        assert!(parse(b"\xfftOc\0\0\0\x02", 20).is_none());
        assert!(parse(&[0u8; 10], 20).is_none());
    }
}
