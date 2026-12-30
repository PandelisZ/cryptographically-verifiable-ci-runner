//! Check that an attested external package version is what is installed now.
//!
//! npm (Vitest, node:test): looked up in `node_modules` from the project dir,
//! npm's hidden lockfile, or pnpm's virtual store (`node_modules/.pnpm`).
//! Python (pytest): the adapter enumerates the distributions installed in the
//! environment `uv run --locked` uses, and the version must also be the one
//! `uv.lock` pins. A package that is not installed, installed in more than
//! one version, or not pinned to that version is a mismatch. So is a package
//! built from a local directory or file (`source = { directory = ... }` or
//! `{ path = ... }`, e.g. `editable = false` path dependencies): its code
//! lives in the repository but is identified by a version that editing it
//! does not change.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use camino::Utf8Path;
use vci_adapter::InstalledExternals;

/// Packages pinned by a `uv.lock`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockedPackages {
    /// name -> versions.
    pub versions: BTreeMap<String, BTreeSet<String>>,
    /// Names built from a local directory or file (`source.directory` /
    /// `source.path`): not identified by their version.
    pub local: BTreeSet<String>,
}

impl LockedPackages {
    pub fn get(&self, name: &str) -> Option<&BTreeSet<String>> {
        self.versions.get(name)
    }
}

/// Why an external cannot be identified by `name@version`, if it cannot.
pub fn local_source_reason(lock: &LockedPackages, name: &str) -> Option<String> {
    let name = normalise_dist_cow(name);
    lock.local.contains(name.as_ref()).then(|| {
        format!(
            "{name} is built from a local directory or file (uv.lock source directory/path): its code is in the repository but only its version would be recorded"
        )
    })
}

/// The nearest `uv.lock` from `project_dir` up to `repo_root`, parsed.
/// `Ok(None)` when there is none.
pub fn uv_lock_packages(
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
) -> Result<Option<LockedPackages>, String> {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    let wave_token = file_cache::begin_uv_lock_wave_call(repo_root.as_std_path());

    let mut dir = Some(project_dir);
    let result = loop {
        let Some(d) = dir else {
            break Ok(None);
        };
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let wave_entry = wave_token
            .then(|| file_cache::lookup_uv_lock_wave_dir(d.as_std_path()))
            .flatten();
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if let Some(hit) = wave_entry {
            match hit {
                file_cache::UvLockWaveDir::Absent => {
                    if d == repo_root || !d.starts_with(repo_root) {
                        break Ok(None);
                    }
                    dir = d.parent();
                    continue;
                }
                file_cache::UvLockWaveDir::Parsed(pkgs) => {
                    break Ok(Some((*pkgs).clone()));
                }
            }
        }
        #[cfg(unix)]
        let known_entry = crate::global::cached_dir_entry_if_loaded(d.as_std_path(), "uv.lock");
        #[cfg(unix)]
        let skip_missing = matches!(
            known_entry,
            Some(None | Some(crate::global::EntryKind::Directory))
        );
        #[cfg(not(unix))]
        let skip_missing = false;
        if !skip_missing {
            let p = d.join("uv.lock");
            #[cfg(unix)]
            let res_opt = file_cache::read_uv_lock_if_file_with_known(&p, known_entry);
            #[cfg(not(unix))]
            let res_opt = file_cache::read_uv_lock_if_file(&p);
            if let Some(res) = res_opt {
                #[cfg(all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                ))]
                if wave_token
                    && let Ok(ref arc) = res
                    && file_cache::is_uv_lock_live_cached(p.as_std_path())
                {
                    file_cache::store_uv_lock_wave_parsed(d.as_std_path(), arc);
                }
                break res.map(|arc| Some((*arc).clone()));
            }
        } else {
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            if wave_token {
                file_cache::store_uv_lock_wave_absent(d.as_std_path());
            }
        }
        if d == repo_root || !d.starts_with(repo_root) {
            break Ok(None);
        }
        dir = d.parent();
    };
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if wave_token {
        file_cache::finish_uv_lock_wave_call();
    }
    result
}

pub fn parse_uv_lock(text: &str) -> Result<LockedPackages, String> {
    match parse_uv_lock_fast(text) {
        Ok(out) => Ok(out),
        Err(FastFallback) => parse_uv_lock_dom(text),
    }
}

fn parse_uv_lock_dom(text: &str) -> Result<LockedPackages, String> {
    let v: toml::Value = toml::from_str(text).map_err(|e| e.to_string())?;
    let mut out = LockedPackages::default();
    let pkgs = match v.get("package") {
        None => return Ok(out),
        Some(p) => p.as_array().ok_or("`package` is not an array")?,
    };
    for p in pkgs {
        let name = p
            .get("name")
            .and_then(toml::Value::as_str)
            .ok_or("package without name")?;
        // Workspace members and virtual projects have no version: they are
        // repository content, never an `external`.
        if let Some(ver) = p.get("version").and_then(toml::Value::as_str) {
            out.versions
                .entry(normalise_dist(name))
                .or_default()
                .insert(ver.to_owned());
        }
        // Built from a local directory or archive: installed as a copy in
        // site-packages whose content the version does not identify.
        // (`editable` sources are imported from the repository itself and
        // recorded as modules; `virtual` ones are not installed.)
        if let Some(src) = p.get("source").and_then(toml::Value::as_table)
            && (src.contains_key("directory") || src.contains_key("path"))
        {
            out.local.insert(normalise_dist(name));
        }
    }
    Ok(out)
}

#[derive(Debug)]
struct FastFallback;

const MAX_TOML_DEPTH: usize = 32;

struct UvLockScanner<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> UvLockScanner<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            bytes: text.as_bytes(),
            pos: 0,
        }
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    fn skip_ws(&mut self) {
        while let Some(b' ' | b'\t') = self.peek() {
            self.pos += 1;
        }
    }

    fn skip_comment_body(&mut self) -> Result<(), FastFallback> {
        // Caller verified current byte is `#`.
        self.pos += 1;
        while let Some(b) = self.peek() {
            match b {
                b'\n' | b'\r' => break,
                0x00..=0x08 | 0x0b..=0x1f | 0x7f => return Err(FastFallback),
                _ => self.pos += 1,
            }
        }
        Ok(())
    }

    fn skip_ws_and_comment_to_eol(&mut self) -> Result<(), FastFallback> {
        self.skip_ws();
        if self.peek() == Some(b'#') {
            self.skip_comment_body()?;
        }
        match self.peek() {
            None => Ok(()),
            Some(b'\n') => {
                self.pos += 1;
                Ok(())
            }
            Some(b'\r') => {
                if self.bytes.get(self.pos + 1) == Some(&b'\n') {
                    self.pos += 2;
                    Ok(())
                } else {
                    Err(FastFallback)
                }
            }
            Some(_) => Err(FastFallback),
        }
    }

    fn skip_ws_nl_comments(&mut self) -> Result<(), FastFallback> {
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b'\n') => self.pos += 1,
                Some(b'\r') => {
                    if self.bytes.get(self.pos + 1) == Some(&b'\n') {
                        self.pos += 2;
                    } else {
                        return Err(FastFallback);
                    }
                }
                Some(b'#') => self.skip_comment_body()?,
                _ => return Ok(()),
            }
        }
    }

    fn read_bare_key(&mut self) -> Result<&'a str, FastFallback> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(FastFallback);
        }
        Ok(&self.text[start..self.pos])
    }

    fn decode_hex_char(&mut self, digits: usize) -> Result<char, FastFallback> {
        if self.pos + digits > self.bytes.len() {
            return Err(FastFallback);
        }
        let hex = &self.text[self.pos..self.pos + digits];
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(FastFallback);
        }
        let code = u32::from_str_radix(hex, 16).map_err(|_| FastFallback)?;
        let ch = char::from_u32(code).ok_or(FastFallback)?;
        self.pos += digits;
        Ok(ch)
    }

    fn read_basic_escape(&mut self) -> Result<char, FastFallback> {
        let esc = self.peek().ok_or(FastFallback)?;
        self.pos += 1;
        match esc {
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'b' => Ok('\u{0008}'),
            b'f' => Ok('\u{000C}'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'u' => self.decode_hex_char(4),
            b'U' => self.decode_hex_char(8),
            _ => Err(FastFallback),
        }
    }

    fn read_string(&mut self) -> Result<Cow<'a, str>, FastFallback> {
        match self.peek() {
            Some(b'"') => {
                if self.bytes[self.pos..].starts_with(b"\"\"\"") {
                    self.read_multiline_basic_string()
                } else {
                    self.read_basic_string()
                }
            }
            Some(b'\'') => {
                if self.bytes[self.pos..].starts_with(b"'''") {
                    self.read_multiline_literal_string()
                } else {
                    self.read_literal_string()
                }
            }
            _ => Err(FastFallback),
        }
    }

    fn read_basic_string(&mut self) -> Result<Cow<'a, str>, FastFallback> {
        self.pos += 1; // opening '"'
        let start = self.pos;
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    let s = &self.text[start..self.pos];
                    self.pos += 1;
                    return Ok(Cow::Borrowed(s));
                }
                b'\\' => {
                    let mut out = String::with_capacity(self.pos - start + 16);
                    out.push_str(&self.text[start..self.pos]);
                    self.pos += 1;
                    out.push(self.read_basic_escape()?);
                    let mut seg_start = self.pos;
                    while let Some(nb) = self.peek() {
                        match nb {
                            b'"' => {
                                out.push_str(&self.text[seg_start..self.pos]);
                                self.pos += 1;
                                return Ok(Cow::Owned(out));
                            }
                            b'\\' => {
                                out.push_str(&self.text[seg_start..self.pos]);
                                self.pos += 1;
                                out.push(self.read_basic_escape()?);
                                seg_start = self.pos;
                            }
                            0x00..=0x08 | 0x0a..=0x1f | 0x7f => return Err(FastFallback),
                            _ => self.pos += 1,
                        }
                    }
                    return Err(FastFallback);
                }
                0x00..=0x08 | 0x0a..=0x1f | 0x7f => return Err(FastFallback),
                _ => self.pos += 1,
            }
        }
        Err(FastFallback)
    }

    fn read_literal_string(&mut self) -> Result<Cow<'a, str>, FastFallback> {
        self.pos += 1; // opening '\''
        let start = self.pos;
        while let Some(b) = self.peek() {
            match b {
                b'\'' => {
                    let s = &self.text[start..self.pos];
                    self.pos += 1;
                    return Ok(Cow::Borrowed(s));
                }
                0x00..=0x08 | 0x0a..=0x1f | 0x7f => return Err(FastFallback),
                _ => self.pos += 1,
            }
        }
        Err(FastFallback)
    }

    fn read_multiline_literal_string(&mut self) -> Result<Cow<'a, str>, FastFallback> {
        self.pos += 3; // opening '''
        if self.peek() == Some(b'\n') {
            self.pos += 1;
        } else if self.bytes[self.pos..].starts_with(b"\r\n") {
            self.pos += 2;
        }
        let start = self.pos;
        while let Some(b) = self.peek() {
            match b {
                b'\'' => {
                    let q_start = self.pos;
                    while self.peek() == Some(b'\'') {
                        self.pos += 1;
                    }
                    let count = self.pos - q_start;
                    if count < 3 {
                        continue;
                    }
                    if count > 5 {
                        return Err(FastFallback);
                    }
                    // Last 3 quotes close the string; extra 1-2 quotes belong to content.
                    let content_end = self.pos - 3;
                    return Ok(Cow::Borrowed(&self.text[start..content_end]));
                }
                b'\r' => {
                    // Defer CRLF inside multiline string body to `toml::from_str`
                    // so newline handling is guaranteed identical.
                    return Err(FastFallback);
                }
                0x00..=0x08 | 0x0b..=0x0c | 0x0e..=0x1f | 0x7f => return Err(FastFallback),
                _ => self.pos += 1,
            }
        }
        Err(FastFallback)
    }

    fn read_multiline_basic_string(&mut self) -> Result<Cow<'a, str>, FastFallback> {
        self.pos += 3; // opening """
        if self.peek() == Some(b'\n') {
            self.pos += 1;
        } else if self.bytes[self.pos..].starts_with(b"\r\n") {
            self.pos += 2;
        }
        let start = self.pos;
        let mut owned: Option<String> = None;
        let mut seg_start = self.pos;
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    let q_start = self.pos;
                    while self.peek() == Some(b'"') {
                        self.pos += 1;
                    }
                    let count = self.pos - q_start;
                    if count < 3 {
                        continue;
                    }
                    if count > 5 {
                        return Err(FastFallback);
                    }
                    let content_end = self.pos - 3;
                    return match owned {
                        None => Ok(Cow::Borrowed(&self.text[start..content_end])),
                        Some(mut out) => {
                            out.push_str(&self.text[seg_start..content_end]);
                            Ok(Cow::Owned(out))
                        }
                    };
                }
                b'\\' => {
                    let out =
                        owned.get_or_insert_with(|| String::with_capacity(self.pos - start + 16));
                    out.push_str(&self.text[seg_start..self.pos]);
                    self.pos += 1;
                    // Line-ending backslash: `\` followed by optional horizontal ws + newline.
                    let saved = self.pos;
                    self.skip_ws();
                    if self.peek() == Some(b'\n') || self.bytes[self.pos..].starts_with(b"\r\n") {
                        while let Some(wb) = self.peek() {
                            match wb {
                                b' ' | b'\t' | b'\n' => self.pos += 1,
                                b'\r' if self.bytes.get(self.pos + 1) == Some(&b'\n') => {
                                    self.pos += 2;
                                }
                                b'\r' => return Err(FastFallback),
                                _ => break,
                            }
                        }
                    } else {
                        self.pos = saved;
                        out.push(self.read_basic_escape()?);
                    }
                    seg_start = self.pos;
                }
                b'\r' => return Err(FastFallback),
                0x00..=0x08 | 0x0b..=0x0c | 0x0e..=0x1f | 0x7f => return Err(FastFallback),
                _ => self.pos += 1,
            }
        }
        Err(FastFallback)
    }

    fn skip_string(&mut self) -> Result<(), FastFallback> {
        match self.peek() {
            Some(b'"') => {
                if self.bytes[self.pos..].starts_with(b"\"\"\"") {
                    let _ = self.read_multiline_basic_string()?;
                    return Ok(());
                }
                self.pos += 1;
                while let Some(b) = self.peek() {
                    match b {
                        b'"' => {
                            self.pos += 1;
                            return Ok(());
                        }
                        b'\\' => {
                            self.pos += 1;
                            let _ = self.read_basic_escape()?;
                        }
                        0x00..=0x08 | 0x0a..=0x1f | 0x7f => return Err(FastFallback),
                        _ => self.pos += 1,
                    }
                }
                Err(FastFallback)
            }
            Some(b'\'') => {
                if self.bytes[self.pos..].starts_with(b"'''") {
                    let _ = self.read_multiline_literal_string()?;
                    return Ok(());
                }
                self.pos += 1;
                while let Some(b) = self.peek() {
                    match b {
                        b'\'' => {
                            self.pos += 1;
                            return Ok(());
                        }
                        0x00..=0x08 | 0x0a..=0x1f | 0x7f => return Err(FastFallback),
                        _ => self.pos += 1,
                    }
                }
                Err(FastFallback)
            }
            _ => Err(FastFallback),
        }
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), FastFallback> {
        if depth > MAX_TOML_DEPTH {
            return Err(FastFallback);
        }
        match self.peek() {
            Some(b'"' | b'\'') => self.skip_string(),
            Some(b'[') => self.skip_array(depth + 1),
            Some(b'{') => {
                let _ = self.parse_inline_table(depth + 1, false)?;
                Ok(())
            }
            Some(_) => self.skip_scalar(),
            None => Err(FastFallback),
        }
    }

    fn skip_array(&mut self, depth: usize) -> Result<(), FastFallback> {
        if depth > MAX_TOML_DEPTH {
            return Err(FastFallback);
        }
        self.pos += 1; // '['
        loop {
            self.skip_ws_nl_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(());
            }
            self.skip_value(depth)?;
            self.skip_ws_nl_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(FastFallback),
            }
        }
    }

    fn parse_inline_table(
        &mut self,
        depth: usize,
        check_source_local: bool,
    ) -> Result<bool, FastFallback> {
        if depth > MAX_TOML_DEPTH {
            return Err(FastFallback);
        }
        self.pos += 1; // '{'
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(false);
        }
        let mut seen: [&'a str; 16] = [""; 16];
        let mut seen_len = 0usize;
        let mut is_local = false;
        loop {
            self.skip_ws();
            let k = self.read_bare_key()?;
            if seen[..seen_len].contains(&k) || seen_len == seen.len() {
                return Err(FastFallback);
            }
            seen[seen_len] = k;
            seen_len += 1;
            if check_source_local && (k == "directory" || k == "path") {
                is_local = true;
            }
            self.skip_ws();
            if self.peek() != Some(b'=') {
                return Err(FastFallback);
            }
            self.pos += 1;
            self.skip_ws();
            self.skip_value(depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    // Trailing comma inside inline table: defer to `toml::from_str`.
                    if self.peek() == Some(b'}') {
                        return Err(FastFallback);
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(is_local);
                }
                _ => return Err(FastFallback),
            }
        }
    }

    fn skip_scalar(&mut self) -> Result<(), FastFallback> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'}' | b'#') {
                break;
            }
            self.pos += 1;
        }
        let raw = &self.text[start..self.pos];
        if raw.is_empty() {
            return Err(FastFallback);
        }
        if raw == "true" || raw == "false" || is_valid_simple_int(raw) || is_valid_rfc3339_utc(raw)
        {
            Ok(())
        } else {
            Err(FastFallback)
        }
    }
}

fn is_valid_simple_int(s: &str) -> bool {
    let bytes = s.as_bytes();
    let digits = match bytes.first() {
        Some(b'+' | b'-') => &bytes[1..],
        _ => bytes,
    };
    if digits.is_empty() {
        return false;
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return false;
    }
    digits.iter().all(|b| b.is_ascii_digit())
}

fn is_valid_rfc3339_utc(s: &str) -> bool {
    // Matches standard offset datetimes like `2025-01-01T00:00:00Z` or
    // `2025-01-01T00:00:00.123456Z` (conservative calendar range check; any
    // exotic or invalid date falls back to `toml::from_str`).
    let b = s.as_bytes();
    if b.len() < 20 {
        return false;
    }
    if !(b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
        && matches!(b[10], b'T' | b't')
        && b[11..13].iter().all(u8::is_ascii_digit)
        && b[13] == b':'
        && b[14..16].iter().all(u8::is_ascii_digit)
        && b[16] == b':'
        && b[17..19].iter().all(u8::is_ascii_digit))
    {
        return false;
    }
    let month = (b[5] - b'0') * 10 + (b[6] - b'0');
    let day = (b[8] - b'0') * 10 + (b[9] - b'0');
    let hour = (b[11] - b'0') * 10 + (b[12] - b'0');
    let min = (b[14] - b'0') * 10 + (b[15] - b'0');
    let sec = (b[17] - b'0') * 10 + (b[18] - b'0');
    if !(1..=12).contains(&month) || !(1..=28).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return false;
    }
    let mut i = 19;
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == frac_start {
            return false;
        }
    }
    matches!(b.get(i..), Some(b"Z" | b"z"))
}

fn parse_uv_lock_fast(text: &str) -> Result<LockedPackages, FastFallback> {
    #[derive(Clone, Copy)]
    enum Section<'a> {
        TopLevel,
        OtherTopLevel(&'a str),
        Package,
        PackageSource,
        PackageOtherSubtable(&'a str),
    }

    #[derive(Default)]
    struct CurrentPkg<'a> {
        name: Option<Cow<'a, str>>,
        version: Option<Cow<'a, str>>,
        is_local: bool,
    }

    fn commit_pkg(out: &mut LockedPackages, pkg: CurrentPkg<'_>) -> Result<(), FastFallback> {
        let name = pkg.name.ok_or(FastFallback)?;
        match (pkg.version, pkg.is_local) {
            (Some(ver), true) => {
                let norm = normalise_dist(&name);
                out.local.insert(norm.clone());
                out.versions
                    .entry(norm)
                    .or_default()
                    .insert(ver.into_owned());
            }
            (Some(ver), false) => {
                out.versions
                    .entry(normalise_dist(&name))
                    .or_default()
                    .insert(ver.into_owned());
            }
            (None, true) => {
                out.local.insert(normalise_dist(&name));
            }
            (None, false) => {}
        }
        Ok(())
    }

    fn table_has_key_prefix(tables: &[&str], parent: &str, key: &str) -> bool {
        tables.iter().any(|t| {
            let rest = if parent.is_empty() {
                *t
            } else {
                match t.strip_prefix(parent).and_then(|r| r.strip_prefix('.')) {
                    Some(r) => r,
                    None => return false,
                }
            };
            rest == key || rest.starts_with(key) && rest.as_bytes().get(key.len()) == Some(&b'.')
        })
    }

    fn subtable_conflicts_with_keys(subtable_keys: &[(&str, &str)], full_sub: &str) -> bool {
        subtable_keys.iter().any(|&(tbl, key)| {
            let rest = if tbl.is_empty() {
                full_sub
            } else {
                match full_sub.strip_prefix(tbl).and_then(|r| r.strip_prefix('.')) {
                    Some(r) => r,
                    None => return false,
                }
            };
            rest == key || rest.starts_with(key) && rest.as_bytes().get(key.len()) == Some(&b'.')
        })
    }

    let mut sc = UvLockScanner::new(text);
    let mut out = LockedPackages::default();
    let mut section = Section::TopLevel;
    let mut current_pkg: Option<CurrentPkg<'_>> = None;

    let mut top_keys: Vec<&str> = Vec::new();
    let mut top_tables: Vec<&str> = Vec::new();
    let mut top_array_tables: Vec<&str> = Vec::new();
    let mut top_subtable_keys: Vec<(&str, &str)> = Vec::new();

    let mut pkg_keys: Vec<&str> = Vec::with_capacity(8);
    let mut pkg_subtables: Vec<&str> = Vec::with_capacity(4);
    let mut pkg_array_subtables: Vec<&str> = Vec::with_capacity(2);
    let mut pkg_subtable_keys: Vec<(&str, &str)> = Vec::with_capacity(8);
    let mut subtable_keys: Vec<&str> = Vec::with_capacity(8);

    loop {
        sc.skip_ws_nl_comments()?;
        let Some(b) = sc.peek() else {
            break;
        };
        if b == b'[' {
            let is_array = sc.bytes[sc.pos..].starts_with(b"[[");
            sc.pos += if is_array { 2 } else { 1 };
            sc.skip_ws();
            let header_start = sc.pos;
            let first = sc.read_bare_key()?;
            let mut seg_count = 1usize;
            let mut second: Option<&str> = None;
            loop {
                sc.skip_ws();
                if sc.peek() == Some(b'.') {
                    sc.pos += 1;
                    if matches!(sc.peek(), Some(b' ' | b'\t')) {
                        return Err(FastFallback);
                    }
                    let seg = sc.read_bare_key()?;
                    seg_count += 1;
                    if seg_count == 2 {
                        second = Some(seg);
                    }
                } else {
                    break;
                }
            }
            let header_end = sc.pos;
            let header = &sc.text[header_start..header_end];
            if header.bytes().any(|c| c == b' ' || c == b'\t') {
                return Err(FastFallback);
            }
            sc.skip_ws();
            if is_array {
                if !sc.bytes[sc.pos..].starts_with(b"]]") {
                    return Err(FastFallback);
                }
                sc.pos += 2;
            } else {
                if sc.peek() != Some(b']') {
                    return Err(FastFallback);
                }
                sc.pos += 1;
            }
            sc.skip_ws_and_comment_to_eol()?;

            if first == "package" {
                if seg_count == 1 {
                    if !is_array {
                        return Err(FastFallback);
                    }
                    if top_keys.contains(&"package") || top_tables.contains(&"package") {
                        return Err(FastFallback);
                    }
                    if let Some(prev) = current_pkg.take() {
                        commit_pkg(&mut out, prev)?;
                    }
                    pkg_keys.clear();
                    pkg_subtables.clear();
                    pkg_array_subtables.clear();
                    pkg_subtable_keys.clear();
                    subtable_keys.clear();
                    current_pkg = Some(CurrentPkg::default());
                    section = Section::Package;
                } else {
                    if current_pkg.is_none() {
                        return Err(FastFallback);
                    }
                    let sub_first = second.ok_or(FastFallback)?;
                    let full_sub = &header["package.".len()..];
                    if sub_first == "source" {
                        if is_array || seg_count != 2 {
                            return Err(FastFallback);
                        }
                        if pkg_keys.contains(&"source")
                            || pkg_subtables.contains(&"source")
                            || pkg_array_subtables.contains(&"source")
                        {
                            return Err(FastFallback);
                        }
                        pkg_subtables.push("source");
                        subtable_keys.clear();
                        section = Section::PackageSource;
                    } else if is_array {
                        if pkg_keys.contains(&sub_first)
                            || pkg_subtables.contains(&full_sub)
                            || subtable_conflicts_with_keys(&pkg_subtable_keys, full_sub)
                        {
                            return Err(FastFallback);
                        }
                        if !pkg_array_subtables.contains(&full_sub) {
                            pkg_array_subtables.push(full_sub);
                        }
                        subtable_keys.clear();
                        section = Section::PackageOtherSubtable(full_sub);
                    } else {
                        if pkg_keys.contains(&sub_first)
                            || pkg_subtables.contains(&full_sub)
                            || pkg_array_subtables.contains(&full_sub)
                            || subtable_conflicts_with_keys(&pkg_subtable_keys, full_sub)
                        {
                            return Err(FastFallback);
                        }
                        pkg_subtables.push(full_sub);
                        subtable_keys.clear();
                        section = Section::PackageOtherSubtable(full_sub);
                    }
                }
            } else if is_array {
                if top_keys.contains(&first)
                    || top_tables.contains(&header)
                    || subtable_conflicts_with_keys(&top_subtable_keys, header)
                {
                    return Err(FastFallback);
                }
                if !top_array_tables.contains(&header) {
                    top_array_tables.push(header);
                }
                subtable_keys.clear();
                section = Section::OtherTopLevel(header);
            } else {
                if top_keys.contains(&first)
                    || top_tables.contains(&header)
                    || top_array_tables.contains(&header)
                    || subtable_conflicts_with_keys(&top_subtable_keys, header)
                {
                    return Err(FastFallback);
                }
                top_tables.push(header);
                subtable_keys.clear();
                section = Section::OtherTopLevel(header);
            }
            continue;
        }

        // Key-value pair line.
        let key = sc.read_bare_key()?;
        sc.skip_ws();
        if sc.peek() != Some(b'=') {
            // Dotted keys, quoted keys, or syntax errors fall back to `toml::from_str`.
            return Err(FastFallback);
        }
        sc.pos += 1;
        sc.skip_ws();

        match section {
            Section::TopLevel => {
                if key == "package"
                    || top_keys.contains(&key)
                    || table_has_key_prefix(&top_tables, "", key)
                    || table_has_key_prefix(&top_array_tables, "", key)
                {
                    return Err(FastFallback);
                }
                top_keys.push(key);
                sc.skip_value(0)?;
                sc.skip_ws_and_comment_to_eol()?;
            }
            Section::OtherTopLevel(tbl) => {
                if subtable_keys.contains(&key)
                    || table_has_key_prefix(&top_tables, tbl, key)
                    || table_has_key_prefix(&top_array_tables, tbl, key)
                {
                    return Err(FastFallback);
                }
                subtable_keys.push(key);
                top_subtable_keys.push((tbl, key));
                sc.skip_value(0)?;
                sc.skip_ws_and_comment_to_eol()?;
            }
            Section::Package => {
                if pkg_keys.contains(&key)
                    || table_has_key_prefix(&pkg_subtables, "", key)
                    || table_has_key_prefix(&pkg_array_subtables, "", key)
                {
                    return Err(FastFallback);
                }
                pkg_keys.push(key);
                let pkg = current_pkg.as_mut().ok_or(FastFallback)?;
                match key {
                    "name" => {
                        if !matches!(sc.peek(), Some(b'"' | b'\'')) {
                            return Err(FastFallback);
                        }
                        pkg.name = Some(sc.read_string()?);
                    }
                    "version" => {
                        if !matches!(sc.peek(), Some(b'"' | b'\'')) {
                            return Err(FastFallback);
                        }
                        pkg.version = Some(sc.read_string()?);
                    }
                    "source" => {
                        if sc.peek() != Some(b'{') {
                            return Err(FastFallback);
                        }
                        if sc.parse_inline_table(0, true)? {
                            pkg.is_local = true;
                        }
                    }
                    _ => sc.skip_value(0)?,
                }
                sc.skip_ws_and_comment_to_eol()?;
            }
            Section::PackageSource => {
                if subtable_keys.contains(&key) {
                    return Err(FastFallback);
                }
                subtable_keys.push(key);
                if key == "directory" || key == "path" {
                    let pkg = current_pkg.as_mut().ok_or(FastFallback)?;
                    pkg.is_local = true;
                }
                sc.skip_value(0)?;
                sc.skip_ws_and_comment_to_eol()?;
            }
            Section::PackageOtherSubtable(sub) => {
                if subtable_keys.contains(&key)
                    || table_has_key_prefix(&pkg_subtables, sub, key)
                    || table_has_key_prefix(&pkg_array_subtables, sub, key)
                {
                    return Err(FastFallback);
                }
                subtable_keys.push(key);
                pkg_subtable_keys.push((sub, key));
                sc.skip_value(0)?;
                sc.skip_ws_and_comment_to_eol()?;
            }
        }
    }

    if let Some(last) = current_pkg.take() {
        commit_pkg(&mut out, last)?;
    }
    Ok(out)
}

#[inline]
fn is_already_normalised(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    let mut prev_dash = false;
    for &b in bytes {
        if b == b'-' {
            if prev_dash {
                return false;
            }
            prev_dash = true;
        } else if b.is_ascii_lowercase() || b.is_ascii_digit() {
            prev_dash = false;
        } else {
            return false;
        }
    }
    true
}

#[inline]
fn normalise_dist_cow(name: &str) -> Cow<'_, str> {
    if is_already_normalised(name) {
        Cow::Borrowed(name)
    } else {
        Cow::Owned(normalise_dist(name))
    }
}

/// PEP 503 name normalisation (as the collector and uv.lock use).
pub fn normalise_dist(name: &str) -> String {
    if is_already_normalised(name) {
        return name.to_owned();
    }
    let mut out = String::with_capacity(name.len());
    let mut sep = false;
    for c in name.chars() {
        if c == '-' || c == '_' || c == '.' {
            sep = true;
        } else {
            if sep && !out.is_empty() {
                out.push('-');
            }
            sep = false;
            out.extend(c.to_lowercase());
        }
    }
    out
}

/// `Ok(())` if the Python distribution `name` is installed in exactly
/// `version` and (when a lockfile exists) `uv.lock` pins that version.
pub fn python_installed(
    installed: &Result<InstalledExternals, String>,
    locked: &Result<Option<LockedPackages>, String>,
    name: &str,
    version: &str,
) -> Result<(), String> {
    let installed = installed
        .as_ref()
        .map_err(|e| format!("cannot enumerate installed packages: {e}"))?;
    let name = normalise_dist_cow(name);
    match installed.get(name.as_ref()).map(Vec::as_slice) {
        None | Some([]) => return Err("not installed".into()),
        Some([v]) if v == version => {}
        Some([v]) => return Err(v.clone()),
        Some(vs) => return Err(format!("installed in several versions: {}", vs.join(", "))),
    }
    match locked {
        Err(e) => Err(format!("uv.lock unusable: {e}")),
        Ok(None) => Ok(()),
        Ok(Some(lock)) if lock.local.contains(name.as_ref()) => Err(format!(
            "{version} built from a local directory or file (uv.lock source directory/path): not identified by its version"
        )),
        Ok(Some(lock)) => match lock.get(name.as_ref()) {
            Some(vs) if vs.contains(version) => Ok(()),
            Some(vs) => Err(format!(
                "{version} installed, but uv.lock pins {}",
                vs.iter().cloned().collect::<Vec<_>>().join(", ")
            )),
            None => Err(format!("{version} installed, but not in uv.lock")),
        },
    }
}

/// `Ok(())` if the Go module `path` is in the current build list
/// (`go list -m all`) at exactly `version` (the same replacement included).
/// Module paths are compared exactly (they are case-sensitive).
pub fn go_installed(
    build_list: &Result<InstalledExternals, String>,
    path: &str,
    version: &str,
) -> Result<(), String> {
    let list = build_list
        .as_ref()
        .map_err(|e| format!("cannot load the build list: {e}"))?;
    match list.get(path).map(Vec::as_slice) {
        None | Some([]) => Err("not in the build list".into()),
        Some([v]) if v == version => Ok(()),
        Some([v]) => Err(v.clone()),
        Some(vs) => Err(format!("several versions: {}", vs.join(", "))),
    }
}

/// `Ok(())` if Cargo.lock pins crate `name` as `version` (the recorded
/// `version source checksum`). A crate can be locked in several versions.
pub fn cargo_locked(
    lock: &Result<InstalledExternals, String>,
    name: &str,
    version: &str,
) -> Result<(), String> {
    let lock = lock
        .as_ref()
        .map_err(|e| format!("cannot read Cargo.lock: {e}"))?;
    match lock.get(name) {
        None => Err("not in Cargo.lock".into()),
        Some(vs) if vs.iter().any(|v| v == version) => Ok(()),
        Some(vs) => Err(vs.join(", ")),
    }
}

/// `Ok(())` if the gem `name` is in the bundle Bundler resolves now in
/// exactly `version` (a git source's locked revision included). The
/// platform of a native gem's build is not compared (see docs/REFERENCE.md, "Rails").
pub fn rails_bundled(
    bundle: &Result<InstalledExternals, String>,
    name: &str,
    version: &str,
) -> Result<(), String> {
    let bundle = bundle
        .as_ref()
        .map_err(|e| format!("cannot resolve the bundle: {e}"))?;
    match bundle.get(name).map(Vec::as_slice) {
        None | Some([]) => Err("not in the bundle".into()),
        Some([v]) if v == version => Ok(()),
        Some([v]) => Err(v.clone()),
        Some(vs) => Err(format!("several versions: {}", vs.join(", "))),
    }
}

/// Prefix of the externals the Ruby collector records for a native library
/// opened through FFI: `native:<file name>` (`native:libvips.42.dylib`).
pub const NATIVE_PREFIX: &str = "native:";

/// The library stem of a native library file name: the name up to its first
/// `.` (`libvips.42.dylib` and `libvips.so.42` are both `libvips`;
/// `libglib-2.0.0.dylib` and `libglib-2.0.so.0` are both `libglib-2`). A
/// `native:` prefix is ignored. Used on both sides of the comparison, so
/// what matters is that it is the same function on both.
pub fn native_stem(name: &str) -> &str {
    let file = name.strip_prefix(NATIVE_PREFIX).unwrap_or(name);
    file.split('.').next().unwrap_or(file)
}

/// Rails: check an attested native library external (`native:<file name>`
/// -> `sha256:<hex>` or `unresolved`) against the natives the probe's
/// process loaded here (folded into `bundle` under the same names).
///
/// * `exact`: the same file name with the same version (hash).
/// * `any` (`policy.libraries = "any"`): a native library of the same
///   [`native_stem`] is loaded here, whatever its file name and hash.
///   `Ok(Some(note))` says what it was matched with when that is not the
///   identical entry.
///
/// Under both, a library whose stem is not loaded here at all is
/// `Err("native library <stem>: not loaded here ...")`.
pub fn rails_native(
    bundle: &Result<InstalledExternals, String>,
    name: &str,
    version: &str,
    libraries: crate::config::Libraries,
) -> Result<Option<String>, String> {
    let b = bundle
        .as_ref()
        .map_err(|e| format!("cannot resolve the bundle: {e}"))?;
    let stem = native_stem(name);
    let same_stem: Vec<(&String, &Vec<String>)> = b
        .iter()
        .filter(|(n, _)| n.starts_with(NATIVE_PREFIX) && !stem.is_empty() && native_stem(n) == stem)
        .collect();
    let loaded = || {
        same_stem
            .iter()
            .flat_map(|(n, vs)| vs.iter().map(move |v| format!("{n} {v}")))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if same_stem.is_empty() {
        let how = match libraries {
            crate::config::Libraries::Any => {
                format!(" (looked for a native library named {stem}, policy.libraries = \"any\")")
            }
            crate::config::Libraries::Exact => String::new(),
        };
        return Err(format!("native library {stem}: not loaded here{how}"));
    }
    match libraries {
        crate::config::Libraries::Exact => match b.get(name).map(Vec::as_slice) {
            Some([v]) if v == version => Ok(None),
            Some([v]) => Err(v.clone()),
            Some(vs) if !vs.is_empty() => Err(format!("several versions: {}", vs.join(", "))),
            _ => Err(format!(
                "not loaded here under this file name; loaded here: {} (policy.libraries = \"any\" would match native library {stem} by name)",
                loaded()
            )),
        },
        crate::config::Libraries::Any => {
            if b.get(name).map(Vec::as_slice) == Some(&[version.to_owned()][..]) {
                Ok(None)
            } else {
                Ok(Some(format!(
                    "native library {stem}: loaded here as {} (policy.libraries = \"any\": file name and hash not compared)",
                    loaded()
                )))
            }
        }
    }
}

/// Deterministic 64-bit FNV-1a hasher for internal lockfile/store indexes
/// so building a `HashMap` never invokes `getrandom(16, GRND_INSECURE)`.
#[derive(Default)]
struct FnvHasher(u64);

impl std::hash::Hasher for FnvHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = if self.0 == 0 {
            0xcbf2_9ce4_8422_2325
        } else {
            self.0
        };
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        self.0 = h;
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

type DetHashMap<K, V> = HashMap<K, V, std::hash::BuildHasherDefault<FnvHasher>>;

#[derive(Debug)]
struct HiddenLockEntry {
    version: Arc<str>,
    path: Arc<str>,
}

#[derive(Debug, Default)]
struct HiddenLockIndex {
    /// Package name -> `(version, package_path)` entries extracted from
    /// `node_modules/.package-lock.json`'s `"packages"` object.
    by_name: DetHashMap<Box<str>, Vec<HiddenLockEntry>>,
}

struct BorrowedKey<'de>(Cow<'de, str>);

impl<'de> serde::Deserialize<'de> for BorrowedKey<'de> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = BorrowedKey<'de>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object key")
            }

            fn visit_borrowed_str<E: serde::de::Error>(
                self,
                v: &'de str,
            ) -> Result<Self::Value, E> {
                Ok(BorrowedKey(Cow::Borrowed(v)))
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(BorrowedKey(Cow::Owned(v.to_owned())))
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(BorrowedKey(Cow::Owned(v)))
            }
        }
        deserializer.deserialize_str(V)
    }
}

/// Accepts any valid JSON value, returning `Some(s)` only when it is a string
/// (matching `serde_json::Value::as_str()` without allocating a DOM for
/// non-string values).
struct OptStrValue(Option<String>);

impl<'de> serde::Deserialize<'de> for OptStrValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = OptStrValue;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(OptStrValue(Some(v.to_owned())))
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(OptStrValue(Some(v)))
            }

            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptStrValue(None))
            }

            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OptStrValue(None))
            }

            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OptStrValue(None))
            }

            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptStrValue(None))
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptStrValue(None))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(OptStrValue(None))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(OptStrValue(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Extract the top-level `"version"` string from a `package.json` without
/// building a `serde_json::Value` DOM. Returns `Err(())` if the input is not a
/// valid JSON object.
fn parse_package_json_version(text: &str) -> Result<Option<Arc<str>>, ()> {
    struct PkgVersion(Option<String>);

    impl<'de> serde::Deserialize<'de> for PkgVersion {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = PkgVersion;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a package.json object")
                }

                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut version: Option<String> = None;
                    while let Some(key) = map.next_key::<BorrowedKey<'de>>()? {
                        if key.0 == "version" {
                            version = map.next_value::<OptStrValue>()?.0;
                        } else {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                    Ok(PkgVersion(version))
                }
            }
            deserializer.deserialize_map(V)
        }
    }

    serde_json::from_str::<PkgVersion>(text)
        .map(|p| p.0.map(Arc::from))
        .map_err(|_| ())
}

/// Extract a pre-indexed lookup table of `node_modules/<name>` entries from
/// npm's hidden lockfile (`node_modules/.package-lock.json`) without building
/// a `serde_json::Value` DOM. Returns `None` if the input is invalid JSON or
/// lacks a `"packages"` JSON object.
fn parse_hidden_lock_packages(text: &str) -> Option<HiddenLockIndex> {
    struct MetaVersion(Option<String>);

    impl<'de> serde::Deserialize<'de> for MetaVersion {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = MetaVersion;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a package metadata value")
                }

                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut version: Option<String> = None;
                    while let Some(key) = map.next_key::<BorrowedKey<'de>>()? {
                        if key.0 == "version" {
                            version = map.next_value::<OptStrValue>()?.0;
                        } else {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                    Ok(MetaVersion(version))
                }

                fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                    Ok(MetaVersion(None))
                }

                fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                    Ok(MetaVersion(None))
                }

                fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                    Ok(MetaVersion(None))
                }

                fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                    Ok(MetaVersion(None))
                }

                fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                    Ok(MetaVersion(None))
                }

                fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                    Ok(MetaVersion(None))
                }

                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                    Ok(MetaVersion(None))
                }
            }
            deserializer.deserialize_any(V)
        }
    }

    struct OptPackagesMap(Option<DetHashMap<String, Option<String>>>);

    impl<'de> serde::Deserialize<'de> for OptPackagesMap {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = OptPackagesMap;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a packages object")
                }

                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut raw: DetHashMap<String, Option<String>> =
                        DetHashMap::with_capacity_and_hasher(
                            map.size_hint().unwrap_or(0),
                            Default::default(),
                        );
                    while let Some(path) = map.next_key::<BorrowedKey<'de>>()? {
                        let ver = map.next_value::<MetaVersion>()?.0;
                        if path.0.starts_with("node_modules/") || path.0.contains("/node_modules/")
                        {
                            raw.insert(path.0.into_owned(), ver);
                        }
                    }
                    Ok(OptPackagesMap(Some(raw)))
                }

                fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                    Ok(OptPackagesMap(None))
                }

                fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                    Ok(OptPackagesMap(None))
                }

                fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                    Ok(OptPackagesMap(None))
                }

                fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                    Ok(OptPackagesMap(None))
                }

                fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                    Ok(OptPackagesMap(None))
                }

                fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                    Ok(OptPackagesMap(None))
                }

                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                    Ok(OptPackagesMap(None))
                }
            }
            deserializer.deserialize_any(V)
        }
    }

    struct HiddenLock(Option<DetHashMap<String, Option<String>>>);

    impl<'de> serde::Deserialize<'de> for HiddenLock {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = HiddenLock;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a hidden package-lock.json object")
                }

                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut packages: Option<DetHashMap<String, Option<String>>> = None;
                    while let Some(key) = map.next_key::<BorrowedKey<'de>>()? {
                        if key.0 == "packages" {
                            packages = map.next_value::<OptPackagesMap>()?.0;
                        } else {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                    Ok(HiddenLock(packages))
                }
            }
            deserializer.deserialize_map(V)
        }
    }

    let raw = serde_json::from_str::<HiddenLock>(text).ok()?.0?;
    let mut by_name: DetHashMap<Box<str>, Vec<HiddenLockEntry>> =
        DetHashMap::with_capacity_and_hasher(raw.len(), Default::default());
    for (path, version) in raw {
        let Some(version) = version else {
            continue;
        };
        let ver: Arc<str> = Arc::from(version);
        let p: Arc<str> = Arc::from(path);
        if let Some(name) = p.strip_prefix("node_modules/")
            && !name.is_empty()
        {
            by_name
                .entry(Box::from(name))
                .or_default()
                .push(HiddenLockEntry {
                    version: Arc::clone(&ver),
                    path: Arc::clone(&p),
                });
        }
        let mut search_from = 0;
        while let Some(rel) = p[search_from..].find("/node_modules/") {
            let name_start = search_from + rel + "/node_modules/".len();
            let name = &p[name_start..];
            if !name.is_empty() {
                by_name
                    .entry(Box::from(name))
                    .or_default()
                    .push(HiddenLockEntry {
                        version: Arc::clone(&ver),
                        path: Arc::clone(&p),
                    });
            }
            search_from = name_start;
        }
    }
    Some(HiddenLockIndex { by_name })
}

/// Indexed directory listing of a pnpm virtual store (`node_modules/.pnpm`).
///
/// Entries are grouped by the prefix before the first `@` after byte 0
/// (matching `<name_with_plus>@<version>[_<peers>|(<peers>)]`), giving O(1)
/// lookups while preserving exact prefix-and-delimiter matching for every
/// package name and version string.
pub(crate) struct PnpmStoreIndex {
    by_pkg: DetHashMap<Box<str>, Vec<Arc<str>>>,
}

impl PnpmStoreIndex {
    fn bucket_key(entry: &str) -> Option<&str> {
        let bytes = entry.as_bytes();
        if bytes.len() < 2 {
            return None;
        }
        // `b'@'` (0x40) is ASCII and can never be a UTF-8 continuation byte,
        // so `1 + pos` is always a valid UTF-8 char boundary.
        let pos = bytes[1..].iter().position(|&b| b == b'@')?;
        Some(&entry[..1 + pos])
    }

    fn lookup_key(pkg_key: &str) -> &str {
        let bytes = pkg_key.as_bytes();
        if bytes.len() < 2 {
            return pkg_key;
        }
        match bytes[1..].iter().position(|&b| b == b'@') {
            Some(pos) => &pkg_key[..1 + pos],
            None => pkg_key,
        }
    }

    pub(crate) fn from_names<I>(names: I) -> Self
    where
        I: IntoIterator<Item = Arc<str>>,
    {
        let mut by_pkg: DetHashMap<Box<str>, Vec<Arc<str>>> = DetHashMap::default();
        for name in names {
            if let Some(bucket) = Self::bucket_key(&name) {
                by_pkg.entry(Box::from(bucket)).or_default().push(name);
            }
        }
        Self { by_pkg }
    }

    pub(crate) fn candidates(&self, pkg_key: &str) -> Option<&[Arc<str>]> {
        self.by_pkg
            .get(Self::lookup_key(pkg_key))
            .map(Vec::as_slice)
    }
}

#[cfg(unix)]
pub(crate) mod file_cache {
    use std::borrow::Cow;
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::{Read as _, Write as _};
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Condvar, Mutex, RwLock};
    use std::time::{SystemTime, UNIX_EPOCH};

    use camino::Utf8Path;
    use sha2::{Digest as _, Sha256};

    use super::{
        HiddenLockIndex, LockedPackages, PnpmStoreIndex, parse_hidden_lock_packages,
        parse_package_json_version, parse_uv_lock,
    };

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub(crate) struct DirFingerprint {
        pub(crate) dev: u64,
        pub(crate) ino: u64,
        pub(crate) nlink: u64,
        pub(crate) mtime_sec: i64,
        pub(crate) mtime_nsec: i64,
        pub(crate) ctime_sec: i64,
        pub(crate) ctime_nsec: i64,
    }

    impl DirFingerprint {
        #[cfg_attr(
            all(
                not(test),
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ),
            allow(dead_code)
        )]
        pub(crate) fn from_meta(m: &std::fs::Metadata) -> Self {
            Self {
                dev: m.dev(),
                ino: m.ino(),
                nlink: m.nlink(),
                mtime_sec: m.mtime(),
                mtime_nsec: m.mtime_nsec(),
                ctime_sec: m.ctime(),
                ctime_nsec: m.ctime_nsec(),
            }
        }

        /// Mirrors `rails_probe::is_stat_racy`: bypass cross-call caching while
        /// the directory was modified within the current 1-second granularity
        /// window (or 2 seconds on coarse `nsec == 0` filesystems).
        pub(crate) fn is_racy(self, now_sec: i64) -> bool {
            self.mtime_sec >= now_sec
                || self.ctime_sec >= now_sec
                || (self.mtime_nsec == 0 && self.mtime_sec.saturating_add(1) >= now_sec)
                || (self.ctime_nsec == 0 && self.ctime_sec.saturating_add(1) >= now_sec)
        }
    }

    #[derive(
        Debug,
        Clone,
        Copy,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        serde::Serialize,
        serde::Deserialize,
    )]
    pub(crate) struct FileFingerprint {
        pub(crate) dev: u64,
        pub(crate) ino: u64,
        pub(crate) len: u64,
        pub(crate) mtime_sec: i64,
        pub(crate) mtime_nsec: i64,
        pub(crate) ctime_sec: i64,
        pub(crate) ctime_nsec: i64,
    }

    impl FileFingerprint {
        pub(crate) fn from_meta(m: &std::fs::Metadata) -> Self {
            Self {
                dev: m.dev(),
                ino: m.ino(),
                len: m.len(),
                mtime_sec: m.mtime(),
                mtime_nsec: m.mtime_nsec(),
                ctime_sec: m.ctime(),
                ctime_nsec: m.ctime_nsec(),
            }
        }

        /// Bypass cross-call caching while the file was modified within the
        /// current 1-second granularity window (or 2 seconds on coarse
        /// `nsec == 0` filesystems), mirroring `global::dir_stat_cache` and
        /// `rails_probe::is_stat_racy`.
        pub(crate) fn is_racy(self, now_sec: i64) -> bool {
            self.mtime_sec >= now_sec
                || self.ctime_sec >= now_sec
                || (self.mtime_nsec == 0 && self.mtime_sec.saturating_add(1) >= now_sec)
                || (self.ctime_nsec == 0 && self.ctime_sec.saturating_add(1) >= now_sec)
        }
    }

    struct SfState<V> {
        result: Option<Option<V>>,
        waiters: usize,
    }

    type Slot<V> = Arc<(Mutex<SfState<V>>, Condvar)>;

    /// Panic-safe singleflight coalescing concurrent cold misses for identical
    /// `(normalized_path, live_fingerprint)` pairs across worker threads.
    /// Tracks active waiters so uncontended calls skip `Condvar::notify_all()`
    /// (`futex(FUTEX_WAKE_PRIVATE)`), and uses a small `Vec` instead of
    /// `HashMap` to avoid `RandomState` `getrandom` syscalls.
    pub(crate) struct Singleflight<K, V> {
        inflight: Mutex<Vec<(K, Slot<V>)>>,
    }

    impl<K, V> Singleflight<K, V> {
        pub(crate) const fn new() -> Self {
            Self {
                inflight: Mutex::new(Vec::new()),
            }
        }
    }

    impl<K: Eq + Clone, V: Clone> Singleflight<K, V> {
        fn remove_key(&self, key: &K) {
            let mut g = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(pos) = g.iter().position(|(k, _)| k == key) {
                g.swap_remove(pos);
            }
        }

        pub(crate) fn run_or_wait<F, L>(&self, key: K, lookup_cache: L, compute: F) -> Option<V>
        where
            L: Fn() -> Option<V>,
            F: FnOnce() -> Option<V>,
        {
            let slot = {
                let mut g = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(hit) = lookup_cache() {
                    return Some(hit);
                }
                if let Some((_, existing)) = g.iter().find(|(k, _)| k == &key) {
                    let wait_slot = Arc::clone(existing);
                    drop(g);
                    let mut st = wait_slot.0.lock().unwrap_or_else(|p| p.into_inner());
                    if st.result.is_none() {
                        st.waiters += 1;
                        while st.result.is_none() {
                            st = wait_slot.1.wait(st).unwrap_or_else(|p| p.into_inner());
                        }
                        st.waiters -= 1;
                    }
                    return st.result.clone().flatten();
                }
                let s: Slot<V> = Arc::new((
                    Mutex::new(SfState {
                        result: None,
                        waiters: 0,
                    }),
                    Condvar::new(),
                ));
                g.push((key.clone(), Arc::clone(&s)));
                s
            };

            struct Guard<'a, K: Eq + Clone, V: Clone> {
                sf: &'a Singleflight<K, V>,
                key: Option<K>,
                slot: Slot<V>,
                done: bool,
            }

            impl<K: Eq + Clone, V: Clone> Drop for Guard<'_, K, V> {
                fn drop(&mut self) {
                    if !self.done {
                        if let Some(k) = self.key.take() {
                            self.sf.remove_key(&k);
                        }
                        if Arc::strong_count(&self.slot) > 1 {
                            let had_waiters = {
                                let mut st = self.slot.0.lock().unwrap_or_else(|p| p.into_inner());
                                st.result = Some(None);
                                st.waiters > 0
                            };
                            if had_waiters {
                                self.slot.1.notify_all();
                            }
                        }
                    }
                }
            }

            let mut guard = Guard {
                sf: self,
                key: Some(key),
                slot,
                done: false,
            };
            let result = compute();
            if let Some(k) = guard.key.take() {
                self.remove_key(&k);
            }
            // Once removed from `inflight`, no new waiter can clone `guard.slot`.
            // When `Arc::get_mut` succeeds (refcount == 1 with Acquire sync),
            // zero waiters exist so we skip locking, cloning, and `futex(WAKE)`.
            if Arc::get_mut(&mut guard.slot).is_none() {
                let had_waiters = {
                    let mut st = guard.slot.0.lock().unwrap_or_else(|p| p.into_inner());
                    st.result = Some(result.clone());
                    st.waiters > 0
                };
                if had_waiters {
                    guard.slot.1.notify_all();
                }
            }
            guard.done = true;
            result
        }
    }

    #[derive(Clone)]
    struct UvLockEntry {
        /// `Some(fp)` when non-racy and safe for live stat-validated reuse.
        /// `None` when cached only for single-shot `readonly_plan_snapshot_mode()`.
        live_fp: Option<FileFingerprint>,
        /// `None` = absent / non-regular file (snapshot-mode negative cache).
        val: Option<Arc<LockedPackages>>,
    }

    #[derive(Clone)]
    struct PkgJsonEntry {
        live_fp: Option<FileFingerprint>,
        /// `None` = absent / non-regular file; `Some(ver)` = regular file.
        val: Option<Option<Arc<str>>>,
    }

    #[derive(Clone)]
    struct HiddenLockEntry {
        live_fp: Option<FileFingerprint>,
        val: Option<Arc<HiddenLockIndex>>,
    }

    #[derive(Clone)]
    struct PnpmStoreEntry {
        live_fp: Option<DirFingerprint>,
        val: Option<Arc<PnpmStoreIndex>>,
    }

    #[derive(Clone)]
    struct SharedUtf8Entry {
        live_fp: Option<FileFingerprint>,
        /// `None` = snapshot-mode-only negative proof (absent / non-regular);
        /// never consulted in live mode (`live_fp` is always `None`).
        text: Option<Arc<str>>,
    }

    type UvLockCacheMap = BTreeMap<PathBuf, UvLockEntry>;
    type UvLockFpCacheMap = BTreeMap<FileFingerprint, Arc<LockedPackages>>;
    type PkgJsonCacheMap = BTreeMap<PathBuf, PkgJsonEntry>;
    type HiddenLockCacheMap = BTreeMap<PathBuf, HiddenLockEntry>;
    type PnpmStoreCacheMap = BTreeMap<PathBuf, PnpmStoreEntry>;
    type SharedUtf8CacheMap = BTreeMap<PathBuf, SharedUtf8Entry>;

    type UvLockSf = Singleflight<(PathBuf, FileFingerprint), Arc<LockedPackages>>;
    type UvLockFpSf = Singleflight<FileFingerprint, Arc<LockedPackages>>;
    type PkgJsonSf = Singleflight<(PathBuf, FileFingerprint), Option<Arc<str>>>;
    type HiddenLockSf = Singleflight<(PathBuf, FileFingerprint), Arc<HiddenLockIndex>>;
    type PnpmStoreSf = Singleflight<(PathBuf, DirFingerprint), Arc<PnpmStoreIndex>>;
    type SharedUtf8Sf = Singleflight<(PathBuf, FileFingerprint), Arc<str>>;

    type PlanUvLockSf = Singleflight<PathBuf, Option<Arc<LockedPackages>>>;
    type PlanPkgJsonSf = Singleflight<PathBuf, Option<Option<Arc<str>>>>;
    type PlanHiddenLockSf = Singleflight<PathBuf, Option<Arc<HiddenLockIndex>>>;
    type PlanPnpmStoreSf = Singleflight<PathBuf, Option<Arc<PnpmStoreIndex>>>;
    type PlanSharedUtf8Sf = Singleflight<PathBuf, Option<Arc<str>>>;

    const MAX_LOCK_CACHE_ENTRIES: usize = 128;
    const MAX_PNPM_STORE_CACHE_ENTRIES: usize = 128;
    const MAX_PKG_JSON_CACHE_ENTRIES: usize = 1024;
    const MAX_SHARED_UTF8_ENTRIES: usize = 512;
    const MAX_SHARED_UTF8_BYTES: usize = 2 * 1024 * 1024;

    pub(crate) fn now_unix_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| {
                // Guard against Linux coarse filesystem timestamps
                // (`CLOCK_REALTIME_COARSE`, ~4 ms jiffy granularity) lagging
                // behind `CLOCK_REALTIME` right after a second boundary.
                let secs = if d.subsec_nanos() < 50_000_000 {
                    d.as_secs().saturating_sub(1)
                } else {
                    d.as_secs()
                };
                i64::try_from(secs).ok()
            })
            .unwrap_or(0)
    }

    fn uv_lock_cache() -> &'static RwLock<UvLockCacheMap> {
        static CACHE: RwLock<UvLockCacheMap> = RwLock::new(BTreeMap::new());
        &CACHE
    }

    fn uv_lock_fp_cache() -> &'static RwLock<UvLockFpCacheMap> {
        static CACHE: RwLock<UvLockFpCacheMap> = RwLock::new(BTreeMap::new());
        &CACHE
    }

    fn uv_lock_sf() -> &'static UvLockSf {
        static SF: UvLockSf = Singleflight::new();
        &SF
    }

    fn uv_lock_fp_sf() -> &'static UvLockFpSf {
        static SF: UvLockFpSf = Singleflight::new();
        &SF
    }

    fn plan_uv_lock_sf() -> &'static PlanUvLockSf {
        static SF: PlanUvLockSf = Singleflight::new();
        &SF
    }

    fn lookup_uv_lock_fp(fp: FileFingerprint) -> Option<Arc<LockedPackages>> {
        uv_lock_fp_cache()
            .read()
            .ok()
            .and_then(|g| g.get(&fp).map(Arc::clone))
    }

    fn store_uv_lock_fp(fp: FileFingerprint, pkgs: &Arc<LockedPackages>) {
        if let Ok(mut g) = uv_lock_fp_cache().write() {
            if g.len() >= MAX_LOCK_CACHE_ENTRIES && !g.contains_key(&fp) {
                g.clear();
            }
            g.insert(fp, Arc::clone(pkgs));
        }
    }

    fn evict_uv_lock_fp(fp: FileFingerprint) {
        let has = uv_lock_fp_cache()
            .read()
            .ok()
            .is_some_and(|g| !g.is_empty() && g.contains_key(&fp));
        if has && let Ok(mut g) = uv_lock_fp_cache().write() {
            g.remove(&fp);
        }
    }

    fn pkg_json_cache() -> &'static RwLock<PkgJsonCacheMap> {
        static CACHE: RwLock<PkgJsonCacheMap> = RwLock::new(BTreeMap::new());
        &CACHE
    }

    fn pkg_json_sf() -> &'static PkgJsonSf {
        static SF: PkgJsonSf = Singleflight::new();
        &SF
    }

    fn plan_pkg_json_sf() -> &'static PlanPkgJsonSf {
        static SF: PlanPkgJsonSf = Singleflight::new();
        &SF
    }

    fn cold_pkg_json_sf() -> &'static Singleflight<PathBuf, Option<Arc<str>>> {
        static SF: Singleflight<PathBuf, Option<Arc<str>>> = Singleflight::new();
        &SF
    }

    fn hidden_lock_cache() -> &'static RwLock<HiddenLockCacheMap> {
        static CACHE: RwLock<HiddenLockCacheMap> = RwLock::new(BTreeMap::new());
        &CACHE
    }

    fn hidden_lock_sf() -> &'static HiddenLockSf {
        static SF: HiddenLockSf = Singleflight::new();
        &SF
    }

    fn plan_hidden_lock_sf() -> &'static PlanHiddenLockSf {
        static SF: PlanHiddenLockSf = Singleflight::new();
        &SF
    }

    fn cold_hidden_lock_sf() -> &'static Singleflight<PathBuf, Arc<HiddenLockIndex>> {
        static SF: Singleflight<PathBuf, Arc<HiddenLockIndex>> = Singleflight::new();
        &SF
    }

    fn pnpm_store_cache() -> &'static RwLock<PnpmStoreCacheMap> {
        static CACHE: RwLock<PnpmStoreCacheMap> = RwLock::new(BTreeMap::new());
        &CACHE
    }

    fn pnpm_store_sf() -> &'static PnpmStoreSf {
        static SF: PnpmStoreSf = Singleflight::new();
        &SF
    }

    fn plan_pnpm_store_sf() -> &'static PlanPnpmStoreSf {
        static SF: PlanPnpmStoreSf = Singleflight::new();
        &SF
    }

    fn cold_pnpm_store_sf() -> &'static Singleflight<PathBuf, Arc<PnpmStoreIndex>> {
        static SF: Singleflight<PathBuf, Arc<PnpmStoreIndex>> = Singleflight::new();
        &SF
    }

    fn cold_shared_utf8_sf() -> &'static Singleflight<PathBuf, Arc<str>> {
        static SF: Singleflight<PathBuf, Arc<str>> = Singleflight::new();
        &SF
    }

    fn store_pnpm_store_entry(path: &Path, entry: PnpmStoreEntry) {
        if let Ok(mut g) = pnpm_store_cache().write() {
            if g.len() >= MAX_PNPM_STORE_CACHE_ENTRIES && !g.contains_key(path) {
                g.clear();
            }
            g.insert(path.to_path_buf(), entry);
        }
    }

    fn shared_utf8_cache() -> &'static RwLock<SharedUtf8CacheMap> {
        static CACHE: RwLock<SharedUtf8CacheMap> = RwLock::new(BTreeMap::new());
        &CACHE
    }

    fn shared_utf8_sf() -> &'static SharedUtf8Sf {
        static SF: SharedUtf8Sf = Singleflight::new();
        &SF
    }

    fn plan_shared_utf8_sf() -> &'static PlanSharedUtf8Sf {
        static SF: PlanSharedUtf8Sf = Singleflight::new();
        &SF
    }

    /// Normalize redundant `/` and `/./` segments with zero syscalls, leaving
    /// `..` intact so symlinks are never resolved lexically.
    pub(crate) fn normalized_path_cow(path: &Path) -> Cow<'_, Path> {
        let s = path.as_os_str().as_encoded_bytes();
        let needs_norm =
            s.windows(2).any(|w| w == b"//" || w == b"/.") || (s.len() > 1 && s.ends_with(b"/"));
        if !needs_norm {
            Cow::Borrowed(path)
        } else {
            Cow::Owned(path.components().collect())
        }
    }

    fn evict_if_present<V>(cache: &RwLock<BTreeMap<PathBuf, V>>, path: &Path) {
        let has = cache
            .read()
            .ok()
            .is_some_and(|g| !g.is_empty() && g.contains_key(path));
        if has && let Ok(mut g) = cache.write() {
            g.remove(path);
        }
    }

    /// Open `file` once, inspect its `fstat` metadata, and read its UTF-8
    /// contents into a single `len + 1`-sized buffer. Avoids
    /// `File::read_to_string`'s extra `statx(fd)`, `lseek(fd, 0, SEEK_CUR)`,
    /// and trailing `read(..., 0)` EOF syscall on regular files.
    pub(crate) fn read_file_to_string_sized(
        file: &Path,
    ) -> std::io::Result<(std::fs::Metadata, String)> {
        let mut f = std::fs::File::open(file)?;
        read_open_file_to_string_sized(&mut f)
    }

    fn read_open_file_to_string_sized(
        f: &mut std::fs::File,
    ) -> std::io::Result<(std::fs::Metadata, String)> {
        let meta = f.metadata()?;
        read_open_file_with_meta(f, meta)
    }

    fn read_open_file_with_len_portable(
        f: &mut std::fs::File,
        file_len: u64,
    ) -> std::io::Result<String> {
        let expected = usize::try_from(file_len)
            .ok()
            .filter(|&n| n > 0 && n <= 16 * 1024 * 1024);
        let init = expected.unwrap_or(0).saturating_add(1);
        let mut buf = vec![0u8; init];
        let mut filled = 0usize;
        loop {
            if filled == buf.len() {
                let next = buf.len().saturating_mul(2).max(8192);
                buf.resize(next, 0);
            }
            match f.read(&mut buf[filled..]) {
                Ok(0) => {
                    buf.truncate(filled);
                    break;
                }
                Ok(n) => {
                    // Requesting `expected + 1` bytes on a regular file and
                    // receiving exact `expected` bytes on the first read
                    // already proves EOF without a second `read() = 0`.
                    if filled == 0 && expected == Some(n) {
                        buf.truncate(n);
                        break;
                    }
                    filled += n;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn read_open_file_with_len(f: &mut std::fs::File, file_len: u64) -> std::io::Result<String> {
        use std::mem::MaybeUninit;
        use std::os::fd::AsRawFd as _;

        let fd = f.as_raw_fd();
        let expected = usize::try_from(file_len)
            .ok()
            .filter(|&n| n <= 16 * 1024 * 1024);

        if expected.is_some_and(|n| n < linux_fstat::SMALL_FILE_PREAD_STACK_CAP) {
            let mut stack = MaybeUninit::<[u8; linux_fstat::SMALL_FILE_PREAD_STACK_CAP]>::uninit();
            let buf_ptr = stack.as_mut_ptr().cast::<u8>();
            let first_n = match linux_fstat::pread64_fd(
                fd,
                buf_ptr,
                linux_fstat::SMALL_FILE_PREAD_STACK_CAP,
                0,
            ) {
                Ok(n) => n,
                Err(e) if e.raw_os_error() == Some(linux_fstat::ESPIPE) => {
                    return read_open_file_with_len_portable(f, file_len);
                }
                Err(e) => return Err(e),
            };
            if first_n < linux_fstat::SMALL_FILE_PREAD_STACK_CAP {
                // SAFETY: `pread64` initialized `stack[..first_n]`.
                let slice = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), first_n) };
                let s = std::str::from_utf8(slice)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                return Ok(s.to_owned());
            }
            let mut out = Vec::with_capacity(linux_fstat::SMALL_FILE_PREAD_STACK_CAP * 2);
            // SAFETY: `pread64` initialized `stack[..first_n]`.
            let slice = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), first_n) };
            out.extend_from_slice(slice);
            let mut off = i64::try_from(first_n).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "file offset overflow")
            })?;
            loop {
                let n = linux_fstat::pread64_fd(
                    fd,
                    buf_ptr,
                    linux_fstat::SMALL_FILE_PREAD_STACK_CAP,
                    off,
                )?;
                if n == 0 {
                    break;
                }
                // SAFETY: `pread64` initialized `stack[..n]`.
                let chunk = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), n) };
                out.extend_from_slice(chunk);
                if n < linux_fstat::SMALL_FILE_PREAD_STACK_CAP {
                    break;
                }
                let step = i64::try_from(n).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "file offset overflow")
                })?;
                off = off.checked_add(step).ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "file offset overflow")
                })?;
            }
            return String::from_utf8(out)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e));
        }

        let init_cap = expected.unwrap_or(0).saturating_add(1).max(8192);
        let mut out: Vec<u8> = Vec::with_capacity(init_cap);
        let mut off = 0i64;
        loop {
            if out.len() == out.capacity() {
                let grow = out.capacity().max(8192);
                out.reserve(grow);
            }
            let spare = out.spare_capacity_mut();
            let req = spare.len();
            let n = match linux_fstat::pread64_fd(fd, spare.as_mut_ptr().cast::<u8>(), req, off) {
                Ok(n) => n,
                Err(e) if off == 0 && e.raw_os_error() == Some(linux_fstat::ESPIPE) => {
                    return read_open_file_with_len_portable(f, file_len);
                }
                Err(e) => return Err(e),
            };
            if n == 0 {
                break;
            }
            let new_len = out.len().checked_add(n).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "file size overflow")
            })?;
            // SAFETY: `pread64` initialized `n` bytes at `spare[..n]` and `new_len <= out.capacity()`.
            unsafe { out.set_len(new_len) };
            // Requesting `expected + 1` (or more) bytes on a regular file and
            // receiving exact `expected` bytes on the first read proves EOF.
            if off == 0 && expected == Some(n) && n < req {
                break;
            }
            let step = i64::try_from(n).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "file offset overflow")
            })?;
            off = off.checked_add(step).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "file offset overflow")
            })?;
        }
        String::from_utf8(out).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    fn read_open_file_with_len(f: &mut std::fs::File, file_len: u64) -> std::io::Result<String> {
        read_open_file_with_len_portable(f, file_len)
    }

    fn read_open_file_with_meta(
        f: &mut std::fs::File,
        meta: std::fs::Metadata,
    ) -> std::io::Result<(std::fs::Metadata, String)> {
        let text = read_open_file_with_len(f, meta.len())?;
        Ok((meta, text))
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    mod linux_fstat {
        use std::ffi::c_long;
        use std::mem::MaybeUninit;
        use std::os::fd::RawFd;
        use std::path::Path;
        use std::sync::Arc;

        use super::{DirFingerprint, FileFingerprint};

        #[cfg(target_arch = "x86_64")]
        const SYS_FSTAT: c_long = 5;
        #[cfg(target_arch = "aarch64")]
        const SYS_FSTAT: c_long = 80;

        #[cfg(target_arch = "x86_64")]
        const SYS_PREAD64: c_long = 17;
        #[cfg(target_arch = "aarch64")]
        const SYS_PREAD64: c_long = 67;

        #[cfg(target_arch = "x86_64")]
        const SYS_GETDENTS64: c_long = 217;
        #[cfg(target_arch = "aarch64")]
        const SYS_GETDENTS64: c_long = 61;

        #[cfg(target_arch = "x86_64")]
        const SYS_FSTATFS: c_long = 138;
        #[cfg(target_arch = "aarch64")]
        const SYS_FSTATFS: c_long = 44;

        #[cfg(target_arch = "x86_64")]
        const SYS_OPENAT: c_long = 257;
        #[cfg(target_arch = "aarch64")]
        const SYS_OPENAT: c_long = 56;

        #[cfg(target_arch = "x86_64")]
        const SYS_NEWFSTATAT: c_long = 262;
        #[cfg(target_arch = "aarch64")]
        const SYS_NEWFSTATAT: c_long = 79;

        pub(super) const AT_FDCWD: RawFd = -100;
        pub(super) const AT_SYMLINK_NOFOLLOW: c_long = 0x100;

        #[cfg(target_arch = "x86_64")]
        pub(super) const OPEN_NOFOLLOW_NONBLOCK_CLOEXEC: i32 =
            0x0002_0000 | 0x0000_0800 | 0x0008_0000;
        #[cfg(target_arch = "aarch64")]
        pub(super) const OPEN_NOFOLLOW_NONBLOCK_CLOEXEC: i32 =
            0x0001_0000 | 0x0000_0800 | 0x0008_0000;

        pub(super) const OPEN_NONBLOCK_CLOEXEC: i32 = 0x0000_0800 | 0x0008_0000;

        #[cfg(target_arch = "x86_64")]
        pub(super) const OPEN_DIR_NOFOLLOW_NONBLOCK_CLOEXEC: i32 =
            0x0001_0000 | 0x0002_0000 | 0x0000_0800 | 0x0008_0000;
        #[cfg(target_arch = "aarch64")]
        pub(super) const OPEN_DIR_NOFOLLOW_NONBLOCK_CLOEXEC: i32 =
            0x0000_4000 | 0x0001_0000 | 0x0000_0800 | 0x0008_0000;

        const S_IFMT: u32 = 0o170000;
        const S_IFDIR: u32 = 0o040000;
        const S_IFREG: u32 = 0o100000;
        const S_IFLNK: u32 = 0o120000;
        pub(super) const ENOENT: i32 = 2;
        pub(super) const EACCES: i32 = 13;
        pub(super) const ENOTDIR: i32 = 20;
        pub(super) const EISDIR: i32 = 21;
        pub(super) const ESPIPE: i32 = 29;
        pub(super) const ELOOP: i32 = 40;
        pub(super) const SMALL_FILE_PREAD_STACK_CAP: usize = 32 * 1024;
        const GETDENTS64_TLS_BYTES: usize = 64 * 1024;
        const GETDENTS64_TLS_U64S: usize = GETDENTS64_TLS_BYTES / std::mem::size_of::<u64>();

        thread_local! {
            static GETDENTS64_NAMES_SCRATCH: std::cell::RefCell<Vec<MaybeUninit<u64>>> =
                const { std::cell::RefCell::new(Vec::new()) };
        }

        #[cfg(target_arch = "x86_64")]
        #[repr(C)]
        pub(super) struct LinuxStat {
            st_dev: u64,
            st_ino: u64,
            st_nlink: u64,
            st_mode: u32,
            st_uid: u32,
            st_gid: u32,
            _pad0: u32,
            st_rdev: u64,
            st_size: i64,
            st_blksize: i64,
            st_blocks: i64,
            st_atime: i64,
            st_atime_nsec: i64,
            st_mtime: i64,
            st_mtime_nsec: i64,
            st_ctime: i64,
            st_ctime_nsec: i64,
            _unused: [i64; 3],
        }

        #[cfg(target_arch = "x86_64")]
        const _: () = assert!(std::mem::size_of::<LinuxStat>() == 144);

        #[cfg(target_arch = "aarch64")]
        #[repr(C)]
        pub(super) struct LinuxStat {
            st_dev: u64,
            st_ino: u64,
            st_mode: u32,
            st_nlink: u32,
            st_uid: u32,
            st_gid: u32,
            st_rdev: u64,
            _pad1: u64,
            st_size: i64,
            st_blksize: i32,
            _pad2: i32,
            st_blocks: i64,
            st_atime: i64,
            st_atime_nsec: i64,
            st_mtime: i64,
            st_mtime_nsec: i64,
            st_ctime: i64,
            st_ctime_nsec: i64,
            _unused: [u32; 2],
        }

        #[cfg(target_arch = "aarch64")]
        const _: () = assert!(std::mem::size_of::<LinuxStat>() == 128);

        unsafe extern "C" {
            fn syscall(number: c_long, ...) -> c_long;
        }

        pub(super) fn fstat_fd(fd: RawFd) -> std::io::Result<LinuxStat> {
            let mut st = MaybeUninit::<LinuxStat>::uninit();
            // SAFETY: `fd` is an open descriptor and `st` is valid writable
            // memory matching the kernel's `struct stat` layout for this arch.
            let rc = unsafe { syscall(SYS_FSTAT, fd, st.as_mut_ptr()) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: `SYS_fstat` returned 0 and initialized `st`.
            Ok(unsafe { st.assume_init() })
        }

        pub(super) fn fstatat_bytes(
            dir_fd: RawFd,
            rel: &[u8],
            flags: c_long,
        ) -> std::io::Result<LinuxStat> {
            if rel.is_empty() || rel.contains(&0) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "invalid path for newfstatat",
                ));
            }
            let mut st = MaybeUninit::<LinuxStat>::uninit();
            let rc = if rel.len() < 512 {
                let mut stack = MaybeUninit::<[u8; 512]>::uninit();
                let ptr = stack.as_mut_ptr().cast::<u8>();
                // SAFETY: `rel.len() < 512`, so copying `rel` and trailing NUL
                // stays strictly inside `stack`.
                unsafe {
                    std::ptr::copy_nonoverlapping(rel.as_ptr(), ptr, rel.len());
                    *ptr.add(rel.len()) = 0;
                    syscall(
                        SYS_NEWFSTATAT,
                        dir_fd,
                        ptr.cast_const(),
                        st.as_mut_ptr(),
                        flags,
                    )
                }
            } else {
                let cstr = std::ffi::CString::new(rel).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "interior NUL in path")
                })?;
                // SAFETY: `dir_fd` is `AT_FDCWD` or an open directory fd, `cstr`
                // is a valid NUL-terminated path, and `st` is valid writable memory.
                unsafe {
                    syscall(
                        SYS_NEWFSTATAT,
                        dir_fd,
                        cstr.as_ptr(),
                        st.as_mut_ptr(),
                        flags,
                    )
                }
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: `SYS_newfstatat` returned 0 and initialized `st`.
            Ok(unsafe { st.assume_init() })
        }

        pub(super) fn fstatat_nofollow_bytes(
            dir_fd: RawFd,
            rel: &[u8],
        ) -> std::io::Result<LinuxStat> {
            fstatat_bytes(dir_fd, rel, AT_SYMLINK_NOFOLLOW)
        }

        pub(super) fn openat_bytes(
            dir_fd: RawFd,
            rel: &[u8],
            flags: i32,
        ) -> std::io::Result<std::fs::File> {
            use std::os::fd::FromRawFd as _;

            let fd = if rel.len() < 512 {
                if rel.contains(&0) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "interior NUL in relative path",
                    ));
                }
                let mut stack = MaybeUninit::<[u8; 512]>::uninit();
                let ptr = stack.as_mut_ptr().cast::<u8>();
                // SAFETY: `rel.len() < 512`, so copying `rel` and a trailing NUL stays in bounds.
                unsafe {
                    std::ptr::copy_nonoverlapping(rel.as_ptr(), ptr, rel.len());
                    *ptr.add(rel.len()) = 0;
                    syscall(
                        SYS_OPENAT,
                        dir_fd,
                        ptr.cast_const(),
                        flags as c_long,
                        0 as c_long,
                    )
                }
            } else {
                let cstr = std::ffi::CString::new(rel).map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "interior NUL in relative path",
                    )
                })?;
                // SAFETY: `dir_fd` is an open directory fd and `cstr` is a valid NUL-terminated path.
                unsafe {
                    syscall(
                        SYS_OPENAT,
                        dir_fd,
                        cstr.as_ptr(),
                        flags as c_long,
                        0 as c_long,
                    )
                }
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let raw = RawFd::try_from(fd).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "fd out of range")
            })?;
            // SAFETY: `SYS_openat` returned a fresh owned file descriptor.
            Ok(unsafe { std::fs::File::from_raw_fd(raw) })
        }

        pub(super) fn pread64_fd(
            fd: RawFd,
            buf: *mut u8,
            len: usize,
            offset: i64,
        ) -> std::io::Result<usize> {
            loop {
                // SAFETY: `fd` is an open descriptor and `[buf, buf + len)` is
                // valid writable memory.
                let n = unsafe { syscall(SYS_PREAD64, fd, buf, len, offset) };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return usize::try_from(n).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid pread64 count")
                });
            }
        }

        pub(super) fn open_dir_nofollow(dir: &Path) -> std::io::Result<std::fs::File> {
            use std::os::unix::fs::OpenOptionsExt as _;

            if let Some(res) = crate::global::open_dir_nofollow_under_cached_dir_fd(dir) {
                return res;
            }
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(OPEN_DIR_NOFOLLOW_NONBLOCK_CLOEXEC)
                .open(dir)
        }

        /// Minimum remaining buffer headroom (bytes) required to treat a single
        /// `getdents64` return on a verified local Linux filesystem (`ext4`,
        /// `tmpfs`, `xfs`) as complete without issuing a trailing EOF
        /// `getdents64` syscall. The largest `linux_dirent64` for
        /// `NAME_MAX = 255` is `align8(19 + 255 + 1) = 280` bytes.
        pub(super) const GETDENTS64_SINGLE_SHOT_MIN_HEADROOM: usize = 512;

        static SINGLE_SHOT_DEV_CACHE: std::sync::Mutex<Vec<(u64, bool)>> =
            std::sync::Mutex::new(Vec::new());

        /// Return `true` iff `fd` resides on a verified local Linux filesystem
        /// whose `iterate_shared` strictly fills the `getdents64` buffer until
        /// EOF or `reclen > remaining` (`ext4`, `tmpfs`, `xfs`). Caches per-`st_dev`
        /// results when `st_dev` is already known from `fstat`.
        pub(super) fn fstatfs_is_single_shot_local_fs(fd: RawFd, st_dev: Option<u64>) -> bool {
            const EXT4_SUPER_MAGIC: u64 = 0xef53;
            const TMPFS_MAGIC: u64 = 0x0102_1994;
            const XFS_SUPER_MAGIC: u64 = 0x5846_5342;

            if let Some(dev) = st_dev
                && let Ok(cache) = SINGLE_SHOT_DEV_CACHE.lock()
                && let Some(&(_, ok)) = cache.iter().find(|&&(d, _)| d == dev)
            {
                return ok;
            }

            // `struct statfs` has `f_type` (`__kernel_long_t`) at offset 0 on
            // both x86_64 and aarch64 Linux.
            let mut buf = MaybeUninit::<[u64; 32]>::zeroed();
            // SAFETY: `fd` is open and `buf` is a 256-byte 8-byte-aligned buffer.
            let rc = unsafe { syscall(SYS_FSTATFS, fd, buf.as_mut_ptr()) };
            let ok = if rc == 0 {
                // SAFETY: `fstatfs` succeeded and populated `f_type` at word 0.
                let f_type = unsafe { buf.assume_init()[0] };
                matches!(f_type, EXT4_SUPER_MAGIC | TMPFS_MAGIC | XFS_SUPER_MAGIC)
            } else {
                false
            };
            if let Some(dev) = st_dev
                && let Ok(mut cache) = SINGLE_SHOT_DEV_CACHE.lock()
            {
                if let Some(slot) = cache.iter_mut().find(|(d, _)| *d == dev) {
                    slot.1 = ok;
                } else {
                    if cache.len() >= 16 {
                        cache.remove(0);
                    }
                    cache.push((dev, ok));
                }
            }
            ok
        }

        fn unescape_mountinfo_field(raw: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
            if !raw.contains(&b'\\') {
                return Some(std::borrow::Cow::Borrowed(raw));
            }
            let mut out = Vec::with_capacity(raw.len());
            let mut i = 0usize;
            while i < raw.len() {
                if raw[i] == b'\\' {
                    if i + 3 >= raw.len() {
                        return None;
                    }
                    let d0 = raw[i + 1].checked_sub(b'0')?;
                    let d1 = raw[i + 2].checked_sub(b'0')?;
                    let d2 = raw[i + 3].checked_sub(b'0')?;
                    if d0 > 7 || d1 > 7 || d2 > 7 {
                        return None;
                    }
                    let val = (u16::from(d0) << 6) | (u16::from(d1) << 3) | u16::from(d2);
                    let byte = u8::try_from(val).ok()?;
                    out.push(byte);
                    i += 4;
                } else {
                    out.push(raw[i]);
                    i += 1;
                }
            }
            Some(std::borrow::Cow::Owned(out))
        }

        /// Parse `/proc/self/mountinfo` bytes and return `Some(false)` when no
        /// strict descendant mount point exists under `root_bytes`, `Some(true)`
        /// when one exists, or `None` on empty/malformed payload (fail-closed).
        pub(super) fn mountinfo_has_strict_descendant_mount(
            mountinfo: &[u8],
            root_bytes: &[u8],
        ) -> Option<bool> {
            if mountinfo.is_empty() || root_bytes.is_empty() || root_bytes[0] != b'/' {
                return None;
            }
            let mut root_norm = root_bytes;
            while root_norm.len() > 1 && root_norm.ends_with(b"/") {
                root_norm = &root_norm[..root_norm.len() - 1];
            }
            let mut saw_line = false;
            for line in mountinfo.split(|&b| b == b'\n') {
                if line.is_empty() {
                    continue;
                }
                saw_line = true;
                let mp_raw = line.split(|&b| b == b' ').nth(4)?;
                if mp_raw.is_empty() {
                    return None;
                }
                let mp = unescape_mountinfo_field(mp_raw)?;
                let mut mp_norm = mp.as_ref();
                while mp_norm.len() > 1 && mp_norm.ends_with(b"/") {
                    mp_norm = &mp_norm[..mp_norm.len() - 1];
                }
                if mp_norm == root_norm {
                    continue;
                }
                if root_norm == b"/"
                    || (mp_norm.len() > root_norm.len()
                        && mp_norm.starts_with(root_norm)
                        && mp_norm[root_norm.len()] == b'/')
                {
                    return Some(true);
                }
            }
            saw_line.then_some(false)
        }

        /// Verify that canonical `root_path` (`root_fd`) resides on a
        /// single-shot-safe local Linux filesystem (`ext4`, `tmpfs`, `xfs`)
        /// AND has no strict descendant mount points under `root_path`.
        pub(super) fn verify_single_shot_local_root(root_fd: RawFd, root_path: &Path) -> bool {
            use std::io::Read as _;
            use std::os::unix::ffi::OsStrExt as _;

            const O_RDONLY_CLOEXEC: i32 = 0x0008_0000;
            if !fstatfs_is_single_shot_local_fs(root_fd, None) {
                return false;
            }
            let Ok(mut f) = openat_bytes(AT_FDCWD, b"/proc/self/mountinfo", O_RDONLY_CLOEXEC)
            else {
                return false;
            };
            let mut stack = [0u8; 16_384];
            let mut heap: Vec<u8> = Vec::new();
            let mut filled = 0usize;
            loop {
                if heap.is_empty() {
                    match f.read(&mut stack[filled..]) {
                        Ok(0) => break,
                        Ok(n) => {
                            filled += n;
                            if filled == stack.len() {
                                heap.reserve(stack.len() * 2);
                                heap.extend_from_slice(&stack[..filled]);
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => return false,
                    }
                } else {
                    let mut chunk = [0u8; 8192];
                    match f.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            heap.extend_from_slice(&chunk[..n]);
                            if heap.len() > 2 * 1024 * 1024 {
                                return false;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => return false,
                    }
                }
            }
            let mountinfo: &[u8] = if heap.is_empty() {
                &stack[..filled]
            } else {
                &heap
            };
            matches!(
                mountinfo_has_strict_descendant_mount(mountinfo, root_path.as_os_str().as_bytes()),
                Some(false)
            )
        }

        /// Stream UTF-8 entry names from an open directory fd via
        /// `SYS_getdents64` into a 64 KiB aligned uninitialized TLS scratch
        /// buffer (zero glibc `fdopendir` heap allocation, zero per-entry stat,
        /// fewer refills on large `.pnpm` stores, and single-shot EOF elision on
        /// verified local Linux filesystems).
        pub(super) fn read_dir_utf8_names_from_fd_opts(
            fd: RawFd,
            st_dev: Option<u64>,
            verified_local_fs: bool,
        ) -> std::io::Result<Vec<Arc<str>>> {
            let single_shot = verified_local_fs
                || st_dev.is_some_and(|dev| fstatfs_is_single_shot_local_fs(fd, Some(dev)));

            fn drain_with_buf(
                fd: RawFd,
                buf_ptr: *mut u8,
                buf_len: usize,
                single_shot: bool,
            ) -> std::io::Result<Vec<Arc<str>>> {
                let mut entries = Vec::new();
                loop {
                    // SAFETY: `fd` is an open directory fd and
                    // `[buf_ptr, buf_ptr + buf_len)` is valid writable memory.
                    let nread = unsafe { syscall(SYS_GETDENTS64, fd, buf_ptr, buf_len) };
                    if nread < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(err);
                    }
                    if nread == 0 {
                        break;
                    }
                    let total = usize::try_from(nread).map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "invalid getdents64 count",
                        )
                    })?;
                    if total > buf_len {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "getdents64 overflow",
                        ));
                    }
                    // SAFETY: the kernel wrote `total` initialized bytes into `buf_ptr`.
                    let bytes = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), total) };
                    let mut pos = 0usize;
                    while pos < total {
                        if pos + 19 > total {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "truncated dirent64 header",
                            ));
                        }
                        let reclen =
                            usize::from(u16::from_ne_bytes([bytes[pos + 16], bytes[pos + 17]]));
                        if reclen < 19 || pos + reclen > total {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "invalid dirent64 reclen",
                            ));
                        }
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
                        if let Ok(utf8) = std::str::from_utf8(name) {
                            entries.push(Arc::from(utf8));
                        }
                    }
                    if single_shot && buf_len - total >= GETDENTS64_SINGLE_SHOT_MIN_HEADROOM {
                        break;
                    }
                }
                Ok(entries)
            }

            GETDENTS64_NAMES_SCRATCH.with(|cell| {
                if let Ok(mut scratch) = cell.try_borrow_mut() {
                    if scratch.capacity() < GETDENTS64_TLS_U64S {
                        let need = GETDENTS64_TLS_U64S.saturating_sub(scratch.len());
                        scratch.reserve_exact(need);
                    }
                    let buf_len = scratch.capacity() * std::mem::size_of::<MaybeUninit<u64>>();
                    return drain_with_buf(
                        fd,
                        scratch.as_mut_ptr().cast::<u8>(),
                        buf_len,
                        single_shot,
                    );
                }
                let mut fallback = Vec::<MaybeUninit<u64>>::with_capacity(GETDENTS64_TLS_U64S);
                let buf_len = fallback.capacity() * std::mem::size_of::<MaybeUninit<u64>>();
                drain_with_buf(fd, fallback.as_mut_ptr().cast::<u8>(), buf_len, single_shot)
            })
        }

        impl LinuxStat {
            #[inline]
            pub(super) fn is_regular_file(&self) -> bool {
                (self.st_mode & S_IFMT) == S_IFREG
            }

            #[inline]
            pub(super) fn is_dir(&self) -> bool {
                (self.st_mode & S_IFMT) == S_IFDIR
            }

            #[inline]
            pub(super) fn is_symlink(&self) -> bool {
                (self.st_mode & S_IFMT) == S_IFLNK
            }

            #[inline]
            pub(super) fn size_u64(&self) -> u64 {
                u64::try_from(self.st_size).unwrap_or(0)
            }

            #[inline]
            pub(super) fn to_dir_fingerprint(&self) -> DirFingerprint {
                // `st_nlink` is `u64` on x86_64 and `u32` on aarch64.
                #[allow(clippy::useless_conversion)]
                let nlink = u64::from(self.st_nlink);
                DirFingerprint {
                    dev: self.st_dev,
                    ino: self.st_ino,
                    nlink,
                    mtime_sec: self.st_mtime,
                    mtime_nsec: self.st_mtime_nsec,
                    ctime_sec: self.st_ctime,
                    ctime_nsec: self.st_ctime_nsec,
                }
            }

            #[inline]
            pub(super) fn to_file_fingerprint(&self) -> std::io::Result<FileFingerprint> {
                let len = u64::try_from(self.st_size).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "negative file size")
                })?;
                Ok(FileFingerprint {
                    dev: self.st_dev,
                    ino: self.st_ino,
                    len,
                    mtime_sec: self.st_mtime,
                    mtime_nsec: self.st_mtime_nsec,
                    ctime_sec: self.st_ctime,
                    ctime_nsec: self.st_ctime_nsec,
                })
            }
        }
    }

    /// Result of a Linux `SYS_newfstatat(..., AT_SYMLINK_NOFOLLOW)` probe
    /// against an already-open directory descriptor.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct LinuxLstat {
        pub(crate) is_file: bool,
        pub(crate) is_dir: bool,
        pub(crate) is_symlink: bool,
        pub(crate) file_fp: Option<FileFingerprint>,
        pub(crate) dir_fp: Option<DirFingerprint>,
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn linux_stat_to_lstat(st: linux_fstat::LinuxStat) -> std::io::Result<LinuxLstat> {
        let is_file = st.is_regular_file();
        let is_dir = st.is_dir();
        let is_symlink = st.is_symlink();
        let file_fp = if is_file {
            Some(st.to_file_fingerprint()?)
        } else {
            None
        };
        let dir_fp = is_dir.then(|| st.to_dir_fingerprint());
        Ok(LinuxLstat {
            is_file,
            is_dir,
            is_symlink,
            file_fp,
            dir_fp,
        })
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn fstatat_nofollow_rel(
        dir_fd: std::os::fd::RawFd,
        rel: &Path,
    ) -> std::io::Result<LinuxLstat> {
        use std::os::unix::ffi::OsStrExt as _;
        let st = linux_fstat::fstatat_nofollow_bytes(dir_fd, rel.as_os_str().as_bytes())?;
        linux_stat_to_lstat(st)
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) const GETDENTS64_SINGLE_SHOT_MIN_HEADROOM: usize =
        linux_fstat::GETDENTS64_SINGLE_SHOT_MIN_HEADROOM;

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn fstatfs_is_single_shot_local_fs(
        fd: std::os::fd::RawFd,
        st_dev: Option<u64>,
    ) -> bool {
        linux_fstat::fstatfs_is_single_shot_local_fs(fd, st_dev)
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn verify_single_shot_local_root(
        root_fd: std::os::fd::RawFd,
        root_path: &Path,
    ) -> bool {
        linux_fstat::verify_single_shot_local_root(root_fd, root_path)
    }

    #[cfg(all(
        test,
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn mountinfo_has_strict_descendant_mount_for_test(
        mountinfo: &[u8],
        root_bytes: &[u8],
    ) -> Option<bool> {
        linux_fstat::mountinfo_has_strict_descendant_mount(mountinfo, root_bytes)
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[derive(Debug, Clone, Copy)]
    enum StampWaveEntry {
        Found(LinuxLstat),
        NotFound,
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    const MAX_STAMP_WAVE_ENTRIES: usize = 1024;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    const MAX_STAMP_WAVE_DIR_FDS: usize = 24;

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    struct StampWaveState {
        active: usize,
        #[cfg(test)]
        test_scopes: Vec<PathBuf>,
        entries: BTreeMap<PathBuf, StampWaveEntry>,
        dir_fds: Vec<(PathBuf, Arc<std::fs::File>)>,
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    static STAMP_WAVE_ACTIVE: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn stamp_wave_state() -> &'static RwLock<StampWaveState> {
        static STATE: RwLock<StampWaveState> = RwLock::new(StampWaveState {
            active: 0,
            #[cfg(test)]
            test_scopes: Vec::new(),
            entries: BTreeMap::new(),
            dir_fds: Vec::new(),
        });
        &STATE
    }

    /// RAII guard for a single-shot read-only recheck verification wave
    /// (`VCI_PLAN_RECHECK=1` on `vci plan` / `vci explain`, or explicit unit
    /// test scopes). Deduplicates repeated non-symlink, non-racy path stamps
    /// and open dir-fds across sibling projects and adapters, and drops all
    /// wave state when the guard leaves scope.
    #[derive(Debug, Default)]
    pub(crate) struct StampWaveGuard {
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        active: bool,
        #[cfg(all(
            test,
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        test_scope: Option<PathBuf>,
    }

    impl StampWaveGuard {
        pub(crate) fn empty() -> Self {
            Self {
                #[cfg(all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                ))]
                active: false,
                #[cfg(all(
                    test,
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                ))]
                test_scope: None,
            }
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    impl Drop for StampWaveGuard {
        fn drop(&mut self) {
            use std::sync::atomic::Ordering;

            if !self.active {
                return;
            }
            if let Ok(mut st) = stamp_wave_state().write() {
                st.active = st.active.saturating_sub(1);
                #[cfg(test)]
                if let Some(scope) = self.test_scope.take() {
                    if let Some(pos) = st.test_scopes.iter().position(|p| *p == scope) {
                        st.test_scopes.remove(pos);
                    }
                    st.entries.retain(|k, _| !k.starts_with(&scope));
                    st.dir_fds.retain(|(k, _)| !k.starts_with(&scope));
                }
                if st.active == 0 {
                    st.entries.clear();
                    st.dir_fds.clear();
                    #[cfg(test)]
                    st.test_scopes.clear();
                }
                STAMP_WAVE_ACTIVE.store(st.active, Ordering::Release);
            }
        }
    }

    /// Enter a scoped recheck stamp wave (refcounted; clears on last guard drop).
    pub(crate) fn enter_stamp_wave() -> StampWaveGuard {
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            use std::sync::atomic::Ordering;

            if let Ok(mut st) = stamp_wave_state().write() {
                st.active = st.active.saturating_add(1);
                STAMP_WAVE_ACTIVE.store(st.active, Ordering::Release);
                return StampWaveGuard {
                    active: true,
                    #[cfg(test)]
                    test_scope: None,
                };
            }
            StampWaveGuard::empty()
        }
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            StampWaveGuard::empty()
        }
    }

    #[cfg(all(
        test,
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn enter_stamp_wave_scoped_for_test(scope: &Path) -> StampWaveGuard {
        use std::sync::atomic::Ordering;

        let norm = normalized_path_cow(scope).into_owned();
        if let Ok(mut st) = stamp_wave_state().write() {
            st.active = st.active.saturating_add(1);
            st.test_scopes.push(norm.clone());
            STAMP_WAVE_ACTIVE.store(st.active, Ordering::Release);
            return StampWaveGuard {
                active: true,
                test_scope: Some(norm),
            };
        }
        StampWaveGuard::empty()
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[inline]
    fn stamp_wave_allows_path(st: &StampWaveState, norm: &Path) -> bool {
        #[cfg(test)]
        {
            st.test_scopes.is_empty() || st.test_scopes.iter().any(|s| norm.starts_with(s))
        }
        #[cfg(not(test))]
        {
            let _ = (st, norm);
            true
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[inline]
    pub(crate) fn stamp_wave_active() -> bool {
        use std::sync::atomic::Ordering;
        STAMP_WAVE_ACTIVE.load(Ordering::Acquire) > 0
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn stamp_wave_lstat_cacheable(st: LinuxLstat, now_sec: i64) -> bool {
        if st.is_symlink {
            return false;
        }
        if st.is_file {
            return st.file_fp.is_some_and(|fp| !fp.is_racy(now_sec));
        }
        if st.is_dir {
            return st.dir_fp.is_some_and(|fp| !fp.is_racy(now_sec));
        }
        false
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn lookup_stamp_wave(path: &Path, now_sec: i64) -> Option<LinuxLstat> {
        if !stamp_wave_active() {
            return None;
        }
        let norm = normalized_path_cow(path);
        let entry = stamp_wave_state().read().ok().and_then(|g| {
            if g.active == 0 || !stamp_wave_allows_path(&g, norm.as_ref()) {
                return None;
            }
            g.entries.get(norm.as_ref()).copied()
        })?;
        match entry {
            StampWaveEntry::Found(st) => stamp_wave_lstat_cacheable(st, now_sec).then_some(st),
            StampWaveEntry::NotFound => None,
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn lookup_stamp_wave_result(
        path: &Path,
        now_sec: i64,
    ) -> Option<std::io::Result<LinuxLstat>> {
        if !stamp_wave_active() {
            return None;
        }
        let norm = normalized_path_cow(path);
        let entry = stamp_wave_state().read().ok().and_then(|g| {
            if g.active == 0 || !stamp_wave_allows_path(&g, norm.as_ref()) {
                return None;
            }
            g.entries.get(norm.as_ref()).copied()
        })?;
        match entry {
            StampWaveEntry::Found(st) => stamp_wave_lstat_cacheable(st, now_sec).then_some(Ok(st)),
            StampWaveEntry::NotFound => {
                Some(Err(std::io::Error::from(std::io::ErrorKind::NotFound)))
            }
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn store_stamp_wave(path: &Path, st: LinuxLstat, now_sec: i64) {
        if !stamp_wave_active() || !stamp_wave_lstat_cacheable(st, now_sec) {
            return;
        }
        let norm = normalized_path_cow(path);
        if let Ok(mut g) = stamp_wave_state().write() {
            if g.active == 0 || !stamp_wave_allows_path(&g, norm.as_ref()) {
                return;
            }
            if g.entries.len() >= MAX_STAMP_WAVE_ENTRIES && !g.entries.contains_key(norm.as_ref()) {
                g.entries.clear();
            }
            g.entries
                .insert(norm.into_owned(), StampWaveEntry::Found(st));
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn store_stamp_wave_not_found(path: &Path) {
        if !stamp_wave_active() {
            return;
        }
        let norm = normalized_path_cow(path);
        if let Ok(mut g) = stamp_wave_state().write() {
            if g.active == 0 || !stamp_wave_allows_path(&g, norm.as_ref()) {
                return;
            }
            if g.entries.len() >= MAX_STAMP_WAVE_ENTRIES && !g.entries.contains_key(norm.as_ref()) {
                g.entries.clear();
            }
            g.entries
                .insert(norm.into_owned(), StampWaveEntry::NotFound);
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn store_stamp_wave_result(
        path: &Path,
        res: &std::io::Result<LinuxLstat>,
        now_sec: i64,
    ) {
        if !stamp_wave_active() {
            return;
        }
        match res {
            Ok(st) => store_stamp_wave(path, *st, now_sec),
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.raw_os_error() == Some(linux_fstat::ENOTDIR) =>
            {
                store_stamp_wave_not_found(path);
            }
            Err(_) => {}
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[derive(Clone)]
    pub(super) enum UvLockWaveDir {
        Absent,
        Parsed(Arc<LockedPackages>),
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    struct UvLockWaveState {
        token: u64,
        root: PathBuf,
        remaining: usize,
        dirs: BTreeMap<PathBuf, UvLockWaveDir>,
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    static UV_LOCK_WAVE_ACTIVE: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn uv_lock_wave_state() -> &'static RwLock<Option<UvLockWaveState>> {
        static STATE: RwLock<Option<UvLockWaveState>> = RwLock::new(None);
        &STATE
    }

    /// Self-expiring pre-execution `uv.lock` wave guard for multi-project
    /// `vci run` / `vci ci` startup.
    ///
    /// Shares non-racy preloaded ancestor directory absence proofs and parsed
    /// lockfiles across the initial `ctx.projects.iter().map(uv_lock_packages)`
    /// burst BEFORE any test process is listed or spawned, then immediately
    /// self-destructs once all `project_count` calls finish (or on `Drop`).
    /// Never consulted by `global::observations` or post-test hashing.
    #[derive(Debug, Default)]
    pub(crate) struct UvLockWaveGuard {
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        token: Option<u64>,
    }

    impl UvLockWaveGuard {
        pub(crate) fn empty() -> Self {
            Self {
                #[cfg(all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                ))]
                token: None,
            }
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    impl Drop for UvLockWaveGuard {
        fn drop(&mut self) {
            use std::sync::atomic::Ordering;

            let Some(token) = self.token.take() else {
                return;
            };
            if let Ok(mut g) = uv_lock_wave_state().write()
                && g.as_ref().is_some_and(|st| st.token == token)
            {
                *g = None;
                UV_LOCK_WAVE_ACTIVE.store(false, Ordering::Release);
            }
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn enter_uv_lock_wave_impl(
        root: &Path,
        project_count: usize,
        absent_dirs: Vec<PathBuf>,
    ) -> UvLockWaveGuard {
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);

        if project_count < 2 {
            return UvLockWaveGuard::empty();
        }
        let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
        let mut dirs = BTreeMap::new();
        for d in absent_dirs {
            dirs.insert(normalized_path_cow(&d).into_owned(), UvLockWaveDir::Absent);
        }
        let norm_root = normalized_path_cow(root).into_owned();
        if let Ok(mut g) = uv_lock_wave_state().write() {
            *g = Some(UvLockWaveState {
                token,
                root: norm_root,
                remaining: project_count,
                dirs,
            });
            UV_LOCK_WAVE_ACTIVE.store(true, Ordering::Release);
            return UvLockWaveGuard { token: Some(token) };
        }
        UvLockWaveGuard::empty()
    }

    /// Arm a self-expiring pre-execution `uv.lock` wave for a multi-project
    /// `Ctx` in production (`vci run` / `vci ci`). Disabled in `#[cfg(test)]`
    /// unless explicitly entered via `enter_uv_lock_wave_for_test`.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn enter_uv_lock_wave(
        root: &Path,
        project_count: usize,
        absent_dirs: Vec<PathBuf>,
    ) -> UvLockWaveGuard {
        #[cfg(test)]
        {
            let _ = (root, project_count, absent_dirs);
            UvLockWaveGuard::empty()
        }
        #[cfg(not(test))]
        {
            enter_uv_lock_wave_impl(root, project_count, absent_dirs)
        }
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    pub(crate) fn enter_uv_lock_wave(
        _root: &Path,
        _project_count: usize,
        _absent_dirs: Vec<PathBuf>,
    ) -> UvLockWaveGuard {
        UvLockWaveGuard::empty()
    }

    #[cfg(all(
        test,
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn enter_uv_lock_wave_for_test(
        root: &Path,
        project_count: usize,
        absent_dirs: Vec<PathBuf>,
    ) -> UvLockWaveGuard {
        enter_uv_lock_wave_impl(root, project_count, absent_dirs)
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn begin_uv_lock_wave_call(repo_root: &Path) -> bool {
        use std::sync::atomic::Ordering;

        if !UV_LOCK_WAVE_ACTIVE.load(Ordering::Acquire) {
            return false;
        }
        let norm_root = normalized_path_cow(repo_root);
        uv_lock_wave_state().read().ok().is_some_and(|g| {
            g.as_ref()
                .is_some_and(|st| st.remaining > 0 && st.root == norm_root.as_ref())
        })
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn lookup_uv_lock_wave_dir(dir: &Path) -> Option<UvLockWaveDir> {
        use std::sync::atomic::Ordering;

        if !UV_LOCK_WAVE_ACTIVE.load(Ordering::Acquire) {
            return None;
        }
        let norm = normalized_path_cow(dir);
        uv_lock_wave_state()
            .read()
            .ok()
            .and_then(|g| g.as_ref()?.dirs.get(norm.as_ref()).cloned())
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn store_uv_lock_wave_absent(dir: &Path) {
        use std::sync::atomic::Ordering;

        if !UV_LOCK_WAVE_ACTIVE.load(Ordering::Acquire) {
            return;
        }
        let norm = normalized_path_cow(dir);
        if let Ok(mut g) = uv_lock_wave_state().write()
            && let Some(st) = g.as_mut()
            && st.remaining > 0
            && st.dirs.len() < 64
        {
            st.dirs
                .entry(norm.into_owned())
                .or_insert(UvLockWaveDir::Absent);
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn store_uv_lock_wave_parsed(dir: &Path, pkgs: &Arc<LockedPackages>) {
        use std::sync::atomic::Ordering;

        if !UV_LOCK_WAVE_ACTIVE.load(Ordering::Acquire) {
            return;
        }
        let norm = normalized_path_cow(dir);
        if let Ok(mut g) = uv_lock_wave_state().write()
            && let Some(st) = g.as_mut()
            && st.remaining > 0
            && st.dirs.len() < 64
        {
            st.dirs
                .insert(norm.into_owned(), UvLockWaveDir::Parsed(Arc::clone(pkgs)));
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn finish_uv_lock_wave_call() {
        use std::sync::atomic::Ordering;

        if !UV_LOCK_WAVE_ACTIVE.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut g) = uv_lock_wave_state().write()
            && let Some(st) = g.as_mut()
        {
            st.remaining = st.remaining.saturating_sub(1);
            if st.remaining == 0 {
                *g = None;
                UV_LOCK_WAVE_ACTIVE.store(false, Ordering::Release);
            }
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn is_uv_lock_live_cached(path: &Path) -> bool {
        let norm = normalized_path_cow(path);
        uv_lock_cache()
            .read()
            .ok()
            .is_some_and(|g| g.get(norm.as_ref()).is_some_and(|e| e.live_fp.is_some()))
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn store_stamp_wave_dir_fp(path: &Path, fp: DirFingerprint, now_sec: i64) {
        if !stamp_wave_active() || fp.is_racy(now_sec) {
            return;
        }
        store_stamp_wave(
            path,
            LinuxLstat {
                is_file: false,
                is_dir: true,
                is_symlink: false,
                file_fp: None,
                dir_fp: Some(fp),
            },
            now_sec,
        );
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn store_stamp_wave_file_fp(path: &Path, fp: FileFingerprint, now_sec: i64) {
        if !stamp_wave_active() || fp.is_racy(now_sec) {
            return;
        }
        store_stamp_wave(
            path,
            LinuxLstat {
                is_file: true,
                is_dir: false,
                is_symlink: false,
                file_fp: Some(fp),
                dir_fp: None,
            },
            now_sec,
        );
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn record_stamp_wave_dir_fd(dir: &Path, fd: &Arc<std::fs::File>) {
        if !stamp_wave_active() {
            return;
        }
        let norm = normalized_path_cow(dir);
        if let Ok(mut g) = stamp_wave_state().write() {
            if g.active == 0 || !stamp_wave_allows_path(&g, norm.as_ref()) {
                return;
            }
            if let Some((_, existing)) = g
                .dir_fds
                .iter_mut()
                .find(|(p, _)| p.as_path() == norm.as_ref())
            {
                *existing = Arc::clone(fd);
                return;
            }
            if g.dir_fds.len() >= MAX_STAMP_WAVE_DIR_FDS {
                return;
            }
            g.dir_fds.push((norm.into_owned(), Arc::clone(fd)));
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn lookup_stamp_wave_dir_fd(dir: &Path) -> Option<Arc<std::fs::File>> {
        if !stamp_wave_active() {
            return None;
        }
        let norm = normalized_path_cow(dir);
        stamp_wave_state().read().ok().and_then(|g| {
            if g.active == 0 || !stamp_wave_allows_path(&g, norm.as_ref()) {
                return None;
            }
            g.dir_fds
                .iter()
                .find(|(p, _)| p.as_path() == norm.as_ref())
                .map(|(_, f)| Arc::clone(f))
        })
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn clean_rel_under_dir<'a>(dir: &Path, abs: &'a Path) -> Option<&'a Path> {
        let rel = abs.strip_prefix(dir).ok()?;
        let mut has_normal = false;
        for comp in rel.components() {
            match comp {
                std::path::Component::Normal(_) => has_normal = true,
                std::path::Component::CurDir
                | std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_) => return None,
            }
        }
        has_normal.then_some(rel)
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn lookup_best_stamp_wave_dir_fd<'a>(
        abs: &'a Path,
        stop_at: Option<&Path>,
    ) -> Option<(usize, Arc<std::fs::File>, &'a Path)> {
        if !stamp_wave_active() {
            return None;
        }
        let norm = normalized_path_cow(abs);
        let g = stamp_wave_state().read().ok()?;
        if g.active == 0 || !stamp_wave_allows_path(&g, norm.as_ref()) {
            return None;
        }
        let mut best: Option<(usize, Arc<std::fs::File>, &'a Path)> = None;
        for (dir, fd) in &g.dir_fds {
            if let Some(stop) = stop_at
                && !dir.starts_with(stop)
            {
                continue;
            }
            let Some(rel) = clean_rel_under_dir(dir, abs) else {
                continue;
            };
            let dlen = dir.as_os_str().len();
            if best.as_ref().is_none_or(|(blen, _, _)| dlen > *blen) {
                best = Some((dlen, Arc::clone(fd), rel));
            }
        }
        best
    }

    /// Zero-`statx` Linux `lstat(path)` via `SYS_newfstatat`: tries any active
    /// recheck stamp wave and cached open directory fd first (sharing
    /// snapshot-mode lstat proofs when active), then falls back to
    /// `SYS_newfstatat(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW)`.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn lstat_nofollow_path(path: &Path) -> std::io::Result<LinuxLstat> {
        use std::os::unix::ffi::OsStrExt as _;

        let snapshot_mode = crate::global::readonly_plan_snapshot_mode();
        if !snapshot_mode
            && stamp_wave_active()
            && let Some(cached) = lookup_stamp_wave_result(path, now_unix_secs())
        {
            return cached;
        }
        if let Some(res) = crate::global::lstat_under_cached_dir_fd(path) {
            return res;
        }
        if snapshot_mode && let Some(cached) = crate::global::lookup_lstat_snapshot(path) {
            return cached;
        }
        let res =
            linux_fstat::fstatat_nofollow_bytes(linux_fstat::AT_FDCWD, path.as_os_str().as_bytes())
                .and_then(linux_stat_to_lstat);
        if snapshot_mode {
            crate::global::store_lstat_snapshot(path, &res);
        } else if stamp_wave_active() {
            store_stamp_wave_result(path, &res, now_unix_secs());
        }
        res
    }

    /// Zero-`statx` Linux `stat(path)` (following symlinks) via
    /// `SYS_newfstatat(AT_FDCWD, path, 0)`.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn stat_follow_path(path: &Path) -> std::io::Result<LinuxLstat> {
        use std::os::unix::ffi::OsStrExt as _;

        let st = linux_fstat::fstatat_bytes(linux_fstat::AT_FDCWD, path.as_os_str().as_bytes(), 0)?;
        linux_stat_to_lstat(st)
    }

    /// Open `path` (following symlinks) and read as UTF-8 with a 32 KiB stack
    /// `pread64` — zero `statx` syscalls, and zero `fstat(fd)` syscalls for
    /// non-empty regular files `< 32 KiB`. Falls back to `fstat(fd)` for
    /// `first_n == 0` (to distinguish empty regular files from `/dev/null`) and
    /// `first_n == 32 KiB` (to reject non-regular streams like `/dev/zero` and
    /// size the tail read). Returns `Ok(None)` when `path` does not exist or is
    /// not a regular file, and preserves `EACCES` errors when `path` resolves
    /// to an unreadable regular file (matching `path.is_file()` +
    /// `std::fs::read_to_string`).
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn read_regular_file_if_file_fstat(path: &Path) -> std::io::Result<Option<String>> {
        use std::mem::MaybeUninit;
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let f = match crate::global::open_file_nofollow_under_cached_dir_fd(path) {
            Some(Ok(f)) => f,
            Some(Err(e)) if e.raw_os_error() == Some(linux_fstat::ELOOP) => {
                match std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(linux_fstat::OPEN_NONBLOCK_CLOEXEC)
                    .open(path)
                {
                    Ok(f) => f,
                    Err(e)
                        if matches!(
                            e.raw_os_error(),
                            Some(linux_fstat::ENOENT | linux_fstat::ENOTDIR | linux_fstat::ELOOP)
                        ) =>
                    {
                        return Ok(None);
                    }
                    Err(e) if e.raw_os_error() == Some(linux_fstat::EACCES) => {
                        return match stat_follow_path(path) {
                            Ok(st) if st.is_file => Err(e),
                            _ => Ok(None),
                        };
                    }
                    Err(e) => return Err(e),
                }
            }
            Some(Err(e))
                if matches!(
                    e.raw_os_error(),
                    Some(linux_fstat::ENOENT | linux_fstat::ENOTDIR)
                ) =>
            {
                return Ok(None);
            }
            Some(Err(e)) if e.raw_os_error() == Some(linux_fstat::EACCES) => {
                return match stat_follow_path(path) {
                    Ok(st) if st.is_file => Err(e),
                    _ => Ok(None),
                };
            }
            Some(Err(e)) => return Err(e),
            None => match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(linux_fstat::OPEN_NONBLOCK_CLOEXEC)
                .open(path)
            {
                Ok(f) => f,
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(linux_fstat::ENOENT | linux_fstat::ENOTDIR | linux_fstat::ELOOP)
                    ) =>
                {
                    return Ok(None);
                }
                Err(e) if e.raw_os_error() == Some(linux_fstat::EACCES) => {
                    return match stat_follow_path(path) {
                        Ok(st) if st.is_file => Err(e),
                        _ => Ok(None),
                    };
                }
                Err(e) => return Err(e),
            },
        };
        let fd = f.as_raw_fd();
        let mut stack = MaybeUninit::<[u8; linux_fstat::SMALL_FILE_PREAD_STACK_CAP]>::uninit();
        let buf_ptr = stack.as_mut_ptr().cast::<u8>();

        let first_n = match linux_fstat::pread64_fd(
            fd,
            buf_ptr,
            linux_fstat::SMALL_FILE_PREAD_STACK_CAP,
            0,
        ) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(linux_fstat::EISDIR | linux_fstat::ESPIPE)
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e),
        };

        if first_n == 0 {
            let st = linux_fstat::fstat_fd(fd)?;
            return Ok(st.is_regular_file().then(String::new));
        }

        if first_n < linux_fstat::SMALL_FILE_PREAD_STACK_CAP {
            // SAFETY: `pread64` initialized `stack[..first_n]`.
            let slice = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), first_n) };
            let s = std::str::from_utf8(slice)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            return Ok(Some(s.to_owned()));
        }

        let st = linux_fstat::fstat_fd(fd)?;
        if !st.is_regular_file() {
            return Ok(None);
        }
        let expected = usize::try_from(st.size_u64()).ok();
        let cap = expected.unwrap_or(first_n).clamp(first_n, 16 * 1024 * 1024);
        let mut out = Vec::with_capacity(cap.saturating_add(1));
        // SAFETY: `pread64` initialized `stack[..first_n]`.
        let slice = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), first_n) };
        out.extend_from_slice(slice);
        let mut off = i64::try_from(first_n).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "file offset overflow")
        })?;
        loop {
            if out.len() == out.capacity() {
                let grow = out.capacity().max(linux_fstat::SMALL_FILE_PREAD_STACK_CAP);
                out.reserve(grow);
            }
            let spare = out.spare_capacity_mut();
            let req = spare.len();
            let n = linux_fstat::pread64_fd(fd, spare.as_mut_ptr().cast::<u8>(), req, off)?;
            if n == 0 {
                break;
            }
            let new_len = out.len().checked_add(n).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "file size overflow")
            })?;
            // SAFETY: `pread64` initialized `n` bytes at `spare[..n]` and `new_len <= out.capacity()`.
            unsafe { out.set_len(new_len) };
            if expected == Some(new_len) && n < req {
                break;
            }
            let step = i64::try_from(n).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "file offset overflow")
            })?;
            off = off.checked_add(step).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "file offset overflow")
            })?;
        }
        String::from_utf8(out)
            .map(Some)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    /// Open `file` (following symlinks), inspect `fstat(fd)` (zero `statx` on
    /// Linux), and read UTF-8 text. Returns `(is_regular_file, open_fp, text)`.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn read_file_to_string_fp(
        file: &Path,
    ) -> std::io::Result<(bool, FileFingerprint, String)> {
        use std::os::fd::AsRawFd as _;

        let mut f = match crate::global::open_file_nofollow_under_cached_dir_fd(file) {
            Some(Ok(f)) => f,
            Some(Err(e)) if e.raw_os_error() == Some(linux_fstat::ELOOP) => {
                std::fs::File::open(file)?
            }
            Some(Err(e)) => return Err(e),
            None => std::fs::File::open(file)?,
        };
        let st = linux_fstat::fstat_fd(f.as_raw_fd())?;
        let is_file = st.is_regular_file();
        let fp = st.to_file_fingerprint()?;
        let text = read_open_file_with_len(&mut f, fp.len)?;
        Ok((is_file, fp, text))
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    pub(crate) fn read_file_to_string_fp(
        file: &Path,
    ) -> std::io::Result<(bool, FileFingerprint, String)> {
        let (meta, text) = read_file_to_string_sized(file)?;
        Ok((
            meta.file_type().is_file(),
            FileFingerprint::from_meta(&meta),
            text,
        ))
    }

    /// Probe `path` as a regular file (following symlinks when `lstat` finds a
    /// symlink), returning `(is_symlink, FileFingerprint)` without `statx` on
    /// Linux.
    fn stat_regular_file_fp(path: &Path) -> Option<(bool, FileFingerprint)> {
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            let st = lstat_nofollow_path(path).ok()?;
            if st.is_symlink {
                let target = stat_follow_path(path).ok()?;
                return target
                    .is_file
                    .then_some(target.file_fp?)
                    .map(|fp| (true, fp));
            }
            st.is_file.then_some(st.file_fp?).map(|fp| (false, fp))
        }
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            let lmeta = std::fs::symlink_metadata(path).ok()?;
            if lmeta.file_type().is_symlink() {
                let meta = std::fs::metadata(path).ok()?;
                meta.file_type()
                    .is_file()
                    .then(|| (true, FileFingerprint::from_meta(&meta)))
            } else if lmeta.file_type().is_file() {
                Some((false, FileFingerprint::from_meta(&lmeta)))
            } else {
                None
            }
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn openat_dir_nofollow_rel(
        dir_fd: std::os::fd::RawFd,
        rel: &Path,
    ) -> std::io::Result<std::fs::File> {
        use std::os::unix::ffi::OsStrExt as _;
        linux_fstat::openat_bytes(
            dir_fd,
            rel.as_os_str().as_bytes(),
            linux_fstat::OPEN_DIR_NOFOLLOW_NONBLOCK_CLOEXEC,
        )
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn openat_file_nofollow_rel(
        dir_fd: std::os::fd::RawFd,
        rel: &Path,
    ) -> std::io::Result<std::fs::File> {
        use std::os::unix::ffi::OsStrExt as _;
        linux_fstat::openat_bytes(
            dir_fd,
            rel.as_os_str().as_bytes(),
            linux_fstat::OPEN_NOFOLLOW_NONBLOCK_CLOEXEC,
        )
    }

    /// Stat-free 32 KiB uninitialized stack `pread64` reader for small regular
    /// files (follows symlinks like `std::fs::read`).
    ///
    /// For `0 <= n < 32 KiB`, returns in 3 syscalls (`openat + pread64 + close`)
    /// with zero `statx` / `fstat` and zero trailing EOF `read`. Falls back to
    /// `fstat` + `pread64` tail loop only when `n == 32 KiB` (exact 32 KiB or
    /// `> 32 KiB` files), and to `std::fs::read` for non-seekable / non-regular
    /// files.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[inline(never)]
    pub(crate) fn read_file_bytes_no_stat(file: &Path) -> std::io::Result<Vec<u8>> {
        use std::mem::MaybeUninit;
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        if crate::global::readonly_plan_snapshot_mode() {
            let norm = normalized_path_cow(file);
            if let Some((_, text)) = lookup_shared_utf8_snapshot_entry(norm.as_ref()) {
                return Ok(text.as_bytes().to_vec());
            }
        } else if stamp_wave_active() {
            let norm = normalized_path_cow(file);
            if let Some(hit) = lookup_stamp_wave_result(file, now_unix_secs()) {
                match hit {
                    Ok(st) if st.is_file && !st.is_symlink => {
                        if let Some(fp) = st.file_fp
                            && let Some(text) = lookup_shared_utf8_with_fp(norm.as_ref(), fp)
                        {
                            return Ok(text.as_bytes().to_vec());
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
            }
        }

        let f = match crate::global::open_file_nofollow_under_cached_dir_fd(file) {
            Some(Ok(f)) => f,
            Some(Err(e)) if e.raw_os_error() == Some(linux_fstat::ELOOP) => {
                std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(linux_fstat::OPEN_NONBLOCK_CLOEXEC)
                    .open(file)?
            }
            Some(Err(e)) => return Err(e),
            None => std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(linux_fstat::OPEN_NONBLOCK_CLOEXEC)
                .open(file)?,
        };
        let fd = f.as_raw_fd();
        let mut stack = MaybeUninit::<[u8; linux_fstat::SMALL_FILE_PREAD_STACK_CAP]>::uninit();
        let buf_ptr = stack.as_mut_ptr().cast::<u8>();

        let first_n = match linux_fstat::pread64_fd(
            fd,
            buf_ptr,
            linux_fstat::SMALL_FILE_PREAD_STACK_CAP,
            0,
        ) {
            Ok(n) => n,
            Err(e) if e.raw_os_error() == Some(linux_fstat::ESPIPE) => {
                drop(f);
                return std::fs::read(file);
            }
            Err(e) => return Err(e),
        };

        if first_n < linux_fstat::SMALL_FILE_PREAD_STACK_CAP {
            if first_n == 0 {
                return Ok(Vec::new());
            }
            // SAFETY: `pread64` initialized `stack[..first_n]`.
            let slice = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), first_n) };
            return Ok(slice.to_vec());
        }

        let st = linux_fstat::fstat_fd(fd)?;
        if !st.is_regular_file() {
            drop(f);
            return std::fs::read(file);
        }
        let st_size = st.size_u64();
        let expected = usize::try_from(st_size).ok();
        let cap = expected.unwrap_or(first_n).clamp(first_n, 16 * 1024 * 1024);
        let mut out = Vec::with_capacity(cap.saturating_add(1));
        // SAFETY: `pread64` initialized `stack[..first_n]`.
        let slice = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), first_n) };
        out.extend_from_slice(slice);
        let mut off = i64::try_from(first_n).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "file offset overflow")
        })?;
        loop {
            if out.len() == out.capacity() {
                let grow = out.capacity().max(linux_fstat::SMALL_FILE_PREAD_STACK_CAP);
                out.reserve(grow);
            }
            let spare = out.spare_capacity_mut();
            let req = spare.len();
            let n = linux_fstat::pread64_fd(fd, spare.as_mut_ptr().cast::<u8>(), req, off)?;
            if n == 0 {
                return Ok(out);
            }
            let new_len = out.len().checked_add(n).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "file size overflow")
            })?;
            // SAFETY: `pread64` initialized `n` bytes at `spare[..n]` and `new_len <= out.capacity()`.
            unsafe { out.set_len(new_len) };
            if expected == Some(new_len) && n < req {
                return Ok(out);
            }
            let step = i64::try_from(n).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "file offset overflow")
            })?;
            off = off.checked_add(step).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "file offset overflow")
            })?;
        }
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    pub(crate) fn read_file_bytes_no_stat(file: &Path) -> std::io::Result<Vec<u8>> {
        std::fs::read(file)
    }

    pub(crate) fn read_file_to_string_no_stat(file: &Path) -> std::io::Result<String> {
        read_file_to_string_no_stat_mode(file, crate::global::readonly_plan_snapshot_mode())
    }

    pub(crate) fn read_file_to_string_no_stat_mode(
        file: &Path,
        snapshot_mode: bool,
    ) -> std::io::Result<String> {
        if snapshot_mode {
            let norm = normalized_path_cow(file);
            if let Some((_, text)) = lookup_shared_utf8_snapshot_entry(norm.as_ref()) {
                return Ok((*text).to_owned());
            }
            match read_regular_file_direct_no_stat(file) {
                Ok(text) => {
                    store_shared_utf8_snapshot_no_fp(norm.as_ref(), Arc::from(text.as_str()));
                    return Ok(text);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(e),
                Err(_) => {}
            }
        }
        let bytes = read_file_bytes_no_stat(file)?;
        String::from_utf8(bytes)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    /// Direct non-blocking, no-follow `openat(O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)`
    /// with a 32 KiB uninitialized stack `pread64` for snapshot-mode readers
    /// that do not need a [`FileFingerprint`].
    ///
    /// For regular files `< 32 KiB`, returns in 3 syscalls (`openat + pread64 + close`)
    /// with zero `fstat`/`statx`. Rejects symlinks (`ELOOP`) and non-seekable /
    /// directory descriptors (`EISDIR`/`ESPIPE`) fail-closed; only calls `fstat`
    /// when `first_n == 32 KiB` to size the tail read and verify `S_IFREG`.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[inline(never)]
    pub(crate) fn read_regular_file_direct_no_stat(file: &Path) -> std::io::Result<String> {
        use std::mem::MaybeUninit;
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let f = match crate::global::open_file_nofollow_under_cached_dir_fd(file) {
            Some(res) => res?,
            None => std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(linux_fstat::OPEN_NOFOLLOW_NONBLOCK_CLOEXEC)
                .open(file)?,
        };
        let fd = f.as_raw_fd();
        let mut stack = MaybeUninit::<[u8; linux_fstat::SMALL_FILE_PREAD_STACK_CAP]>::uninit();
        let buf_ptr = stack.as_mut_ptr().cast::<u8>();

        let first_n = match linux_fstat::pread64_fd(
            fd,
            buf_ptr,
            linux_fstat::SMALL_FILE_PREAD_STACK_CAP,
            0,
        ) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(linux_fstat::EISDIR | linux_fstat::ESPIPE)
                ) =>
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "not a regular file",
                ));
            }
            Err(e) => return Err(e),
        };
        if first_n < linux_fstat::SMALL_FILE_PREAD_STACK_CAP {
            let mut out = Vec::with_capacity(first_n);
            // SAFETY: `pread64` initialized `stack[..first_n]`.
            let slice = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), first_n) };
            out.extend_from_slice(slice);
            return String::from_utf8(out)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e));
        }

        let st = linux_fstat::fstat_fd(fd)?;
        if !st.is_regular_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        let st_size = st.size_u64();
        let expected = usize::try_from(st_size).ok();
        let cap = expected.unwrap_or(first_n).clamp(first_n, 16 * 1024 * 1024);
        let mut out = Vec::with_capacity(cap.saturating_add(1));
        // SAFETY: `pread64` initialized `stack[..first_n]`.
        let slice = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), first_n) };
        out.extend_from_slice(slice);
        let mut off = i64::try_from(first_n).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "file offset overflow")
        })?;
        loop {
            if out.len() == out.capacity() {
                let grow = out.capacity().max(linux_fstat::SMALL_FILE_PREAD_STACK_CAP);
                out.reserve(grow);
            }
            let spare = out.spare_capacity_mut();
            let req = spare.len();
            let n = linux_fstat::pread64_fd(fd, spare.as_mut_ptr().cast::<u8>(), req, off)?;
            if n == 0 {
                break;
            }
            let new_len = out.len().checked_add(n).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "file size overflow")
            })?;
            // SAFETY: `pread64` initialized `n` bytes at `spare[..n]` and `new_len <= out.capacity()`.
            unsafe { out.set_len(new_len) };
            if expected == Some(new_len) && n < req {
                break;
            }
            let step = i64::try_from(n).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "file offset overflow")
            })?;
            off = off.checked_add(step).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "file offset overflow")
            })?;
        }
        String::from_utf8(out).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    pub(crate) fn read_regular_file_direct_no_stat(file: &Path) -> std::io::Result<String> {
        read_regular_file_direct_fp(file).map(|(_, text)| text)
    }

    /// Direct non-blocking, no-follow `openat(O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)`
    /// followed by `fstat(fd)` and read for a non-symlink regular file, returning
    /// its [`FileFingerprint`] without calling `statx`. Rejects symlinks (`ELOOP`)
    /// and non-regular files (directories, FIFOs, sockets, devices) fail-closed
    /// without blocking.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[inline(never)]
    pub(crate) fn read_regular_file_direct_fp(
        file: &Path,
    ) -> std::io::Result<(FileFingerprint, String)> {
        read_regular_file_direct_with_pre_stat(file, None)
    }

    /// Direct non-blocking, no-follow open + read for a regular file, reusing
    /// an already-obtained non-symlink `pre_fp` (`len < 32 KiB`) to skip
    /// `fstat(fd)` when the single 32 KiB `pread64` matches `pre_fp.len`
    /// exactly. Falls back fail-closed to `fstat(fd)` on any size drift or
    /// `>= 32 KiB` file.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[inline(never)]
    pub(crate) fn read_regular_file_direct_with_pre_stat(
        file: &Path,
        pre_fp: Option<FileFingerprint>,
    ) -> std::io::Result<(FileFingerprint, String)> {
        use std::mem::MaybeUninit;
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let mut f = match crate::global::open_file_nofollow_under_cached_dir_fd(file) {
            Some(res) => res?,
            None => std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(linux_fstat::OPEN_NOFOLLOW_NONBLOCK_CLOEXEC)
                .open(file)?,
        };
        if let Some(hint_fp) = pre_fp
            && hint_fp.len < linux_fstat::SMALL_FILE_PREAD_STACK_CAP as u64
        {
            let fd = f.as_raw_fd();
            let mut stack = MaybeUninit::<[u8; linux_fstat::SMALL_FILE_PREAD_STACK_CAP]>::uninit();
            let buf_ptr = stack.as_mut_ptr().cast::<u8>();
            let first_n = match linux_fstat::pread64_fd(
                fd,
                buf_ptr,
                linux_fstat::SMALL_FILE_PREAD_STACK_CAP,
                0,
            ) {
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(linux_fstat::EISDIR | linux_fstat::ESPIPE)
                    ) =>
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "not a regular file",
                    ));
                }
                Err(e) => return Err(e),
            };
            if first_n < linux_fstat::SMALL_FILE_PREAD_STACK_CAP
                && u64::try_from(first_n).ok() == Some(hint_fp.len)
            {
                // SAFETY: `pread64` initialized `stack[..first_n]`.
                let slice = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), first_n) };
                let text = std::str::from_utf8(slice)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
                    .to_owned();
                if stamp_wave_active() {
                    store_stamp_wave_file_fp(file, hint_fp, now_unix_secs());
                }
                if file.file_name() == Some(std::ffi::OsStr::new(crate::config::CONFIG_FILE)) {
                    crate::config::record_working_tree_toml(file, hint_fp, &text);
                }
                return Ok((hint_fp, text));
            }
        }
        let st = linux_fstat::fstat_fd(f.as_raw_fd())?;
        if !st.is_regular_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        let fp = st.to_file_fingerprint()?;
        let text = read_open_file_with_len(&mut f, fp.len)?;
        if stamp_wave_active() {
            store_stamp_wave_file_fp(file, fp, now_unix_secs());
        }
        if file.file_name() == Some(std::ffi::OsStr::new(crate::config::CONFIG_FILE)) {
            crate::config::record_working_tree_toml(file, fp, &text);
        }
        Ok((fp, text))
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    #[inline(never)]
    pub(crate) fn read_regular_file_direct_with_pre_stat(
        file: &Path,
        _pre_fp: Option<FileFingerprint>,
    ) -> std::io::Result<(FileFingerprint, String)> {
        read_regular_file_direct_fp(file)
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    #[inline(never)]
    pub(crate) fn read_regular_file_direct_fp(
        file: &Path,
    ) -> std::io::Result<(FileFingerprint, String)> {
        let (meta, text) = read_regular_file_direct(file)?;
        let fp = FileFingerprint::from_meta(&meta);
        if file.file_name() == Some(std::ffi::OsStr::new(crate::config::CONFIG_FILE)) {
            crate::config::record_working_tree_toml(file, fp, &text);
        }
        Ok((fp, text))
    }

    /// Direct non-blocking, no-follow open + `fstat` + read for a non-symlink
    /// regular file without a preceding `statx(path)` syscall. Rejects
    /// symlinks (`ELOOP`) and non-regular files (e.g. FIFOs or directories)
    /// without blocking.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[inline(never)]
    pub(crate) fn read_regular_file_direct(
        file: &Path,
    ) -> std::io::Result<(std::fs::Metadata, String)> {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(linux_fstat::OPEN_NOFOLLOW_NONBLOCK_CLOEXEC)
            .open(file)?;
        let meta = f.metadata()?;
        if !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        read_open_file_with_meta(&mut f, meta)
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    #[inline(never)]
    pub(crate) fn read_regular_file_direct(
        file: &Path,
    ) -> std::io::Result<(std::fs::Metadata, String)> {
        let lmeta = std::fs::symlink_metadata(file)?;
        if !lmeta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        read_file_to_string_sized(file)
    }

    /// Look up a stat-validated UTF-8 buffer for `(path, fp)` from the shared
    /// `vci-cli` cache first, falling back to `VitestAdapter`'s in-process
    /// `shared_fs_bridge` (zero disk syscalls on hit).
    pub(crate) fn lookup_shared_utf8_with_fp(path: &Path, fp: FileFingerprint) -> Option<Arc<str>> {
        let norm = normalized_path_cow(path);
        if let Some(hit) = shared_utf8_cache().read().ok().and_then(|g| {
            g.get(norm.as_ref())
                .filter(|e| e.live_fp == Some(fp))
                .and_then(|e| e.text.as_ref().map(Arc::clone))
        }) {
            return Some(hit);
        }
        vci_adapter::VitestAdapter::lookup_cached_utf8_if_stat_matches(
            norm.as_ref(),
            fp.dev,
            fp.ino,
            fp.len,
            fp.mtime_sec,
            fp.mtime_nsec,
            fp.ctime_sec,
            fp.ctime_nsec,
        )
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn fstat_dir_fp(fd: std::os::fd::RawFd) -> Option<DirFingerprint> {
        let st = linux_fstat::fstat_fd(fd).ok()?;
        st.is_dir().then(|| st.to_dir_fingerprint())
    }

    fn lookup_shared_utf8_snapshot_state(
        norm: &Path,
    ) -> Option<Option<(Option<FileFingerprint>, Arc<str>)>> {
        shared_utf8_cache().read().ok().and_then(|g| {
            g.get(norm)
                .map(|e| e.text.as_ref().map(|t| (e.live_fp, Arc::clone(t))))
        })
    }

    fn lookup_shared_utf8_snapshot_entry(
        norm: &Path,
    ) -> Option<(Option<FileFingerprint>, Arc<str>)> {
        lookup_shared_utf8_snapshot_state(norm).flatten()
    }

    pub(crate) fn lookup_shared_utf8_snapshot(
        path: &Path,
    ) -> Option<(Option<FileFingerprint>, Arc<str>)> {
        let norm = normalized_path_cow(path);
        lookup_shared_utf8_snapshot_entry(norm.as_ref())
    }

    pub(crate) fn has_shared_utf8_entry(path: &Path) -> bool {
        let norm = normalized_path_cow(path);
        shared_utf8_cache()
            .read()
            .ok()
            .is_some_and(|g| g.contains_key(norm.as_ref()))
    }

    pub(crate) fn store_shared_utf8(
        path: &Path,
        fp: FileFingerprint,
        text: Arc<str>,
        now_sec: i64,
    ) {
        store_shared_utf8_mode(path, fp, text, now_sec, false);
    }

    pub(crate) fn store_shared_utf8_mode(
        path: &Path,
        fp: FileFingerprint,
        text: Arc<str>,
        now_sec: i64,
        snapshot_mode: bool,
    ) {
        let norm = normalized_path_cow(path);
        if text.len() > MAX_SHARED_UTF8_BYTES {
            evict_if_present(shared_utf8_cache(), norm.as_ref());
            return;
        }
        let live_fp = if !fp.is_racy(now_sec) {
            Some(fp)
        } else if snapshot_mode {
            None
        } else {
            evict_if_present(shared_utf8_cache(), norm.as_ref());
            return;
        };
        if let Ok(mut g) = shared_utf8_cache().write() {
            if g.len() >= MAX_SHARED_UTF8_ENTRIES && !g.contains_key(norm.as_ref()) {
                g.clear();
            }
            g.insert(
                norm.into_owned(),
                SharedUtf8Entry {
                    live_fp,
                    text: Some(text),
                },
            );
        }
    }

    pub(crate) fn store_shared_utf8_snapshot_no_fp(path: &Path, text: Arc<str>) {
        let norm = normalized_path_cow(path);
        if text.len() > MAX_SHARED_UTF8_BYTES {
            evict_if_present(shared_utf8_cache(), norm.as_ref());
            return;
        }
        if let Ok(mut g) = shared_utf8_cache().write() {
            if g.len() >= MAX_SHARED_UTF8_ENTRIES && !g.contains_key(norm.as_ref()) {
                g.clear();
            }
            g.insert(
                norm.into_owned(),
                SharedUtf8Entry {
                    live_fp: None,
                    text: Some(text),
                },
            );
        }
    }

    fn store_shared_utf8_snapshot_missing(norm: &Path) {
        if let Ok(mut g) = shared_utf8_cache().write() {
            if g.len() >= MAX_SHARED_UTF8_ENTRIES && !g.contains_key(norm) {
                g.clear();
            }
            g.insert(
                norm.to_path_buf(),
                SharedUtf8Entry {
                    live_fp: None,
                    text: None,
                },
            );
        }
    }

    pub(crate) fn evict_shared_utf8(path: &Path) {
        let norm = normalized_path_cow(path);
        evict_if_present(shared_utf8_cache(), norm.as_ref());
    }

    /// Read `path` as UTF-8 through the stat-validated shared cache (and
    /// `VitestAdapter`'s bridge), failing closed when the file's timestamps are
    /// within the racy window or changed between `stat` and `fstat`.
    pub(crate) fn read_utf8_cached(path: &Path) -> std::io::Result<Arc<str>> {
        read_utf8_cached_mode(
            path,
            now_unix_secs(),
            crate::global::readonly_plan_snapshot_mode(),
        )
    }

    #[cfg(test)]
    pub(crate) fn read_utf8_cached_at(path: &Path, now_sec: i64) -> std::io::Result<Arc<str>> {
        read_utf8_cached_mode(path, now_sec, false)
    }

    pub(crate) fn read_utf8_cached_mode(
        path: &Path,
        now_sec: i64,
        snapshot_mode: bool,
    ) -> std::io::Result<Arc<str>> {
        let norm = normalized_path_cow(path);
        if snapshot_mode {
            let lookup_plan =
                || lookup_shared_utf8_snapshot_entry(norm.as_ref()).map(|(_, text)| Some(text));
            if let Some(Some(hit)) = lookup_plan() {
                return Ok(hit);
            }
            let mut load_err: Option<std::io::Error> = None;
            let res = plan_shared_utf8_sf().run_or_wait(norm.to_path_buf(), lookup_plan, || {
                match read_regular_file_direct_no_stat(path) {
                    Ok(text) => {
                        let text: Arc<str> = Arc::from(text);
                        store_shared_utf8_snapshot_no_fp(norm.as_ref(), Arc::clone(&text));
                        Some(Some(text))
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        load_err = Some(e);
                        None
                    }
                    Err(_) => match read_file_to_string_fp(path) {
                        Ok((is_file, open_fp, text)) => {
                            let text: Arc<str> = Arc::from(text);
                            if is_file {
                                store_shared_utf8_mode(
                                    norm.as_ref(),
                                    open_fp,
                                    Arc::clone(&text),
                                    now_sec,
                                    true,
                                );
                            }
                            Some(Some(text))
                        }
                        Err(e) => {
                            load_err = Some(e);
                            None
                        }
                    },
                }
            });
            if let Some(Some(text)) = res {
                return Ok(text);
            }
            if let Some(e) = load_err {
                return Err(e);
            }
            let (_, _, text) = read_file_to_string_fp(path)?;
            return Ok(Arc::from(text));
        }
        let has_live_entry = shared_utf8_cache()
            .read()
            .ok()
            .is_some_and(|g| g.get(norm.as_ref()).is_some_and(|e| e.live_fp.is_some()));
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let mut wave_pre_fp: Option<FileFingerprint> = None;
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if !has_live_entry
            && stamp_wave_active()
            && let Some(hit) = lookup_stamp_wave_result(path, now_sec)
        {
            match hit {
                Ok(st) if st.is_file && !st.is_symlink => {
                    wave_pre_fp = st.file_fp;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    evict_if_present(shared_utf8_cache(), norm.as_ref());
                    return Err(e);
                }
                _ => {}
            }
        }
        if !has_live_entry {
            // Cold path: open directly with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`
            // + `fstat(fd)` + `pread64` under Singleflight coalescing instead of
            // `newfstatat` + `open` + `fstat`. Symlinks (`ELOOP`) and non-regular
            // files fall through to live `stat_follow_path`.
            let mut ran_leader = false;
            let mut local_racy: Option<Arc<str>> = None;
            let mut terminal_err: Option<std::io::Error> = None;
            let sf_res = cold_shared_utf8_sf().run_or_wait(
                norm.to_path_buf(),
                || {
                    let (cached_fp, text) = shared_utf8_cache().read().ok().and_then(|g| {
                        let e = g.get(norm.as_ref())?;
                        Some((e.live_fp?, Arc::clone(e.text.as_ref()?)))
                    })?;
                    if cached_fp.is_racy(now_sec) {
                        return None;
                    }
                    let (_, live_fp) = stat_regular_file_fp(path)?;
                    (live_fp == cached_fp && !live_fp.is_racy(now_sec)).then_some(text)
                },
                || {
                    ran_leader = true;
                    #[cfg(all(
                        target_os = "linux",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    ))]
                    let open_res = read_regular_file_direct_with_pre_stat(path, wave_pre_fp);
                    #[cfg(not(all(
                        target_os = "linux",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    )))]
                    let open_res = read_regular_file_direct_fp(path);
                    match open_res {
                        Ok((open_fp, text)) => {
                            let text: Arc<str> = Arc::from(text);
                            if !open_fp.is_racy(now_sec) {
                                store_shared_utf8(
                                    norm.as_ref(),
                                    open_fp,
                                    Arc::clone(&text),
                                    now_sec,
                                );
                                #[cfg(all(
                                    target_os = "linux",
                                    any(target_arch = "x86_64", target_arch = "aarch64")
                                ))]
                                if stamp_wave_active() {
                                    store_stamp_wave_file_fp(path, open_fp, now_sec);
                                }
                                Some(text)
                            } else {
                                evict_if_present(shared_utf8_cache(), norm.as_ref());
                                local_racy = Some(text);
                                None
                            }
                        }
                        Err(e)
                            if e.kind() == std::io::ErrorKind::NotFound
                                || e.kind() == std::io::ErrorKind::InvalidData =>
                        {
                            #[cfg(all(
                                target_os = "linux",
                                any(target_arch = "x86_64", target_arch = "aarch64")
                            ))]
                            if e.kind() == std::io::ErrorKind::NotFound && stamp_wave_active() {
                                store_stamp_wave_not_found(path);
                            }
                            evict_if_present(shared_utf8_cache(), norm.as_ref());
                            terminal_err = Some(e);
                            None
                        }
                        Err(_) => None,
                    }
                },
            );
            if let Some(text) = sf_res {
                return Ok(text);
            }
            if ran_leader {
                if let Some(text) = local_racy {
                    return Ok(text);
                }
                if let Some(err) = terminal_err {
                    return Err(err);
                }
            }
        }
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let fp = match lookup_stamp_wave_result(path, now_sec) {
            Some(Ok(st)) if st.is_file && !st.is_symlink && st.file_fp.is_some() => {
                st.file_fp.expect("checked is_some")
            }
            Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                evict_if_present(shared_utf8_cache(), norm.as_ref());
                return Err(e);
            }
            _ => match stat_follow_path(path) {
                Ok(st) if st.is_file => match st.file_fp {
                    Some(fp) => fp,
                    None => {
                        evict_if_present(shared_utf8_cache(), norm.as_ref());
                        return std::fs::read_to_string(path).map(Arc::from);
                    }
                },
                Ok(_) => {
                    evict_if_present(shared_utf8_cache(), norm.as_ref());
                    return std::fs::read_to_string(path).map(Arc::from);
                }
                Err(e) => {
                    evict_if_present(shared_utf8_cache(), norm.as_ref());
                    return Err(e);
                }
            },
        };
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        let fp = {
            let meta = match std::fs::metadata(path) {
                Ok(m) => m,
                Err(e) => {
                    evict_if_present(shared_utf8_cache(), norm.as_ref());
                    return Err(e);
                }
            };
            if !meta.file_type().is_file() {
                evict_if_present(shared_utf8_cache(), norm.as_ref());
                return std::fs::read_to_string(path).map(Arc::from);
            }
            FileFingerprint::from_meta(&meta)
        };
        let racy = fp.is_racy(now_sec);
        let lookup = || lookup_shared_utf8_with_fp(norm.as_ref(), fp);
        if !racy {
            if let Some(hit) = lookup() {
                return Ok(hit);
            }
            let mut load_err: Option<std::io::Error> = None;
            let res = shared_utf8_sf().run_or_wait((norm.to_path_buf(), fp), lookup, || {
                match read_file_to_string_fp(path) {
                    Ok((is_file, open_fp, text)) => {
                        let text: Arc<str> = Arc::from(text);
                        if is_file && open_fp == fp && !open_fp.is_racy(now_sec) {
                            store_shared_utf8(norm.as_ref(), open_fp, Arc::clone(&text), now_sec);
                        } else {
                            evict_if_present(shared_utf8_cache(), norm.as_ref());
                        }
                        Some(text)
                    }
                    Err(e) => {
                        load_err = Some(e);
                        None
                    }
                }
            });
            if let Some(text) = res {
                return Ok(text);
            }
            if let Some(e) = load_err {
                return Err(e);
            }
        } else {
            evict_if_present(shared_utf8_cache(), norm.as_ref());
        }
        let (_, _, text) = read_file_to_string_fp(path)?;
        Ok(Arc::from(text))
    }

    /// Read `path` as UTF-8 if it exists and is a regular file (following
    /// symlinks), sharing stat-validated buffers across `externals`, `global`,
    /// and `early`.
    pub(crate) fn read_utf8_if_file(path: &Path) -> Option<Arc<str>> {
        read_utf8_if_file_mode(
            path,
            now_unix_secs(),
            crate::global::readonly_plan_snapshot_mode(),
        )
    }

    #[cfg(test)]
    pub(crate) fn read_utf8_if_file_at(path: &Path, now_sec: i64) -> Option<Arc<str>> {
        read_utf8_if_file_mode(path, now_sec, false)
    }

    pub(crate) fn read_utf8_if_file_mode(
        path: &Path,
        now_sec: i64,
        snapshot_mode: bool,
    ) -> Option<Arc<str>> {
        let norm = normalized_path_cow(path);
        if snapshot_mode {
            let lookup_plan = || {
                lookup_shared_utf8_snapshot_state(norm.as_ref())
                    .map(|opt| opt.map(|(_, text)| text))
            };
            if let Some(hit) = lookup_plan() {
                return hit;
            }
            return plan_shared_utf8_sf()
                .run_or_wait(norm.to_path_buf(), lookup_plan, || {
                    match read_regular_file_direct_no_stat(path) {
                        Ok(text) => {
                            let text: Arc<str> = Arc::from(text);
                            store_shared_utf8_snapshot_no_fp(norm.as_ref(), Arc::clone(&text));
                            return Some(Some(text));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            store_shared_utf8_snapshot_missing(norm.as_ref());
                            return Some(None);
                        }
                        Err(_) => {}
                    }
                    let Some((_, fp)) = stat_regular_file_fp(path) else {
                        store_shared_utf8_snapshot_missing(norm.as_ref());
                        return Some(None);
                    };
                    if !fp.is_racy(now_sec)
                        && let Some(hit) = lookup_shared_utf8_with_fp(norm.as_ref(), fp)
                    {
                        store_shared_utf8_mode(norm.as_ref(), fp, Arc::clone(&hit), now_sec, true);
                        return Some(Some(hit));
                    }
                    let (is_file, open_fp, text) = read_file_to_string_fp(path).ok()?;
                    if !is_file {
                        store_shared_utf8_snapshot_missing(norm.as_ref());
                        return Some(None);
                    }
                    let text: Arc<str> = Arc::from(text);
                    store_shared_utf8_mode(
                        norm.as_ref(),
                        open_fp,
                        Arc::clone(&text),
                        now_sec,
                        true,
                    );
                    Some(Some(text))
                })
                .flatten();
        }
        let has_live_entry = shared_utf8_cache()
            .read()
            .ok()
            .is_some_and(|g| g.get(norm.as_ref()).is_some_and(|e| e.live_fp.is_some()));
        if !has_live_entry {
            // Cold path: open directly with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`
            // + `fstat(fd)` instead of `statx` + `open` + `fstat`. Symlinks
            // (`ELOOP`) and non-regular files fall through to `stat_regular_file_fp`.
            match read_regular_file_direct_fp(path) {
                Ok((open_fp, text)) => {
                    let text: Arc<str> = Arc::from(text);
                    if !open_fp.is_racy(now_sec) {
                        store_shared_utf8(norm.as_ref(), open_fp, Arc::clone(&text), now_sec);
                    } else {
                        evict_if_present(shared_utf8_cache(), norm.as_ref());
                    }
                    return Some(text);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    evict_if_present(shared_utf8_cache(), norm.as_ref());
                    return None;
                }
                Err(_) => {
                    // Symlink (`ELOOP`), non-regular file, or other error: fall
                    // through to live `stat_regular_file_fp`.
                }
            }
        }
        let Some((_, fp)) = stat_regular_file_fp(path) else {
            evict_if_present(shared_utf8_cache(), norm.as_ref());
            return None;
        };
        let racy = fp.is_racy(now_sec);
        if !racy && let Some(hit) = lookup_shared_utf8_with_fp(norm.as_ref(), fp) {
            return Some(hit);
        }
        let (is_file, open_fp, text) = read_file_to_string_fp(path).ok()?;
        let text: Arc<str> = Arc::from(text);
        if !racy && is_file && open_fp == fp && !open_fp.is_racy(now_sec) {
            store_shared_utf8(norm.as_ref(), open_fp, Arc::clone(&text), now_sec);
        } else {
            evict_if_present(shared_utf8_cache(), norm.as_ref());
        }
        Some(text)
    }

    const UV_LOCK_DISK_MAGIC: &[u8; 8] = b"VCIUVLK1";
    const UV_LOCK_DISK_MAX_BYTES: usize = 4 * 1024 * 1024;

    fn uv_lock_disk_cache_disabled() -> bool {
        fn env_is_false(name: &str) -> bool {
            std::env::var_os(name).is_some_and(|v| {
                let s = v.to_string_lossy();
                matches!(
                    s.trim().to_ascii_lowercase().as_str(),
                    "0" | "false" | "off" | "no"
                )
            })
        }
        env_is_false("VCI_PROBE_CACHE") || env_is_false("VCI_PYTEST_PROBE_CACHE")
    }

    fn uv_lock_disk_cache_dir(lock_path: &Path) -> Option<PathBuf> {
        if uv_lock_disk_cache_disabled() {
            return None;
        }
        let base = if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME")
            && !xdg.is_empty()
        {
            let p = PathBuf::from(xdg);
            if p.is_absolute() { Some(p) } else { None }
        } else if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            let h = PathBuf::from(home);
            if !h.is_absolute() {
                None
            } else if cfg!(target_os = "macos") {
                Some(h.join("Library").join("Caches"))
            } else {
                Some(h.join(".cache"))
            }
        } else {
            None
        }?;
        // Never write cache files inside the directory containing `uv.lock`.
        if let Some(lock_parent) = lock_path.parent()
            && !lock_parent.as_os_str().is_empty()
            && base.starts_with(lock_parent)
        {
            return None;
        }
        Some(base.join("vci"))
    }

    fn uv_lock_disk_cache_file(cache_dir: &Path, norm_lock_path: &Path) -> PathBuf {
        let mut h = Sha256::new();
        h.update(UV_LOCK_DISK_MAGIC);
        h.update(norm_lock_path.as_os_str().as_bytes());
        let digest = h.finalize();
        let mut name = String::with_capacity(8 + 64 + 3);
        name.push_str("uv-lock-");
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(name, "{b:02x}");
        }
        name.push_str(".v1");
        cache_dir.join(name)
    }

    #[inline(never)]
    fn encode_uv_lock_disk_cache(
        norm_lock_path: &Path,
        fp: FileFingerprint,
        pkgs: &LockedPackages,
    ) -> Option<Vec<u8>> {
        let path_bytes = norm_lock_path.as_os_str().as_bytes();
        let path_len = u32::try_from(path_bytes.len()).ok()?;
        let versions_count = u32::try_from(pkgs.versions.len()).ok()?;
        let local_count = u32::try_from(pkgs.local.len()).ok()?;

        let mut out =
            Vec::with_capacity(8 + 56 + 4 + path_bytes.len() + 8 + pkgs.versions.len() * 24 + 32);
        out.extend_from_slice(UV_LOCK_DISK_MAGIC);
        out.extend_from_slice(&fp.dev.to_le_bytes());
        out.extend_from_slice(&fp.ino.to_le_bytes());
        out.extend_from_slice(&fp.len.to_le_bytes());
        out.extend_from_slice(&fp.mtime_sec.to_le_bytes());
        out.extend_from_slice(&fp.mtime_nsec.to_le_bytes());
        out.extend_from_slice(&fp.ctime_sec.to_le_bytes());
        out.extend_from_slice(&fp.ctime_nsec.to_le_bytes());
        out.extend_from_slice(&path_len.to_le_bytes());
        out.extend_from_slice(path_bytes);
        out.extend_from_slice(&versions_count.to_le_bytes());
        for (name, vers) in &pkgs.versions {
            let nlen = u32::try_from(name.len()).ok()?;
            let vcnt = u32::try_from(vers.len()).ok()?;
            out.extend_from_slice(&nlen.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&vcnt.to_le_bytes());
            for v in vers {
                let vlen = u32::try_from(v.len()).ok()?;
                out.extend_from_slice(&vlen.to_le_bytes());
                out.extend_from_slice(v.as_bytes());
            }
        }
        out.extend_from_slice(&local_count.to_le_bytes());
        for name in &pkgs.local {
            let nlen = u32::try_from(name.len()).ok()?;
            out.extend_from_slice(&nlen.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
        }
        if out.len() + 32 > UV_LOCK_DISK_MAX_BYTES {
            return None;
        }
        let digest = Sha256::digest(&out);
        out.extend_from_slice(&digest);
        Some(out)
    }

    #[inline(never)]
    fn decode_uv_lock_disk_cache(
        bytes: &[u8],
        norm_lock_path: &Path,
        expected_fp: FileFingerprint,
    ) -> Option<LockedPackages> {
        if bytes.len() < 8 + 56 + 4 + 8 + 32 || bytes.len() > UV_LOCK_DISK_MAX_BYTES {
            return None;
        }
        let (payload, sig) = bytes.split_at(bytes.len() - 32);
        let digest = Sha256::digest(payload);
        if digest.as_slice() != sig {
            return None;
        }
        if &payload[0..8] != UV_LOCK_DISK_MAGIC {
            return None;
        }
        let mut pos = 8usize;
        let read_u64 = |p: &mut usize| -> Option<u64> {
            let s = payload.get(*p..*p + 8)?;
            *p += 8;
            Some(u64::from_le_bytes(s.try_into().ok()?))
        };
        let read_i64 = |p: &mut usize| -> Option<i64> {
            let s = payload.get(*p..*p + 8)?;
            *p += 8;
            Some(i64::from_le_bytes(s.try_into().ok()?))
        };
        let read_u32 = |p: &mut usize| -> Option<u32> {
            let s = payload.get(*p..*p + 4)?;
            *p += 4;
            Some(u32::from_le_bytes(s.try_into().ok()?))
        };
        let read_bytes = |p: &mut usize| -> Option<&[u8]> {
            let n = usize::try_from(read_u32(p)?).ok()?;
            let s = payload.get(*p..*p + n)?;
            *p += n;
            Some(s)
        };

        let cached_fp = FileFingerprint {
            dev: read_u64(&mut pos)?,
            ino: read_u64(&mut pos)?,
            len: read_u64(&mut pos)?,
            mtime_sec: read_i64(&mut pos)?,
            mtime_nsec: read_i64(&mut pos)?,
            ctime_sec: read_i64(&mut pos)?,
            ctime_nsec: read_i64(&mut pos)?,
        };
        if cached_fp != expected_fp {
            return None;
        }
        let cached_path = read_bytes(&mut pos)?;
        if cached_path != norm_lock_path.as_os_str().as_bytes() {
            return None;
        }
        let versions_count = usize::try_from(read_u32(&mut pos)?).ok()?;
        let mut versions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for _ in 0..versions_count {
            let name = std::str::from_utf8(read_bytes(&mut pos)?).ok()?.to_owned();
            let vcnt = usize::try_from(read_u32(&mut pos)?).ok()?;
            let mut set = BTreeSet::new();
            for _ in 0..vcnt {
                let v = std::str::from_utf8(read_bytes(&mut pos)?).ok()?.to_owned();
                set.insert(v);
            }
            versions.insert(name, set);
        }
        let local_count = usize::try_from(read_u32(&mut pos)?).ok()?;
        let mut local: BTreeSet<String> = BTreeSet::new();
        for _ in 0..local_count {
            let name = std::str::from_utf8(read_bytes(&mut pos)?).ok()?.to_owned();
            local.insert(name);
        }
        if pos != payload.len() {
            return None;
        }
        Some(LockedPackages { versions, local })
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[inline(never)]
    fn load_uv_lock_disk_cache_from_file(
        f: std::fs::File,
        norm_lock_path: &Path,
        expected_fp: FileFingerprint,
    ) -> Option<Arc<LockedPackages>> {
        use std::mem::MaybeUninit;
        use std::os::fd::AsRawFd as _;

        let fd = f.as_raw_fd();
        // Fast path: parsed `uv.lock` payloads almost always fit under 32 KiB;
        // a single uninitialized `pread64` shorter than the buffer proves EOF
        // without zeroing the stack, without `fstat`, and without a trailing
        // `read() = 0`.
        let mut stack = MaybeUninit::<[u8; linux_fstat::SMALL_FILE_PREAD_STACK_CAP]>::uninit();
        let buf_ptr = stack.as_mut_ptr().cast::<u8>();
        let first =
            linux_fstat::pread64_fd(fd, buf_ptr, linux_fstat::SMALL_FILE_PREAD_STACK_CAP, 0)
                .ok()?;
        if first < linux_fstat::SMALL_FILE_PREAD_STACK_CAP {
            // SAFETY: `pread64` initialized `stack[..first]`.
            let slice = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), first) };
            return decode_uv_lock_disk_cache(slice, norm_lock_path, expected_fp).map(Arc::new);
        }
        let st = linux_fstat::fstat_fd(fd).ok()?;
        let st_size = usize::try_from(st.size_u64()).ok()?;
        if !st.is_regular_file() || st_size > UV_LOCK_DISK_MAX_BYTES {
            return None;
        }
        let mut buf = Vec::with_capacity(st_size.max(first));
        // SAFETY: `pread64` initialized `stack[..first]`.
        let first_slice = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), first) };
        buf.extend_from_slice(first_slice);
        let mut off = i64::try_from(first).ok()?;
        loop {
            let n =
                linux_fstat::pread64_fd(fd, buf_ptr, linux_fstat::SMALL_FILE_PREAD_STACK_CAP, off)
                    .ok()?;
            if n == 0 {
                break;
            }
            if buf.len().saturating_add(n) > UV_LOCK_DISK_MAX_BYTES {
                return None;
            }
            // SAFETY: `pread64` initialized `stack[..n]`.
            let chunk = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), n) };
            buf.extend_from_slice(chunk);
            if n < linux_fstat::SMALL_FILE_PREAD_STACK_CAP {
                break;
            }
            off = off.checked_add(i64::try_from(n).ok()?)?;
        }
        decode_uv_lock_disk_cache(&buf, norm_lock_path, expected_fp).map(Arc::new)
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    #[inline(never)]
    fn load_uv_lock_disk_cache_from_file(
        mut f: std::fs::File,
        norm_lock_path: &Path,
        expected_fp: FileFingerprint,
    ) -> Option<Arc<LockedPackages>> {
        let mut stack = [0u8; 16384];
        let first = loop {
            match f.read(&mut stack) {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        };
        if first < stack.len() {
            return decode_uv_lock_disk_cache(&stack[..first], norm_lock_path, expected_fp)
                .map(Arc::new);
        }
        let meta = f.metadata().ok()?;
        if !meta.file_type().is_file() || meta.len() as usize > UV_LOCK_DISK_MAX_BYTES {
            return None;
        }
        let mut buf = Vec::with_capacity((meta.len() as usize).max(first));
        buf.extend_from_slice(&stack[..first]);
        f.read_to_end(&mut buf).ok()?;
        decode_uv_lock_disk_cache(&buf, norm_lock_path, expected_fp).map(Arc::new)
    }

    #[inline(never)]
    fn load_uv_lock_disk_cache(
        cache_file: &Path,
        norm_lock_path: &Path,
        expected_fp: FileFingerprint,
    ) -> Option<Arc<LockedPackages>> {
        let f = open_no_follow_regular(cache_file)?;
        load_uv_lock_disk_cache_from_file(f, norm_lock_path, expected_fp)
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn open_no_follow_regular(path: &Path) -> Option<std::fs::File> {
        use std::os::unix::fs::OpenOptionsExt as _;
        // Linux `O_NOFOLLOW | O_NONBLOCK` (`x86_64`: `0x20000 | 0x800`,
        // `aarch64`: `0x10000 | 0x800`).
        #[cfg(target_arch = "x86_64")]
        const FLAGS: i32 = 0x0002_0000 | 0x0000_0800;
        #[cfg(target_arch = "aarch64")]
        const FLAGS: i32 = 0x0001_0000 | 0x0000_0800;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FLAGS)
            .open(path)
            .ok()
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    fn open_no_follow_regular(path: &Path) -> Option<std::fs::File> {
        let lmeta = std::fs::symlink_metadata(path).ok()?;
        if !lmeta.file_type().is_file() {
            return None;
        }
        std::fs::File::open(path).ok()
    }

    #[inline(never)]
    fn save_uv_lock_disk_cache(
        cache_dir: &Path,
        target: &Path,
        norm_lock_path: &Path,
        fp: FileFingerprint,
        pkgs: &LockedPackages,
    ) {
        let Some(encoded) = encode_uv_lock_disk_cache(norm_lock_path, fp, pkgs) else {
            return;
        };
        static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = cache_dir.join(format!(".uv-lock.tmp.{}.{seq}", std::process::id()));
        let mut f = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if std::fs::create_dir_all(cache_dir).is_err() {
                    return;
                }
                let Ok(f) = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp)
                else {
                    return;
                };
                f
            }
            Err(_) => return,
        };
        if f.write_all(&encoded).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return;
        }
        drop(f);
        if std::fs::rename(&tmp, target).is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }

    fn store_uv_lock_entry(norm: &Path, entry: UvLockEntry) {
        if let Ok(mut g) = uv_lock_cache().write() {
            if g.len() >= MAX_LOCK_CACHE_ENTRIES && !g.contains_key(norm) {
                g.clear();
            }
            g.insert(norm.to_path_buf(), entry);
        }
    }

    fn store_pkg_json_entry(norm: &Path, entry: PkgJsonEntry) {
        if let Ok(mut g) = pkg_json_cache().write() {
            if g.len() >= MAX_PKG_JSON_CACHE_ENTRIES && !g.contains_key(norm) {
                g.clear();
            }
            g.insert(norm.to_path_buf(), entry);
        }
    }

    fn store_hidden_lock_entry(norm: &Path, entry: HiddenLockEntry) {
        if let Ok(mut g) = hidden_lock_cache().write() {
            if g.len() >= MAX_LOCK_CACHE_ENTRIES && !g.contains_key(norm) {
                g.clear();
            }
            g.insert(norm.to_path_buf(), entry);
        }
    }

    fn stat_uv_lock_regular(
        std_path: &Path,
        use_cached_dir_fd: bool,
    ) -> Option<(bool, FileFingerprint)> {
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            let lstat_res = if use_cached_dir_fd {
                crate::global::lstat_under_cached_dir_fd(std_path)
                    .unwrap_or_else(|| lstat_nofollow_path(std_path))
            } else {
                lstat_nofollow_path(std_path)
            };
            match lstat_res {
                Ok(st) if st.is_file => Some((false, st.file_fp?)),
                Ok(st) if st.is_symlink => {
                    let target = stat_follow_path(std_path).ok()?;
                    target
                        .is_file
                        .then_some(target.file_fp?)
                        .map(|fp| (true, fp))
                }
                Ok(_) => None,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if let Some(parent) = std_path.parent() {
                        store_uv_lock_wave_absent(parent);
                    }
                    None
                }
                Err(_) => None,
            }
        }
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            let _ = use_cached_dir_fd;
            let lmeta = std::fs::symlink_metadata(std_path).ok()?;
            if lmeta.file_type().is_symlink() {
                let meta = std::fs::metadata(std_path).ok()?;
                meta.file_type()
                    .is_file()
                    .then(|| (true, FileFingerprint::from_meta(&meta)))
            } else if lmeta.file_type().is_file() {
                Some((false, FileFingerprint::from_meta(&lmeta)))
            } else {
                None
            }
        }
    }

    pub(super) fn read_uv_lock_if_file_with_known(
        path: &Utf8Path,
        known_entry: Option<Option<crate::global::EntryKind>>,
    ) -> Option<Result<Arc<LockedPackages>, String>> {
        let cache_dir = uv_lock_disk_cache_dir(path.as_std_path());
        read_uv_lock_if_file_with_disk_cache_mode_and_presence(
            path,
            now_unix_secs(),
            cache_dir.as_deref(),
            crate::global::readonly_plan_snapshot_mode(),
            known_entry,
        )
    }

    #[cfg(test)]
    pub(super) fn read_uv_lock_if_file_at(
        path: &Utf8Path,
        now_sec: i64,
    ) -> Option<Result<Arc<LockedPackages>, String>> {
        read_uv_lock_if_file_with_disk_cache_mode(path, now_sec, None, false)
    }

    #[cfg(test)]
    pub(super) fn read_uv_lock_if_file_with_disk_cache(
        path: &Utf8Path,
        now_sec: i64,
        disk_cache_dir: Option<&Path>,
    ) -> Option<Result<Arc<LockedPackages>, String>> {
        read_uv_lock_if_file_with_disk_cache_mode(path, now_sec, disk_cache_dir, false)
    }

    #[cfg(test)]
    pub(super) fn read_uv_lock_if_file_with_disk_cache_mode(
        path: &Utf8Path,
        now_sec: i64,
        disk_cache_dir: Option<&Path>,
        snapshot_mode: bool,
    ) -> Option<Result<Arc<LockedPackages>, String>> {
        read_uv_lock_if_file_with_disk_cache_mode_and_presence(
            path,
            now_sec,
            disk_cache_dir,
            snapshot_mode,
            None,
        )
    }

    pub(super) fn read_uv_lock_if_file_with_disk_cache_mode_and_presence(
        path: &Utf8Path,
        now_sec: i64,
        disk_cache_dir: Option<&Path>,
        snapshot_mode: bool,
        known_entry: Option<Option<crate::global::EntryKind>>,
    ) -> Option<Result<Arc<LockedPackages>, String>> {
        let std_path = path.as_std_path();
        let norm = normalized_path_cow(std_path);
        if snapshot_mode {
            let lookup_plan = || {
                uv_lock_cache()
                    .read()
                    .ok()
                    .and_then(|g| g.get(norm.as_ref()).map(|e| e.val.clone()))
            };
            if let Some(hit) = lookup_plan() {
                return hit.map(Ok);
            }
            let mut load_err: Option<String> = None;
            let res = plan_uv_lock_sf().run_or_wait(norm.to_path_buf(), lookup_plan, || {
                if let Some((live_fp, text)) = lookup_shared_utf8_snapshot_entry(norm.as_ref()) {
                    match parse_uv_lock(&text) {
                        Ok(parsed) => {
                            let parsed = Arc::new(parsed);
                            store_uv_lock_entry(
                                norm.as_ref(),
                                UvLockEntry {
                                    live_fp,
                                    val: Some(Arc::clone(&parsed)),
                                },
                            );
                            return Some(Some(parsed));
                        }
                        Err(e) => {
                            load_err = Some(format!("parsing {path}: {e}"));
                            return None;
                        }
                    }
                }
                // Consult `global::dir_stat_cache` positive/negative presence
                // in 0 syscalls before touching disk or the XDG cache.
                let entry_presence = known_entry.or_else(|| {
                    let (parent, name) = (
                        std_path.parent()?,
                        std_path.file_name().and_then(|s| s.to_str())?,
                    );
                    crate::global::cached_dir_entry_if_loaded_mode(parent, name, now_sec, true)
                });
                if matches!(
                    entry_presence,
                    Some(None | Some(crate::global::EntryKind::Directory))
                ) {
                    store_uv_lock_entry(
                        norm.as_ref(),
                        UvLockEntry {
                            live_fp: None,
                            val: None,
                        },
                    );
                    return Some(None);
                }
                let disk_cache_info =
                    disk_cache_dir.map(|dir| (dir, uv_lock_disk_cache_file(dir, norm.as_ref())));
                // When `dir_stat_cache` already proved `uv.lock` is a regular
                // file (or no XDG disk cache is configured), try opening the
                // XDG disk cache first and on a cold miss read `uv.lock`
                // directly with `O_NOFOLLOW | O_NONBLOCK` + `fstat` (0 `statx`).
                // When presence is unknown and an XDG cache is configured, stat
                // `uv.lock` first (via cached dir-fd `newfstatat`) so absent
                // `uv.lock` files never issue a wasted XDG `openat` = ENOENT.
                let try_direct_open = matches!(
                    entry_presence,
                    Some(Some(crate::global::EntryKind::RegularFile))
                ) || disk_cache_info.is_none();
                let mut opened_disk_cache = if try_direct_open {
                    disk_cache_info
                        .as_ref()
                        .and_then(|(_, cache_file)| open_no_follow_regular(cache_file))
                } else {
                    None
                };
                if try_direct_open && opened_disk_cache.is_none() {
                    if disk_cache_info.is_none() {
                        // In snapshot mode without an XDG disk cache to write,
                        // skip `fstat(fd)` for `< 32 KiB` lockfiles.
                        match read_regular_file_direct_no_stat(std_path) {
                            Ok(text) => match parse_uv_lock(&text).map(Arc::new) {
                                Ok(parsed) => {
                                    store_uv_lock_entry(
                                        norm.as_ref(),
                                        UvLockEntry {
                                            live_fp: None,
                                            val: Some(Arc::clone(&parsed)),
                                        },
                                    );
                                    store_shared_utf8_snapshot_no_fp(
                                        norm.as_ref(),
                                        Arc::from(text),
                                    );
                                    return Some(Some(parsed));
                                }
                                Err(e) => {
                                    load_err = Some(format!("parsing {path}: {e}"));
                                    return None;
                                }
                            },
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                store_uv_lock_entry(
                                    norm.as_ref(),
                                    UvLockEntry {
                                        live_fp: None,
                                        val: None,
                                    },
                                );
                                return Some(None);
                            }
                            Err(_) => {}
                        }
                    } else {
                        #[cfg(all(
                            target_os = "linux",
                            any(target_arch = "x86_64", target_arch = "aarch64")
                        ))]
                        let pre_fp =
                            crate::global::lookup_lstat_snapshot(std_path).and_then(|res| {
                                res.ok()
                                    .filter(|st| st.is_file && !st.is_symlink)
                                    .and_then(|st| st.file_fp)
                            });
                        #[cfg(not(all(
                            target_os = "linux",
                            any(target_arch = "x86_64", target_arch = "aarch64")
                        )))]
                        let pre_fp: Option<FileFingerprint> = None;
                        match read_regular_file_direct_with_pre_stat(std_path, pre_fp) {
                            Ok((open_fp, text)) => {
                                let live_ok = !open_fp.is_racy(now_sec);
                                let parsed_res = if live_ok {
                                    let mut fp_err: Option<String> = None;
                                    let fp_hit = uv_lock_fp_sf().run_or_wait(
                                        open_fp,
                                        || lookup_uv_lock_fp(open_fp),
                                        || match parse_uv_lock(&text).map(Arc::new) {
                                            Ok(parsed) => {
                                                store_uv_lock_fp(open_fp, &parsed);
                                                Some(parsed)
                                            }
                                            Err(e) => {
                                                fp_err = Some(e);
                                                None
                                            }
                                        },
                                    );
                                    match fp_hit {
                                        Some(parsed) => Ok(parsed),
                                        None => match fp_err {
                                            Some(e) => Err(e),
                                            None => parse_uv_lock(&text).map(Arc::new),
                                        },
                                    }
                                } else {
                                    parse_uv_lock(&text).map(Arc::new)
                                };
                                match parsed_res {
                                    Ok(parsed) => {
                                        if live_ok {
                                            store_uv_lock_fp(open_fp, &parsed);
                                        }
                                        store_uv_lock_entry(
                                            norm.as_ref(),
                                            UvLockEntry {
                                                live_fp: live_ok.then_some(open_fp),
                                                val: Some(Arc::clone(&parsed)),
                                            },
                                        );
                                        store_shared_utf8_mode(
                                            norm.as_ref(),
                                            open_fp,
                                            Arc::from(text),
                                            now_sec,
                                            true,
                                        );
                                        if live_ok
                                            && let Some((dir, ref cache_file)) = disk_cache_info
                                        {
                                            save_uv_lock_disk_cache(
                                                dir,
                                                cache_file,
                                                norm.as_ref(),
                                                open_fp,
                                                &parsed,
                                            );
                                        }
                                        return Some(Some(parsed));
                                    }
                                    Err(e) => {
                                        load_err = Some(format!("parsing {path}: {e}"));
                                        return None;
                                    }
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                store_uv_lock_entry(
                                    norm.as_ref(),
                                    UvLockEntry {
                                        live_fp: None,
                                        val: None,
                                    },
                                );
                                return Some(None);
                            }
                            Err(_) => {}
                        }
                    }
                }
                let Some((is_symlink, fp)) = stat_uv_lock_regular(std_path, true) else {
                    store_uv_lock_entry(
                        norm.as_ref(),
                        UvLockEntry {
                            live_fp: None,
                            val: None,
                        },
                    );
                    return Some(None);
                };
                let racy = fp.is_racy(now_sec);
                let disk_cache_target = if !is_symlink && !racy {
                    disk_cache_info
                } else {
                    None
                };
                if !racy {
                    let mut fp_err: Option<String> = None;
                    let fp_hit = uv_lock_fp_sf().run_or_wait(
                        fp,
                        || lookup_uv_lock_fp(fp),
                        || {
                            let loaded = (|| -> Result<Arc<LockedPackages>, String> {
                                let (parsed, open_fp, live_ok, fresh_text, from_disk_cache) =
                                    if let Some(text) =
                                        lookup_shared_utf8_with_fp(norm.as_ref(), fp)
                                    {
                                        let parsed = Arc::new(
                                            parse_uv_lock(&text)
                                                .map_err(|e| format!("parsing {path}: {e}"))?,
                                        );
                                        (parsed, fp, true, None, false)
                                    } else if let Some((_, ref cache_file)) = disk_cache_target
                                        && let Some(hit) = match opened_disk_cache.take() {
                                            Some(cache_f) => load_uv_lock_disk_cache_from_file(
                                                cache_f,
                                                norm.as_ref(),
                                                fp,
                                            ),
                                            None => load_uv_lock_disk_cache(
                                                cache_file,
                                                norm.as_ref(),
                                                fp,
                                            ),
                                        }
                                    {
                                        (hit, fp, true, None, true)
                                    } else if !is_symlink {
                                        // Snapshot mode already proved non-symlink regular file
                                        // `fp` via `stat_uv_lock_regular`; forward `pre_stat`
                                        // using cached dir-fd `openat(O_NOFOLLOW)` and avoid
                                        // redundant `fstat` for `< 32 KiB` files.
                                        match read_regular_file_direct_no_stat(std_path) {
                                            Ok(text) => {
                                                let parsed =
                                                    Arc::new(parse_uv_lock(&text).map_err(
                                                        |e| format!("parsing {path}: {e}"),
                                                    )?);
                                                (parsed, fp, true, Some(text), false)
                                            }
                                            Err(_) => {
                                                let (is_file, open_fp, text) =
                                                    read_file_to_string_fp(std_path).map_err(
                                                        |e| format!("reading {path}: {e}"),
                                                    )?;
                                                if !is_file {
                                                    return Err(format!(
                                                        "reading {path}: not a regular file"
                                                    ));
                                                }
                                                let parsed =
                                                    Arc::new(parse_uv_lock(&text).map_err(
                                                        |e| format!("parsing {path}: {e}"),
                                                    )?);
                                                (
                                                    parsed,
                                                    open_fp,
                                                    !open_fp.is_racy(now_sec),
                                                    Some(text),
                                                    false,
                                                )
                                            }
                                        }
                                    } else {
                                        let (is_file, open_fp, text) =
                                            read_file_to_string_fp(std_path)
                                                .map_err(|e| format!("reading {path}: {e}"))?;
                                        let live_ok =
                                            is_file && open_fp == fp && !open_fp.is_racy(now_sec);
                                        let parsed = Arc::new(
                                            parse_uv_lock(&text)
                                                .map_err(|e| format!("parsing {path}: {e}"))?,
                                        );
                                        (parsed, open_fp, live_ok, Some(text), false)
                                    };
                                if live_ok {
                                    store_uv_lock_fp(open_fp, &parsed);
                                }
                                store_uv_lock_entry(
                                    norm.as_ref(),
                                    UvLockEntry {
                                        live_fp: live_ok.then_some(open_fp),
                                        val: Some(Arc::clone(&parsed)),
                                    },
                                );
                                if let Some(text) = fresh_text {
                                    store_shared_utf8_mode(
                                        norm.as_ref(),
                                        open_fp,
                                        Arc::from(text),
                                        now_sec,
                                        true,
                                    );
                                    if live_ok
                                        && let Some((dir, ref cache_file)) = disk_cache_target
                                    {
                                        save_uv_lock_disk_cache(
                                            dir,
                                            cache_file,
                                            norm.as_ref(),
                                            open_fp,
                                            &parsed,
                                        );
                                    }
                                } else if live_ok
                                    && !from_disk_cache
                                    && let Some((dir, ref cache_file)) = disk_cache_target
                                {
                                    save_uv_lock_disk_cache(
                                        dir,
                                        cache_file,
                                        norm.as_ref(),
                                        open_fp,
                                        &parsed,
                                    );
                                }
                                Ok(parsed)
                            })();
                            match loaded {
                                Ok(v) => Some(v),
                                Err(e) => {
                                    fp_err = Some(e);
                                    None
                                }
                            }
                        },
                    );
                    if let Some(parsed) = fp_hit {
                        store_uv_lock_entry(
                            norm.as_ref(),
                            UvLockEntry {
                                live_fp: Some(fp),
                                val: Some(Arc::clone(&parsed)),
                            },
                        );
                        return Some(Some(parsed));
                    }
                    if let Some(e) = fp_err {
                        load_err = Some(e);
                        return None;
                    }
                    // Waiter observed a leader error; fall through to read its own path.
                } else {
                    evict_uv_lock_fp(fp);
                }
                let loaded = (|| -> Result<Arc<LockedPackages>, String> {
                    if !is_symlink && racy {
                        let text = match read_regular_file_direct_no_stat(std_path) {
                            Ok(t) => t,
                            Err(_) => read_file_to_string_fp(std_path)
                                .map(|(_, _, t)| t)
                                .map_err(|e| format!("reading {path}: {e}"))?,
                        };
                        let parsed = Arc::new(
                            parse_uv_lock(&text).map_err(|e| format!("parsing {path}: {e}"))?,
                        );
                        store_uv_lock_entry(
                            norm.as_ref(),
                            UvLockEntry {
                                live_fp: None,
                                val: Some(Arc::clone(&parsed)),
                            },
                        );
                        store_shared_utf8_snapshot_no_fp(norm.as_ref(), Arc::from(text));
                        return Ok(parsed);
                    }
                    let (is_file, open_fp, text) = read_file_to_string_fp(std_path)
                        .map_err(|e| format!("reading {path}: {e}"))?;
                    let live_ok = !racy && is_file && open_fp == fp && !open_fp.is_racy(now_sec);
                    let parsed =
                        Arc::new(parse_uv_lock(&text).map_err(|e| format!("parsing {path}: {e}"))?);
                    if live_ok {
                        store_uv_lock_fp(open_fp, &parsed);
                    }
                    store_uv_lock_entry(
                        norm.as_ref(),
                        UvLockEntry {
                            live_fp: live_ok.then_some(open_fp),
                            val: Some(Arc::clone(&parsed)),
                        },
                    );
                    store_shared_utf8_mode(norm.as_ref(), open_fp, Arc::from(text), now_sec, true);
                    Ok(parsed)
                })();
                match loaded {
                    Ok(v) => Some(Some(v)),
                    Err(e) => {
                        load_err = Some(e);
                        None
                    }
                }
            });
            if let Some(hit) = res {
                return hit.map(Ok);
            }
            if let Some(e) = load_err {
                return Some(Err(e));
            }
            // Waiter observed a leader error; fall through to direct read for exact error.
            let (_, _, text) = match read_file_to_string_fp(std_path) {
                Ok(t) => t,
                Err(e) => return Some(Err(format!("reading {path}: {e}"))),
            };
            return Some(
                parse_uv_lock(&text)
                    .map(Arc::new)
                    .map_err(|e| format!("parsing {path}: {e}")),
            );
        }

        if matches!(
            known_entry,
            Some(None | Some(crate::global::EntryKind::Directory))
        ) {
            evict_if_present(uv_lock_cache(), norm.as_ref());
            evict_if_present(shared_utf8_cache(), norm.as_ref());
            return None;
        }
        let disk_cache_info =
            disk_cache_dir.map(|dir| (dir, uv_lock_disk_cache_file(dir, norm.as_ref())));
        let has_mem_entry = uv_lock_cache()
            .read()
            .ok()
            .is_some_and(|g| g.contains_key(norm.as_ref()))
            || shared_utf8_cache()
                .read()
                .ok()
                .is_some_and(|g| g.contains_key(norm.as_ref()));
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let mut wave_pre_fp: Option<FileFingerprint> = None;
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if stamp_wave_active()
            && let Some(hit) = lookup_stamp_wave_result(std_path, now_sec)
        {
            match hit {
                Ok(st) if st.is_file && !st.is_symlink => {
                    wave_pre_fp = st.file_fp;
                }
                Ok(st) if !st.is_symlink => {
                    evict_if_present(uv_lock_cache(), norm.as_ref());
                    evict_if_present(shared_utf8_cache(), norm.as_ref());
                    return None;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    evict_if_present(uv_lock_cache(), norm.as_ref());
                    evict_if_present(shared_utf8_cache(), norm.as_ref());
                    return None;
                }
                _ => {}
            }
        }
        let mut opened_disk_cache: Option<std::fs::File> = None;
        if !has_mem_entry
            && (disk_cache_info.is_none()
                || matches!(
                    known_entry,
                    Some(Some(crate::global::EntryKind::RegularFile))
                ))
        {
            opened_disk_cache = disk_cache_info
                .as_ref()
                .and_then(|(_, cache_file)| open_no_follow_regular(cache_file));
            if opened_disk_cache.is_none() {
                #[cfg(all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                ))]
                let open_res = read_regular_file_direct_with_pre_stat(std_path, wave_pre_fp);
                #[cfg(not(all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                )))]
                let open_res = read_regular_file_direct_fp(std_path);
                match open_res {
                    Ok((open_fp, text)) => {
                        if !open_fp.is_racy(now_sec) {
                            let mut fp_err: Option<String> = None;
                            let fp_hit = uv_lock_fp_sf().run_or_wait(
                                open_fp,
                                || lookup_uv_lock_fp(open_fp),
                                || match parse_uv_lock(&text).map(Arc::new) {
                                    Ok(parsed) => {
                                        store_uv_lock_fp(open_fp, &parsed);
                                        Some(parsed)
                                    }
                                    Err(e) => {
                                        fp_err = Some(format!("parsing {path}: {e}"));
                                        None
                                    }
                                },
                            );
                            let parsed = match fp_hit {
                                Some(p) => p,
                                None => match fp_err {
                                    Some(e) => return Some(Err(e)),
                                    None => match parse_uv_lock(&text) {
                                        Ok(p) => Arc::new(p),
                                        Err(e) => return Some(Err(format!("parsing {path}: {e}"))),
                                    },
                                },
                            };
                            store_uv_lock_fp(open_fp, &parsed);
                            store_uv_lock_entry(
                                norm.as_ref(),
                                UvLockEntry {
                                    live_fp: Some(open_fp),
                                    val: Some(Arc::clone(&parsed)),
                                },
                            );
                            store_shared_utf8(norm.as_ref(), open_fp, Arc::from(text), now_sec);
                            #[cfg(all(
                                target_os = "linux",
                                any(target_arch = "x86_64", target_arch = "aarch64")
                            ))]
                            if stamp_wave_active() {
                                store_stamp_wave_file_fp(std_path, open_fp, now_sec);
                            }
                            if let Some((dir, ref cache_file)) = disk_cache_info {
                                save_uv_lock_disk_cache(
                                    dir,
                                    cache_file,
                                    norm.as_ref(),
                                    open_fp,
                                    &parsed,
                                );
                            }
                            return Some(Ok(parsed));
                        }
                        evict_uv_lock_fp(open_fp);
                        evict_if_present(uv_lock_cache(), norm.as_ref());
                        evict_if_present(shared_utf8_cache(), norm.as_ref());
                        return Some(
                            parse_uv_lock(&text)
                                .map(Arc::new)
                                .map_err(|e| format!("parsing {path}: {e}")),
                        );
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        #[cfg(all(
                            target_os = "linux",
                            any(target_arch = "x86_64", target_arch = "aarch64")
                        ))]
                        {
                            if stamp_wave_active() {
                                store_stamp_wave_not_found(std_path);
                            }
                            if let Some(parent) = std_path.parent() {
                                store_uv_lock_wave_absent(parent);
                            }
                        }
                        evict_if_present(uv_lock_cache(), norm.as_ref());
                        evict_if_present(shared_utf8_cache(), norm.as_ref());
                        return None;
                    }
                    Err(_) => {}
                }
            }
        }
        let Some((is_symlink, fp)) = stat_uv_lock_regular(std_path, true) else {
            evict_if_present(uv_lock_cache(), norm.as_ref());
            evict_if_present(shared_utf8_cache(), norm.as_ref());
            return None;
        };
        let racy = fp.is_racy(now_sec);
        let lookup = || {
            uv_lock_cache().read().ok().and_then(|g| {
                g.get(norm.as_ref())
                    .filter(|e| e.live_fp == Some(fp))
                    .and_then(|e| e.val.as_ref().map(Arc::clone))
            })
        };
        if !racy {
            if let Some(hit) = lookup() {
                return Some(Ok(hit));
            }
            let mut load_err: Option<String> = None;
            let res = uv_lock_sf().run_or_wait((norm.to_path_buf(), fp), lookup, || {
                let mut fp_err: Option<String> = None;
                let fp_hit = uv_lock_fp_sf().run_or_wait(
                    fp,
                    || lookup_uv_lock_fp(fp),
                    || {
                        let loaded = (|| -> Result<Arc<LockedPackages>, String> {
                            let disk_cache_target = if !is_symlink {
                                disk_cache_info.as_ref().map(|(dir, f)| (*dir, f.clone()))
                            } else {
                                None
                            };
                            let (parsed, open_fp, cache_ok, fresh_text, from_disk_cache) =
                                if let Some(text) = lookup_shared_utf8_with_fp(norm.as_ref(), fp) {
                                    let parsed = Arc::new(
                                        parse_uv_lock(&text)
                                            .map_err(|e| format!("parsing {path}: {e}"))?,
                                    );
                                    (parsed, fp, true, None, false)
                                } else if let Some((_, ref cache_file)) = disk_cache_target
                                    && let Some(hit) = match opened_disk_cache.take() {
                                        Some(cache_f) => load_uv_lock_disk_cache_from_file(
                                            cache_f,
                                            norm.as_ref(),
                                            fp,
                                        ),
                                        None => {
                                            load_uv_lock_disk_cache(cache_file, norm.as_ref(), fp)
                                        }
                                    }
                                {
                                    (hit, fp, true, None, true)
                                } else {
                                    let (open_fp, is_reg, text) = if !is_symlink {
                                        #[cfg(all(
                                            target_os = "linux",
                                            any(target_arch = "x86_64", target_arch = "aarch64")
                                        ))]
                                        let pre_fp = stamp_wave_active().then_some(fp);
                                        #[cfg(not(all(
                                            target_os = "linux",
                                            any(target_arch = "x86_64", target_arch = "aarch64")
                                        )))]
                                        let pre_fp: Option<
                                            FileFingerprint,
                                        > = None;
                                        match read_regular_file_direct_with_pre_stat(
                                            std_path, pre_fp,
                                        ) {
                                            Ok((fp, text)) => (fp, true, text),
                                            Err(_) => {
                                                let (is_file, open_fp, text) =
                                                    read_file_to_string_fp(std_path).map_err(
                                                        |e| format!("reading {path}: {e}"),
                                                    )?;
                                                (open_fp, is_file, text)
                                            }
                                        }
                                    } else {
                                        let (is_file, open_fp, text) =
                                            read_file_to_string_fp(std_path)
                                                .map_err(|e| format!("reading {path}: {e}"))?;
                                        (open_fp, is_file, text)
                                    };
                                    let cache_ok =
                                        is_reg && open_fp == fp && !open_fp.is_racy(now_sec);
                                    let parsed = Arc::new(
                                        parse_uv_lock(&text)
                                            .map_err(|e| format!("parsing {path}: {e}"))?,
                                    );
                                    (parsed, open_fp, cache_ok, Some(text), false)
                                };
                            if cache_ok {
                                store_uv_lock_fp(open_fp, &parsed);
                                store_uv_lock_entry(
                                    norm.as_ref(),
                                    UvLockEntry {
                                        live_fp: Some(open_fp),
                                        val: Some(Arc::clone(&parsed)),
                                    },
                                );
                            } else {
                                evict_uv_lock_fp(fp);
                                evict_if_present(uv_lock_cache(), norm.as_ref());
                            }
                            if let Some(text) = fresh_text {
                                if cache_ok {
                                    store_shared_utf8(
                                        norm.as_ref(),
                                        open_fp,
                                        Arc::from(text),
                                        now_sec,
                                    );
                                    if let Some((dir, ref cache_file)) = disk_cache_target {
                                        save_uv_lock_disk_cache(
                                            dir,
                                            cache_file,
                                            norm.as_ref(),
                                            open_fp,
                                            &parsed,
                                        );
                                    }
                                } else {
                                    evict_if_present(shared_utf8_cache(), norm.as_ref());
                                }
                            } else if cache_ok
                                && !from_disk_cache
                                && let Some((dir, ref cache_file)) = disk_cache_target
                            {
                                save_uv_lock_disk_cache(
                                    dir,
                                    cache_file,
                                    norm.as_ref(),
                                    open_fp,
                                    &parsed,
                                );
                            }
                            Ok(parsed)
                        })();
                        match loaded {
                            Ok(v) => Some(v),
                            Err(e) => {
                                fp_err = Some(e);
                                None
                            }
                        }
                    },
                );
                if let Some(v) = fp_hit {
                    store_uv_lock_entry(
                        norm.as_ref(),
                        UvLockEntry {
                            live_fp: Some(fp),
                            val: Some(Arc::clone(&v)),
                        },
                    );
                    return Some(v);
                }
                if let Some(e) = fp_err {
                    load_err = Some(e);
                }
                None
            });
            if let Some(v) = res {
                return Some(Ok(v));
            }
            if let Some(e) = load_err {
                return Some(Err(e));
            }
            // Waiter observed a leader error; fall through to direct read to
            // return the exact error for this call.
        } else {
            evict_uv_lock_fp(fp);
            evict_if_present(uv_lock_cache(), norm.as_ref());
            evict_if_present(shared_utf8_cache(), norm.as_ref());
        }
        let (_, _, text) = match read_file_to_string_fp(std_path) {
            Ok(t) => t,
            Err(e) => return Some(Err(format!("reading {path}: {e}"))),
        };
        Some(
            parse_uv_lock(&text)
                .map(Arc::new)
                .map_err(|e| format!("parsing {path}: {e}")),
        )
    }

    /// Returns `None` if `pkg_json` does not exist or is not a regular file
    /// (following symlinks, matching `Path::is_file()`). Otherwise returns
    /// `Some(version_opt)`.
    pub(super) fn read_pkg_version_if_file(pkg_json: &Utf8Path) -> Option<Option<Arc<str>>> {
        read_pkg_version_if_file_mode(
            pkg_json,
            now_unix_secs(),
            crate::global::readonly_plan_snapshot_mode(),
        )
    }

    #[cfg(test)]
    pub(super) fn read_pkg_version_if_file_at(
        pkg_json: &Utf8Path,
        now_sec: i64,
    ) -> Option<Option<Arc<str>>> {
        read_pkg_version_if_file_mode(pkg_json, now_sec, false)
    }

    pub(super) fn read_pkg_version_if_file_mode(
        pkg_json: &Utf8Path,
        now_sec: i64,
        snapshot_mode: bool,
    ) -> Option<Option<Arc<str>>> {
        let std_path = pkg_json.as_std_path();
        let norm = normalized_path_cow(std_path);
        if snapshot_mode {
            let lookup_plan = || {
                pkg_json_cache()
                    .read()
                    .ok()
                    .and_then(|g| g.get(norm.as_ref()).map(|e| e.val.clone()))
            };
            if let Some(hit) = lookup_plan() {
                return hit;
            }
            return plan_pkg_json_sf()
                .run_or_wait(norm.to_path_buf(), lookup_plan, || {
                    if let Some((live_fp, text)) = lookup_shared_utf8_snapshot_entry(norm.as_ref())
                    {
                        let (store_fp, val) = match parse_package_json_version(&text) {
                            Ok(ver) => (live_fp, Some(ver)),
                            Err(()) => (None, Some(None)),
                        };
                        store_pkg_json_entry(
                            norm.as_ref(),
                            PkgJsonEntry {
                                live_fp: store_fp,
                                val: val.clone(),
                            },
                        );
                        return Some(val);
                    }
                    // Cold direct open with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`
                    // + 32 KiB stack `pread64`: avoids both path `statx` and
                    // `< 32 KiB` `fstat(fd)` in snapshot mode while failing
                    // closed on symlinks (`ELOOP`) and non-regular files.
                    match read_regular_file_direct_no_stat(std_path) {
                        Ok(text) => {
                            let val = match parse_package_json_version(&text) {
                                Ok(ver) => {
                                    store_shared_utf8_snapshot_no_fp(
                                        norm.as_ref(),
                                        Arc::from(text),
                                    );
                                    Some(ver)
                                }
                                Err(()) => Some(None),
                            };
                            store_pkg_json_entry(
                                norm.as_ref(),
                                PkgJsonEntry {
                                    live_fp: None,
                                    val: val.clone(),
                                },
                            );
                            return Some(val);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            store_pkg_json_entry(
                                norm.as_ref(),
                                PkgJsonEntry {
                                    live_fp: None,
                                    val: None,
                                },
                            );
                            return Some(None);
                        }
                        Err(_) => {}
                    }
                    let Some((_, fp)) = stat_regular_file_fp(std_path) else {
                        store_pkg_json_entry(
                            norm.as_ref(),
                            PkgJsonEntry {
                                live_fp: None,
                                val: None,
                            },
                        );
                        return Some(None);
                    };
                    let racy = fp.is_racy(now_sec);
                    let (parsed, open_fp, live_ok, fresh_text) = if !racy
                        && let Some(text) = lookup_shared_utf8_with_fp(norm.as_ref(), fp)
                    {
                        (parse_package_json_version(&text), fp, true, None)
                    } else {
                        match read_file_to_string_fp(std_path) {
                            Ok((is_file, open_fp, text)) => {
                                let live_ok =
                                    !racy && is_file && open_fp == fp && !open_fp.is_racy(now_sec);
                                (
                                    parse_package_json_version(&text),
                                    open_fp,
                                    live_ok,
                                    Some(text),
                                )
                            }
                            Err(_) => {
                                store_pkg_json_entry(
                                    norm.as_ref(),
                                    PkgJsonEntry {
                                        live_fp: None,
                                        val: Some(None),
                                    },
                                );
                                return Some(Some(None));
                            }
                        }
                    };
                    let (store_fp, val) = match parsed {
                        Ok(ver) => {
                            if let Some(text) = fresh_text {
                                store_shared_utf8_mode(
                                    norm.as_ref(),
                                    open_fp,
                                    Arc::from(text),
                                    now_sec,
                                    true,
                                );
                            }
                            (live_ok.then_some(open_fp), Some(ver))
                        }
                        Err(()) => (None, Some(None)),
                    };
                    store_pkg_json_entry(
                        norm.as_ref(),
                        PkgJsonEntry {
                            live_fp: store_fp,
                            val: val.clone(),
                        },
                    );
                    Some(val)
                })
                .flatten();
        }

        let has_mem_entry = pkg_json_cache()
            .read()
            .ok()
            .is_some_and(|g| g.contains_key(norm.as_ref()))
            || shared_utf8_cache()
                .read()
                .ok()
                .is_some_and(|g| g.contains_key(norm.as_ref()));
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let mut wave_pre_fp: Option<FileFingerprint> = None;
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if !has_mem_entry
            && stamp_wave_active()
            && let Some(hit) = lookup_stamp_wave_result(std_path, now_sec)
        {
            match hit {
                Ok(st) if st.is_file && !st.is_symlink => {
                    wave_pre_fp = st.file_fp;
                }
                Ok(st) if !st.is_symlink => {
                    evict_if_present(pkg_json_cache(), norm.as_ref());
                    evict_if_present(shared_utf8_cache(), norm.as_ref());
                    return None;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    evict_if_present(pkg_json_cache(), norm.as_ref());
                    evict_if_present(shared_utf8_cache(), norm.as_ref());
                    return None;
                }
                _ => {}
            }
        }
        if !has_mem_entry {
            let mut ran_leader = false;
            let mut local_racy: Option<Option<Arc<str>>> = None;
            let mut terminal_none = false;
            let sf_res = cold_pkg_json_sf().run_or_wait(
                norm.to_path_buf(),
                || {
                    let (cached_fp, ver) = pkg_json_cache().read().ok().and_then(|g| {
                        let e = g.get(norm.as_ref())?;
                        Some((e.live_fp?, e.val.clone()?))
                    })?;
                    if cached_fp.is_racy(now_sec) {
                        return None;
                    }
                    let (_, live_fp) = stat_regular_file_fp(std_path)?;
                    (live_fp == cached_fp && !live_fp.is_racy(now_sec)).then_some(ver)
                },
                || {
                    ran_leader = true;
                    #[cfg(all(
                        target_os = "linux",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    ))]
                    let open_res = read_regular_file_direct_with_pre_stat(std_path, wave_pre_fp);
                    #[cfg(not(all(
                        target_os = "linux",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    )))]
                    let open_res = read_regular_file_direct_fp(std_path);
                    match open_res {
                        Ok((open_fp, text)) => {
                            let racy = open_fp.is_racy(now_sec);
                            match parse_package_json_version(&text) {
                                Ok(ver) => {
                                    if !racy {
                                        store_pkg_json_entry(
                                            norm.as_ref(),
                                            PkgJsonEntry {
                                                live_fp: Some(open_fp),
                                                val: Some(ver.clone()),
                                            },
                                        );
                                        store_shared_utf8(
                                            norm.as_ref(),
                                            open_fp,
                                            Arc::from(text),
                                            now_sec,
                                        );
                                        #[cfg(all(
                                            target_os = "linux",
                                            any(target_arch = "x86_64", target_arch = "aarch64")
                                        ))]
                                        if stamp_wave_active() {
                                            store_stamp_wave_file_fp(std_path, open_fp, now_sec);
                                        }
                                        return Some(ver);
                                    }
                                    evict_if_present(pkg_json_cache(), norm.as_ref());
                                    evict_if_present(shared_utf8_cache(), norm.as_ref());
                                    local_racy = Some(ver);
                                    None
                                }
                                Err(()) => {
                                    evict_if_present(pkg_json_cache(), norm.as_ref());
                                    if !racy {
                                        store_shared_utf8(
                                            norm.as_ref(),
                                            open_fp,
                                            Arc::from(text),
                                            now_sec,
                                        );
                                        #[cfg(all(
                                            target_os = "linux",
                                            any(target_arch = "x86_64", target_arch = "aarch64")
                                        ))]
                                        if stamp_wave_active() {
                                            store_stamp_wave_file_fp(std_path, open_fp, now_sec);
                                        }
                                    } else {
                                        evict_if_present(shared_utf8_cache(), norm.as_ref());
                                    }
                                    local_racy = Some(None);
                                    None
                                }
                            }
                        }
                        Err(e)
                            if e.kind() == std::io::ErrorKind::NotFound
                                || e.raw_os_error() == Some(20) =>
                        {
                            #[cfg(all(
                                target_os = "linux",
                                any(target_arch = "x86_64", target_arch = "aarch64")
                            ))]
                            if stamp_wave_active() {
                                store_stamp_wave_not_found(std_path);
                            }
                            evict_if_present(pkg_json_cache(), norm.as_ref());
                            evict_if_present(shared_utf8_cache(), norm.as_ref());
                            terminal_none = true;
                            None
                        }
                        Err(_) => None,
                    }
                },
            );
            if let Some(ver) = sf_res {
                return Some(ver);
            }
            if ran_leader {
                if let Some(ver) = local_racy {
                    return Some(ver);
                }
                if terminal_none {
                    return None;
                }
            }
        }

        let Some((_, fp)) = stat_regular_file_fp(std_path) else {
            evict_if_present(pkg_json_cache(), norm.as_ref());
            evict_if_present(shared_utf8_cache(), norm.as_ref());
            return None;
        };
        let racy = fp.is_racy(now_sec);
        let lookup = || {
            pkg_json_cache().read().ok().and_then(|g| {
                g.get(norm.as_ref())
                    .filter(|e| e.live_fp == Some(fp))
                    .and_then(|e| e.val.clone())
            })
        };
        if !racy && let Some(hit) = lookup() {
            return Some(hit);
        }
        let load_and_store = || -> Option<Option<Arc<str>>> {
            let (parsed, open_fp, cache_ok, fresh_text) =
                if !racy && let Some(text) = lookup_shared_utf8_with_fp(norm.as_ref(), fp) {
                    (parse_package_json_version(&text), fp, true, None)
                } else {
                    let (is_file, open_fp, text) = read_file_to_string_fp(std_path).ok()?;
                    let cache_ok = !racy && is_file && open_fp == fp && !open_fp.is_racy(now_sec);
                    let parsed = parse_package_json_version(&text);
                    (parsed, open_fp, cache_ok, Some(text))
                };
            let out = match parsed {
                Ok(ver) => {
                    if cache_ok {
                        store_pkg_json_entry(
                            norm.as_ref(),
                            PkgJsonEntry {
                                live_fp: Some(open_fp),
                                val: Some(ver.clone()),
                            },
                        );
                    } else {
                        evict_if_present(pkg_json_cache(), norm.as_ref());
                    }
                    Some(ver)
                }
                Err(()) => {
                    evict_if_present(pkg_json_cache(), norm.as_ref());
                    None
                }
            };
            if let Some(text) = fresh_text {
                if cache_ok {
                    store_shared_utf8(norm.as_ref(), open_fp, Arc::from(text), now_sec);
                } else {
                    evict_if_present(shared_utf8_cache(), norm.as_ref());
                }
            }
            out
        };
        if !racy {
            let res = pkg_json_sf().run_or_wait((norm.to_path_buf(), fp), lookup, load_and_store);
            Some(res.flatten())
        } else {
            evict_if_present(pkg_json_cache(), norm.as_ref());
            evict_if_present(shared_utf8_cache(), norm.as_ref());
            Some(load_and_store().flatten())
        }
    }

    pub(super) fn read_hidden_lock(hidden: &Utf8Path) -> Option<Arc<HiddenLockIndex>> {
        read_hidden_lock_mode(
            hidden,
            now_unix_secs(),
            crate::global::readonly_plan_snapshot_mode(),
        )
    }

    #[cfg(test)]
    pub(super) fn read_hidden_lock_at(
        hidden: &Utf8Path,
        now_sec: i64,
    ) -> Option<Arc<HiddenLockIndex>> {
        read_hidden_lock_mode(hidden, now_sec, false)
    }

    pub(super) fn read_hidden_lock_mode(
        hidden: &Utf8Path,
        now_sec: i64,
        snapshot_mode: bool,
    ) -> Option<Arc<HiddenLockIndex>> {
        let std_path = hidden.as_std_path();
        let norm = normalized_path_cow(std_path);
        if snapshot_mode {
            let lookup_plan = || {
                hidden_lock_cache()
                    .read()
                    .ok()
                    .and_then(|g| g.get(norm.as_ref()).map(|e| e.val.clone()))
            };
            if let Some(hit) = lookup_plan() {
                return hit;
            }
            return plan_hidden_lock_sf()
                .run_or_wait(norm.to_path_buf(), lookup_plan, || {
                    if let Some((live_fp, text)) = lookup_shared_utf8_snapshot_entry(norm.as_ref())
                    {
                        let idx = parse_hidden_lock_packages(&text).map(Arc::new);
                        let store_fp = idx.as_ref().and(live_fp);
                        store_hidden_lock_entry(
                            norm.as_ref(),
                            HiddenLockEntry {
                                live_fp: store_fp,
                                val: idx.clone(),
                            },
                        );
                        return Some(idx);
                    }
                    match read_regular_file_direct_no_stat(std_path) {
                        Ok(text) => {
                            let idx = parse_hidden_lock_packages(&text).map(Arc::new);
                            if idx.is_some() {
                                store_shared_utf8_snapshot_no_fp(norm.as_ref(), Arc::from(text));
                            }
                            store_hidden_lock_entry(
                                norm.as_ref(),
                                HiddenLockEntry {
                                    live_fp: None,
                                    val: idx.clone(),
                                },
                            );
                            return Some(idx);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            store_hidden_lock_entry(
                                norm.as_ref(),
                                HiddenLockEntry {
                                    live_fp: None,
                                    val: None,
                                },
                            );
                            return Some(None);
                        }
                        Err(_) => {}
                    }
                    let Some((_, fp)) = stat_regular_file_fp(std_path) else {
                        store_hidden_lock_entry(
                            norm.as_ref(),
                            HiddenLockEntry {
                                live_fp: None,
                                val: None,
                            },
                        );
                        return Some(None);
                    };
                    let racy = fp.is_racy(now_sec);
                    let (parsed, open_fp, live_ok, fresh_text) = if !racy
                        && let Some(text) = lookup_shared_utf8_with_fp(norm.as_ref(), fp)
                    {
                        (
                            parse_hidden_lock_packages(&text).map(Arc::new),
                            fp,
                            true,
                            None,
                        )
                    } else {
                        match read_file_to_string_fp(std_path) {
                            Ok((is_file, open_fp, text)) => {
                                let live_ok =
                                    !racy && is_file && open_fp == fp && !open_fp.is_racy(now_sec);
                                (
                                    parse_hidden_lock_packages(&text).map(Arc::new),
                                    open_fp,
                                    live_ok,
                                    Some(text),
                                )
                            }
                            Err(_) => {
                                store_hidden_lock_entry(
                                    norm.as_ref(),
                                    HiddenLockEntry {
                                        live_fp: None,
                                        val: None,
                                    },
                                );
                                return Some(None);
                            }
                        }
                    };
                    if parsed.is_some()
                        && let Some(text) = fresh_text
                    {
                        store_shared_utf8_mode(
                            norm.as_ref(),
                            open_fp,
                            Arc::from(text),
                            now_sec,
                            true,
                        );
                    }
                    store_hidden_lock_entry(
                        norm.as_ref(),
                        HiddenLockEntry {
                            live_fp: (live_ok && parsed.is_some()).then_some(open_fp),
                            val: parsed.clone(),
                        },
                    );
                    Some(parsed)
                })
                .flatten();
        }

        let has_live_entry = hidden_lock_cache()
            .read()
            .ok()
            .is_some_and(|g| g.get(norm.as_ref()).is_some_and(|e| e.live_fp.is_some()))
            || shared_utf8_cache()
                .read()
                .ok()
                .is_some_and(|g| g.get(norm.as_ref()).is_some_and(|e| e.live_fp.is_some()));
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let mut wave_pre_fp: Option<FileFingerprint> = None;
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if !has_live_entry
            && stamp_wave_active()
            && let Some(hit) = lookup_stamp_wave_result(std_path, now_sec)
        {
            match hit {
                Ok(st) if st.is_file && !st.is_symlink => {
                    wave_pre_fp = st.file_fp;
                }
                Ok(st) if !st.is_symlink => {
                    evict_if_present(hidden_lock_cache(), norm.as_ref());
                    evict_if_present(shared_utf8_cache(), norm.as_ref());
                    return None;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    evict_if_present(hidden_lock_cache(), norm.as_ref());
                    evict_if_present(shared_utf8_cache(), norm.as_ref());
                    return None;
                }
                _ => {}
            }
        }
        if !has_live_entry {
            let mut ran_leader = false;
            let mut local_racy: Option<Option<Arc<HiddenLockIndex>>> = None;
            let mut terminal_none = false;
            let sf_res = cold_hidden_lock_sf().run_or_wait(
                norm.to_path_buf(),
                || {
                    let (cached_fp, idx) = hidden_lock_cache().read().ok().and_then(|g| {
                        let e = g.get(norm.as_ref())?;
                        Some((e.live_fp?, Arc::clone(e.val.as_ref()?)))
                    })?;
                    if cached_fp.is_racy(now_sec) {
                        return None;
                    }
                    let (_, live_fp) = stat_regular_file_fp(std_path)?;
                    (live_fp == cached_fp && !live_fp.is_racy(now_sec)).then_some(idx)
                },
                || {
                    ran_leader = true;
                    #[cfg(all(
                        target_os = "linux",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    ))]
                    let open_res = read_regular_file_direct_with_pre_stat(std_path, wave_pre_fp);
                    #[cfg(not(all(
                        target_os = "linux",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    )))]
                    let open_res = read_regular_file_direct_fp(std_path);
                    match open_res {
                        Ok((open_fp, text)) => {
                            let cache_ok = !open_fp.is_racy(now_sec);
                            let parsed = parse_hidden_lock_packages(&text).map(Arc::new);
                            let Some(idx) = parsed else {
                                evict_if_present(hidden_lock_cache(), norm.as_ref());
                                if !cache_ok {
                                    evict_if_present(shared_utf8_cache(), norm.as_ref());
                                }
                                terminal_none = true;
                                return None;
                            };
                            if cache_ok {
                                store_hidden_lock_entry(
                                    norm.as_ref(),
                                    HiddenLockEntry {
                                        live_fp: Some(open_fp),
                                        val: Some(Arc::clone(&idx)),
                                    },
                                );
                                store_shared_utf8(norm.as_ref(), open_fp, Arc::from(text), now_sec);
                                #[cfg(all(
                                    target_os = "linux",
                                    any(target_arch = "x86_64", target_arch = "aarch64")
                                ))]
                                if stamp_wave_active() {
                                    store_stamp_wave_file_fp(std_path, open_fp, now_sec);
                                }
                                Some(idx)
                            } else {
                                evict_if_present(hidden_lock_cache(), norm.as_ref());
                                evict_if_present(shared_utf8_cache(), norm.as_ref());
                                local_racy = Some(Some(idx));
                                None
                            }
                        }
                        Err(e)
                            if e.kind() == std::io::ErrorKind::NotFound
                                || e.raw_os_error() == Some(20) =>
                        {
                            #[cfg(all(
                                target_os = "linux",
                                any(target_arch = "x86_64", target_arch = "aarch64")
                            ))]
                            if stamp_wave_active() {
                                store_stamp_wave_not_found(std_path);
                            }
                            evict_if_present(hidden_lock_cache(), norm.as_ref());
                            evict_if_present(shared_utf8_cache(), norm.as_ref());
                            terminal_none = true;
                            None
                        }
                        Err(_) => None,
                    }
                },
            );
            if let Some(idx) = sf_res {
                return Some(idx);
            }
            if ran_leader {
                if let Some(racy_val) = local_racy {
                    return racy_val;
                }
                if terminal_none {
                    return None;
                }
            }
        }

        let Some((_, fp)) = stat_regular_file_fp(std_path) else {
            evict_if_present(hidden_lock_cache(), norm.as_ref());
            evict_if_present(shared_utf8_cache(), norm.as_ref());
            return None;
        };
        let racy = fp.is_racy(now_sec);
        let lookup = || {
            hidden_lock_cache().read().ok().and_then(|g| {
                g.get(norm.as_ref())
                    .filter(|e| e.live_fp == Some(fp))
                    .and_then(|e| e.val.as_ref().map(Arc::clone))
            })
        };
        if !racy && let Some(hit) = lookup() {
            return Some(hit);
        }
        let load_and_store = || -> Option<Arc<HiddenLockIndex>> {
            let (parsed, open_fp, cache_ok, fresh_text) =
                if !racy && let Some(text) = lookup_shared_utf8_with_fp(norm.as_ref(), fp) {
                    (
                        parse_hidden_lock_packages(&text).map(Arc::new),
                        fp,
                        true,
                        None,
                    )
                } else {
                    let (is_file, open_fp, text) = read_file_to_string_fp(std_path).ok()?;
                    let cache_ok = !racy && is_file && open_fp == fp && !open_fp.is_racy(now_sec);
                    let parsed = parse_hidden_lock_packages(&text).map(Arc::new);
                    (parsed, open_fp, cache_ok, Some(text))
                };
            let Some(idx) = parsed else {
                evict_if_present(hidden_lock_cache(), norm.as_ref());
                if !cache_ok {
                    evict_if_present(shared_utf8_cache(), norm.as_ref());
                }
                return None;
            };
            if cache_ok {
                store_hidden_lock_entry(
                    norm.as_ref(),
                    HiddenLockEntry {
                        live_fp: Some(open_fp),
                        val: Some(Arc::clone(&idx)),
                    },
                );
            } else {
                evict_if_present(hidden_lock_cache(), norm.as_ref());
            }
            if let Some(text) = fresh_text {
                if cache_ok {
                    store_shared_utf8(norm.as_ref(), open_fp, Arc::from(text), now_sec);
                } else {
                    evict_if_present(shared_utf8_cache(), norm.as_ref());
                }
            }
            Some(idx)
        };
        if !racy {
            hidden_lock_sf().run_or_wait((norm.to_path_buf(), fp), lookup, load_and_store)
        } else {
            evict_if_present(hidden_lock_cache(), norm.as_ref());
            evict_if_present(shared_utf8_cache(), norm.as_ref());
            load_and_store()
        }
    }

    fn read_pnpm_dir_entries_portable(dir: &Path) -> Option<Arc<PnpmStoreIndex>> {
        let rd = std::fs::read_dir(dir).ok()?;
        let mut names = Vec::new();
        for ent in rd.flatten() {
            if let Ok(name) = ent.file_name().into_string() {
                names.push(Arc::from(name));
            }
        }
        Some(Arc::new(PnpmStoreIndex::from_names(names)))
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[inline(never)]
    fn read_pnpm_dir_with_fp_direct(dir: &Path) -> Option<(DirFingerprint, Arc<PnpmStoreIndex>)> {
        use std::os::fd::AsRawFd as _;

        let file = linux_fstat::open_dir_nofollow(dir).ok()?;
        let fd = file.as_raw_fd();
        let st = linux_fstat::fstat_fd(fd).ok()?;
        if !st.is_dir() {
            return None;
        }
        let fp = st.to_dir_fingerprint();
        let names = linux_fstat::read_dir_utf8_names_from_fd_opts(fd, Some(fp.dev), false).ok()?;
        if stamp_wave_active() {
            store_stamp_wave_dir_fp(dir, fp, now_unix_secs());
        }
        Some((fp, Arc::new(PnpmStoreIndex::from_names(names))))
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    fn read_pnpm_dir_with_fp_direct(dir: &Path) -> Option<(DirFingerprint, Arc<PnpmStoreIndex>)> {
        let lmeta = std::fs::symlink_metadata(dir).ok()?;
        if !lmeta.file_type().is_dir() {
            return None;
        }
        let fp = DirFingerprint::from_meta(&lmeta);
        let idx = read_pnpm_dir_entries_portable(dir)?;
        Some((fp, idx))
    }

    pub(super) fn read_pnpm_store(store: &Utf8Path) -> Option<Arc<PnpmStoreIndex>> {
        read_pnpm_store_mode(
            store,
            now_unix_secs(),
            crate::global::readonly_plan_snapshot_mode(),
        )
    }

    #[cfg(test)]
    pub(super) fn read_pnpm_store_at(
        store: &Utf8Path,
        now_sec: i64,
    ) -> Option<Arc<PnpmStoreIndex>> {
        read_pnpm_store_mode(store, now_sec, false)
    }

    pub(super) fn read_pnpm_store_mode(
        store: &Utf8Path,
        now_sec: i64,
        snapshot_mode: bool,
    ) -> Option<Arc<PnpmStoreIndex>> {
        let std_path = store.as_std_path();
        let norm = normalized_path_cow(std_path);
        if snapshot_mode {
            let lookup_plan = || {
                pnpm_store_cache()
                    .read()
                    .ok()
                    .and_then(|g| g.get(norm.as_ref()).map(|e| e.val.clone()))
            };
            if let Some(hit) = lookup_plan() {
                return hit;
            }
            if let Some(parent) = std_path.parent()
                && matches!(
                    crate::global::cached_dir_entry_if_loaded(parent, ".pnpm"),
                    Some(None | Some(crate::global::EntryKind::RegularFile))
                )
            {
                store_pnpm_store_entry(
                    norm.as_ref(),
                    PnpmStoreEntry {
                        live_fp: None,
                        val: None,
                    },
                );
                return None;
            }
            return plan_pnpm_store_sf()
                .run_or_wait(norm.to_path_buf(), lookup_plan, || {
                    #[cfg(all(
                        target_os = "linux",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    ))]
                    {
                        use std::os::fd::AsRawFd as _;

                        match linux_fstat::open_dir_nofollow(std_path) {
                            Ok(file) => {
                                let snap_dev = crate::global::lookup_lstat_snapshot(std_path)
                                    .and_then(|res| res.ok())
                                    .and_then(|st| st.dir_fp.map(|fp| fp.dev));
                                let verified_local =
                                    crate::global::is_verified_single_shot_snapshot_dir(std_path);
                                let idx = linux_fstat::read_dir_utf8_names_from_fd_opts(
                                    file.as_raw_fd(),
                                    snap_dev,
                                    verified_local,
                                )
                                .ok()
                                .map(|names| Arc::new(PnpmStoreIndex::from_names(names)));
                                store_pnpm_store_entry(
                                    norm.as_ref(),
                                    PnpmStoreEntry {
                                        live_fp: None,
                                        val: idx.clone(),
                                    },
                                );
                                return Some(idx);
                            }
                            Err(e)
                                if e.kind() == std::io::ErrorKind::NotFound
                                    || e.raw_os_error() == Some(linux_fstat::ENOTDIR) =>
                            {
                                store_pnpm_store_entry(
                                    norm.as_ref(),
                                    PnpmStoreEntry {
                                        live_fp: None,
                                        val: None,
                                    },
                                );
                                return Some(None);
                            }
                            Err(e) if e.raw_os_error() == Some(linux_fstat::ELOOP) => {}
                            Err(_) => {
                                store_pnpm_store_entry(
                                    norm.as_ref(),
                                    PnpmStoreEntry {
                                        live_fp: None,
                                        val: None,
                                    },
                                );
                                return Some(None);
                            }
                        }
                    }
                    let idx = if std_path.is_dir() {
                        read_pnpm_dir_entries_portable(std_path)
                    } else {
                        None
                    };
                    store_pnpm_store_entry(
                        norm.as_ref(),
                        PnpmStoreEntry {
                            live_fp: None,
                            val: idx.clone(),
                        },
                    );
                    Some(idx)
                })
                .flatten();
        }

        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let has_live_pnpm = pnpm_store_cache()
            .read()
            .ok()
            .is_some_and(|g| g.get(norm.as_ref()).is_some_and(|e| e.live_fp.is_some()));
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if !has_live_pnpm
            && stamp_wave_active()
            && let Some(hit) = lookup_stamp_wave_result(std_path, now_sec)
        {
            match hit {
                Ok(st) if !st.is_dir && !st.is_symlink => {
                    evict_if_present(pnpm_store_cache(), norm.as_ref());
                    return None;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    evict_if_present(pnpm_store_cache(), norm.as_ref());
                    return None;
                }
                _ => {}
            }
        }
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if !has_live_pnpm {
            use std::os::fd::AsRawFd as _;

            let mut ran_leader = false;
            let mut local_racy: Option<Arc<PnpmStoreIndex>> = None;
            let mut terminal_none = false;
            let sf_res = cold_pnpm_store_sf().run_or_wait(
                norm.to_path_buf(),
                || {
                    let (cached_fp, idx) = pnpm_store_cache().read().ok().and_then(|g| {
                        let e = g.get(norm.as_ref())?;
                        Some((e.live_fp?, Arc::clone(e.val.as_ref()?)))
                    })?;
                    if cached_fp.is_racy(now_sec) {
                        return None;
                    }
                    let live_fp = lstat_nofollow_path(std_path).ok()?.dir_fp?;
                    (live_fp == cached_fp && !live_fp.is_racy(now_sec)).then_some(idx)
                },
                || {
                    ran_leader = true;
                    match linux_fstat::open_dir_nofollow(std_path) {
                        Ok(file) => {
                            let fd = file.as_raw_fd();
                            if let Ok(st) = linux_fstat::fstat_fd(fd)
                                && st.is_dir()
                            {
                                let open_fp = st.to_dir_fingerprint();
                                let Some(idx) = linux_fstat::read_dir_utf8_names_from_fd_opts(
                                    fd,
                                    Some(open_fp.dev),
                                    false,
                                )
                                .ok()
                                .map(|names| Arc::new(PnpmStoreIndex::from_names(names))) else {
                                    evict_if_present(pnpm_store_cache(), norm.as_ref());
                                    terminal_none = true;
                                    return None;
                                };
                                if !open_fp.is_racy(now_sec) {
                                    store_pnpm_store_entry(
                                        norm.as_ref(),
                                        PnpmStoreEntry {
                                            live_fp: Some(open_fp),
                                            val: Some(Arc::clone(&idx)),
                                        },
                                    );
                                    if stamp_wave_active() {
                                        store_stamp_wave_dir_fp(std_path, open_fp, now_sec);
                                    }
                                    return Some(idx);
                                }
                                evict_if_present(pnpm_store_cache(), norm.as_ref());
                                local_racy = Some(idx);
                                return None;
                            }
                            evict_if_present(pnpm_store_cache(), norm.as_ref());
                            terminal_none = true;
                            None
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            if stamp_wave_active() {
                                store_stamp_wave_not_found(std_path);
                            }
                            evict_if_present(pnpm_store_cache(), norm.as_ref());
                            terminal_none = true;
                            None
                        }
                        Err(e)
                            if e.raw_os_error() == Some(linux_fstat::ELOOP)
                                || e.raw_os_error() == Some(linux_fstat::ENOTDIR) =>
                        {
                            // Symlink `.pnpm` (Linux returns `ENOTDIR` or `ELOOP` for
                            // `O_DIRECTORY | O_NOFOLLOW` on a symlink) or non-dir:
                            // fall through to `lstat_nofollow_path` / `stat_follow_path`.
                            None
                        }
                        Err(_) => {
                            evict_if_present(pnpm_store_cache(), norm.as_ref());
                            terminal_none = true;
                            None
                        }
                    }
                },
            );
            if let Some(idx) = sf_res {
                return Some(idx);
            }
            if ran_leader {
                if let Some(idx) = local_racy {
                    return Some(idx);
                }
                if terminal_none {
                    return None;
                }
            }
        }

        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let fp = {
            let st = match lstat_nofollow_path(std_path) {
                Ok(s) => s,
                Err(_) => {
                    evict_if_present(pnpm_store_cache(), norm.as_ref());
                    return None;
                }
            };
            if st.is_symlink {
                evict_if_present(pnpm_store_cache(), norm.as_ref());
                return match stat_follow_path(std_path) {
                    Ok(m) if m.is_dir => read_pnpm_dir_entries_portable(std_path),
                    _ => None,
                };
            }
            match st.dir_fp {
                Some(fp) => fp,
                None => {
                    evict_if_present(pnpm_store_cache(), norm.as_ref());
                    return None;
                }
            }
        };
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        let fp = {
            let lmeta = match std::fs::symlink_metadata(std_path) {
                Ok(m) => m,
                Err(_) => {
                    evict_if_present(pnpm_store_cache(), norm.as_ref());
                    return None;
                }
            };
            if lmeta.file_type().is_symlink() {
                evict_if_present(pnpm_store_cache(), norm.as_ref());
                return match std::fs::metadata(std_path) {
                    Ok(m) if m.file_type().is_dir() => read_pnpm_dir_entries_portable(std_path),
                    _ => None,
                };
            }
            if !lmeta.file_type().is_dir() {
                evict_if_present(pnpm_store_cache(), norm.as_ref());
                return None;
            }
            DirFingerprint::from_meta(&lmeta)
        };
        let racy = fp.is_racy(now_sec);
        let lookup = || {
            pnpm_store_cache().read().ok().and_then(|g| {
                g.get(norm.as_ref())
                    .filter(|e| e.live_fp == Some(fp))
                    .and_then(|e| e.val.as_ref().map(Arc::clone))
            })
        };
        if !racy && let Some(hit) = lookup() {
            return Some(hit);
        }
        let load_and_store = || -> Option<Arc<PnpmStoreIndex>> {
            let (open_fp, idx) = read_pnpm_dir_with_fp_direct(std_path)?;
            let cache_ok = !racy && open_fp == fp && !open_fp.is_racy(now_sec);
            if cache_ok {
                store_pnpm_store_entry(
                    norm.as_ref(),
                    PnpmStoreEntry {
                        live_fp: Some(open_fp),
                        val: Some(Arc::clone(&idx)),
                    },
                );
            } else {
                evict_if_present(pnpm_store_cache(), norm.as_ref());
            }
            Some(idx)
        };
        if !racy {
            pnpm_store_sf().run_or_wait((norm.to_path_buf(), fp), lookup, load_and_store)
        } else {
            evict_if_present(pnpm_store_cache(), norm.as_ref());
            load_and_store()
        }
    }

    #[cfg(test)]
    pub(super) fn is_pnpm_store_cached(path: &Path) -> bool {
        let norm = normalized_path_cow(path);
        pnpm_store_cache()
            .read()
            .ok()
            .is_some_and(|g| g.get(norm.as_ref()).is_some_and(|e| e.live_fp.is_some()))
    }

    #[cfg(test)]
    pub(super) fn is_pnpm_store_snapshot_cached(path: &Path) -> bool {
        let norm = normalized_path_cow(path);
        pnpm_store_cache()
            .read()
            .ok()
            .is_some_and(|g| g.contains_key(norm.as_ref()))
    }

    #[cfg(test)]
    pub(super) fn is_uv_lock_cached(path: &Path) -> bool {
        let norm = normalized_path_cow(path);
        uv_lock_cache()
            .read()
            .ok()
            .is_some_and(|g| g.get(norm.as_ref()).is_some_and(|e| e.live_fp.is_some()))
    }

    #[cfg(test)]
    pub(super) fn is_uv_lock_snapshot_cached(path: &Path) -> bool {
        let norm = normalized_path_cow(path);
        uv_lock_cache()
            .read()
            .ok()
            .is_some_and(|g| g.contains_key(norm.as_ref()))
    }

    #[cfg(test)]
    pub(super) fn evict_uv_lock_mem_caches(path: &Path) {
        let norm = normalized_path_cow(path);
        let live_fp = uv_lock_cache()
            .read()
            .ok()
            .and_then(|g| g.get(norm.as_ref()).and_then(|e| e.live_fp));
        if let Some(fp) = live_fp {
            evict_uv_lock_fp(fp);
        }
        evict_if_present(uv_lock_cache(), norm.as_ref());
        evict_if_present(shared_utf8_cache(), norm.as_ref());
    }

    #[cfg(test)]
    pub(super) fn uv_lock_disk_cache_path_for_test(cache_dir: &Path, lock_path: &Path) -> PathBuf {
        let norm = normalized_path_cow(lock_path);
        uv_lock_disk_cache_file(cache_dir, norm.as_ref())
    }

    #[cfg(test)]
    pub(super) fn is_pkg_json_cached(path: &Path) -> bool {
        let norm = normalized_path_cow(path);
        pkg_json_cache()
            .read()
            .ok()
            .is_some_and(|g| g.get(norm.as_ref()).is_some_and(|e| e.live_fp.is_some()))
    }

    #[cfg(test)]
    pub(super) fn is_pkg_json_snapshot_cached(path: &Path) -> bool {
        let norm = normalized_path_cow(path);
        pkg_json_cache()
            .read()
            .ok()
            .is_some_and(|g| g.contains_key(norm.as_ref()))
    }

    #[cfg(test)]
    pub(super) fn is_hidden_lock_cached(path: &Path) -> bool {
        let norm = normalized_path_cow(path);
        hidden_lock_cache()
            .read()
            .ok()
            .is_some_and(|g| g.get(norm.as_ref()).is_some_and(|e| e.live_fp.is_some()))
    }

    #[cfg(test)]
    pub(super) fn is_hidden_lock_snapshot_cached(path: &Path) -> bool {
        let norm = normalized_path_cow(path);
        hidden_lock_cache()
            .read()
            .ok()
            .is_some_and(|g| g.contains_key(norm.as_ref()))
    }

    #[cfg(test)]
    pub(crate) fn is_shared_utf8_cached(path: &Path) -> bool {
        let norm = normalized_path_cow(path);
        shared_utf8_cache().read().ok().is_some_and(|g| {
            g.get(norm.as_ref())
                .is_some_and(|e| e.live_fp.is_some() && e.text.is_some())
        })
    }

    #[cfg(test)]
    pub(super) fn is_shared_utf8_snapshot_cached(path: &Path) -> bool {
        let norm = normalized_path_cow(path);
        shared_utf8_cache()
            .read()
            .ok()
            .is_some_and(|g| g.contains_key(norm.as_ref()))
    }
}

#[cfg(not(unix))]
pub(crate) mod file_cache {
    use std::path::Path;
    use std::sync::Arc;

    use camino::Utf8Path;

    use super::{
        HiddenLockIndex, LockedPackages, PnpmStoreIndex, parse_hidden_lock_packages,
        parse_package_json_version, parse_uv_lock,
    };

    pub(crate) fn read_file_bytes_no_stat(path: &Path) -> std::io::Result<Vec<u8>> {
        std::fs::read(path)
    }

    pub(crate) fn read_file_to_string_no_stat(path: &Path) -> std::io::Result<String> {
        std::fs::read_to_string(path)
    }

    pub(crate) fn read_utf8_cached(path: &Path) -> std::io::Result<Arc<str>> {
        std::fs::read_to_string(path).map(Arc::from)
    }

    pub(crate) fn read_utf8_if_file(path: &Path) -> Option<Arc<str>> {
        if !path.is_file() {
            return None;
        }
        std::fs::read_to_string(path).ok().map(Arc::from)
    }

    pub(super) fn read_uv_lock_if_file(
        path: &Utf8Path,
    ) -> Option<Result<Arc<LockedPackages>, String>> {
        if !path.is_file() {
            return None;
        }
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => return Some(Err(format!("reading {path}: {e}"))),
        };
        Some(
            parse_uv_lock(&text)
                .map(Arc::new)
                .map_err(|e| format!("parsing {path}: {e}")),
        )
    }

    pub(super) fn read_pkg_version_if_file(pkg_json: &Utf8Path) -> Option<Option<Arc<str>>> {
        if !pkg_json.is_file() {
            return None;
        }
        let text = std::fs::read_to_string(pkg_json).ok();
        Some(text.and_then(|t| parse_package_json_version(&t).ok().flatten()))
    }

    pub(super) fn read_hidden_lock(hidden: &Utf8Path) -> Option<Arc<HiddenLockIndex>> {
        let text = std::fs::read_to_string(hidden).ok()?;
        parse_hidden_lock_packages(&text).map(Arc::new)
    }

    pub(super) fn read_pnpm_store(store: &Utf8Path) -> Option<Arc<PnpmStoreIndex>> {
        if !store.is_dir() {
            return None;
        }
        let rd = store.read_dir_utf8().ok()?;
        let names = rd.flatten().map(|ent| Arc::from(ent.file_name()));
        Some(Arc::new(PnpmStoreIndex::from_names(names)))
    }
}

fn version_of(pkg_json: &Utf8Path) -> Option<Arc<str>> {
    file_cache::read_pkg_version_if_file(pkg_json).flatten()
}

/// In read-only plan snapshot mode, return `true` when `dir` is already
/// loaded in `global::dir_stat_cache` and proved to have no `node_modules`
/// directory (not even a symlink). Always `false` in live mode so zero extra
/// `stat` calls are added there.
fn dir_proved_without_node_modules(dir: &Utf8Path) -> bool {
    #[cfg(unix)]
    {
        crate::global::readonly_plan_snapshot_mode()
            && matches!(
                crate::global::cached_dir_entry_if_loaded(dir.as_std_path(), "node_modules"),
                Some(None | Some(crate::global::EntryKind::RegularFile))
            )
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        false
    }
}

/// `Ok(())` if `name@version` is installed where node would find it from the
/// project dir, or anywhere in npm's hidden lockfile
/// (`node_modules/.package-lock.json`). Otherwise `Err(what was found)`.
pub fn installed(project_dir: &Utf8Path, name: &str, version: &str) -> Result<(), String> {
    if name.is_empty() || name.contains("..") || name.starts_with('/') || name.contains('\\') {
        return Err(format!("invalid package name {name:?}"));
    }
    let mut found: Option<Arc<str>> = None;
    let mut dir = Some(project_dir);
    while let Some(d) = dir {
        if !dir_proved_without_node_modules(d) {
            let pj = d.join("node_modules").join(name).join("package.json");
            if let Some(ver) = file_cache::read_pkg_version_if_file(&pj) {
                if ver.as_deref() == Some(version) {
                    return Ok(());
                }
                found = ver;
                break;
            }
        }
        dir = d.parent();
    }
    // Nested installs: npm records every installed package in its hidden lockfile.
    let mut dir = Some(project_dir);
    while let Some(d) = dir {
        if !dir_proved_without_node_modules(d) {
            let hidden = d.join("node_modules/.package-lock.json");
            if let Some(index) = file_cache::read_hidden_lock(&hidden) {
                if let Some(candidates) = index.by_name.get(name) {
                    for entry in candidates {
                        if entry.version.as_ref() == version
                            && version_of(&d.join(entry.path.as_ref()).join("package.json"))
                                .as_deref()
                                == Some(version)
                        {
                            return Ok(());
                        }
                    }
                }
                break;
            }
        }
        dir = d.parent();
    }
    // pnpm: every installed package is in the virtual store, as
    // node_modules/.pnpm/<name, '/' as '+'>@<version>[_<peers>|(<peers>)]/node_modules/<name>.
    let mut dir = Some(project_dir);
    while let Some(d) = dir {
        if !dir_proved_without_node_modules(d) {
            let store = d.join("node_modules/.pnpm");
            if let Some(index) = file_cache::read_pnpm_store(&store) {
                let pkg_key = name.replace('/', "+");
                let prefix = format!("{pkg_key}@{version}");
                if let Some(candidates) = index.candidates(&pkg_key) {
                    for ent_name in candidates {
                        let Some(rest) = ent_name.strip_prefix(&prefix) else {
                            continue;
                        };
                        if (rest.is_empty() || rest.starts_with('_') || rest.starts_with('('))
                            && version_of(
                                &store
                                    .join(ent_name.as_ref())
                                    .join("node_modules")
                                    .join(name)
                                    .join("package.json"),
                            )
                            .as_deref()
                                == Some(version)
                        {
                            return Ok(());
                        }
                    }
                }
                break;
            }
        }
        dir = d.parent();
    }
    Err(found
        .map(|v| v.to_string())
        .unwrap_or_else(|| "not installed".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// pnpm: a package that is not linked at the top of node_modules is
    /// found in the virtual store (with a peer-dependency suffix too).
    #[test]
    fn pnpm_virtual_store() {
        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let app = root.join("apps/web");
        std::fs::create_dir_all(&app).unwrap();
        for (dir, name, ver) in [
            ("ms@2.1.3", "ms", "2.1.3"),
            ("@scope+pkg@1.0.0_react@19.0.0", "@scope/pkg", "1.0.0"),
        ] {
            let p = root
                .join("node_modules/.pnpm")
                .join(dir)
                .join("node_modules")
                .join(name);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(
                p.join("package.json"),
                format!(r#"{{"name":"{name}","version":"{ver}"}}"#),
            )
            .unwrap();
        }
        assert_eq!(super::installed(&app, "ms", "2.1.3"), Ok(()));
        assert_eq!(super::installed(&app, "@scope/pkg", "1.0.0"), Ok(()));
        assert!(super::installed(&app, "ms", "2.1.4").is_err());
        assert!(super::installed(&app, "m", "2.1.3").is_err());
    }

    const LOCK: &str = r#"version = 1
revision = 3
requires-python = ">=3.10"

[[package]]
name = "idna"
version = "3.20"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "typing-extensions"
version = "4.15.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest-abcd"
source = { virtual = "." }
"#;

    fn installed(pairs: &[(&str, &[&str])]) -> Result<InstalledExternals, String> {
        Ok(pairs
            .iter()
            .map(|(n, vs)| (n.to_string(), vs.iter().map(|v| v.to_string()).collect()))
            .collect())
    }

    #[test]
    fn uv_lock_parses_and_normalises() {
        let l = parse_uv_lock(LOCK).unwrap();
        assert!(l.versions["idna"].contains("3.20"));
        assert!(l.versions.contains_key("typing-extensions"));
        assert!(
            !l.versions.contains_key("pytest-abcd"),
            "virtual projects have no version"
        );
        assert!(l.local.is_empty());
        assert_eq!(normalise_dist("Typing_Extensions"), "typing-extensions");
        assert_eq!(normalise_dist("zope.interface"), "zope-interface");
        assert!(parse_uv_lock("[[package]\n").is_err());
    }

    #[test]
    fn python_externals_fail_open() {
        let lock = Ok(Some(parse_uv_lock(LOCK).unwrap()));
        let inst = installed(&[
            ("idna", &["3.20"]),
            ("pytest", &["9.1.1"]),
            ("dup", &["1", "2"]),
        ]);
        assert_eq!(python_installed(&inst, &lock, "idna", "3.20"), Ok(()));
        assert_eq!(python_installed(&inst, &lock, "IDNA", "3.20"), Ok(()));
        // A different version installed.
        assert_eq!(
            python_installed(&inst, &lock, "idna", "3.19"),
            Err("3.20".into())
        );
        // Missing package.
        assert_eq!(
            python_installed(&inst, &lock, "requests", "2.0"),
            Err("not installed".into())
        );
        // Installed but not pinned by uv.lock.
        assert!(
            python_installed(&inst, &lock, "pytest", "9.1.1")
                .unwrap_err()
                .contains("not in uv.lock")
        );
        // Ambiguous installation.
        assert!(
            python_installed(&inst, &lock, "dup", "1")
                .unwrap_err()
                .contains("several versions")
        );
        // Errors enumerating or reading the lock never match.
        assert!(python_installed(&Err("boom".into()), &lock, "idna", "3.20").is_err());
        assert!(python_installed(&inst, &Err("bad".into()), "idna", "3.20").is_err());
        // No lockfile: the installed version decides.
        assert_eq!(
            python_installed(&inst, &Ok(None), "pytest", "9.1.1"),
            Ok(())
        );
    }

    #[test]
    fn go_modules_must_be_in_the_build_list_exactly() {
        let list: Result<InstalledExternals, String> = Ok([
            ("golang.org/x/sync".to_owned(), vec!["v0.20.0".to_owned()]),
            ("example.com/Up".to_owned(), vec!["v1.0.0".to_owned()]),
            (
                "example.com/lib".to_owned(),
                vec!["local:../lib".to_owned()],
            ),
        ]
        .into_iter()
        .collect());
        assert_eq!(go_installed(&list, "golang.org/x/sync", "v0.20.0"), Ok(()));
        assert_eq!(
            go_installed(&list, "golang.org/x/sync", "v0.22.0"),
            Err("v0.20.0".into())
        );
        assert!(
            go_installed(&list, "example.com/up", "v1.0.0").is_err(),
            "case-sensitive"
        );
        assert!(go_installed(&list, "example.com/lib", "v1.0.0").is_err());
        assert!(go_installed(&Err("boom".into()), "golang.org/x/sync", "v0.20.0").is_err());
    }

    #[test]
    fn cargo_crates_must_be_locked_exactly() {
        let lock: Result<InstalledExternals, String> = Ok([(
            "syn".to_owned(),
            vec![
                "1.0.109 registry+x aa".to_owned(),
                "2.0.1 registry+x bb".to_owned(),
            ],
        )]
        .into_iter()
        .collect());
        assert_eq!(cargo_locked(&lock, "syn", "2.0.1 registry+x bb"), Ok(()));
        assert_eq!(cargo_locked(&lock, "syn", "1.0.109 registry+x aa"), Ok(()));
        assert!(
            cargo_locked(&lock, "syn", "2.0.1 registry+x cc").is_err(),
            "checksum"
        );
        assert!(cargo_locked(&lock, "hex", "0.4.3 registry+x dd").is_err());
        assert!(cargo_locked(&Err("gone".into()), "syn", "2.0.1 registry+x bb").is_err());
    }

    #[test]
    fn rails_gems_must_be_in_the_bundle_exactly() {
        let b: Result<InstalledExternals, String> = Ok([
            ("rack".to_owned(), vec!["3.2.7".to_owned()]),
            ("mygem".to_owned(), vec!["0.1.0 git abc123".to_owned()]),
        ]
        .into_iter()
        .collect());
        assert_eq!(rails_bundled(&b, "rack", "3.2.7"), Ok(()));
        assert_eq!(rails_bundled(&b, "rack", "3.2.6"), Err("3.2.7".into()));
        assert!(rails_bundled(&b, "pg", "1.0").is_err());
        assert!(rails_bundled(&b, "mygem", "0.1.0 git def456").is_err());
        assert!(rails_bundled(&Err("boom".into()), "rack", "3.2.7").is_err());
    }

    #[test]
    fn native_stem_is_the_name_up_to_the_first_dot() {
        assert_eq!(native_stem("native:libvips.42.dylib"), "libvips");
        assert_eq!(native_stem("native:libvips.so.42"), "libvips");
        assert_eq!(native_stem("libvips.so"), "libvips");
        assert_eq!(native_stem("native:libglib-2.0.0.dylib"), "libglib-2");
        assert_eq!(native_stem("native:libglib-2.0.so.0"), "libglib-2");
        assert_eq!(native_stem("native:libvips"), "libvips");
        assert_eq!(native_stem("native:"), "");
        assert_eq!(native_stem("native:.hidden.so"), "");
        assert_ne!(native_stem("native:libvips-cpp.42.dylib"), "libvips");
    }

    fn natives(pairs: &[(&str, &str)]) -> Result<InstalledExternals, String> {
        Ok(pairs
            .iter()
            .map(|(n, v)| (n.to_string(), vec![v.to_string()]))
            .collect())
    }

    /// `policy.libraries = "any"`: the macOS build of libvips
    /// (`libvips.42.dylib`, one hash) matches the Linux one
    /// (`libvips.so.42`, another hash) by library name; under "exact" it
    /// does not. A library not loaded here never matches.
    #[test]
    fn native_libraries_match_by_stem_only_under_any() {
        use crate::config::Libraries::{Any, Exact};
        let linux = natives(&[("native:libvips.so.42", "sha256:linux"), ("rack", "3.2.7")]);
        let mac = "native:libvips.42.dylib";
        // Same stem, other file name and hash.
        let e = rails_native(&linux, mac, "sha256:mac", Exact).unwrap_err();
        assert!(e.contains("native:libvips.so.42 sha256:linux"), "{e}");
        assert!(e.contains("policy.libraries = \"any\""), "{e}");
        let note = rails_native(&linux, mac, "sha256:mac", Any)
            .unwrap()
            .unwrap();
        assert!(note.contains("native:libvips.so.42"), "{note}");
        // "unresolved" (a library FFI gave no path for) too.
        assert!(rails_native(&linux, mac, "unresolved", Any).is_ok());
        // Same file name, other hash: only "any" accepts it.
        assert_eq!(
            rails_native(&linux, "native:libvips.so.42", "sha256:other", Exact),
            Err("sha256:linux".into())
        );
        assert!(
            rails_native(&linux, "native:libvips.so.42", "sha256:other", Any)
                .unwrap()
                .is_some()
        );
        // Identical: Ok under both, no note.
        for l in [Exact, Any] {
            assert_eq!(
                rails_native(&linux, "native:libvips.so.42", "sha256:linux", l),
                Ok(None)
            );
        }
        // Stem not loaded here: Err under both, naming the stem.
        let none = natives(&[("rack", "3.2.7"), ("native:libffi.8.dylib", "sha256:f")]);
        for l in [Exact, Any] {
            let e = rails_native(&none, mac, "sha256:mac", l).unwrap_err();
            assert!(
                e.starts_with("native library libvips: not loaded here"),
                "{e}"
            );
        }
        let e = rails_native(&none, mac, "sha256:mac", Any).unwrap_err();
        assert!(
            e.contains("looked for a native library named libvips"),
            "{e}"
        );
        // A gem named like the stem is not a native library.
        let gem = natives(&[("libvips", "1.0")]);
        assert!(rails_native(&gem, mac, "sha256:mac", Any).is_err());
        // libvips-cpp is another library.
        let cpp = natives(&[("native:libvips-cpp.42.dylib", "sha256:c")]);
        assert!(rails_native(&cpp, mac, "sha256:mac", Any).is_err());
        assert!(rails_native(&Err("boom".into()), mac, "sha256:mac", Any).is_err());
    }

    /// Regression: a non-editable path dependency (`source = { directory =
    /// "libs/mylib" }`) keeps its version when its code in the repository is
    /// edited; it must never match by version.
    #[test]
    fn local_directory_and_path_sources_never_match() {
        let lock = format!(
            "{LOCK}\n[[package]]\nname = \"MyLib\"\nversion = \"0.1.0\"\nsource = {{ directory = \"libs/mylib\" }}\n\n[[package]]\nname = \"wheel-dep\"\nversion = \"1.0\"\nsource = {{ path = \"vendor/wheel_dep-1.0-py3-none-any.whl\" }}\n\n[[package]]\nname = \"edit\"\nversion = \"0.2.0\"\nsource = {{ editable = \"libs/edit\" }}\n"
        );
        let l = parse_uv_lock(&lock).unwrap();
        assert!(l.local.contains("mylib") && l.local.contains("wheel-dep"));
        assert!(!l.local.contains("edit") && !l.local.contains("idna"));
        let lock = Ok(Some(l.clone()));
        let inst = installed(&[
            ("mylib", &["0.1.0"]),
            ("wheel-dep", &["1.0"]),
            ("idna", &["3.20"]),
        ]);
        let e = python_installed(&inst, &lock, "mylib", "0.1.0").unwrap_err();
        assert!(e.contains("local directory"), "{e}");
        assert!(python_installed(&inst, &lock, "wheel-dep", "1.0").is_err());
        assert_eq!(python_installed(&inst, &lock, "idna", "3.20"), Ok(()));
        assert!(local_source_reason(&l, "MyLib").is_some());
        assert!(local_source_reason(&l, "idna").is_none());
    }

    #[test]
    fn uv_lock_fast_matches_dom_on_real_lockfiles() {
        for (label, text) in [
            (
                "demo/pytest-app/uv.lock",
                include_str!("../../../demo/pytest-app/uv.lock"),
            ),
            (
                "fixtures/pytest-abcd/uv.lock",
                include_str!("../../../fixtures/pytest-abcd/uv.lock"),
            ),
        ] {
            let fast = parse_uv_lock_fast(text)
                .unwrap_or_else(|_| panic!("{label} unexpectedly fell back to DOM parser"));
            let dom = parse_uv_lock_dom(text).unwrap();
            assert_eq!(fast, dom, "mismatch on {label}");
            assert_eq!(
                parse_uv_lock(text).unwrap(),
                dom,
                "public API mismatch on {label}"
            );
        }
    }

    #[test]
    fn uv_lock_fast_edge_cases_and_fallbacks_match_dom() {
        // Cases that should stay on the zero-DOM fast path AND match `parse_uv_lock_dom`.
        let fast_cases: &[(&str, &str)] = &[
            ("empty", ""),
            ("comments_only", "# header comment\n\n# second\n"),
            (
                "crlf_and_comments",
                "version = 1 # comment\r\nrevision = 3\r\n\r\n[[package]] # pkg\r\nname = \"Foo_Bar\" # inline\r\nversion = \"1.2.3\"\r\nsource = { registry = \"https://pypi.org/simple\" }\r\nwheels = [\r\n  # wheel comment\r\n  { url = \"https://x/a.whl\", size = 42, upload-time = 2025-01-01T00:00:00Z },\r\n]\r\n",
            ),
            (
                "escapes_and_literal_strings",
                "[[package]]\nname = 'My.Pkg'\nversion = \"1.0\\u002e0\"\nsource = { registry = 'https://example.test/\"quoted\"' }\n\n[[package]]\nname = \"esc\\u002dname\"\nversion = \"0.1.0\\tbeta\"\nsource = { directory = \"libs\\\\sub\\\"dir\" }\n",
            ),
            (
                "subtable_source_directory_and_path",
                "[[package]]\nname = \"DirPkg\"\nversion = \"0.1.0\"\n[package.metadata]\nrequires-dist = []\n[package.source]\ndirectory = \"libs/dirpkg\"\n\n[[package]]\nversion = \"2.0.0\"\nname = \"Path_Pkg\"\n[package.source]\npath = 'vendor/path.whl'\n\n[[package]]\nname = \"RegPkg\"\nversion = \"3.0.0\"\n[package.source]\nregistry = \"https://pypi.org/simple\"\n",
            ),
            (
                "multiline_strings_and_arrays",
                "[options]\nexclude-newer = 2025-01-15T12:30:00.5Z\nuniversal = true\n\n[[package]]\nname = '''Multi.Lit'''\nversion = \"\"\"\n1.0.0\"\"\"\nsource = { path = \"\"\"a/\\\n    b.whl\"\"\" }\ndependencies = [\n  # dep 1\n  { name = \"a\", editable = false },\n  { name = \"b\", marker = '''python_version >= \"3.10\"''' },\n]\n",
            ),
            (
                "multi_version_same_package_and_virtual",
                "[[package]]\nname = \"urllib3\"\nversion = \"1.26.20\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n[[package]]\nname = \"Urllib_3\"\nversion = \"2.3.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n[[package]]\nname = \"root-ws\"\nsource = { virtual = \".\" }\n",
            ),
            (
                "package_array_subtable",
                "[[package]]\nname = \"pkg\"\nversion = \"1.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n[[package.wheels]]\nurl = \"https://a\"\n[[package.wheels]]\nurl = \"https://b\"\n",
            ),
        ];
        for (label, text) in fast_cases {
            let fast = parse_uv_lock_fast(text)
                .unwrap_or_else(|_| panic!("case {label} unexpectedly fell back to DOM"));
            let dom = parse_uv_lock_dom(text).unwrap();
            assert_eq!(fast, dom, "fast vs DOM mismatch on {label}");
        }

        // Valid TOML constructs intentionally handled via clean DOM fallback.
        let fallback_valid_cases: &[(&str, &str)] = &[
            (
                "dotted_source_directory",
                "[[package]]\nname = \"dotted-dir\"\nversion = \"0.1.0\"\nsource.directory = \"libs/d\"\n",
            ),
            (
                "dotted_source_path",
                "[[package]]\nname = \"dotted-path\"\nversion = \"0.2.0\"\nsource.path = \"dist/p.whl\"\n",
            ),
            (
                "quoted_key_and_non_string_version",
                "[[package]]\n\"name\" = \"weird\"\nversion = 1\nsource = \"not-a-table\"\n",
            ),
            (
                "subtable_package_source_directory",
                "[[package]]\nname = \"sub-dir\"\nversion = \"1.0\"\n[package.source.directory]\nnested = true\n",
            ),
            (
                "multiline_string_with_crlf_body",
                "[[package]]\nname = \"crlf-ml\"\nversion = \"\"\"\r\n1.0\r\n\"\"\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
            ),
            (
                "utf8_bom",
                "\u{feff}version = 1\n[[package]]\nname = \"bom-pkg\"\nversion = \"1.0\"\n",
            ),
        ];
        for (label, text) in fallback_valid_cases {
            assert!(
                parse_uv_lock_fast(text).is_err(),
                "case {label} should fall back to DOM"
            );
            let dom = parse_uv_lock_dom(text).unwrap();
            assert_eq!(
                parse_uv_lock(text).unwrap(),
                dom,
                "fallback result mismatch on {label}"
            );
        }

        // Invalid / malformed TOML inputs must fail closed identically to DOM.
        let invalid_cases: &[(&str, &str)] = &[
            ("unclosed_header", "[[package]\n"),
            ("package_not_array_table", "[package]\nname = \"a\"\n"),
            ("package_not_array_str", "package = \"a\"\n"),
            ("missing_name", "[[package]]\nversion = \"1.0\"\n"),
            ("non_string_name", "[[package]]\nname = 123\n"),
            (
                "duplicate_pkg_key",
                "[[package]]\nname = \"a\"\nname = \"b\"\n",
            ),
            (
                "duplicate_top_key",
                "version = 1\nversion = 2\n[[package]]\nname = \"a\"\n",
            ),
            (
                "source_inline_and_subtable_clash",
                "[[package]]\nname = \"a\"\nsource = { registry = \"x\" }\n[package.source]\ndirectory = \"y\"\n",
            ),
            (
                "duplicate_subtable",
                "[[package]]\nname = \"a\"\n[package.metadata]\na = 1\n[package.metadata]\nb = 2\n",
            ),
            ("bare_word_scalar", "version = bogus\n"),
            ("leading_zero_int", "version = 01\n"),
            ("unclosed_string", "[[package]]\nname = \"a\n"),
            ("unclosed_array", "[[package]]\nname = \"a\"\nwheels = [\n"),
            (
                "unclosed_inline_table",
                "[[package]]\nname = \"a\"\nsource = { registry = \"x\"\n",
            ),
            ("invalid_escape", "[[package]]\nname = \"a\\q\"\n"),
            (
                "package_subtable_before_package",
                "[package.source]\ndirectory = \"x\"\n",
            ),
            (
                "duplicate_inline_table_key",
                "[[package]]\nname = \"a\"\nsource = { path = \"x\", path = \"y\" }\n",
            ),
        ];
        for (label, text) in invalid_cases {
            let dom_err =
                parse_uv_lock_dom(text).expect_err(&format!("DOM unexpectedly accepted {label}"));
            let pub_err = parse_uv_lock(text)
                .expect_err(&format!("parse_uv_lock unexpectedly accepted {label}"));
            assert_eq!(pub_err, dom_err, "error mismatch on {label}");
        }
    }

    #[test]
    fn hidden_lock_nested_and_stale_checks() {
        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let app = root.join("packages/app");
        std::fs::create_dir_all(&app).unwrap();

        // Top-level has vitest 4.0.0; nested install under foo has vitest 5.0.2 and @scope/bar 1.2.3.
        let top_vitest = root.join("node_modules/vitest");
        let nested_vitest = root.join("node_modules/foo/node_modules/vitest");
        let nested_scoped = root.join("node_modules/foo/node_modules/@scope/bar");
        let stale_pkg = root.join("node_modules/foo/node_modules/stale");
        for (dir, ver) in [
            (&top_vitest, "4.0.0"),
            (&nested_vitest, "5.0.2"),
            (&nested_scoped, "1.2.3"),
            (&stale_pkg, "9.9.9"),
        ] {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(
                dir.join("package.json"),
                format!(r#"{{"name":"x","version":"{ver}","exports":{{".":"./index.js"}}}}"#),
            )
            .unwrap();
        }
        std::fs::write(
            root.join("node_modules/.package-lock.json"),
            r#"{
  "name": "repo",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/vitest": { "version": "4.0.0", "dev": true },
    "node_modules/foo/node_modules/vitest": { "version": "5.0.2" },
    "node_modules/foo/node_modules/@scope/bar": { "version": "1.2.3" },
    "node_modules/foo/node_modules/stale": { "version": "1.0.0" },
    "node_modules/nonstring": { "version": 123 }
  }
}"#,
        )
        .unwrap();

        assert_eq!(super::installed(&app, "vitest", "4.0.0"), Ok(()));
        assert_eq!(super::installed(&app, "vitest", "5.0.2"), Ok(()));
        assert_eq!(super::installed(&app, "@scope/bar", "1.2.3"), Ok(()));
        // Stale hidden lockfile entry disagrees with package.json on disk -> rejected.
        assert_eq!(
            super::installed(&app, "stale", "1.0.0"),
            Err("not installed".into())
        );
        // Top-level mismatch with no nested match reports top-level version.
        assert_eq!(
            super::installed(&app, "vitest", "9.0.0"),
            Err("4.0.0".into())
        );
        assert_eq!(
            super::installed(&app, "nonstring", "123"),
            Err("not installed".into())
        );

        // Malformed `.package-lock.json` in a child dir must not stop parent lookup.
        std::fs::create_dir_all(app.join("node_modules")).unwrap();
        std::fs::write(
            app.join("node_modules/.package-lock.json"),
            "{not valid json",
        )
        .unwrap();
        assert_eq!(super::installed(&app, "@scope/bar", "1.2.3"), Ok(()));

        // Valid `.package-lock.json` with `"packages": {}` in a child dir stops parent lookup.
        std::fs::write(
            app.join("node_modules/.package-lock.json"),
            r#"{"packages":{}}"#,
        )
        .unwrap();
        assert_eq!(
            super::installed(&app, "@scope/bar", "1.2.3"),
            Err("not installed".into())
        );
    }

    #[cfg(unix)]
    #[test]
    fn node_and_uv_lock_caches_hit_invalidate_racy_symlink_and_coalesce() {
        use std::os::unix::fs::symlink;
        use std::sync::Barrier;

        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let pj = root.join("node_modules/vitest/package.json");
        let hidden = root.join("node_modules/.package-lock.json");
        let lock = root.join("uv.lock");
        std::fs::create_dir_all(pj.parent().unwrap()).unwrap();
        std::fs::write(&pj, r#"{"name":"vitest","version":"5.0.2"}"#).unwrap();
        std::fs::write(
            &hidden,
            r#"{"packages":{"node_modules/a/node_modules/b":{"version":"1.0.0"}}}"#,
        )
        .unwrap();
        std::fs::write(&lock, LOCK).unwrap();

        // 1. Racy window bypass: fresh files must NOT be cached under live `now_unix_secs()`.
        let now = file_cache::now_unix_secs();
        assert_eq!(
            file_cache::read_pkg_version_if_file_at(&pj, now)
                .flatten()
                .as_deref(),
            Some("5.0.2")
        );
        assert!(!file_cache::is_pkg_json_cached(pj.as_std_path()));
        assert!(file_cache::read_hidden_lock_at(&hidden, now).is_some());
        assert!(!file_cache::is_hidden_lock_cached(hidden.as_std_path()));
        assert!(
            file_cache::read_uv_lock_if_file_at(&lock, now)
                .unwrap()
                .is_ok()
        );
        assert!(!file_cache::is_uv_lock_cached(lock.as_std_path()));

        // Immediate same-second overwrite must be observed (never stale).
        std::fs::write(&pj, r#"{"name":"vitest","version":"5.0.3"}"#).unwrap();
        assert_eq!(
            file_cache::read_pkg_version_if_file_at(&pj, now)
                .flatten()
                .as_deref(),
            Some("5.0.3")
        );

        // 2. Non-racy cache hit + Arc pointer equality.
        let future = now + 10;
        let v1 = file_cache::read_pkg_version_if_file_at(&pj, future)
            .unwrap()
            .unwrap();
        let v2 = file_cache::read_pkg_version_if_file_at(&pj, future)
            .unwrap()
            .unwrap();
        assert!(
            Arc::ptr_eq(&v1, &v2),
            "non-racy package.json must hit cache"
        );
        assert!(file_cache::is_pkg_json_cached(pj.as_std_path()));

        let h1 = file_cache::read_hidden_lock_at(&hidden, future).unwrap();
        let h2 = file_cache::read_hidden_lock_at(&hidden, future).unwrap();
        assert!(
            Arc::ptr_eq(&h1, &h2),
            "non-racy .package-lock.json must hit cache"
        );
        assert!(file_cache::is_hidden_lock_cached(hidden.as_std_path()));

        let u1 = file_cache::read_uv_lock_if_file_at(&lock, future)
            .unwrap()
            .unwrap();
        let u2 = file_cache::read_uv_lock_if_file_at(&lock, future)
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&u1, &u2), "non-racy uv.lock must hit cache");
        assert!(file_cache::is_uv_lock_cached(lock.as_std_path()));

        // 3. Invalidation on atomic rename replacement (same length, new inode) and delete.
        let pj_tmp = root.join("node_modules/vitest/package.json.tmp");
        std::fs::write(&pj_tmp, r#"{"name":"vitest","version":"5.0.4"}"#).unwrap();
        std::fs::rename(&pj_tmp, &pj).unwrap();
        let v3 = file_cache::read_pkg_version_if_file_at(&pj, future)
            .unwrap()
            .unwrap();
        assert_eq!(v3.as_ref(), "5.0.4");
        assert!(!Arc::ptr_eq(&v2, &v3));

        std::fs::remove_file(&pj).unwrap();
        assert!(file_cache::read_pkg_version_if_file_at(&pj, future).is_none());
        assert!(!file_cache::is_pkg_json_cached(pj.as_std_path()));

        // 4. Symlink target caching, retarget invalidation, and broken symlink eviction.
        let target_a = root.join("target-a.json");
        let target_b = root.join("target-b.json");
        let link = root.join("node_modules/vitest/package.json");
        std::fs::write(&target_a, r#"{"version":"1.1.1"}"#).unwrap();
        std::fs::write(&target_b, r#"{"version":"2.2.2"}"#).unwrap();
        symlink(&target_a, &link).unwrap();

        let s1 = file_cache::read_pkg_version_if_file_at(&link, future)
            .unwrap()
            .unwrap();
        let s2 = file_cache::read_pkg_version_if_file_at(&link, future)
            .unwrap()
            .unwrap();
        assert_eq!(s1.as_ref(), "1.1.1");
        assert!(Arc::ptr_eq(&s1, &s2));

        // Retarget symlink to target_b -> different inode -> immediate miss & new version.
        std::fs::remove_file(&link).unwrap();
        symlink(&target_b, &link).unwrap();
        let s3 = file_cache::read_pkg_version_if_file_at(&link, future)
            .unwrap()
            .unwrap();
        assert_eq!(s3.as_ref(), "2.2.2");
        assert!(!Arc::ptr_eq(&s1, &s3));

        // Break symlink -> evicted & returns None.
        std::fs::remove_file(&target_b).unwrap();
        assert!(file_cache::read_pkg_version_if_file_at(&link, future).is_none());
        assert!(!file_cache::is_pkg_json_cached(link.as_std_path()));

        // Symlinked package directory (pnpm-style) resolves and invalidates on retarget.
        let store_a = root.join("store/pkg-a");
        let store_b = root.join("store/pkg-b");
        std::fs::create_dir_all(&store_a).unwrap();
        std::fs::create_dir_all(&store_b).unwrap();
        std::fs::write(store_a.join("package.json"), r#"{"version":"1.0.0"}"#).unwrap();
        std::fs::write(store_b.join("package.json"), r#"{"version":"2.0.0"}"#).unwrap();
        let pkg_dir_link = root.join("node_modules/sympkg");
        symlink(&store_a, &pkg_dir_link).unwrap();
        assert_eq!(super::installed(&root, "sympkg", "1.0.0"), Ok(()));
        std::fs::remove_file(&pkg_dir_link).unwrap();
        symlink(&store_b, &pkg_dir_link).unwrap();
        assert_eq!(super::installed(&root, "sympkg", "2.0.0"), Ok(()));
        assert_eq!(
            super::installed(&root, "sympkg", "1.0.0"),
            Err("2.0.0".into())
        );

        // `uv_lock_packages` ancestor walk up to `repo_root`.
        let nested_py = root.join("services/api");
        std::fs::create_dir_all(&nested_py).unwrap();
        let walked = uv_lock_packages(&nested_py, &root).unwrap().unwrap();
        assert!(walked.versions["idna"].contains("3.20"));

        // 5. Concurrent singleflight coalescing across 8 threads on fresh cold paths.
        let sf_pj = root.join("sf-pkg.json");
        let sf_hidden = root.join("sf-hidden.json");
        let sf_lock = root.join("sf-uv.lock");
        std::fs::write(&sf_pj, r#"{"version":"7.8.9"}"#).unwrap();
        std::fs::write(
            &sf_hidden,
            r#"{"packages":{"node_modules/x":{"version":"3.0.0"}}}"#,
        )
        .unwrap();
        std::fs::write(&sf_lock, LOCK).unwrap();

        let n_threads = 8;
        let barrier = Arc::new(Barrier::new(n_threads));
        let mut handles = Vec::with_capacity(n_threads);
        for _ in 0..n_threads {
            let b = Arc::clone(&barrier);
            let pj_p = sf_pj.clone();
            let hi_p = sf_hidden.clone();
            let uv_p = sf_lock.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                let pv = file_cache::read_pkg_version_if_file_at(&pj_p, future)
                    .unwrap()
                    .unwrap();
                let hv = file_cache::read_hidden_lock_at(&hi_p, future).unwrap();
                let uv = file_cache::read_uv_lock_if_file_at(&uv_p, future)
                    .unwrap()
                    .unwrap();
                (pv, hv, uv)
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for (pv, hv, uv) in &results[1..] {
            assert!(Arc::ptr_eq(&results[0].0, pv));
            assert!(Arc::ptr_eq(&results[0].1, hv));
            assert!(Arc::ptr_eq(&results[0].2, uv));
        }
    }

    #[cfg(unix)]
    #[test]
    fn shared_utf8_cache_hits_invalidates_and_fails_closed_when_racy() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(dir.path().to_path_buf()).unwrap();
        let future = file_cache::now_unix_secs() + 60;

        // 1. Sized single-buffer reader: empty, small, multi-chunk (>16 KiB), invalid UTF-8.
        let empty = root.join("empty.txt");
        let small = root.join("small.txt");
        let large = root.join("large.txt");
        let bad_utf8 = root.join("bad.bin");
        let big_body = "x".repeat(25_000);
        std::fs::write(&empty, "").unwrap();
        std::fs::write(&small, "hello").unwrap();
        std::fs::write(&large, &big_body).unwrap();
        std::fs::write(&bad_utf8, [0xffu8, 0xfe, 0xfd]).unwrap();
        assert_eq!(
            file_cache::read_file_to_string_sized(empty.as_std_path())
                .unwrap()
                .1,
            ""
        );
        assert_eq!(
            file_cache::read_file_to_string_sized(small.as_std_path())
                .unwrap()
                .1,
            "hello"
        );
        assert_eq!(
            file_cache::read_file_to_string_sized(large.as_std_path())
                .unwrap()
                .1,
            big_body
        );
        assert_eq!(
            file_cache::read_file_to_string_sized(bad_utf8.as_std_path())
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        // 2. Racy window fails closed: never caches `shared_utf8_cache`.
        let pj = root.join("node_modules/vitest/package.json");
        std::fs::create_dir_all(pj.parent().unwrap()).unwrap();
        std::fs::write(&pj, r#"{"name":"vitest","version":"5.0.0"}"#).unwrap();
        let racy_now = file_cache::now_unix_secs() - 1;
        let t_racy = file_cache::read_utf8_cached_at(pj.as_std_path(), racy_now).unwrap();
        assert!(t_racy.contains("5.0.0"));
        assert!(!file_cache::is_shared_utf8_cached(pj.as_std_path()));

        // 3. Non-racy read populates `shared_utf8_cache`; second read returns
        //    identical `Arc<str>` allocation, and `read_pkg_version_if_file_at`
        //    reuses it without reopening.
        let t1 = file_cache::read_utf8_cached_at(pj.as_std_path(), future).unwrap();
        let t2 = file_cache::read_utf8_if_file_at(pj.as_std_path(), future).unwrap();
        assert!(Arc::ptr_eq(&t1, &t2));
        assert!(file_cache::is_shared_utf8_cached(pj.as_std_path()));
        let ver = file_cache::read_pkg_version_if_file_at(&pj, future)
            .unwrap()
            .unwrap();
        assert_eq!(ver.as_ref(), "5.0.0");
        assert!(file_cache::is_pkg_json_cached(pj.as_std_path()));

        // 4. In-place edit (different length -> different fingerprint) invalidates both.
        std::fs::write(&pj, r#"{"name":"vitest","version":"5.0.10"}"#).unwrap();
        let t3 = file_cache::read_utf8_cached_at(pj.as_std_path(), future).unwrap();
        assert!(t3.contains("5.0.10"));
        assert!(!Arc::ptr_eq(&t1, &t3));
        assert_eq!(
            file_cache::read_pkg_version_if_file_at(&pj, future)
                .unwrap()
                .unwrap()
                .as_ref(),
            "5.0.10"
        );

        // 5. Atomic rename (same length, new inode) invalidates immediately.
        let tmp = root.join("node_modules/vitest/package.json.tmp");
        std::fs::write(&tmp, r#"{"name":"vitest","version":"5.0.11"}"#).unwrap();
        std::fs::rename(&tmp, &pj).unwrap();
        let t4 = file_cache::read_utf8_cached_at(pj.as_std_path(), future).unwrap();
        assert!(t4.contains("5.0.11"));
        assert_eq!(
            file_cache::read_pkg_version_if_file_at(&pj, future)
                .unwrap()
                .unwrap()
                .as_ref(),
            "5.0.11"
        );

        // 6. Symlink retarget & delete invalidate cleanly.
        let ta = root.join("ta.json");
        let tb = root.join("tb.json");
        let link = root.join("link.json");
        std::fs::write(&ta, r#"{"version":"1.0.0"}"#).unwrap();
        std::fs::write(&tb, r#"{"version":"2.0.0"}"#).unwrap();
        symlink(&ta, &link).unwrap();
        assert!(
            file_cache::read_utf8_cached_at(link.as_std_path(), future)
                .unwrap()
                .contains("1.0.0")
        );
        std::fs::remove_file(&link).unwrap();
        symlink(&tb, &link).unwrap();
        assert!(
            file_cache::read_utf8_cached_at(link.as_std_path(), future)
                .unwrap()
                .contains("2.0.0")
        );
        std::fs::remove_file(&link).unwrap();
        assert!(file_cache::read_utf8_if_file_at(link.as_std_path(), future).is_none());
        assert!(!file_cache::is_shared_utf8_cached(link.as_std_path()));

        // 7. `uv.lock` cached in `shared_utf8_cache` is reused by `read_uv_lock_if_file_at`.
        let uv = root.join("shared-uv.lock");
        std::fs::write(&uv, LOCK).unwrap();
        let uvt = file_cache::read_utf8_cached_at(uv.as_std_path(), future).unwrap();
        assert!(uvt.contains("idna"));
        let locked = file_cache::read_uv_lock_if_file_at(&uv, future)
            .unwrap()
            .unwrap();
        assert!(locked.versions["idna"].contains("3.20"));
        assert!(file_cache::is_uv_lock_cached(uv.as_std_path()));
    }

    #[cfg(unix)]
    #[test]
    fn read_utf8_if_file_direct_cold_open_invalidates_and_follows_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let future = file_cache::now_unix_secs() + 60;

        let file = root.join("sample.txt");
        std::fs::write(&file, "v1").unwrap();
        let v1 = file_cache::read_utf8_if_file_at(&file, future).unwrap();
        assert_eq!(v1.as_ref(), "v1");

        // In-place write invalidates.
        std::fs::write(&file, "v2-longer").unwrap();
        let v2 = file_cache::read_utf8_if_file_at(&file, future).unwrap();
        assert_eq!(v2.as_ref(), "v2-longer");

        // Atomic rename invalidates.
        let tmp = root.join("sample.tmp");
        std::fs::write(&tmp, "v3-atomic").unwrap();
        std::fs::rename(&tmp, &file).unwrap();
        let v3 = file_cache::read_utf8_if_file_at(&file, future).unwrap();
        assert_eq!(v3.as_ref(), "v3-atomic");

        // Symlink falls back cleanly through `ELOOP` and reflects target edits.
        let link = root.join("link.txt");
        symlink(&file, &link).unwrap();
        let lv1 = file_cache::read_utf8_if_file_at(&link, future).unwrap();
        assert_eq!(lv1.as_ref(), "v3-atomic");
        std::fs::write(&file, "v4-target-edited").unwrap();
        let lv2 = file_cache::read_utf8_if_file_at(&link, future).unwrap();
        assert_eq!(lv2.as_ref(), "v4-target-edited");

        // Unlink returns None cleanly.
        std::fs::remove_file(&file).unwrap();
        assert!(file_cache::read_utf8_if_file_at(&file, future).is_none());
        assert!(file_cache::read_utf8_if_file_at(&link, future).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn uv_lock_disk_cache_hits_invalidates_and_fails_closed_on_corruption_and_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let xdg = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(dir.path().canonicalize().unwrap()).unwrap();
        let cache_dir = xdg.path().join("vci");
        let future = file_cache::now_unix_secs() + 60;

        let lock = root.join("uv.lock");
        std::fs::write(&lock, LOCK).unwrap();

        // 1. Cold read populates disk cache.
        let p1 = file_cache::read_uv_lock_if_file_with_disk_cache(&lock, future, Some(&cache_dir))
            .unwrap()
            .unwrap();
        assert!(p1.versions["idna"].contains("3.20"));
        let cache_file =
            file_cache::uv_lock_disk_cache_path_for_test(&cache_dir, lock.as_std_path());
        assert!(cache_file.is_file(), "disk cache file must be written");

        // 2. Evicting in-memory caches hits the disk cache cleanly.
        file_cache::evict_uv_lock_mem_caches(lock.as_std_path());
        assert!(!file_cache::is_uv_lock_cached(lock.as_std_path()));
        let p2 = file_cache::read_uv_lock_if_file_with_disk_cache(&lock, future, Some(&cache_dir))
            .unwrap()
            .unwrap();
        assert_eq!(*p1, *p2);
        assert!(file_cache::is_uv_lock_cached(lock.as_std_path()));

        // 3. Corrupting a byte of the disk cache fails closed (SHA-256 check)
        //    and falls back to parsing the live `uv.lock`.
        file_cache::evict_uv_lock_mem_caches(lock.as_std_path());
        let mut raw = std::fs::read(&cache_file).unwrap();
        raw[10] ^= 0xff;
        std::fs::write(&cache_file, &raw).unwrap();
        let p3 = file_cache::read_uv_lock_if_file_with_disk_cache(&lock, future, Some(&cache_dir))
            .unwrap()
            .unwrap();
        assert_eq!(*p1, *p3);

        // 4. Editing `uv.lock` invalidates the disk cache and returns the new version.
        file_cache::evict_uv_lock_mem_caches(lock.as_std_path());
        let updated = LOCK.replace("3.20", "3.21.1");
        std::fs::write(&lock, updated).unwrap();
        let p4 = file_cache::read_uv_lock_if_file_with_disk_cache(&lock, future, Some(&cache_dir))
            .unwrap()
            .unwrap();
        assert!(p4.versions["idna"].contains("3.21.1"));
        assert!(!p4.versions["idna"].contains("3.20"));

        // 5. Symlink `uv.lock` never writes to the disk cache (fail-closed).
        let link_lock = root.join("link-uv.lock");
        symlink(&lock, &link_lock).unwrap();
        let link_cache =
            file_cache::uv_lock_disk_cache_path_for_test(&cache_dir, link_lock.as_std_path());
        let p5 =
            file_cache::read_uv_lock_if_file_with_disk_cache(&link_lock, future, Some(&cache_dir))
                .unwrap()
                .unwrap();
        assert!(p5.versions["idna"].contains("3.21.1"));
        assert!(!link_cache.exists());
    }

    #[cfg(unix)]
    #[test]
    fn plan_snapshot_mode_coalesces_caches_and_live_mode_invalidates_edge_cases() {
        use std::os::unix::fs::symlink;
        use std::sync::Barrier;

        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let pj = root.join("node_modules/vitest/package.json");
        let hidden = root.join("node_modules/.package-lock.json");
        let lock = root.join("uv.lock");
        let utf8_file = root.join("cfg.txt");
        std::fs::create_dir_all(pj.parent().unwrap()).unwrap();
        std::fs::write(&pj, r#"{"name":"vitest","version":"5.0.2"}"#).unwrap();
        std::fs::write(
            &hidden,
            r#"{"packages":{"node_modules/a":{"version":"1.2.3"}}}"#,
        )
        .unwrap();
        std::fs::write(&lock, LOCK).unwrap();
        std::fs::write(&utf8_file, "hello snapshot\n").unwrap();

        let now = file_cache::now_unix_secs();
        let future = now + 60;

        // 1. Concurrent cold calls in snapshot_mode coalesce even on fresh racy files
        //    and return identical `Arc`s without live cache pollution.
        let n_threads = 6;
        let barrier = Arc::new(Barrier::new(n_threads));
        let results: Vec<_> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..n_threads)
                .map(|_| {
                    let b = Arc::clone(&barrier);
                    let pj_ref = &pj;
                    let hidden_ref = &hidden;
                    let lock_ref = &lock;
                    let utf8_ref = &utf8_file;
                    s.spawn(move || {
                        b.wait();
                        let pv = file_cache::read_pkg_version_if_file_mode(pj_ref, now, true)
                            .unwrap()
                            .unwrap();
                        let hv = file_cache::read_hidden_lock_mode(hidden_ref, now, true).unwrap();
                        let uv = file_cache::read_uv_lock_if_file_with_disk_cache_mode(
                            lock_ref, now, None, true,
                        )
                        .unwrap()
                        .unwrap();
                        let tv =
                            file_cache::read_utf8_if_file_mode(utf8_ref.as_std_path(), now, true)
                                .unwrap();
                        (pv, hv, uv, tv)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for (pv, hv, uv, tv) in &results[1..] {
            assert!(Arc::ptr_eq(&results[0].0, pv));
            assert!(Arc::ptr_eq(&results[0].1, hv));
            assert!(Arc::ptr_eq(&results[0].2, uv));
            assert!(Arc::ptr_eq(&results[0].3, tv));
        }
        assert!(file_cache::is_pkg_json_snapshot_cached(pj.as_std_path()));
        assert!(!file_cache::is_pkg_json_cached(pj.as_std_path()));
        assert!(file_cache::is_hidden_lock_snapshot_cached(
            hidden.as_std_path()
        ));
        assert!(!file_cache::is_hidden_lock_cached(hidden.as_std_path()));
        assert!(file_cache::is_uv_lock_snapshot_cached(lock.as_std_path()));
        assert!(!file_cache::is_uv_lock_cached(lock.as_std_path()));
        assert!(file_cache::is_shared_utf8_snapshot_cached(
            utf8_file.as_std_path()
        ));
        assert!(!file_cache::is_shared_utf8_cached(utf8_file.as_std_path()));

        // 2. Mutating on disk is ignored by snapshot_mode (proves zero-FS-probe hit),
        //    while live mode (`snapshot_mode = false`) rejects the racy snapshot entry
        //    and immediately observes the updated contents.
        std::fs::write(&pj, r#"{"name":"vitest","version":"5.9.9"}"#).unwrap();
        std::fs::write(
            &hidden,
            r#"{"packages":{"node_modules/a":{"version":"9.9.9"}}}"#,
        )
        .unwrap();
        std::fs::write(&lock, LOCK.replace("3.20", "3.99")).unwrap();
        std::fs::write(&utf8_file, "updated live\n").unwrap();

        let snap_pv = file_cache::read_pkg_version_if_file_mode(&pj, now, true)
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&results[0].0, &snap_pv));
        assert_eq!(snap_pv.as_ref(), "5.0.2");
        let snap_tv =
            file_cache::read_utf8_cached_mode(utf8_file.as_std_path(), now, true).unwrap();
        assert!(Arc::ptr_eq(&results[0].3, &snap_tv));

        assert_eq!(
            file_cache::read_pkg_version_if_file_mode(&pj, future, false)
                .flatten()
                .as_deref(),
            Some("5.9.9")
        );
        assert_eq!(
            file_cache::read_hidden_lock_mode(&hidden, future, false)
                .unwrap()
                .by_name["a"][0]
                .version
                .as_ref(),
            "9.9.9"
        );
        assert!(
            file_cache::read_uv_lock_if_file_with_disk_cache_mode(&lock, future, None, false)
                .unwrap()
                .unwrap()
                .versions["idna"]
                .contains("3.99")
        );
        assert_eq!(
            file_cache::read_utf8_if_file_mode(utf8_file.as_std_path(), future, false)
                .unwrap()
                .as_ref(),
            "updated live\n"
        );

        // 3. Snapshot-mode negative caching for missing files is isolated from live mode.
        let missing_pj = root.join("node_modules/absent/package.json");
        let missing_hidden = root.join("missing/.package-lock.json");
        assert!(file_cache::read_pkg_version_if_file_mode(&missing_pj, now, true).is_none());
        assert!(file_cache::is_pkg_json_snapshot_cached(
            missing_pj.as_std_path()
        ));
        assert!(!file_cache::is_pkg_json_cached(missing_pj.as_std_path()));
        assert!(file_cache::read_hidden_lock_mode(&missing_hidden, now, true).is_none());
        assert!(file_cache::is_hidden_lock_snapshot_cached(
            missing_hidden.as_std_path()
        ));

        std::fs::create_dir_all(missing_pj.parent().unwrap()).unwrap();
        std::fs::write(&missing_pj, r#"{"version":"1.0.0"}"#).unwrap();
        // Still cached as missing in snapshot_mode:
        assert!(file_cache::read_pkg_version_if_file_mode(&missing_pj, now, true).is_none());
        // Live mode sees the newly created file immediately:
        assert_eq!(
            file_cache::read_pkg_version_if_file_mode(&missing_pj, future, false)
                .flatten()
                .as_deref(),
            Some("1.0.0")
        );

        // 4. Edge cases in snapshot_mode: invalid JSON (`Some(None)`), directory (`None`),
        //    and symlinks (`ELOOP` fallback to followed `metadata`, live retarget invalidation).
        let bad_pj = root.join("node_modules/bad/package.json");
        std::fs::create_dir_all(bad_pj.parent().unwrap()).unwrap();
        std::fs::write(&bad_pj, "{not-json").unwrap();
        assert_eq!(
            file_cache::read_pkg_version_if_file_mode(&bad_pj, future, true),
            Some(None)
        );
        assert_eq!(
            file_cache::read_pkg_version_if_file_mode(&bad_pj, future, false),
            Some(None)
        );

        let dir_pj = root.join("node_modules/dirpkg/package.json");
        std::fs::create_dir_all(&dir_pj).unwrap();
        assert!(file_cache::read_pkg_version_if_file_mode(&dir_pj, future, true).is_none());

        let sym_target_a = root.join("sym-a.json");
        let sym_target_b = root.join("sym-b.json");
        let sym_pj = root.join("node_modules/sym/package.json");
        std::fs::create_dir_all(sym_pj.parent().unwrap()).unwrap();
        std::fs::write(&sym_target_a, r#"{"version":"3.1.4"}"#).unwrap();
        std::fs::write(&sym_target_b, r#"{"version":"2.7.1"}"#).unwrap();
        symlink(&sym_target_a, &sym_pj).unwrap();
        assert_eq!(
            file_cache::read_pkg_version_if_file_mode(&sym_pj, future, true)
                .flatten()
                .as_deref(),
            Some("3.1.4")
        );
        std::fs::remove_file(&sym_pj).unwrap();
        symlink(&sym_target_b, &sym_pj).unwrap();
        assert_eq!(
            file_cache::read_pkg_version_if_file_mode(&sym_pj, future, false)
                .flatten()
                .as_deref(),
            Some("2.7.1")
        );

        let dangling_pj = root.join("node_modules/dangling/package.json");
        std::fs::create_dir_all(dangling_pj.parent().unwrap()).unwrap();
        symlink(root.join("does-not-exist.json"), &dangling_pj).unwrap();
        assert!(file_cache::read_pkg_version_if_file_mode(&dangling_pj, future, true).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn read_regular_file_direct_fp_matches_metadata_and_rejects_non_regular_fail_closed() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();

        // 1. Regular files (empty, small, > 64 KiB) return exact `FileFingerprint` & bytes.
        for (name, body) in [
            ("empty.txt", String::new()),
            ("small.txt", "hello direct fstat\n".to_owned()),
            ("large.txt", "0123456789abcdef\n".repeat(4500)),
        ] {
            let p = root.join(name);
            std::fs::write(&p, &body).unwrap();
            let (fp, got) = file_cache::read_regular_file_direct_fp(p.as_std_path()).unwrap();
            let expected_fp = file_cache::FileFingerprint::from_meta(
                &std::fs::symlink_metadata(p.as_std_path()).unwrap(),
            );
            assert_eq!(fp, expected_fp, "fingerprint mismatch for {name}");
            assert_eq!(got, body, "body mismatch for {name}");
        }

        // 2. Rejects symlink fail-closed (`ELOOP` / error).
        let link = root.join("sym.txt");
        symlink(root.join("small.txt"), &link).unwrap();
        assert!(file_cache::read_regular_file_direct_fp(link.as_std_path()).is_err());

        // 3. Rejects directory fail-closed (`InvalidInput`).
        let subdir = root.join("a_dir");
        std::fs::create_dir_all(&subdir).unwrap();
        let dir_err = file_cache::read_regular_file_direct_fp(subdir.as_std_path()).unwrap_err();
        assert_eq!(dir_err.kind(), std::io::ErrorKind::InvalidInput);

        // 4. Rejects FIFO fail-closed without blocking (`O_NONBLOCK` + `fstat`).
        let fifo = root.join("a_fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let fifo_err = file_cache::read_regular_file_direct_fp(fifo.as_std_path()).unwrap_err();
        assert_eq!(fifo_err.kind(), std::io::ErrorKind::InvalidInput);

        // 5. Rejects missing file with `NotFound`.
        let missing_err =
            file_cache::read_regular_file_direct_fp(root.join("nope.txt").as_std_path())
                .unwrap_err();
        assert_eq!(missing_err.kind(), std::io::ErrorKind::NotFound);
    }

    #[cfg(unix)]
    #[test]
    fn uv_lock_wave_dedup_shares_hardlinked_siblings_and_respects_racy_and_mutation() {
        use std::sync::Barrier;

        let t = tempfile::tempdir().unwrap();
        let xdg = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let cache_dir = xdg.path().join("vci");
        let now = file_cache::now_unix_secs();
        let future = now + 3600;

        let locks: Vec<camino::Utf8PathBuf> = (1..=4)
            .map(|i| {
                let d = root.join(format!("py{i}"));
                std::fs::create_dir_all(&d).unwrap();
                d.join("uv.lock")
            })
            .collect();
        std::fs::write(&locks[0], LOCK).unwrap();
        for sibling in &locks[1..] {
            std::fs::hard_link(&locks[0], sibling).unwrap();
        }

        // 1. Concurrent sibling reads sharing the same hardlinked `uv.lock`
        //    inode coalesce via `uv_lock_fp_sf` and return the exact same `Arc`.
        let barrier = Arc::new(Barrier::new(4));
        let results: Vec<Arc<LockedPackages>> = std::thread::scope(|s| {
            let handles: Vec<_> = locks
                .iter()
                .map(|p| {
                    let b = Arc::clone(&barrier);
                    let cd = &cache_dir;
                    s.spawn(move || {
                        b.wait();
                        file_cache::read_uv_lock_if_file_with_disk_cache_mode(
                            p,
                            future,
                            Some(cd),
                            true,
                        )
                        .unwrap()
                        .unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for r in &results[1..] {
            assert!(
                Arc::ptr_eq(&results[0], r),
                "sibling projects sharing hardlinked uv.lock must share one parsed Arc"
            );
        }

        // 2. Racy mtime (`now` == mtime) in live mode MUST NOT serve stale fp cache
        //    and immediately observes an in-place edit.
        std::fs::write(&locks[0], LOCK.replace("3.20", "3.98")).unwrap();
        let live_racy = file_cache::read_uv_lock_if_file_with_disk_cache_mode(
            &locks[1],
            now,
            Some(&cache_dir),
            false,
        )
        .unwrap()
        .unwrap();
        assert!(live_racy.versions["idna"].contains("3.98"));
        assert!(!live_racy.versions["idna"].contains("3.20"));

        // 3. Atomic replacement of one sibling with a new inode invalidates only
        //    that sibling in live mode.
        let tmp = root.join("py2/uv.lock.tmp");
        std::fs::write(&tmp, LOCK.replace("3.20", "3.77")).unwrap();
        std::fs::rename(&tmp, &locks[1]).unwrap();
        let live_replaced = file_cache::read_uv_lock_if_file_with_disk_cache_mode(
            &locks[1],
            future,
            Some(&cache_dir),
            false,
        )
        .unwrap()
        .unwrap();
        assert!(live_replaced.versions["idna"].contains("3.77"));
    }

    #[cfg(unix)]
    #[test]
    fn read_file_bytes_no_stat_handles_empty_boundaries_large_symlink_and_errors() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();

        for (name, len) in [
            ("empty", 0usize),
            ("one", 1),
            ("small", 123),
            ("below_32k", 32_767),
            ("exact_32k", 32_768),
            ("above_32k", 32_769),
            ("large_80k", 80_000),
        ] {
            let p = root.join(name);
            let data: Vec<u8> = (0..len).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
            std::fs::write(&p, &data).unwrap();
            let got = file_cache::read_file_bytes_no_stat(p.as_std_path()).unwrap();
            assert_eq!(got, data, "mismatch for {name} ({len} B)");
        }

        // Symlink follows target cleanly.
        let link = root.join("sym_large");
        symlink(root.join("large_80k"), &link).unwrap();
        assert_eq!(
            file_cache::read_file_bytes_no_stat(link.as_std_path())
                .unwrap()
                .len(),
            80_000
        );

        // Missing file -> NotFound; directory -> Err.
        assert_eq!(
            file_cache::read_file_bytes_no_stat(root.join("missing").as_std_path())
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );
        let sub = root.join("subdir");
        std::fs::create_dir(&sub).unwrap();
        assert!(file_cache::read_file_bytes_no_stat(sub.as_std_path()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn pnpm_store_index_caches_and_invalidates_on_entry_add_remove_delete_and_racy() {
        use std::os::unix::fs::symlink;
        use std::sync::{Arc, Barrier};

        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let app = root.join("apps/web");
        let store = root.join("node_modules/.pnpm");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir_all(&store).unwrap();

        let add_pkg = |store_dir: &camino::Utf8Path, entry: &str, name: &str, ver: &str| {
            let p = store_dir.join(entry).join("node_modules").join(name);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(
                p.join("package.json"),
                format!(r#"{{"name":"{name}","version":"{ver}"}}"#),
            )
            .unwrap();
        };

        add_pkg(&store, "ms@2.1.3", "ms", "2.1.3");
        add_pkg(
            &store,
            "@scope+pkg@1.0.0_react@19.0.0",
            "@scope/pkg",
            "1.0.0",
        );
        add_pkg(
            &store,
            "peer-paren@3.4.5(react@19.0.0)",
            "peer-paren",
            "3.4.5",
        );
        // Non-ASCII leading UTF-8 directory entry must never panic bucket_key.
        std::fs::create_dir_all(store.join("é@1.0.0")).unwrap();

        let now = file_cache::now_unix_secs();
        let future = now + 3600;

        // 1. Live mode caches non-racy index and returns identical Arc on hit.
        let i1 = file_cache::read_pnpm_store_at(&store, future).unwrap();
        assert!(file_cache::is_pnpm_store_cached(store.as_std_path()));
        let i2 = file_cache::read_pnpm_store_at(&store, future).unwrap();
        assert!(Arc::ptr_eq(&i1, &i2));
        assert_eq!(super::installed(&app, "ms", "2.1.3"), Ok(()));
        assert_eq!(super::installed(&app, "@scope/pkg", "1.0.0"), Ok(()));
        assert_eq!(super::installed(&app, "peer-paren", "3.4.5"), Ok(()));
        assert!(super::installed(&app, "added-pkg", "0.9.0").is_err());

        // 2. Adding a new entry invalidates the cached index immediately.
        add_pkg(&store, "added-pkg@0.9.0", "added-pkg", "0.9.0");
        let i3 = file_cache::read_pnpm_store_at(&store, future).unwrap();
        assert!(!Arc::ptr_eq(&i1, &i3));
        assert!(i3.candidates("added-pkg").is_some());
        assert_eq!(super::installed(&app, "added-pkg", "0.9.0"), Ok(()));

        // 3. Removing an entry invalidates the cached index immediately.
        std::fs::remove_dir_all(store.join("ms@2.1.3")).unwrap();
        let i4 = file_cache::read_pnpm_store_at(&store, future).unwrap();
        assert!(!Arc::ptr_eq(&i3, &i4));
        assert!(i4.candidates("ms").is_none());
        assert!(super::installed(&app, "ms", "2.1.3").is_err());

        // 4. Racy mtime (`racy_now` == mtime) bypasses cache and evicts stale entry.
        add_pkg(&store, "racy-pkg@1.2.3", "racy-pkg", "1.2.3");
        let racy_now =
            std::os::unix::fs::MetadataExt::mtime(&std::fs::symlink_metadata(&store).unwrap());
        let i_racy = file_cache::read_pnpm_store_at(&store, racy_now).unwrap();
        assert!(!file_cache::is_pnpm_store_cached(store.as_std_path()));
        assert!(i_racy.candidates("racy-pkg").is_some());

        // 5. Deleting `.pnpm` evicts cache and returns None.
        let _ = file_cache::read_pnpm_store_at(&store, future).unwrap();
        assert!(file_cache::is_pnpm_store_cached(store.as_std_path()));
        std::fs::remove_dir_all(&store).unwrap();
        assert!(file_cache::read_pnpm_store_at(&store, future).is_none());
        assert!(!file_cache::is_pnpm_store_cached(store.as_std_path()));

        // 6. Symlinked `.pnpm` follows symlink and observes retargeting.
        let store_a = root.join("store_a");
        let store_b = root.join("store_b");
        std::fs::create_dir_all(&store_a).unwrap();
        std::fs::create_dir_all(&store_b).unwrap();
        add_pkg(&store_a, "alpha@1.0.0", "alpha", "1.0.0");
        add_pkg(&store_b, "beta@2.0.0", "beta", "2.0.0");
        symlink(&store_a, &store).unwrap();
        assert!(
            file_cache::read_pnpm_store_at(&store, future)
                .unwrap()
                .candidates("alpha")
                .is_some()
        );
        assert!(!file_cache::is_pnpm_store_cached(store.as_std_path()));
        std::fs::remove_file(&store).unwrap();
        symlink(&store_b, &store).unwrap();
        let sym_b = file_cache::read_pnpm_store_at(&store, future).unwrap();
        assert!(sym_b.candidates("alpha").is_none());
        assert!(sym_b.candidates("beta").is_some());

        // 7. Large `.pnpm` (> 1050 entries, forcing multiple 32 KiB `getdents64`
        //    refills) + concurrent snapshot-mode Singleflight coalescing +
        //    negative snapshot cache for absent `.pnpm`.
        let large_store = root.join("large_pnpm_store");
        std::fs::create_dir_all(&large_store).unwrap();
        for i in 0..1080 {
            std::fs::create_dir(
                large_store.join(format!("pkg-{i:04}-padded-name@1.0.{i}_peer@2.0.0")),
            )
            .unwrap();
        }
        let barrier = Arc::new(Barrier::new(4));
        let results: Vec<Arc<PnpmStoreIndex>> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    let b = Arc::clone(&barrier);
                    let st = large_store.clone();
                    s.spawn(move || {
                        b.wait();
                        file_cache::read_pnpm_store_mode(&st, now, true).unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for r in &results[1..] {
            assert!(Arc::ptr_eq(&results[0], r));
        }
        assert!(results[0].candidates("pkg-1079-padded-name").is_some());

        let missing_store = root.join("no_such_node_modules/.pnpm");
        assert!(file_cache::read_pnpm_store_mode(&missing_store, now, true).is_none());
        assert!(file_cache::is_pnpm_store_snapshot_cached(
            missing_store.as_std_path()
        ));
    }

    #[cfg(unix)]
    #[test]
    fn uv_lock_disk_cache_pread64_handles_small_large_corrupt_and_symlink() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let cache_dir = root.join("xdg_cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        let future = file_cache::now_unix_secs().saturating_add(3600);

        // 1. Small uv.lock (< 32 KiB disk cache payload) round-trips through disk cache.
        let small_lock = root.join("small/uv.lock");
        std::fs::create_dir_all(small_lock.parent().unwrap()).unwrap();
        std::fs::write(
            &small_lock,
            "version = 1\n\n[[package]]\nname = \"pytest\"\nversion = \"8.3.5\"\n",
        )
        .unwrap();
        let p_cold = file_cache::read_uv_lock_if_file_with_disk_cache(
            &small_lock,
            future,
            Some(cache_dir.as_std_path()),
        )
        .unwrap()
        .unwrap();
        assert!(p_cold.get("pytest").unwrap().contains("8.3.5"));
        file_cache::evict_uv_lock_mem_caches(small_lock.as_std_path());
        let p_warm = file_cache::read_uv_lock_if_file_with_disk_cache(
            &small_lock,
            future,
            Some(cache_dir.as_std_path()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(*p_warm, *p_cold);

        // 2. Large uv.lock (> 32 KiB disk cache payload, forcing tail `pread64` loop).
        let large_lock = root.join("large/uv.lock");
        std::fs::create_dir_all(large_lock.parent().unwrap()).unwrap();
        let mut big = String::from("version = 1\n");
        for i in 0..1400 {
            big.push_str(&format!(
                "\n[[package]]\nname = \"pkg-long-name-padding-{i:04}\"\nversion = \"1.2.{i}\"\n"
            ));
        }
        std::fs::write(&large_lock, &big).unwrap();
        let l_cold = file_cache::read_uv_lock_if_file_with_disk_cache(
            &large_lock,
            future,
            Some(cache_dir.as_std_path()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(l_cold.versions.len(), 1400);
        // Verify the serialized disk cache file exceeds 32 KiB so the tail-read path ran.
        let disk_files: Vec<_> = std::fs::read_dir(&cache_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("uv-lock-"))
            .collect();
        let large_cache = disk_files
            .iter()
            .find(|e| e.metadata().unwrap().len() > 32 * 1024)
            .expect("expected >32 KiB uv-lock disk cache file");
        assert!(large_cache.metadata().unwrap().len() > 32 * 1024);

        file_cache::evict_uv_lock_mem_caches(large_lock.as_std_path());
        let l_warm = file_cache::read_uv_lock_if_file_with_disk_cache(
            &large_lock,
            future,
            Some(cache_dir.as_std_path()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(*l_warm, *l_cold);

        // 3. Corrupt disk cache file fails closed and falls back to parsing uv.lock.
        std::fs::write(large_cache.path(), b"VCIUVLK1corrupt").unwrap();
        file_cache::evict_uv_lock_mem_caches(large_lock.as_std_path());
        let l_recover = file_cache::read_uv_lock_if_file_with_disk_cache(
            &large_lock,
            future,
            Some(cache_dir.as_std_path()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(*l_recover, *l_cold);

        // 4. Symlinked disk cache file fails closed (`O_NOFOLLOW`) and falls back safely.
        let real_copy = root.join("copy.v1");
        std::fs::copy(large_cache.path(), &real_copy).unwrap();
        std::fs::remove_file(large_cache.path()).unwrap();
        symlink(&real_copy, large_cache.path()).unwrap();
        file_cache::evict_uv_lock_mem_caches(large_lock.as_std_path());
        let l_sym = file_cache::read_uv_lock_if_file_with_disk_cache(
            &large_lock,
            future,
            Some(cache_dir.as_std_path()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(*l_sym, *l_cold);
    }

    #[cfg(unix)]
    #[test]
    fn read_file_to_string_sized_and_direct_fp_uninit_pread64_boundaries() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();

        for len in [0usize, 1, 16384, 32767, 32768, 32769, 70000] {
            let p = root.join(format!("f_{len}.txt"));
            let expected: String = (0..len).map(|i| (b'a' + (i % 26) as u8) as char).collect();
            std::fs::write(&p, &expected).unwrap();

            let (meta, got_sized) = file_cache::read_file_to_string_sized(p.as_std_path()).unwrap();
            assert_eq!(meta.len() as usize, len);
            assert_eq!(got_sized, expected);

            let (fp, got_direct) =
                file_cache::read_regular_file_direct_fp(p.as_std_path()).unwrap();
            assert_eq!(fp.len as usize, len);
            assert_eq!(got_direct, expected);
        }

        // Invalid UTF-8 returns InvalidData on both helpers.
        let bad = root.join("bad_utf8.bin");
        std::fs::write(&bad, [0xff, 0xfe, 0xfd]).unwrap();
        assert_eq!(
            file_cache::read_file_to_string_sized(bad.as_std_path())
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(
            file_cache::read_regular_file_direct_fp(bad.as_std_path())
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        // Symlink: `read_regular_file_direct_fp` fails closed; `read_file_to_string_sized` follows.
        let sym = root.join("sym.txt");
        symlink(root.join("f_32768.txt"), &sym).unwrap();
        assert!(file_cache::read_regular_file_direct_fp(sym.as_std_path()).is_err());
        let (_, sym_text) = file_cache::read_file_to_string_sized(sym.as_std_path()).unwrap();
        assert_eq!(sym_text.len(), 32768);
    }

    #[cfg(unix)]
    #[test]
    fn uv_lock_snapshot_mode_cold_direct_open_absent_fold_and_symlink_fail_closed() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let cache_dir = root.join("xdg_snap");
        std::fs::create_dir_all(&cache_dir).unwrap();
        let future = file_cache::now_unix_secs().saturating_add(3600);

        // 1. Absent uv.lock in an already-loaded dir folds to None without reading disk.
        let empty_dir = root.join("no_lock");
        std::fs::create_dir_all(&empty_dir).unwrap();
        assert!(crate::global::cached_dir_snapshot(empty_dir.as_std_path()).is_some());
        assert!(
            file_cache::read_uv_lock_if_file_with_disk_cache_mode(
                &empty_dir.join("uv.lock"),
                future,
                Some(cache_dir.as_std_path()),
                true,
            )
            .is_none()
        );

        // 2. Cold snapshot miss opens uv.lock directly, populates shared_utf8_cache & disk cache.
        let lock = root.join("app/uv.lock");
        std::fs::create_dir_all(lock.parent().unwrap()).unwrap();
        std::fs::write(
            &lock,
            "version = 1\n\n[[package]]\nname = \"ruff\"\nversion = \"0.11.0\"\n",
        )
        .unwrap();
        let cold = file_cache::read_uv_lock_if_file_with_disk_cache_mode(
            &lock,
            future,
            Some(cache_dir.as_std_path()),
            true,
        )
        .unwrap()
        .unwrap();
        assert!(cold.get("ruff").unwrap().contains("0.11.0"));
        assert!(file_cache::lookup_shared_utf8_snapshot(lock.as_std_path()).is_some());

        // 3. Evict in-memory entries and verify warm snapshot hit decodes from disk cache.
        file_cache::evict_uv_lock_mem_caches(lock.as_std_path());
        file_cache::evict_shared_utf8(lock.as_std_path());
        let warm = file_cache::read_uv_lock_if_file_with_disk_cache_mode(
            &lock,
            future,
            Some(cache_dir.as_std_path()),
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(*warm, *cold);

        // 4. Symlinked uv.lock fails closed in snapshot mode and matches live mode.
        let sym_lock = root.join("sym_app/uv.lock");
        std::fs::create_dir_all(sym_lock.parent().unwrap()).unwrap();
        symlink(&lock, &sym_lock).unwrap();
        let sym_snap = file_cache::read_uv_lock_if_file_with_disk_cache_mode(
            &sym_lock,
            future,
            Some(cache_dir.as_std_path()),
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(*sym_snap, *cold);
    }

    #[cfg(unix)]
    #[test]
    fn uv_lock_presence_handoff_positive_negative_dir_symlink_and_live_invalidation() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let cache_dir = root.join("xdg_handoff");
        std::fs::create_dir_all(&cache_dir).unwrap();
        let future = file_cache::now_unix_secs().saturating_add(3600);

        // 1. Directory named `uv.lock` seeded in dir_stat_cache folds to None in 0 syscalls.
        let dir_case = root.join("dir_named_lock");
        std::fs::create_dir_all(dir_case.join("uv.lock")).unwrap();
        assert!(crate::global::cached_dir_snapshot(dir_case.as_std_path()).is_some());
        assert!(
            file_cache::read_uv_lock_if_file_with_disk_cache_mode(
                &dir_case.join("uv.lock"),
                future,
                Some(cache_dir.as_std_path()),
                true,
            )
            .is_none()
        );

        // 2. Positive presence handoff from seeded parent snapshot reads and caches `uv.lock`.
        let pos_dir = root.join("pos_lock");
        std::fs::create_dir_all(&pos_dir).unwrap();
        let pos_lock = pos_dir.join("uv.lock");
        std::fs::write(
            &pos_lock,
            "version = 1\n\n[[package]]\nname = \"pytest\"\nversion = \"8.3.5\"\n",
        )
        .unwrap();
        assert!(crate::global::cached_dir_snapshot(pos_dir.as_std_path()).is_some());
        let pos_snap = file_cache::read_uv_lock_if_file_with_disk_cache_mode(
            &pos_lock,
            future,
            Some(cache_dir.as_std_path()),
            true,
        )
        .unwrap()
        .unwrap();
        assert!(pos_snap.get("pytest").unwrap().contains("8.3.5"));

        // 3. Live mode (`snapshot_mode = false`) invalidates across mutations:
        //    absent -> created -> replaced with symlink -> deleted.
        let live_dir = root.join("live_mut");
        std::fs::create_dir_all(&live_dir).unwrap();
        let live_lock = live_dir.join("uv.lock");
        assert!(
            file_cache::read_uv_lock_if_file_with_disk_cache_mode(
                &live_lock,
                file_cache::now_unix_secs(),
                Some(cache_dir.as_std_path()),
                false,
            )
            .is_none()
        );

        std::fs::write(
            &live_lock,
            "version = 1\n\n[[package]]\nname = \"mypy\"\nversion = \"1.15.0\"\n",
        )
        .unwrap();
        let created = file_cache::read_uv_lock_if_file_with_disk_cache_mode(
            &live_lock,
            file_cache::now_unix_secs(),
            Some(cache_dir.as_std_path()),
            false,
        )
        .unwrap()
        .unwrap();
        assert!(created.get("mypy").unwrap().contains("1.15.0"));

        std::fs::remove_file(&live_lock).unwrap();
        symlink(&pos_lock, &live_lock).unwrap();
        let replaced_sym = file_cache::read_uv_lock_if_file_with_disk_cache_mode(
            &live_lock,
            file_cache::now_unix_secs(),
            Some(cache_dir.as_std_path()),
            false,
        )
        .unwrap()
        .unwrap();
        assert!(replaced_sym.get("pytest").unwrap().contains("8.3.5"));
        assert!(replaced_sym.get("mypy").is_none());

        std::fs::remove_file(&live_lock).unwrap();
        assert!(
            file_cache::read_uv_lock_if_file_with_disk_cache_mode(
                &live_lock,
                file_cache::now_unix_secs(),
                Some(cache_dir.as_std_path()),
                false,
            )
            .is_none()
        );
    }

    #[test]
    fn read_file_bytes_no_stat_handles_empty_small_boundary_and_large_files() {
        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();

        for size in [
            0usize,
            17,
            32 * 1024 - 1,
            32 * 1024,
            32 * 1024 + 1,
            98 * 1024 + 7,
        ] {
            let p = root.join(format!("blob_{size}.bin"));
            let expected: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
            std::fs::write(&p, &expected).unwrap();
            let actual = file_cache::read_file_bytes_no_stat(p.as_std_path()).unwrap();
            assert_eq!(actual, expected, "mismatch for size={size}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn read_regular_file_direct_no_stat_handles_boundaries_symlinks_dirs_and_snapshot_sharing() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();

        for size in [
            0usize,
            19,
            32 * 1024 - 1,
            32 * 1024,
            32 * 1024 + 13,
            80 * 1024,
        ] {
            let p = root.join(format!("txt_{size}.txt"));
            let expected: String = (0..size)
                .map(|i| char::from(b'a' + (i % 26) as u8))
                .collect();
            std::fs::write(&p, &expected).unwrap();
            let got = file_cache::read_regular_file_direct_no_stat(p.as_std_path()).unwrap();
            assert_eq!(got, expected, "size={size}");
        }

        // Rejects directory fail-closed (`InvalidInput`) and symlinks (`ELOOP`).
        let sub = root.join("sub_dir");
        std::fs::create_dir(&sub).unwrap();
        assert_eq!(
            file_cache::read_regular_file_direct_no_stat(sub.as_std_path())
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        let target = root.join("target.txt");
        std::fs::write(&target, "real\n").unwrap();
        let sym = root.join("sym.txt");
        symlink(&target, &sym).unwrap();
        assert!(file_cache::read_regular_file_direct_no_stat(sym.as_std_path()).is_err());

        // Snapshot-mode `read_file_to_string_no_stat_mode` populates `shared_utf8_cache`
        // with `live_fp = None` so `working_tree_config` hits without re-opening, while
        // live mode never trusts the snapshot-only entry.
        let cfg = root.join("vci.toml");
        std::fs::write(&cfg, "version = 1\n").unwrap();
        let s1 = file_cache::read_file_to_string_no_stat_mode(cfg.as_std_path(), true).unwrap();
        assert_eq!(s1, "version = 1\n");
        assert!(file_cache::is_shared_utf8_snapshot_cached(
            cfg.as_std_path()
        ));
        assert!(!file_cache::is_shared_utf8_cached(cfg.as_std_path()));

        std::fs::write(&cfg, "version = 2\n").unwrap();
        let s_snap = file_cache::read_file_to_string_no_stat_mode(cfg.as_std_path(), true).unwrap();
        assert_eq!(s_snap, "version = 1\n");
        let s_live =
            file_cache::read_file_to_string_no_stat_mode(cfg.as_std_path(), false).unwrap();
        assert_eq!(s_live, "version = 2\n");
    }

    #[cfg(unix)]
    #[test]
    fn run_mode_uv_lock_with_scoped_dir_fd_invalidates_on_create_modify_delete_and_symlink() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let app = root.join("demo/py-app");
        let other = root.join("demo/other-app");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir_all(&other).unwrap();

        let _scope = crate::global::register_scoped_dir_fd(root.as_std_path());

        // Initially absent: `uv_lock_packages` walks `app -> demo -> root` and sees None.
        assert!(uv_lock_packages(&app, &root).unwrap().is_none());
        assert!(uv_lock_packages(&other, &root).unwrap().is_none());

        // Create `uv.lock` in `demo` (shared ancestor): both projects must observe it immediately.
        let shared_lock = root.join("demo/uv.lock");
        std::fs::write(&shared_lock, LOCK).unwrap();
        let first = uv_lock_packages(&app, &root).unwrap().unwrap();
        assert!(first.get("idna").unwrap().contains("3.20"));
        let first_other = uv_lock_packages(&other, &root).unwrap().unwrap();
        assert!(first_other.get("idna").unwrap().contains("3.20"));

        // Mutate `uv.lock` in place: must immediately invalidate and observe updated pin.
        let updated_lock = LOCK.replace("3.20", "3.99");
        std::fs::write(&shared_lock, &updated_lock).unwrap();
        let second = uv_lock_packages(&app, &root).unwrap().unwrap();
        assert!(second.get("idna").unwrap().contains("3.99"));
        assert!(!second.get("idna").unwrap().contains("3.20"));

        // Replace `uv.lock` with a symlink to a different lockfile: must follow and see new pin.
        let alt = root.join("alt.lock");
        std::fs::write(&alt, LOCK.replace("3.20", "4.10")).unwrap();
        std::fs::remove_file(&shared_lock).unwrap();
        symlink(&alt, &shared_lock).unwrap();
        let third = uv_lock_packages(&app, &root).unwrap().unwrap();
        assert!(third.get("idna").unwrap().contains("4.10"));

        // Delete `uv.lock`: must observe absence immediately.
        std::fs::remove_file(&shared_lock).unwrap();
        assert!(uv_lock_packages(&app, &root).unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_negative_utf8_cache_bypasses_in_live_recheck_mode() {
        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let missing = root.join("maybe.json");
        let future = file_cache::now_unix_secs() + 3600;

        // Snapshot mode records negative proof for a missing file.
        assert!(file_cache::read_utf8_if_file_mode(missing.as_std_path(), future, true).is_none());
        assert!(file_cache::is_shared_utf8_snapshot_cached(
            missing.as_std_path()
        ));
        assert!(!file_cache::is_shared_utf8_cached(missing.as_std_path()));

        // Create the file on disk: live / VCI_PLAN_RECHECK=1 mode (`snapshot_mode = false`)
        // MUST bypass the snapshot negative proof and observe the new contents immediately.
        std::fs::write(&missing, r#"{"version":"1.2.3"}"#).unwrap();
        let live = file_cache::read_utf8_if_file_mode(missing.as_std_path(), future, false)
            .expect("live mode must observe newly created file");
        assert_eq!(live.as_ref(), r#"{"version":"1.2.3"}"#);
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn linux_lstat_nofollow_and_read_regular_file_if_file_fstat_parity() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let small = root.join("small.txt");
        let exact32k = root.join("exact32k.txt");
        let large = root.join("large.txt");
        let sub = root.join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(&small, "hello-vci").unwrap();
        std::fs::write(&exact32k, "a".repeat(32 * 1024)).unwrap();
        std::fs::write(&large, "b".repeat(40 * 1024)).unwrap();

        let sym_file = root.join("sym_small");
        let sym_dir = root.join("sym_dir");
        symlink(&small, &sym_file).unwrap();
        symlink(&sub, &sym_dir).unwrap();

        let st_file = file_cache::lstat_nofollow_path(small.as_std_path()).unwrap();
        assert!(st_file.is_file && !st_file.is_dir && !st_file.is_symlink);
        assert_eq!(
            st_file.file_fp,
            Some(file_cache::FileFingerprint::from_meta(
                &std::fs::symlink_metadata(&small).unwrap()
            ))
        );

        let st_sym = file_cache::lstat_nofollow_path(sym_file.as_std_path()).unwrap();
        assert!(st_sym.is_symlink && !st_sym.is_file);
        let st_follow = file_cache::stat_follow_path(sym_file.as_std_path()).unwrap();
        assert!(st_follow.is_file && !st_follow.is_symlink);

        assert_eq!(
            file_cache::read_regular_file_if_file_fstat(small.as_std_path()).unwrap(),
            Some("hello-vci".to_owned())
        );
        assert_eq!(
            file_cache::read_regular_file_if_file_fstat(exact32k.as_std_path())
                .unwrap()
                .map(|s| s.len()),
            Some(32 * 1024)
        );
        assert_eq!(
            file_cache::read_regular_file_if_file_fstat(large.as_std_path())
                .unwrap()
                .map(|s| s.len()),
            Some(40 * 1024)
        );
        assert_eq!(
            file_cache::read_regular_file_if_file_fstat(sym_file.as_std_path()).unwrap(),
            Some("hello-vci".to_owned())
        );
        assert_eq!(
            file_cache::read_regular_file_if_file_fstat(sub.as_std_path()).unwrap(),
            None
        );
        assert_eq!(
            file_cache::read_regular_file_if_file_fstat(sym_dir.as_std_path()).unwrap(),
            None
        );
        assert_eq!(
            file_cache::read_regular_file_if_file_fstat(root.join("missing").as_std_path())
                .unwrap(),
            None
        );
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn stamp_wave_deduplicates_non_racy_stamps_and_fails_closed_on_symlinks_racy_and_drop() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().to_path_buf()).unwrap();
        let reg = root.join("regular.txt");
        let dir = root.join("sub");
        let sym = root.join("sym.txt");
        std::fs::write(&reg, "v1").unwrap();
        std::fs::create_dir(&dir).unwrap();
        symlink(&reg, &sym).unwrap();

        let now = file_cache::now_unix_secs();
        let future = now.saturating_add(3600);
        let reg_st = file_cache::lstat_nofollow_path(reg.as_std_path()).unwrap();
        let dir_st = file_cache::lstat_nofollow_path(dir.as_std_path()).unwrap();
        let sym_st = file_cache::lstat_nofollow_path(sym.as_std_path()).unwrap();

        // Inactive wave never stores or returns cached stamps.
        file_cache::store_stamp_wave(reg.as_std_path(), reg_st, future);
        assert!(file_cache::lookup_stamp_wave(reg.as_std_path(), future).is_none());

        {
            let _wave = file_cache::enter_stamp_wave_scoped_for_test(root.as_std_path());

            // Racy timestamps (mtime/ctime >= now) are rejected fail-closed.
            file_cache::store_stamp_wave(reg.as_std_path(), reg_st, now);
            assert!(file_cache::lookup_stamp_wave(reg.as_std_path(), now).is_none());

            // Symlinks are rejected fail-closed even with a non-racy timestamp.
            file_cache::store_stamp_wave(sym.as_std_path(), sym_st, future);
            assert!(file_cache::lookup_stamp_wave(sym.as_std_path(), future).is_none());

            // Non-racy regular files and directories are deduplicated within the wave.
            file_cache::store_stamp_wave(reg.as_std_path(), reg_st, future);
            file_cache::store_stamp_wave(dir.as_std_path(), dir_st, future);
            assert_eq!(
                file_cache::lookup_stamp_wave(reg.as_std_path(), future).and_then(|s| s.file_fp),
                reg_st.file_fp
            );
            assert_eq!(
                file_cache::lookup_stamp_wave(dir.as_std_path(), future).and_then(|s| s.dir_fp),
                dir_st.dir_fp
            );
            // Lookup with a racy `now_sec` still fails closed.
            assert!(file_cache::lookup_stamp_wave(reg.as_std_path(), now).is_none());
        }

        // Dropping the wave guard evicts all cached stamps cleanly.
        assert!(file_cache::lookup_stamp_wave(reg.as_std_path(), future).is_none());
        assert!(file_cache::lookup_stamp_wave(dir.as_std_path(), future).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn cold_direct_open_utf8_hidden_lock_and_pnpm_preserve_symlink_and_mutation_parity() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().to_path_buf()).unwrap();
        let future = file_cache::now_unix_secs().saturating_add(3600);

        // 1. `read_utf8_cached_mode`: regular cold open, symlink follow, missing, mutation.
        let txt = root.join("config.rb");
        let txt_link = root.join("config_link.rb");
        std::fs::write(&txt, "alpha = 1\n").unwrap();
        symlink(&txt, &txt_link).unwrap();
        assert_eq!(
            file_cache::read_utf8_cached_mode(txt.as_std_path(), future, false)
                .unwrap()
                .as_ref(),
            "alpha = 1\n"
        );
        assert_eq!(
            file_cache::read_utf8_cached_mode(txt_link.as_std_path(), future, false)
                .unwrap()
                .as_ref(),
            "alpha = 1\n"
        );
        assert_eq!(
            file_cache::read_utf8_cached_mode(root.join("absent.rb").as_std_path(), future, false)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );
        std::fs::write(&txt, "alpha = 222\n").unwrap();
        assert_eq!(
            file_cache::read_utf8_cached_mode(txt.as_std_path(), future, false)
                .unwrap()
                .as_ref(),
            "alpha = 222\n"
        );

        // 2. `read_hidden_lock_mode`: regular cold open, symlink follow, missing.
        let lock = root.join(".package-lock.json");
        let lock_link = root.join(".package-lock-link.json");
        std::fs::write(
            &lock,
            r#"{"packages":{"node_modules/chalk":{"version":"5.3.0"}}}"#,
        )
        .unwrap();
        symlink(&lock, &lock_link).unwrap();
        let idx1 = file_cache::read_hidden_lock_mode(&lock, future, false).unwrap();
        assert_eq!(
            idx1.by_name.get("chalk").map(|v| v[0].version.as_ref()),
            Some("5.3.0")
        );
        let idx2 = file_cache::read_hidden_lock_mode(&lock_link, future, false).unwrap();
        assert_eq!(
            idx2.by_name.get("chalk").map(|v| v[0].version.as_ref()),
            Some("5.3.0")
        );
        assert!(
            file_cache::read_hidden_lock_mode(&root.join("missing.json"), future, false).is_none()
        );

        // 3. `read_pnpm_store_mode`: regular dir cold open, symlink dir, missing, non-dir.
        let pnpm = root.join(".pnpm");
        let pnpm_link = root.join(".pnpm-link");
        std::fs::create_dir_all(pnpm.join("lodash@4.17.21")).unwrap();
        symlink(&pnpm, &pnpm_link).unwrap();
        let p1 = file_cache::read_pnpm_store_mode(&pnpm, future, false).unwrap();
        assert_eq!(
            p1.candidates("lodash").map(|c| c[0].as_ref()),
            Some("lodash@4.17.21")
        );
        let p2 = file_cache::read_pnpm_store_mode(&pnpm_link, future, false).unwrap();
        assert_eq!(
            p2.candidates("lodash").map(|c| c[0].as_ref()),
            Some("lodash@4.17.21")
        );
        assert!(
            file_cache::read_pnpm_store_mode(&root.join(".pnpm-absent"), future, false).is_none()
        );
        assert!(file_cache::read_pnpm_store_mode(&txt, future, false).is_none());
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn mountinfo_strict_descendant_parser_handles_octal_escapes_and_fails_closed() {
        let normal = "\
22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw
23 22 0:21 / /proc rw,nosuid - proc proc rw
24 22 0:30 / /tmp/other rw - tmpfs tmpfs rw
25 22 0:31 / /repo2/sub rw - tmpfs tmpfs rw
";
        assert_eq!(
            file_cache::mountinfo_has_strict_descendant_mount_for_test(normal.as_bytes(), b"/repo"),
            Some(false)
        );
        assert_eq!(
            file_cache::mountinfo_has_strict_descendant_mount_for_test(normal.as_bytes(), b"/"),
            Some(true)
        );

        let with_descendant = "\
22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw
26 22 0:44 / /repo/sub rw - nfs4 server:/exp rw
";
        assert_eq!(
            file_cache::mountinfo_has_strict_descendant_mount_for_test(
                with_descendant.as_bytes(),
                b"/repo",
            ),
            Some(true)
        );

        let with_octal_space = "\
22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw
27 22 0:45 / /repo/my\\040sub rw - tmpfs tmpfs rw
";
        assert_eq!(
            file_cache::mountinfo_has_strict_descendant_mount_for_test(
                with_octal_space.as_bytes(),
                b"/repo",
            ),
            Some(true)
        );

        // Malformed or empty mountinfo must fail closed (`None`).
        assert_eq!(
            file_cache::mountinfo_has_strict_descendant_mount_for_test(b"", b"/repo"),
            None
        );
        assert_eq!(
            file_cache::mountinfo_has_strict_descendant_mount_for_test(b"corrupt line\n", b"/repo"),
            None
        );
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn stamp_wave_caches_not_found_and_evicts_on_drop_and_rejects_symlinks_and_racy() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let missing = root.join("missing.txt");
        let reg = root.join("reg.txt");
        let link = root.join("link.txt");
        std::fs::write(&reg, "hello").unwrap();
        symlink(&reg, &link).unwrap();
        let future = file_cache::now_unix_secs() + 3600;

        {
            let _wave = file_cache::enter_stamp_wave_scoped_for_test(&root);
            let res = file_cache::lstat_nofollow_path(&missing);
            assert!(res.is_err());
            let cached = file_cache::lookup_stamp_wave_result(&missing, future);
            assert!(matches!(
                cached,
                Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound
            ));

            // Symlinks are never cached in StampWave.
            let link_st = file_cache::lstat_nofollow_path(&link).unwrap();
            assert!(link_st.is_symlink);
            assert!(file_cache::lookup_stamp_wave_result(&link, future).is_none());

            // Racy regular files (mtime >= now_sec) are never returned from StampWave.
            let _ = file_cache::lstat_nofollow_path(&reg).unwrap();
            assert!(file_cache::lookup_stamp_wave_result(&reg, 0).is_none());
        }

        // After the wave drops, creating `missing` is observed immediately.
        std::fs::write(&missing, "created").unwrap();
        assert!(file_cache::lookup_stamp_wave_result(&missing, future).is_none());
        let st = file_cache::lstat_nofollow_path(&missing).unwrap();
        assert!(st.is_file && !st.is_symlink);
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn uv_lock_wave_shares_ancestors_and_self_expires_before_execution() {
        let dir = tempfile::tempdir().unwrap();
        let root_std = dir.path().canonicalize().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(root_std.clone()).unwrap();
        let demo = root.join("demo");
        let p1 = demo.join("p1");
        let p2 = demo.join("p2");
        std::fs::create_dir_all(&p1).unwrap();
        std::fs::create_dir_all(&p2).unwrap();

        // 1. Absent ancestors (`root`, `demo`) are shared for exactly `remaining = 2`
        //    calls, then the wave self-expires BEFORE guard drop so a subsequent
        //    live mutation is immediately visible.
        {
            let _guard = file_cache::enter_uv_lock_wave_for_test(
                root.as_std_path(),
                2,
                vec![
                    root.as_std_path().to_path_buf(),
                    demo.as_std_path().to_path_buf(),
                ],
            );
            assert!(uv_lock_packages(&p1, &root).unwrap().is_none());
            assert!(uv_lock_packages(&p2, &root).unwrap().is_none());
            // Wave has now self-expired (`remaining == 0`) while `_guard` is still held.
            std::fs::write(
                demo.join("uv.lock"),
                "[[package]]\nname = \"pytest\"\nversion = \"8.3.1\"\n",
            )
            .unwrap();
            let after = uv_lock_packages(&p1, &root).unwrap().unwrap();
            assert!(after.get("pytest").is_some_and(|s| s.contains("8.3.1")));
        }

        // 2. Shared ancestor `uv.lock` is parsed once and reused across projects
        //    within the wave, and guard Drop cleans up even if fewer than `remaining`
        //    calls run.
        {
            let _guard = file_cache::enter_uv_lock_wave_for_test(
                root.as_std_path(),
                5,
                vec![root.as_std_path().to_path_buf()],
            );
            let a = uv_lock_packages(&p1, &root).unwrap().unwrap();
            let b = uv_lock_packages(&p2, &root).unwrap().unwrap();
            assert!(a.get("pytest").is_some_and(|s| s.contains("8.3.1")));
            assert!(b.get("pytest").is_some_and(|s| s.contains("8.3.1")));
        }
        std::fs::remove_file(demo.join("uv.lock")).unwrap();
        assert!(uv_lock_packages(&p1, &root).unwrap().is_none());
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn read_regular_file_if_file_fstat_and_pre_stat_boundaries_and_fail_closed() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();

        let empty = root.join("empty.txt");
        let small = root.join("small.txt");
        let exact_32k = root.join("exact32k.txt");
        let large_70k = root.join("large70k.txt");
        let sub = root.join("subdir");
        let link = root.join("small.link");

        let exact_body = "a".repeat(32 * 1024);
        let large_body = "b".repeat(70 * 1024);
        std::fs::write(&empty, "").unwrap();
        std::fs::write(&small, "hello world").unwrap();
        std::fs::write(&exact_32k, &exact_body).unwrap();
        std::fs::write(&large_70k, &large_body).unwrap();
        std::fs::create_dir(&sub).unwrap();
        symlink(&small, &link).unwrap();

        assert_eq!(
            file_cache::read_regular_file_if_file_fstat(&empty).unwrap(),
            Some(String::new())
        );
        assert_eq!(
            file_cache::read_regular_file_if_file_fstat(&small).unwrap(),
            Some("hello world".to_owned())
        );
        assert_eq!(
            file_cache::read_regular_file_if_file_fstat(&exact_32k).unwrap(),
            Some(exact_body.clone())
        );
        assert_eq!(
            file_cache::read_regular_file_if_file_fstat(&large_70k).unwrap(),
            Some(large_body.clone())
        );
        assert_eq!(
            file_cache::read_regular_file_if_file_fstat(&sub).unwrap(),
            None
        );
        assert_eq!(
            file_cache::read_regular_file_if_file_fstat(std::path::Path::new("/dev/null")).unwrap(),
            None
        );
        assert_eq!(
            file_cache::read_regular_file_if_file_fstat(&link).unwrap(),
            Some("hello world".to_owned())
        );

        // `read_regular_file_direct_with_pre_stat`: exact match, size-drift fail-closed,
        // and >= 32 KiB boundary.
        let small_fp = file_cache::lstat_nofollow_path(&small)
            .unwrap()
            .file_fp
            .unwrap();
        let (got_fp, got_text) =
            file_cache::read_regular_file_direct_with_pre_stat(&small, Some(small_fp)).unwrap();
        assert_eq!(got_fp, small_fp);
        assert_eq!(got_text, "hello world");

        // Stale pre_fp with wrong `len` must fail closed to `fstat(fd)` and return live fp.
        let mut stale_fp = small_fp;
        stale_fp.len = small_fp.len + 5;
        let (live_fp, live_text) =
            file_cache::read_regular_file_direct_with_pre_stat(&small, Some(stale_fp)).unwrap();
        assert_eq!(live_fp, small_fp);
        assert_eq!(live_text, "hello world");

        let exact_fp = file_cache::lstat_nofollow_path(&exact_32k)
            .unwrap()
            .file_fp
            .unwrap();
        let (got_32k_fp, got_32k_text) =
            file_cache::read_regular_file_direct_with_pre_stat(&exact_32k, Some(exact_fp)).unwrap();
        assert_eq!(got_32k_fp, exact_fp);
        assert_eq!(got_32k_text, exact_body);
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn cross_project_wave_reuse_and_fail_closed_mutation_and_symlink_invalidation() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(dir.path().canonicalize().unwrap()).unwrap();
        let future = file_cache::now_unix_secs().saturating_add(3600);

        // Shared workspace files + missing files + symlinked file.
        let pkg = root.join("node_modules/lodash/package.json");
        let hidden = root.join("node_modules/.package-lock.json");
        let pnpm = root.join("node_modules/.pnpm");
        let uv_lock = root.join("uv.lock");
        let shared_txt = root.join("shared.txt");
        let sym_target = root.join("real_pkg.json");
        let sym_pkg = root.join("node_modules/sympkg/package.json");

        std::fs::create_dir_all(pkg.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&pnpm).unwrap();
        std::fs::create_dir_all(pnpm.join("lodash@4.17.21")).unwrap();
        std::fs::create_dir_all(sym_pkg.parent().unwrap()).unwrap();
        std::fs::write(&pkg, r#"{"name":"lodash","version":"4.17.21"}"#).unwrap();
        std::fs::write(
            &hidden,
            r#"{"packages":{"node_modules/lodash":{"version":"4.17.21"}}}"#,
        )
        .unwrap();
        std::fs::write(
            &uv_lock,
            "version = 1\n\n[[package]]\nname = \"pytest\"\nversion = \"8.3.1\"\n",
        )
        .unwrap();
        std::fs::write(&shared_txt, "wave-v1\n").unwrap();
        std::fs::write(&sym_target, r#"{"name":"sympkg","version":"1.0.0"}"#).unwrap();
        symlink(&sym_target, &sym_pkg).unwrap();

        let missing_pkg = root.join("node_modules/absent/package.json");
        let missing_hidden = root.join("apps/a/node_modules/.package-lock.json");
        let missing_pnpm = root.join("apps/a/node_modules/.pnpm");
        let missing_uv = root.join("apps/a/uv.lock");
        let missing_txt = root.join("apps/a/missing.txt");

        {
            let _wave = file_cache::enter_stamp_wave_scoped_for_test(root.as_std_path());

            // Cold reads populate both primary caches and `StampWave`.
            assert_eq!(
                file_cache::read_pkg_version_if_file_at(&pkg, future)
                    .flatten()
                    .as_deref(),
                Some("4.17.21")
            );
            assert!(
                file_cache::lookup_stamp_wave_result(pkg.as_std_path(), future)
                    .is_some_and(|r| r.is_ok_and(|st| st.is_file && !st.is_symlink))
            );
            // Sibling project read hits `StampWave` + `pkg_json_cache`.
            assert_eq!(
                file_cache::read_pkg_version_if_file_at(&pkg, future)
                    .flatten()
                    .as_deref(),
                Some("4.17.21")
            );

            assert!(file_cache::read_hidden_lock_mode(&hidden, future, false).is_some());
            assert!(
                file_cache::lookup_stamp_wave_result(hidden.as_std_path(), future)
                    .is_some_and(|r| r.is_ok_and(|st| st.is_file && !st.is_symlink))
            );

            assert!(file_cache::read_pnpm_store_mode(&pnpm, future, false).is_some());
            assert!(
                file_cache::lookup_stamp_wave_result(pnpm.as_std_path(), future)
                    .is_some_and(|r| r.is_ok_and(|st| st.is_dir && !st.is_symlink))
            );

            let parsed_uv = file_cache::read_uv_lock_if_file_at(&uv_lock, future)
                .unwrap()
                .unwrap();
            assert!(parsed_uv.versions.contains_key("pytest"));
            assert!(
                file_cache::lookup_stamp_wave_result(uv_lock.as_std_path(), future)
                    .is_some_and(|r| r.is_ok_and(|st| st.is_file && !st.is_symlink))
            );

            assert_eq!(
                &*file_cache::read_utf8_cached_mode(shared_txt.as_std_path(), future, false)
                    .unwrap(),
                "wave-v1\n"
            );
            assert!(
                file_cache::lookup_stamp_wave_result(shared_txt.as_std_path(), future)
                    .is_some_and(|r| r.is_ok_and(|st| st.is_file && !st.is_symlink))
            );

            // Missing paths record `NotFound` in `StampWave` for sibling reuse.
            assert!(file_cache::read_pkg_version_if_file_at(&missing_pkg, future).is_none());
            assert!(file_cache::read_hidden_lock_mode(&missing_hidden, future, false).is_none());
            assert!(file_cache::read_pnpm_store_mode(&missing_pnpm, future, false).is_none());
            assert!(file_cache::read_uv_lock_if_file_at(&missing_uv, future).is_none());
            assert!(
                file_cache::read_utf8_cached_mode(missing_txt.as_std_path(), future, false)
                    .is_err()
            );
            for absent in [
                &missing_pkg,
                &missing_hidden,
                &missing_pnpm,
                &missing_uv,
                &missing_txt,
            ] {
                assert!(
                    matches!(
                        file_cache::lookup_stamp_wave_result(absent.as_std_path(), future),
                        Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound
                    ),
                    "expected cached NotFound in StampWave for {absent}"
                );
            }

            // Symlinks MUST fail closed and never populate `StampWave`.
            assert_eq!(
                file_cache::read_pkg_version_if_file_at(&sym_pkg, future)
                    .flatten()
                    .as_deref(),
                Some("1.0.0")
            );
            assert!(
                file_cache::lookup_stamp_wave_result(sym_pkg.as_std_path(), future).is_none(),
                "symlinked file must not be cached in StampWave"
            );
            // Mutate symlink target inside the wave: must be observed live!
            std::fs::write(
                &sym_target,
                r#"{"name":"sympkg","version":"2.0.0-mutated"}"#,
            )
            .unwrap();
            assert_eq!(
                file_cache::read_pkg_version_if_file_at(&sym_pkg, future)
                    .flatten()
                    .as_deref(),
                Some("2.0.0-mutated")
            );
        }

        // After `StampWaveGuard` drops, all wave entries are cleared and
        // mutations / newly created files / symlink swaps are observed fail-closed.
        assert!(file_cache::lookup_stamp_wave_result(pkg.as_std_path(), future).is_none());
        assert!(file_cache::lookup_stamp_wave_result(missing_pkg.as_std_path(), future).is_none());

        std::fs::write(&pkg, r#"{"name":"lodash","version":"4.17.22-post-wave"}"#).unwrap();
        assert_eq!(
            file_cache::read_pkg_version_if_file_at(&pkg, future)
                .flatten()
                .as_deref(),
            Some("4.17.22-post-wave")
        );

        std::fs::create_dir_all(missing_pkg.parent().unwrap()).unwrap();
        std::fs::write(&missing_pkg, r#"{"name":"absent","version":"0.1.0"}"#).unwrap();
        assert_eq!(
            file_cache::read_pkg_version_if_file_at(&missing_pkg, future)
                .flatten()
                .as_deref(),
            Some("0.1.0")
        );

        // Pre-execution `UvLockWave` also shares negative directory absences
        // across sibling projects and clears automatically once exhausted.
        let p1 = root.join("apps/p1");
        let p2 = root.join("apps/p2");
        std::fs::create_dir_all(&p1).unwrap();
        std::fs::create_dir_all(&p2).unwrap();
        {
            let _uv_wave = file_cache::enter_uv_lock_wave_for_test(root.as_std_path(), 2, vec![]);
            let got1 = uv_lock_packages(&p1, &root).unwrap().unwrap();
            assert!(got1.versions.contains_key("pytest"));
            // `apps` had no `uv.lock` and must now be recorded as `Absent` for `p2`.
            assert!(matches!(
                file_cache::lookup_uv_lock_wave_dir(root.join("apps").as_std_path()),
                Some(file_cache::UvLockWaveDir::Absent)
            ));
            let got2 = uv_lock_packages(&p2, &root).unwrap().unwrap();
            assert_eq!(got1, got2);
        }
        assert!(file_cache::lookup_uv_lock_wave_dir(root.join("apps").as_std_path()).is_none());
    }
}
