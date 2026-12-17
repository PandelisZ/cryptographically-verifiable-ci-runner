//! Native listing of the files `node --test <patterns>` would run, for the
//! plain glob patterns nearly every package.json script uses.
//!
//! `list.js` answers the same question with `fs.globSync`; starting node for
//! it costs tens of milliseconds and its walk costs more than a native one.
//! This module only answers where it is certain to agree with node: a small
//! grammar (literal names, `*`, `?`, `**` as a whole segment, `{a,b}`), no
//! symlink anywhere a pattern looks, plain ASCII names, and only regular
//! files matched. Everything else (and every error path: a match that is not
//! a file, nothing matched) returns `None`, and the caller runs node, which
//! words the error and decides the exotic cases.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const MAX_ALTERNATIVES: usize = 64;

/// What one path segment of a pattern is.
enum Seg {
    Literal(String),
    /// A name with `*` / `?`, as tokens.
    Magic(Vec<Tok>),
    /// `**`.
    Globstar,
}

enum Tok {
    Lit(u8),
    Any,
    One,
}

/// The relative paths (`/`-separated, sorted as node sorts them) of the
/// regular files `patterns` match in `cwd`, or `None` when node must answer.
pub(super) fn list(cwd: &Path, patterns: &[String]) -> Option<Vec<String>> {
    if !cfg!(target_os = "linux") || patterns.is_empty() {
        return None;
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for p in patterns {
        for alt in expand_braces(p)? {
            let segs = parse(&alt)?;
            walk(cwd, "", &segs, &mut seen)?;
        }
    }
    if seen.is_empty() {
        return None;
    }
    Some(seen.into_iter().collect())
}

fn plain_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '_' | '-' | '.' | '/' | '@' | '+' | '=' | '%' | ',' | '~' | ' '
        )
}

/// Expand `{a,b}` groups (no nesting, no empty or single alternative, no
/// numeric ranges). `None` for anything stranger.
fn expand_braces(p: &str) -> Option<Vec<String>> {
    let Some(open) = p.find(['{', '}']) else {
        return Some(vec![p.to_owned()]);
    };
    if p.as_bytes()[open] == b'}' {
        return None;
    }
    let close = p[open..].find('}')? + open;
    let body = &p[open + 1..close];
    if body.contains('{') || body.contains("..") {
        return None;
    }
    let alts: Vec<&str> = body.split(',').collect();
    if alts.len() < 2 || alts.iter().any(|a| a.is_empty() || a.contains('/')) {
        return None;
    }
    let rest = expand_braces(&p[close + 1..])?;
    let mut out = Vec::new();
    for a in alts {
        for r in &rest {
            out.push(format!("{}{a}{r}", &p[..open]));
            if out.len() > MAX_ALTERNATIVES {
                return None;
            }
        }
    }
    Some(out)
}

fn parse(pat: &str) -> Option<Vec<Seg>> {
    if pat.is_empty() || pat.starts_with('/') || pat.ends_with('/') {
        return None;
    }
    let mut segs = Vec::new();
    for s in pat.split('/') {
        if s.is_empty() || s == "." || s == ".." {
            return None;
        }
        if s == "**" {
            segs.push(Seg::Globstar);
            continue;
        }
        let mut toks = Vec::new();
        let mut magic = false;
        for c in s.chars() {
            match c {
                '*' => {
                    magic = true;
                    if !matches!(toks.last(), Some(Tok::Any)) {
                        toks.push(Tok::Any);
                    }
                }
                '?' => {
                    magic = true;
                    toks.push(Tok::One);
                }
                c if plain_char(c) && c != '/' => toks.push(Tok::Lit(c as u8)),
                _ => return None,
            }
        }
        if s.contains("**") && s != "**" {
            return None;
        }
        if magic {
            if s.starts_with('.') {
                return None;
            }
            segs.push(Seg::Magic(toks));
        } else {
            if s == "node_modules" {
                return None;
            }
            segs.push(Seg::Literal(s.to_owned()));
        }
    }
    if matches!(segs.last(), Some(Seg::Globstar)) {
        return None;
    }
    // `**` and a dot name after it interact in ways that differ by node
    // version (`**/.dot/*.js` descends into dot directories).
    let after_globstar = segs
        .iter()
        .skip_while(|s| !matches!(s, Seg::Globstar))
        .any(|s| matches!(s, Seg::Literal(n) if n.starts_with('.')));
    if after_globstar {
        return None;
    }
    Some(segs)
}

fn name_matches(toks: &[Tok], name: &[u8]) -> bool {
    match toks.split_first() {
        None => name.is_empty(),
        Some((Tok::Lit(c), rest)) => name.first() == Some(c) && name_matches(rest, &name[1..]),
        Some((Tok::One, rest)) => !name.is_empty() && name_matches(rest, &name[1..]),
        Some((Tok::Any, rest)) => (0..=name.len()).any(|i| name_matches(rest, &name[i..])),
    }
}

fn join(rel: &str, name: &str) -> String {
    if rel.is_empty() {
        name.to_owned()
    } else {
        format!("{rel}/{name}")
    }
}

/// Entries of `dir` as `(name, file type)`; `None` when unreadable or a name
/// is not ASCII (node sorts by UTF-16 code units, this by bytes).
fn entries(dir: &Path) -> Option<Vec<(String, fs::FileType)>> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).ok()? {
        let e = e.ok()?;
        let name = e.file_name().into_string().ok()?;
        if !name.is_ascii() {
            return None;
        }
        out.push((name, e.file_type().ok()?));
    }
    Some(out)
}

fn walk(dir: &Path, rel: &str, segs: &[Seg], out: &mut BTreeSet<String>) -> Option<()> {
    let (seg, rest) = segs.split_first()?;
    match seg {
        Seg::Literal(name) => {
            let p = dir.join(name);
            let md = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(()),
                Err(_) => return None,
            };
            if md.file_type().is_symlink() {
                return None;
            }
            let rel = join(rel, name);
            if rest.is_empty() {
                if !md.is_file() {
                    return None;
                }
                out.insert(rel);
            } else if md.is_dir() {
                walk(&p, &rel, rest, out)?;
            }
        }
        Seg::Magic(toks) => {
            for (name, ft) in entries(dir)? {
                if name.starts_with('.') || !name_matches(toks, name.as_bytes()) {
                    continue;
                }
                // Whether node's `exclude` applies to a name a wildcard
                // matches (and so whether it descends) differs by version.
                if ft.is_symlink() || name == "node_modules" {
                    return None;
                }
                let rel = join(rel, &name);
                if rest.is_empty() {
                    if !ft.is_file() {
                        return None;
                    }
                    out.insert(rel);
                } else if ft.is_dir() {
                    walk(&dir.join(&name), &rel, rest, out)?;
                }
            }
        }
        Seg::Globstar => {
            walk(dir, rel, rest, out)?;
            for (name, ft) in entries(dir)? {
                if name.starts_with('.') || name == "node_modules" {
                    continue;
                }
                if ft.is_symlink() {
                    return None;
                }
                if ft.is_dir() {
                    walk(&dir.join(&name), &join(rel, &name), segs, out)?;
                }
            }
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn touch(root: &Path, rel: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, "").unwrap();
    }

    fn node_list(cwd: &Path, patterns: &[&str]) -> Option<Vec<String>> {
        let js = include_str!("../../../../js/vitest-plugin/src/node-test/list.js");
        let out = Command::new("node")
            .args(["--no-warnings", "--input-type=module", "-e", js, "--"])
            .arg(cwd)
            .args(patterns)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
        let mut files: Vec<String> = v["files"]
            .as_array()?
            .iter()
            .map(|f| {
                f.as_str()
                    .unwrap()
                    .strip_prefix(&format!("{}/", cwd.display()))
                    .unwrap()
                    .to_owned()
            })
            .collect();
        files.sort();
        Some(files)
    }

    fn node_22() -> bool {
        Command::new("node")
            .arg("-p")
            .arg("typeof require('fs').globSync")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "function")
            .unwrap_or(false)
    }

    #[test]
    fn expands_braces() {
        assert_eq!(expand_braces("a/*.{js,ts}").unwrap(), ["a/*.js", "a/*.ts"]);
        assert_eq!(expand_braces("{a,b}/{c,d}").unwrap().len(), 4);
        assert!(expand_braces("a{b}").is_none());
        assert!(expand_braces("a{b,{c,d}}").is_none());
        assert!(expand_braces("a}").is_none());
    }

    #[test]
    fn declines_what_it_does_not_know() {
        let d = tempfile::tempdir().unwrap();
        touch(d.path(), "a.test.js");
        for p in [
            "[a].test.js",
            "!a.test.js",
            "../x.js",
            "/abs.js",
            "*.test.{js}",
            "+(a).js",
            "**",
            "a/**",
            "./a.test.js",
            "node_modules/a.js",
            "nothing*.js",
        ] {
            assert!(list(d.path(), &[p.to_owned()]).is_none(), "{p}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn declines_symlinks_where_patterns_look() {
        let d = tempfile::tempdir().unwrap();
        touch(d.path(), "src/a.test.js");
        std::os::unix::fs::symlink("src", d.path().join("link")).unwrap();
        assert!(list(d.path(), &["**/*.test.js".to_owned()]).is_none());
        assert!(list(d.path(), &["src/*.test.js".to_owned()]).is_some());
    }

    #[test]
    fn agrees_with_node_globsync() {
        if !node_22() || !cfg!(target_os = "linux") {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        for f in [
            "a.test.js",
            "b.test.mjs",
            "c_test.js",
            "d-test.cjs",
            "test.js",
            "test-x.js",
            "x.js",
            ".hidden.test.js",
            ".hid/a.test.js",
            "src/a.test.js",
            "src/b.test.ts",
            "src/deep/c.test.js",
            "src/deep/er/d.test.js",
            "src/.dot/e.test.js",
            "src/.dot.test.js",
            "test/one.js",
            "test/sub/two.js",
            "test/sub/two.txt",
            "node_modules/p/a.test.js",
            "src/node_modules/p/b.test.js",
            "packages/p1/src/a.test.js",
            "packages/p2/src/a.test.js",
            "packages/p2/test/b.js",
            "a b/c.test.js",
            "UPPER.test.js",
            "abc.test.js",
        ] {
            touch(d.path(), f);
        }
        let cases: &[&[&str]] = &[
            &["*.test.js"],
            &["src/*.test.js"],
            &["src/*.test.{js,ts}"],
            &["src/**/*.test.js"],
            &["**/*.test.js"],
            &["**/*.js"],
            &["**/*.test.{js,mjs,ts}"],
            &["**/test/**/*.js"],
            &["**/test-*.js"],
            &["**/*[_]test.js"],
            &["test/*.js", "src/*.test.js"],
            &["src/a.test.js", "src/*.test.js"],
            &["src/a.test.js"],
            &["packages/*/src/*.test.js"],
            &["packages/**/test/*.js"],
            &["packages/p?/src/*.js"],
            &["a b/*.test.js"],
            &["a*.test.js"],
            &["?bc.test.js"],
            &["*/*.test.js"],
            &["*/*/*.test.js"],
            &[".hid/*.test.js"],
            &["**/*test.js"],
            &["**/*.*"],
            &["src/**/**/*.test.js"],
            &["{src,packages}/**/*.test.js"],
            &["src/*test.js", "src/**/*.js"],
        ];
        let mut agreed = 0;
        for pats in cases {
            let want = node_list(d.path(), pats);
            let owned: Vec<String> = pats.iter().map(|s| (*s).to_owned()).collect();
            match list(d.path(), &owned) {
                Some(mut got) => {
                    got.sort();
                    assert_eq!(Some(got), want, "{pats:?}");
                    agreed += 1;
                }
                None => eprintln!("declined {pats:?}"),
            }
        }
        // What `sh` leaves of an unquoted glob: one literal name per file, a
        // vanished one among them.
        let literal: Vec<String> = [
            "src/a.test.js",
            "src/gone.test.js",
            "src/deep/c.test.js",
            "a.test.js",
        ]
        .into_iter()
        .cycle()
        .take(300)
        .map(str::to_owned)
        .collect();
        let refs: Vec<&str> = literal.iter().map(String::as_str).collect();
        let mut got = list(d.path(), &literal).unwrap();
        got.sort();
        assert_eq!(Some(got), node_list(d.path(), &refs));
        assert!(agreed >= 20, "only {agreed} cases were answered natively");
    }

    /// Random trees and patterns against node itself:
    /// `cargo test -p vci-adapter --lib fuzz_against_node -- --ignored`.
    #[test]
    #[ignore = "starts node many times"]
    fn fuzz_against_node() {
        if !node_22() || !cfg!(target_os = "linux") {
            return;
        }
        let mut seed = std::env::var("FUZZ_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0x2545_f491_4f6c_dd1du64);
        let rounds = std::env::var("FUZZ_ROUNDS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1500);
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let dirs = [
            "src",
            "test",
            "lib",
            "a",
            ".dot",
            "node_modules",
            "x.test.js",
            "ab",
        ];
        let files = [
            "a.test.js",
            "b.test.mjs",
            "test.js",
            "test-a.js",
            "c_test.js",
            "d.js",
            "ab.js",
            ".h.test.js",
            "a.test.ts",
            "t",
            "a.b.test.js",
        ];
        let segs = [
            "*",
            "?",
            "a*",
            "*.js",
            "*.test.js",
            "*.test.{js,mjs}",
            "test*",
            "**",
            "src",
            "test",
            "lib",
            "a",
            ".dot",
            "ab",
            "a.test.js",
            "?b.js",
            "*test*",
            "a?",
            "*.{js,ts}",
            "x.test.js",
        ];
        let mut agreed = 0;
        for _ in 0..rounds {
            let d = tempfile::tempdir().unwrap();
            for _ in 0..(5 + next(25)) {
                let mut rel = String::new();
                for _ in 0..next(4) {
                    rel.push_str(dirs[next(dirs.len())]);
                    rel.push('/');
                }
                rel.push_str(files[next(files.len())]);
                let p = d.path().join(&rel);
                if fs::create_dir_all(p.parent().unwrap()).is_ok() {
                    let _ = fs::write(p, "");
                }
            }
            for _ in 0..4 {
                let n = 1 + next(4);
                let pat = (0..n)
                    .map(|_| segs[next(segs.len())])
                    .collect::<Vec<_>>()
                    .join("/");
                let pats = [pat.as_str()];
                let owned = [pat.clone()];
                if let Some(mut got) = list(d.path(), &owned) {
                    got.sort();
                    let want = node_list(d.path(), &pats);
                    if Some(&got) != want.as_ref() {
                        let tree = Command::new("find").arg(d.path()).output().unwrap();
                        eprintln!("{}", String::from_utf8_lossy(&tree.stdout));
                    }
                    assert_eq!(Some(got), want, "{pat}");
                    agreed += 1;
                }
            }
        }
        assert!(agreed > 100, "{agreed}");
        eprintln!("{agreed} cases agreed");
    }
}
