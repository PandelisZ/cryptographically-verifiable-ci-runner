//! Tests for capture, root and diff. Each detection test captures a manifest
//! from a temp repo, changes one thing and asserts the change is reported.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;

use camino::{Utf8Path, Utf8PathBuf};

use crate::hash::{ChildType, dir_listing_hash};
use crate::*;

struct Repo {
    _dir: tempfile::TempDir,
    root: Utf8PathBuf,
}

impl Repo {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(dir.path().join("repo")).unwrap();
        fs::create_dir(&root).unwrap();
        Repo { _dir: dir, root }
    }

    /// A directory next to the repo (outside it).
    fn outside(&self) -> Utf8PathBuf {
        self.root.parent().unwrap().join("outside")
    }

    fn write(&self, p: &str, content: &str) {
        let abs = self.root.join(p);
        fs::create_dir_all(abs.parent().unwrap()).unwrap();
        fs::write(abs, content).unwrap();
    }

    fn mkdir(&self, p: &str) {
        fs::create_dir_all(self.root.join(p)).unwrap();
    }

    fn rm(&self, p: &str) {
        let abs = self.root.join(p);
        let md = fs::symlink_metadata(&abs).unwrap();
        if md.is_dir() {
            fs::remove_dir_all(abs).unwrap();
        } else {
            fs::remove_file(abs).unwrap();
        }
    }

    #[cfg(unix)]
    fn chmod(&self, p: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(self.root.join(p), fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(unix)]
    fn symlink(&self, link: &str, target: &str) {
        let abs = self.root.join(link);
        fs::create_dir_all(abs.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, abs).unwrap();
    }
}

fn rp(s: &str) -> RepoPath {
    RepoPath::new(s).unwrap()
}

fn read(s: &str) -> (RepoPath, Observation) {
    (rp(s), Observation::Read)
}
fn probe(s: &str) -> (RepoPath, Observation) {
    (rp(s), Observation::Probe)
}
fn readdir(s: &str) -> (RepoPath, Observation) {
    (rp(s), Observation::ReadDir)
}

type Env = HashMap<String, OsString>;

fn env_of(pairs: &[(&str, &str)]) -> Env {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), OsString::from(v)))
        .collect()
}

fn capture(root: &Utf8Path, obs: &[(RepoPath, Observation)]) -> InputManifest {
    capture_env(root, obs, &[], &Env::new())
}

fn capture_env(
    root: &Utf8Path,
    obs: &[(RepoPath, Observation)],
    keys: &[&str],
    env: &Env,
) -> InputManifest {
    let keys: Vec<String> = keys.iter().map(|s| s.to_string()).collect();
    InputManifest::capture_with_env(root, obs, vec![], &keys, |k| env.get(k).cloned())
        .unwrap_or_else(|e| panic!("capture failed: {e}"))
}

fn diff(m: &InputManifest, root: &Utf8Path) -> Vec<Mismatch> {
    diff_env(m, root, &Env::new())
}

fn diff_env(m: &InputManifest, root: &Utf8Path, env: &Env) -> Vec<Mismatch> {
    m.diff_against_checkout_with_env(root, |k| env.get(k).cloned())
        .unwrap_or_else(|e| panic!("diff failed: {e}"))
}

fn whats(ms: &[Mismatch]) -> Vec<&str> {
    ms.iter().map(|m| m.what.as_str()).collect()
}

fn entry<'a>(m: &'a InputManifest, p: &str) -> &'a InputEntry {
    m.entries
        .iter()
        .find(|e| e.path.as_str() == p)
        .unwrap_or_else(|| panic!("no entry {p} in {:#?}", m.entries))
}

fn b3(b: &[u8]) -> String {
    blake3::hash(b).to_hex().to_string()
}

// ---------------------------------------------------------------- root ----

fn golden_manifest() -> InputManifest {
    InputManifest {
        entries: vec![
            InputEntry {
                path: rp("src"),
                kind: EntryKind::DirListing,
                exec: false,
                size: 2,
                hash: dir_listing_hash(&mut [
                    ("b.ts".to_owned(), ChildType::File),
                    ("a.ts".to_owned(), ChildType::File),
                ]),
            },
            InputEntry {
                path: rp("a.txt"),
                kind: EntryKind::File,
                exec: false,
                size: 5,
                hash: b3(b"hello"),
            },
            InputEntry {
                path: rp("bin/run.sh"),
                kind: EntryKind::File,
                exec: true,
                size: 10,
                hash: b3(b"#!/bin/sh\n"),
            },
            InputEntry::absent(rp("missing.json")),
            InputEntry {
                path: rp("link"),
                kind: EntryKind::Symlink,
                exec: false,
                size: 5,
                hash: b3(b"a.txt"),
            },
        ],
        externals: vec![
            External {
                name: "vitest".into(),
                version: "5.0.2".into(),
            },
            External {
                name: "ms".into(),
                version: "2.1.3".into(),
            },
        ],
        env: vec![
            EnvEntry {
                key: "TZ".into(),
                hash: b3(b"UTC"),
            },
            EnvEntry {
                key: "HOME".into(),
                hash: ABSENT_HASH.into(),
            },
        ],
    }
}

/// Changing the encoding (or any hash it depends on) changes this value and
/// invalidates every stored attestation. Update only deliberately, with a
/// version bump of the domain tag.
const GOLDEN_ROOT: &str = "8b5271ee2f4b0e37e9021f0e40a7578d672c86f0e080b5592757a113f77c9ff7";

#[test]
fn golden_root_is_pinned() {
    let m = golden_manifest();
    assert_eq!(
        m.entries[0].hash, "17e5ee4d0aa23a6ad703f341ead19246803487a73f000416a4f2d9e488d68707",
        "dir listing hash encoding changed"
    );
    assert_eq!(m.root(), GOLDEN_ROOT);
}

/// Independent re-implementation of the encoding documented on
/// `InputManifest::root`, written out by hand.
#[test]
fn golden_root_matches_documented_encoding() {
    fn lp(h: &mut blake3::Hasher, b: &[u8]) {
        h.update(&(b.len() as u64).to_le_bytes());
        h.update(b);
    }
    fn n(h: &mut blake3::Hasher, v: u64) {
        h.update(&v.to_le_bytes());
    }
    let mut dh = blake3::Hasher::new();
    lp(&mut dh, b"vci/dir-listing/v1");
    n(&mut dh, 2);
    lp(&mut dh, b"a.ts");
    lp(&mut dh, b"file");
    lp(&mut dh, b"b.ts");
    lp(&mut dh, b"file");
    let dir_hash = dh.finalize().to_hex().to_string();

    let mut h = blake3::Hasher::new();
    lp(&mut h, b"vci/input-root/v1");
    lp(&mut h, b"entries");
    n(&mut h, 5);
    // Sorted by path bytes: a.txt, bin/run.sh, link, missing.json, src.
    for (path, kind, exec, size, hash) in [
        ("a.txt", "file", 0u64, 5u64, b3(b"hello")),
        ("bin/run.sh", "file", 1, 10, b3(b"#!/bin/sh\n")),
        ("link", "symlink", 0, 5, b3(b"a.txt")),
        ("missing.json", "absent", 0, 0, ABSENT_HASH.to_owned()),
        ("src", "dirListing", 0, 2, dir_hash.clone()),
    ] {
        lp(&mut h, path.as_bytes());
        lp(&mut h, kind.as_bytes());
        n(&mut h, exec);
        n(&mut h, size);
        lp(&mut h, hash.as_bytes());
    }
    lp(&mut h, b"externals");
    n(&mut h, 2);
    for (name, ver) in [("ms", "2.1.3"), ("vitest", "5.0.2")] {
        lp(&mut h, name.as_bytes());
        lp(&mut h, ver.as_bytes());
    }
    lp(&mut h, b"env");
    n(&mut h, 2);
    for (k, v) in [("HOME", ABSENT_HASH.to_owned()), ("TZ", b3(b"UTC"))] {
        lp(&mut h, k.as_bytes());
        lp(&mut h, v.as_bytes());
    }
    let expected = h.finalize().to_hex().to_string();

    let m = golden_manifest();
    assert_eq!(m.entries[0].hash, dir_hash);
    assert_eq!(m.root(), expected);
}

#[test]
fn root_is_order_independent() {
    let m = golden_manifest();
    let mut r = m.clone();
    r.entries.reverse();
    r.externals.reverse();
    r.env.reverse();
    assert_eq!(m.root(), r.root());
    let mut r2 = m.clone();
    r2.entries.rotate_left(2);
    assert_eq!(m.root(), r2.root());
}

#[test]
fn root_is_sensitive_to_every_field() {
    let base = golden_manifest();
    let r0 = base.root();
    let mut variants: Vec<(&str, InputManifest)> = Vec::new();
    let mut add = |name: &'static str, f: &dyn Fn(&mut InputManifest)| {
        let mut m = base.clone();
        f(&mut m);
        variants.push((name, m));
    };
    add("path", &|m| m.entries[1].path = rp("a.txu"));
    add("kind", &|m| m.entries[1].kind = EntryKind::Symlink);
    add("exec", &|m| m.entries[1].exec = true);
    add("size", &|m| m.entries[1].size = 6);
    add("hash", &|m| m.entries[1].hash = b3(b"hellp"));
    add("drop entry", &|m| {
        m.entries.remove(3);
    });
    add("dup entry", &|m| {
        let e = m.entries[1].clone();
        m.entries.push(e)
    });
    add("ext name", &|m| m.externals[1].name = "mt".into());
    add("ext version", &|m| m.externals[1].version = "2.1.4".into());
    add("drop ext", &|m| {
        m.externals.pop();
    });
    add("env key", &|m| m.env[0].key = "TZZ".into());
    add("env hash", &|m| m.env[0].hash = b3(b"UTC0"));
    add("env unset", &|m| m.env[0].hash = ABSENT_HASH.into());
    add("drop env", &|m| {
        m.env.pop();
    });
    add("ext moved to env", &|m| {
        let x = m.externals.pop().unwrap();
        m.env.push(EnvEntry {
            key: x.name,
            hash: x.version,
        });
    });
    let mut seen = std::collections::HashSet::new();
    seen.insert(r0.clone());
    for (name, m) in &variants {
        let r = m.root();
        assert_ne!(r, r0, "root did not change for {name}");
        assert!(seen.insert(r), "root collided for {name}");
    }
}

#[test]
fn root_survives_json_round_trip() {
    let m = golden_manifest();
    let json = serde_json::to_string(&m).unwrap();
    let back: InputManifest = serde_json::from_str(&json).unwrap();
    assert_eq!(back, m);
    assert_eq!(back.root(), m.root());
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["entries"][0]["kind"], "dirListing");
    assert_eq!(v["entries"][3]["kind"], "absent");
    assert_eq!(v["entries"][3]["hash"], ABSENT_HASH);
    assert_eq!(v["env"][0]["key"], "TZ");
}

#[test]
fn empty_manifest_root_is_stable() {
    let a = InputManifest::default().root();
    assert_eq!(a, InputManifest::default().root());
    assert_ne!(a, golden_manifest().root());
    assert_eq!(a.len(), 64);
}

// -------------------------------------------------------- entries root ----

/// The signed `entriesRoot` of a format-3 statement: changing its encoding
/// changes this value and breaks supersession's "same files" test between
/// records made before and after. Update only deliberately, with a version
/// bump of the domain tag.
const GOLDEN_ENTRIES_ROOT: &str =
    "bdc967d7fefdc83434a533ec62f5e16fd6d3b796d9692dd3fef3c72ced1ea4f2";

/// Independent re-implementation of the encoding documented on
/// `InputManifest::entries_root`: the domain tag, then the entries section
/// exactly as `root` writes it.
#[test]
fn golden_entries_root_is_pinned_and_matches_documented_encoding() {
    fn lp(h: &mut blake3::Hasher, b: &[u8]) {
        h.update(&(b.len() as u64).to_le_bytes());
        h.update(b);
    }
    fn n(h: &mut blake3::Hasher, v: u64) {
        h.update(&v.to_le_bytes());
    }
    let m = golden_manifest();
    let mut h = blake3::Hasher::new();
    lp(&mut h, b"vci/entries-root/v1");
    lp(&mut h, b"entries");
    n(&mut h, 5);
    for (path, kind, exec, size, hash) in [
        ("a.txt", "file", 0u64, 5u64, b3(b"hello")),
        ("bin/run.sh", "file", 1, 10, b3(b"#!/bin/sh\n")),
        ("link", "symlink", 0, 5, b3(b"a.txt")),
        ("missing.json", "absent", 0, 0, ABSENT_HASH.to_owned()),
        ("src", "dirListing", 0, 2, m.entries[0].hash.clone()),
    ] {
        lp(&mut h, path.as_bytes());
        lp(&mut h, kind.as_bytes());
        n(&mut h, exec);
        n(&mut h, size);
        lp(&mut h, hash.as_bytes());
    }
    let expected = h.finalize().to_hex().to_string();
    assert_eq!(ENTRIES_ROOT_DOMAIN, b"vci/entries-root/v1");
    assert_eq!(m.entries_root(), expected);
    assert_eq!(m.entries_root(), GOLDEN_ENTRIES_ROOT);
    assert_ne!(m.entries_root(), m.root());
}

#[test]
fn entries_root_depends_on_the_entries_only() {
    let m = golden_manifest();
    let r0 = m.entries_root();
    // Order-independent.
    let mut r = m.clone();
    r.entries.reverse();
    assert_eq!(r.entries_root(), r0);
    // Externals and env do not enter it (they are the unit's own and are
    // checked on their lists); the root changes, the entries root does not.
    let mut r = m.clone();
    r.externals.clear();
    r.env.clear();
    assert_eq!(r.entries_root(), r0);
    assert_ne!(r.root(), m.root());
    // Every field of an entry enters it.
    let mut seen = std::collections::HashSet::new();
    seen.insert(r0.clone());
    for (name, f) in [
        (
            "path",
            (|m: &mut InputManifest| m.entries[1].path = rp("a.txu")) as fn(&mut InputManifest),
        ),
        ("kind", |m| m.entries[1].kind = EntryKind::Symlink),
        ("exec", |m| m.entries[1].exec = true),
        ("size", |m| m.entries[1].size = 6),
        ("hash", |m| m.entries[1].hash = b3(b"hellp")),
        ("drop", |m| {
            m.entries.remove(3);
        }),
        ("dup", |m| {
            let e = m.entries[1].clone();
            m.entries.push(e)
        }),
    ] {
        let mut v = m.clone();
        f(&mut v);
        let r = v.entries_root();
        assert_ne!(r, r0, "entries root did not change for {name}");
        assert!(seen.insert(r), "entries root collided for {name}");
    }
    let empty = InputManifest::default().entries_root();
    assert_eq!(empty.len(), 64);
    assert_ne!(empty, InputManifest::default().root());
}

// ------------------------------------------------------------- capture ----

fn sample_repo() -> Repo {
    let r = Repo::new();
    r.write("src/a.ts", "export const a = 1;\n");
    r.write("src/b.ts", "export const b = 2;\n");
    r.write("src/b.test.ts", "import { b } from './b';\n");
    r.write("fixtures/b.json", "{\"x\":1}\n");
    r.write("fixtures/other.json", "{}\n");
    r.write("bin/tool.sh", "#!/bin/sh\necho hi\n");
    #[cfg(unix)]
    r.chmod("bin/tool.sh", 0o755);
    r
}

fn sample_obs() -> Vec<(RepoPath, Observation)> {
    vec![
        read("src/b.ts"),
        read("src/b.test.ts"),
        read("fixtures/b.json"),
        read("bin/tool.sh"),
        probe("src/b.local.ts"),
        probe("fixtures/b.override.json"),
        readdir("fixtures"),
    ]
}

#[test]
fn capture_records_expected_entries() {
    let r = sample_repo();
    let m = capture(&r.root, &sample_obs());

    let paths: Vec<&str> = m.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "bin/tool.sh",
            "fixtures",
            "fixtures/b.json",
            "fixtures/b.override.json",
            "src/b.local.ts",
            "src/b.test.ts",
            "src/b.ts",
        ],
        "sorted by path bytes"
    );

    let f = entry(&m, "fixtures/b.json");
    assert_eq!(f.kind, EntryKind::File);
    assert!(!f.exec);
    assert_eq!(f.size, 8);
    assert_eq!(f.hash, b3(b"{\"x\":1}\n"));

    #[cfg(unix)]
    assert!(entry(&m, "bin/tool.sh").exec);

    let a = entry(&m, "src/b.local.ts");
    assert_eq!(a, &InputEntry::absent(rp("src/b.local.ts")));

    let d = entry(&m, "fixtures");
    assert_eq!(d.kind, EntryKind::DirListing);
    assert_eq!(d.size, 2);
    assert_eq!(
        d.hash,
        dir_listing_hash(&mut [
            ("b.json".to_owned(), ChildType::File),
            ("other.json".to_owned(), ChildType::File),
        ])
    );

    assert!(diff(&m, &r.root).is_empty());
}

#[test]
fn capture_is_order_independent_and_dedups() {
    let r = sample_repo();
    let obs = sample_obs();
    let m1 = capture(&r.root, &obs);

    let mut rev = obs.clone();
    rev.reverse();
    let m2 = capture(&r.root, &rev);

    let mut dup = obs.clone();
    dup.rotate_left(3);
    dup.extend(obs.iter().cloned());
    dup.push(read("fixtures")); // Read of a dir == ReadDir of it
    let m3 = capture(&r.root, &dup);

    assert_eq!(m1, m2);
    assert_eq!(m1, m3);
    assert_eq!(m1.root(), m3.root());

    // Externals and env keys too.
    let env = env_of(&[("TZ", "UTC"), ("LANG", "C")]);
    let ext = |v: &[(&str, &str)]| -> Vec<External> {
        v.iter()
            .map(|(n, ver)| External {
                name: n.to_string(),
                version: ver.to_string(),
            })
            .collect()
    };
    let keys = |v: &[&str]| -> Vec<String> { v.iter().map(|s| s.to_string()).collect() };
    let a = InputManifest::capture_with_env(
        &r.root,
        &obs,
        ext(&[("ms", "2.1.3"), ("chalk", "5.0.0")]),
        &keys(&["TZ", "LANG", "NOPE"]),
        |k| env.get(k).cloned(),
    )
    .unwrap();
    let b = InputManifest::capture_with_env(
        &r.root,
        &rev,
        ext(&[("chalk", "5.0.0"), ("ms", "2.1.3"), ("chalk", "5.0.0")]),
        &keys(&["NOPE", "LANG", "TZ", "TZ"]),
        |k| env.get(k).cloned(),
    )
    .unwrap();
    assert_eq!(a, b);
    assert_eq!(a.root(), b.root());
    assert_eq!(a.externals.len(), 2);
    assert_eq!(a.externals[0].name, "chalk");
    let keys_sorted: Vec<&str> = a.env.iter().map(|e| e.key.as_str()).collect();
    assert_eq!(keys_sorted, vec!["LANG", "NOPE", "TZ"]);
    assert_eq!(a.env[1].hash, ABSENT_HASH);
    assert_eq!(a.env[2].hash, b3(b"UTC"));
}

#[test]
fn capture_is_stable_across_many_files_and_runs() {
    let r = Repo::new();
    let mut obs = Vec::new();
    for i in 0..300 {
        let p = format!("d{}/f{i}.ts", i % 7);
        r.write(&p, &format!("content {i}\n").repeat(i + 1));
        obs.push(read(&p));
    }
    let m1 = capture(&r.root, &obs);
    obs.reverse();
    let m2 = capture(&r.root, &obs);
    assert_eq!(m1.entries.len(), 300);
    assert_eq!(m1.root(), m2.root());
    assert!(diff(&m1, &r.root).is_empty());
}

#[test]
fn large_file_hash_matches_one_shot_blake3() {
    let r = Repo::new();
    let big: Vec<u8> = (0..3_000_000u32).map(|i| (i * 31 % 251) as u8).collect();
    fs::write(r.root.join("big.bin"), &big).unwrap();
    let m = capture(&r.root, &[read("big.bin")]);
    let e = entry(&m, "big.bin");
    assert_eq!(e.size, big.len() as u64);
    assert_eq!(e.hash, b3(&big));
}

#[test]
fn diff_is_clean_on_an_identical_copy_elsewhere() {
    let r = sample_repo();
    let m = capture(&r.root, &sample_obs());
    let other = Repo::new();
    for p in [
        "src/a.ts",
        "src/b.ts",
        "src/b.test.ts",
        "fixtures/b.json",
        "fixtures/other.json",
        "bin/tool.sh",
    ] {
        fs::create_dir_all(other.root.join(p).parent().unwrap()).unwrap();
        fs::copy(r.root.join(p), other.root.join(p)).unwrap();
    }
    #[cfg(unix)]
    other.chmod("bin/tool.sh", 0o755);
    assert!(diff(&m, &other.root).is_empty());
    assert_eq!(capture(&other.root, &sample_obs()).root(), m.root());
}

#[test]
fn capture_errors_fail_open() {
    let r = sample_repo();
    let err = |obs: &[(RepoPath, Observation)]| {
        InputManifest::capture_with_env(&r.root, obs, vec![], &[], |_| None).unwrap_err()
    };
    assert!(matches!(
        err(&[read("nope.ts")]),
        ManifestError::ReadMissing(_)
    ));
    assert!(matches!(
        err(&[readdir("nope")]),
        ManifestError::ReadMissing(_)
    ));
    assert!(matches!(
        err(&[probe("src/a.ts")]),
        ManifestError::ProbeExists(_)
    ));
    assert!(matches!(
        err(&[probe("src")]),
        ManifestError::ProbeExists(_)
    ));
    assert!(matches!(
        err(&[readdir("src/a.ts")]),
        ManifestError::NotADirectory(_)
    ));
    // One bad observation poisons the whole capture.
    let mut obs = sample_obs();
    obs.push(read("nope.ts"));
    assert!(matches!(err(&obs), ManifestError::ReadMissing(_)));

    for bad in ["", "A=B", "A\0"] {
        let e = InputManifest::capture_with_env(&r.root, &[], vec![], &[bad.to_owned()], |_| None)
            .unwrap_err();
        assert!(matches!(e, ManifestError::InvalidEnvKey(_)), "{bad:?}");
    }
}

#[test]
fn probe_under_a_file_is_absent() {
    let r = sample_repo();
    // stat("src/a.ts/x") fails with ENOTDIR.
    let m = capture(&r.root, &[probe("src/a.ts/x")]);
    assert_eq!(entry(&m, "src/a.ts/x").kind, EntryKind::Absent);
    assert!(diff(&m, &r.root).is_empty());
    r.rm("src/a.ts");
    r.write("src/a.ts/x", "now exists");
    assert_eq!(whats(&diff(&m, &r.root)), vec!["entry:src/a.ts/x"]);
}

#[test]
fn repo_root_listing() {
    let r = sample_repo();
    let m = capture(&r.root, &[readdir(".")]);
    let e = entry(&m, ".");
    assert_eq!(e.kind, EntryKind::DirListing);
    assert_eq!(e.size, 3); // bin, fixtures, src
    assert!(diff(&m, &r.root).is_empty());
    r.write("new.txt", "");
    assert_eq!(whats(&diff(&m, &r.root)), vec!["entry:."]);
}

// ----------------------------------------------------------- detection ----

#[test]
fn detects_content_change() {
    let r = sample_repo();
    let m = capture(&r.root, &sample_obs());
    r.write("fixtures/b.json", "{\"x\":2}\n"); // same size, different bytes
    let d = diff(&m, &r.root);
    assert_eq!(whats(&d), vec!["entry:fixtures/b.json"]);
    assert!(d[0].expected.contains(&b3(b"{\"x\":1}\n")));
    assert!(d[0].actual.contains(&b3(b"{\"x\":2}\n")));
}

#[test]
fn detects_deletion_of_read_file() {
    let r = sample_repo();
    let m = capture(&r.root, &sample_obs());
    r.rm("src/b.ts");
    let d = diff(&m, &r.root);
    assert_eq!(whats(&d), vec!["entry:src/b.ts"]);
    assert_eq!(d[0].actual, "absent");
}

#[test]
fn unrelated_change_is_not_a_mismatch() {
    let r = sample_repo();
    let m = capture(&r.root, &sample_obs());
    r.write("src/a.ts", "export const a = 42;\n"); // only A depends on this
    assert!(diff(&m, &r.root).is_empty());
}

#[cfg(unix)]
#[test]
fn detects_exec_bit_change() {
    let r = sample_repo();
    let m = capture(&r.root, &sample_obs());
    r.chmod("bin/tool.sh", 0o644);
    let d = diff(&m, &r.root);
    assert_eq!(whats(&d), vec!["entry:bin/tool.sh"]);
    assert!(d[0].expected.contains("exec=true"));
    assert!(d[0].actual.contains("exec=false"));

    // Non-exec -> exec as well.
    r.chmod("fixtures/b.json", 0o755);
    assert_eq!(
        whats(&diff(&m, &r.root)),
        vec!["entry:bin/tool.sh", "entry:fixtures/b.json"]
    );
}

#[cfg(unix)]
#[test]
fn only_the_exec_bit_of_mode_is_recorded() {
    let r = sample_repo();
    r.chmod("fixtures/b.json", 0o644);
    let m = capture(&r.root, &sample_obs());
    r.chmod("fixtures/b.json", 0o600); // not executable either way
    assert!(diff(&m, &r.root).is_empty());
    r.chmod("fixtures/b.json", 0o611); // group/other x only: git says non-exec
    assert!(diff(&m, &r.root).is_empty());
}

#[test]
fn detects_absent_file_appearing() {
    let r = sample_repo();
    let m = capture(&r.root, &sample_obs());
    r.write("src/b.local.ts", "");
    let d = diff(&m, &r.root);
    assert_eq!(whats(&d), vec!["entry:src/b.local.ts"]);
    assert_eq!(d[0].expected, "absent");
    assert!(d[0].actual.starts_with("file "));

    // A directory appearing at a probed path counts too.
    r.rm("src/b.local.ts");
    r.mkdir("src/b.local.ts");
    assert_eq!(whats(&diff(&m, &r.root)), vec!["entry:src/b.local.ts"]);
}

#[test]
fn detects_directory_listing_change() {
    let r = sample_repo();
    let m = capture(&r.root, &sample_obs());

    // Added child.
    r.write("fixtures/new.json", "");
    assert_eq!(whats(&diff(&m, &r.root)), vec!["entry:fixtures"]);
    r.rm("fixtures/new.json");
    assert!(diff(&m, &r.root).is_empty());

    // Removed child (content of remaining files unchanged).
    r.rm("fixtures/other.json");
    assert_eq!(whats(&diff(&m, &r.root)), vec!["entry:fixtures"]);

    // Renamed child: same count.
    r.write("fixtures/renamed.json", "{}\n");
    assert_eq!(whats(&diff(&m, &r.root)), vec!["entry:fixtures"]);
    r.rm("fixtures/renamed.json");
    r.write("fixtures/other.json", "{}\n");
    assert!(diff(&m, &r.root).is_empty());

    // Child changes type but keeps its name.
    r.rm("fixtures/other.json");
    r.mkdir("fixtures/other.json");
    assert_eq!(whats(&diff(&m, &r.root)), vec!["entry:fixtures"]);

    // Listing replaced by a file.
    r.rm("fixtures");
    r.write("fixtures", "");
    let d = diff(&m, &r.root);
    assert!(whats(&d).contains(&"entry:fixtures"));
}

#[test]
fn listing_content_edits_do_not_change_listing() {
    let r = sample_repo();
    let m = capture(&r.root, &[readdir("fixtures")]);
    r.write("fixtures/other.json", "changed but only listed, never read");
    assert!(diff(&m, &r.root).is_empty());
}

#[test]
fn detects_env_value_change() {
    let r = sample_repo();
    let env = env_of(&[("TZ", "UTC"), ("EMPTY", "")]);
    let m = capture_env(&r.root, &sample_obs(), &["TZ", "EMPTY", "UNSET"], &env);
    assert!(diff_env(&m, &r.root, &env).is_empty());

    let d = diff_env(
        &m,
        &r.root,
        &env_of(&[("TZ", "Europe/Athens"), ("EMPTY", "")]),
    );
    assert_eq!(whats(&d), vec!["env:TZ"]);
    assert_eq!(d[0].expected, format!("blake3={}", b3(b"UTC")));

    // Set -> unset.
    let d = diff_env(&m, &r.root, &env_of(&[("EMPTY", "")]));
    assert_eq!(whats(&d), vec!["env:TZ"]);
    assert_eq!(d[0].actual, "unset");

    // Unset -> set, and empty -> unset (empty string is not the same as unset).
    let d = diff_env(&m, &r.root, &env_of(&[("TZ", "UTC"), ("UNSET", "1")]));
    assert_eq!(whats(&d), vec!["env:EMPTY", "env:UNSET"]);

    // Variables that were not recorded are ignored.
    let d = diff_env(
        &m,
        &r.root,
        &env_of(&[("TZ", "UTC"), ("EMPTY", ""), ("OTHER", "x")]),
    );
    assert!(d.is_empty());
}

#[test]
fn process_env_is_the_default_source() {
    let r = sample_repo();
    let keys = vec![
        "PATH".to_owned(),
        "VCI_CORE_TEST_SURELY_UNSET_7f3a".to_owned(),
    ];
    let m = InputManifest::capture(&r.root, &sample_obs(), vec![], &keys).unwrap();
    let path_hash = env_value_hash(std::env::var_os("PATH").as_deref());
    assert_eq!(m.env[0].hash, path_hash);
    assert_eq!(m.env[1].hash, ABSENT_HASH);
    assert!(m.diff_against_checkout(&r.root).unwrap().is_empty());
}

#[test]
fn every_change_is_reported_at_once() {
    let r = sample_repo();
    let env = env_of(&[("TZ", "UTC")]);
    let m = capture_env(&r.root, &sample_obs(), &["TZ"], &env);
    r.write("src/b.ts", "changed");
    r.write("src/b.local.ts", "");
    r.write("fixtures/new.json", "");
    let d = diff_env(&m, &r.root, &Env::new());
    assert_eq!(
        whats(&d),
        vec![
            "entry:fixtures",
            "entry:src/b.local.ts",
            "entry:src/b.ts",
            "env:TZ"
        ]
    );
}

#[test]
fn diff_rejects_invalid_env_key_in_manifest() {
    let r = sample_repo();
    let mut m = capture(&r.root, &sample_obs());
    m.env.push(EnvEntry {
        key: "A=B".into(),
        hash: ABSENT_HASH.into(),
    });
    assert!(matches!(
        m.diff_against_checkout_with_env(&r.root, |_| None),
        Err(ManifestError::InvalidEnvKey(_))
    ));
}

// ------------------------------------------------------------ symlinks ----

#[cfg(unix)]
mod symlinks {
    use super::*;

    #[test]
    fn records_link_and_resolved_target() {
        let r = sample_repo();
        r.symlink("fixtures/current.json", "b.json");
        let m = capture(&r.root, &[read("fixtures/current.json")]);
        assert_eq!(m.entries.len(), 2);
        let l = entry(&m, "fixtures/current.json");
        assert_eq!(l.kind, EntryKind::Symlink);
        assert_eq!(l.hash, b3(b"b.json"));
        assert_eq!(l.size, 6);
        let t = entry(&m, "fixtures/b.json");
        assert_eq!(t.kind, EntryKind::File);
        assert_eq!(t.hash, b3(b"{\"x\":1}\n"));
        assert!(diff(&m, &r.root).is_empty());

        // Content change of the target.
        r.write("fixtures/b.json", "{\"x\":9}\n");
        assert_eq!(whats(&diff(&m, &r.root)), vec!["entry:fixtures/b.json"]);
    }

    #[test]
    fn detects_retarget_even_with_identical_content() {
        let r = sample_repo();
        r.write("fixtures/copy.json", "{\"x\":1}\n");
        r.symlink("fixtures/current.json", "b.json");
        let m = capture(&r.root, &[read("fixtures/current.json")]);
        r.rm("fixtures/current.json");
        r.symlink("fixtures/current.json", "copy.json");
        let d = diff(&m, &r.root);
        assert_eq!(whats(&d), vec!["entry:fixtures/current.json"]);
    }

    #[test]
    fn detects_file_replaced_by_symlink() {
        let r = sample_repo();
        let m = capture(&r.root, &[read("fixtures/b.json")]);
        fs::rename(
            r.root.join("fixtures/b.json"),
            r.root.join("fixtures/real.json"),
        )
        .unwrap();
        r.symlink("fixtures/b.json", "real.json");
        let d = diff(&m, &r.root);
        assert_eq!(whats(&d), vec!["entry:fixtures/b.json"]);
        assert!(d[0].actual.starts_with("symlink"));
    }

    #[test]
    fn records_every_hop_of_a_chain() {
        let r = sample_repo();
        r.write("fixtures/c.json", "C");
        r.write("fixtures/d.json", "D");
        r.symlink("a.json", "fixtures/b-link.json");
        r.symlink("fixtures/b-link.json", "c.json");
        let m = capture(&r.root, &[read("a.json")]);
        let kinds: Vec<(&str, EntryKind)> = m
            .entries
            .iter()
            .map(|e| (e.path.as_str(), e.kind))
            .collect();
        assert_eq!(
            kinds,
            vec![
                ("a.json", EntryKind::Symlink),
                ("fixtures/b-link.json", EntryKind::Symlink),
                ("fixtures/c.json", EntryKind::File),
            ]
        );
        assert!(diff(&m, &r.root).is_empty());
        // Retarget the middle hop only.
        r.rm("fixtures/b-link.json");
        r.symlink("fixtures/b-link.json", "d.json");
        assert_eq!(
            whats(&diff(&m, &r.root)),
            vec!["entry:fixtures/b-link.json"]
        );
    }

    #[test]
    fn dotdot_through_real_directory_is_resolved() {
        let r = sample_repo();
        r.symlink("src/deep/link.json", "../../fixtures/b.json");
        let m = capture(&r.root, &[read("src/deep/link.json")]);
        assert_eq!(entry(&m, "fixtures/b.json").kind, EntryKind::File);
        assert!(diff(&m, &r.root).is_empty());
    }

    #[test]
    fn absolute_target_inside_repo_is_resolved() {
        let r = sample_repo();
        let target = r.root.join("fixtures/b.json");
        r.symlink("abs.json", target.as_str());
        let m = capture(&r.root, &[read("abs.json")]);
        assert_eq!(entry(&m, "abs.json").hash, b3(target.as_str().as_bytes()));
        assert_eq!(entry(&m, "fixtures/b.json").kind, EntryKind::File);
    }

    #[test]
    fn target_outside_repo_is_an_error() {
        let r = sample_repo();
        fs::create_dir_all(r.outside()).unwrap();
        fs::write(r.outside().join("secret.json"), "{}").unwrap();
        r.symlink("rel.json", "../outside/secret.json");
        r.symlink("abs.json", r.outside().join("secret.json").as_str());
        r.symlink("sub/escape.json", "../../../x");
        for p in ["rel.json", "abs.json", "sub/escape.json"] {
            let e = InputManifest::capture_with_env(&r.root, &[read(p)], vec![], &[], |_| None)
                .unwrap_err();
            assert!(
                matches!(e, ManifestError::SymlinkOutsideRepo { .. }),
                "{p}: {e}"
            );
        }
        // Even probing through a link that leaves the repo is refused.
        r.symlink("gone.json", "../outside/missing.json");
        let e =
            InputManifest::capture_with_env(&r.root, &[probe("gone.json")], vec![], &[], |_| None)
                .unwrap_err();
        assert!(matches!(e, ManifestError::SymlinkOutsideRepo { .. }));
    }

    #[test]
    fn dotdot_across_symlinked_directory_is_refused() {
        let r = sample_repo();
        // "alias" -> "src/deep"; "alias/../x" physically means "src/x",
        // lexically "x". Must not be guessed.
        r.mkdir("src/deep");
        r.symlink("alias", "src/deep");
        r.write("src/x.json", "physical");
        r.write("x.json", "lexical");
        r.symlink("l.json", "alias/../x.json");
        let e = InputManifest::capture_with_env(&r.root, &[read("l.json")], vec![], &[], |_| None)
            .unwrap_err();
        assert!(
            matches!(e, ManifestError::SymlinkUnresolvable { .. }),
            "{e}"
        );
    }

    #[test]
    fn loop_is_an_error() {
        let r = sample_repo();
        r.symlink("loop1", "loop2");
        r.symlink("loop2", "loop1");
        let e = InputManifest::capture_with_env(&r.root, &[read("loop1")], vec![], &[], |_| None)
            .unwrap_err();
        assert!(matches!(e, ManifestError::SymlinkLoop(_)));
    }

    #[test]
    fn symlinked_directory_listing() {
        let r = sample_repo();
        r.symlink("fx", "fixtures");
        let m = capture(&r.root, &[readdir("fx")]);
        assert_eq!(entry(&m, "fx").kind, EntryKind::Symlink);
        assert_eq!(entry(&m, "fixtures").kind, EntryKind::DirListing);
        r.write("fixtures/new.json", "");
        assert_eq!(whats(&diff(&m, &r.root)), vec!["entry:fixtures"]);
    }

    #[test]
    fn dangling_link_probe_detects_target_appearing() {
        let r = sample_repo();
        r.symlink("opt.json", "fixtures/optional.json");
        let m = capture(&r.root, &[probe("opt.json")]);
        assert_eq!(entry(&m, "opt.json").kind, EntryKind::Symlink);
        assert_eq!(entry(&m, "fixtures/optional.json").kind, EntryKind::Absent);
        r.write("fixtures/optional.json", "{}");
        assert_eq!(
            whats(&diff(&m, &r.root)),
            vec!["entry:fixtures/optional.json"]
        );
        // And a dangling link cannot satisfy a Read.
        r.rm("fixtures/optional.json");
        let e =
            InputManifest::capture_with_env(&r.root, &[read("opt.json")], vec![], &[], |_| None)
                .unwrap_err();
        assert!(matches!(e, ManifestError::ReadMissing(_)));
    }

    #[test]
    fn read_through_symlinked_parent_directory_hashes_content_at_path() {
        let r = sample_repo();
        r.symlink("fx", "fixtures");
        let m = capture(&r.root, &[read("fx/b.json")]);
        assert_eq!(m.entries.len(), 1);
        assert_eq!(entry(&m, "fx/b.json").kind, EntryKind::File);
        // Repointing the directory at other content is caught via the content.
        r.write("fixtures2/b.json", "different");
        r.rm("fx");
        r.symlink("fx", "fixtures2");
        assert_eq!(whats(&diff(&m, &r.root)), vec!["entry:fx/b.json"]);
    }

    #[test]
    fn repo_root_given_via_symlink() {
        let r = sample_repo();
        let alias = r.root.parent().unwrap().join("alias-root");
        std::os::unix::fs::symlink(&r.root, &alias).unwrap();
        let m1 = capture(&r.root, &[readdir("."), read("fixtures/b.json")]);
        let m2 = capture(&alias, &[readdir("."), read("fixtures/b.json")]);
        assert_eq!(m1, m2);
        assert_eq!(entry(&m2, ".").kind, EntryKind::DirListing);
    }
}

// ------------------------------------------------------- case folding ----

/// A manifest of files at these paths (an absent probe is a different case:
/// see `absent_probes_do_not_collide`).
fn manifest_of(paths: &[&str]) -> InputManifest {
    InputManifest {
        entries: paths
            .iter()
            .map(|p| {
                let mut e = InputEntry::absent(rp(p));
                e.kind = EntryKind::File;
                e
            })
            .collect(),
        externals: vec![],
        env: vec![],
    }
}

/// Two paths under which nothing exists do not collide; one that exists
/// and one that does not still do, as do two that exist.
#[test]
fn absent_probes_do_not_collide() {
    let absent = |paths: &[&str]| InputManifest {
        entries: paths.iter().map(|p| InputEntry::absent(rp(p))).collect(),
        externals: vec![],
        env: vec![],
    };
    assert!(
        absent(&["public/ACME", "public/acme"])
            .check_case_collisions()
            .is_ok()
    );
    assert!(
        absent(&["public/ACME/index.html", "public/acme/index.html"])
            .check_case_collisions()
            .is_ok()
    );
    let mut mixed = absent(&["public/ACME", "public/acme"]);
    mixed.entries[0].kind = EntryKind::File;
    assert!(mixed.check_case_collisions().is_err());
    // A present file under one spelling of a directory, a probe under the
    // other: the directory exists under one spelling, so they collide.
    let mut under = absent(&["Public/a.txt", "public/b.txt"]);
    under.entries[0].kind = EntryKind::File;
    assert!(under.check_case_collisions().is_err());
}

#[test]
fn case_collisions() {
    assert!(
        manifest_of(&["src/a.ts", "src/b.ts", "README.md"])
            .check_case_collisions()
            .is_ok()
    );
    assert!(
        manifest_of(&["src/a.ts", "src/a.ts"])
            .check_case_collisions()
            .is_ok()
    );
    assert!(manifest_of(&[]).check_case_collisions().is_ok());

    for pair in [
        ["src/A.ts", "src/a.ts"],
        ["README.md", "readme.md"],
        ["Src/a.ts", "src/b.ts"],   // directory prefixes collide
        ["src/x/a.ts", "src/X"],    // prefix vs full path
        ["stra\u{df}e", "STRASSE"], // full case folding
        ["\u{c9}t\u{e9}.ts", "\u{e9}t\u{e9}.ts"], // non-ASCII letters
    ] {
        let e = manifest_of(&pair).check_case_collisions().unwrap_err();
        assert!(matches!(e, ManifestError::CaseCollision { .. }), "{pair:?}");
    }
}

#[test]
fn case_collision_error_names_both_paths() {
    let e = manifest_of(&["b/Foo.ts", "b/foo.ts"])
        .check_case_collisions()
        .unwrap_err();
    match e {
        ManifestError::CaseCollision { a, b } => {
            let mut v = vec![a, b];
            v.sort();
            assert_eq!(v, vec!["b/Foo.ts", "b/foo.ts"]);
        }
        other => panic!("{other}"),
    }
}

#[test]
fn case_prefix_index_trie_edge_cases() {
    // Leaf promoted to directory ("a/b" then "a/b/c") must not leak into root.
    let base = manifest_of(&["a/b", "a/b/c", "x/y"]);
    let idx = base.case_prefix_index();
    assert!(!manifest_of(&["C", "a/b/d"]).prefixes_collide_with(0, &idx));
    assert!(manifest_of(&["a/b/C"]).prefixes_collide_with(0, &idx));
    assert!(manifest_of(&["a/B/d"]).prefixes_collide_with(0, &idx));
    // Unsorted entries and Unicode special casing (Greek final sigma, sharp-s).
    let uni = manifest_of(&[
        "z/a",
        "\u{039f}\u{0394}\u{03a5}\u{03a3}\u{03a3}\u{0395}\u{03a5}\u{03a3}/f",
        "dir/stra\u{df}e/x",
    ]);
    let uidx = uni.case_prefix_index();
    assert!(
        manifest_of(&["\u{03bf}\u{03b4}\u{03c5}\u{03c3}\u{03c3}\u{03b5}\u{03c5}\u{03c2}/g"])
            .prefixes_collide_with(0, &uidx)
    );
    assert!(manifest_of(&["dir/STRASSE/y"]).prefixes_collide_with(0, &uidx));
    assert!(!manifest_of(&["dir/other/y"]).prefixes_collide_with(0, &uidx));
    // Ambiguous harmless-absent spellings in base force fallback on matching prefix.
    let mut amb = manifest_of(&["public/ACME/a", "public/acme/b"]);
    for e in &mut amb.entries {
        e.kind = EntryKind::Absent;
    }
    assert!(amb.check_case_collisions().is_ok());
    let aidx = amb.case_prefix_index();
    assert!(manifest_of(&["public/acme/c"]).prefixes_collide_with(0, &aidx));
    // Leaf promoted to directory in check_case_collisions must not collide with root.
    assert!(
        manifest_of(&["a/b", "a/b/c", "C"])
            .check_case_collisions()
            .is_ok()
    );
    assert!(
        manifest_of(&["a/b", "a/b/c", "a/b/C"])
            .check_case_collisions()
            .is_err()
    );
}

#[cfg(unix)]
#[test]
fn checkout_cache_absent_ancestor_pruning_preserves_symlinks_and_files() {
    let r = Repo::new();
    r.write("real/nested/file.txt", "hello");
    r.write("plain.txt", "not a dir");
    std::os::unix::fs::symlink("real", r.root.join("link_dir")).unwrap();
    std::os::unix::fs::symlink("does_not_exist", r.root.join("broken_link")).unwrap();

    let cache = CheckoutCache::new(&r.root);
    let shape_entries = vec![
        ShapeEntry {
            path: rp("missing/a/b/c.rb"),
            kind: EntryKind::Absent,
            exec: false,
        },
        ShapeEntry {
            path: rp("missing/a/b/d.rb"),
            kind: EntryKind::Absent,
            exec: false,
        },
        ShapeEntry {
            path: rp("link_dir/nested/file.txt"),
            kind: EntryKind::File,
            exec: false,
        },
        ShapeEntry {
            path: rp("broken_link/child.rb"),
            kind: EntryKind::Absent,
            exec: false,
        },
        ShapeEntry {
            path: rp("plain.txt/child.rb"),
            kind: EntryKind::Absent,
            exec: false,
        },
    ];
    let seen = ShapeObservations::new(shape_entries.len());
    let idx: Vec<usize> = (0..shape_entries.len()).collect();
    let got = seen.observe(&shape_entries, &idx, &cache, &[]).unwrap();
    assert_eq!(got[0].kind, EntryKind::Absent);
    assert_eq!(got[1].kind, EntryKind::Absent);
    assert_eq!(got[2].kind, EntryKind::File);
    assert_eq!(got[2].size, 5);
    assert_eq!(got[3].kind, EntryKind::Absent);
    assert_eq!(got[4].kind, EntryKind::Absent);
}

#[test]
fn observe_group_preserves_exclusions_and_file_to_dir_replacement() {
    let r = Repo::new();
    r.write("a.txt", "alpha");
    // "was_file" is attested as File in the shape, but replaced by a directory
    // on disk containing an excluded child: observe_group must leave it unset
    // so observe() hashes its DirListing with the caller's exact exclusions.
    r.write("was_file/keep.txt", "k");
    r.write("was_file/ignored.tmp", "ign");
    r.write("listed/one.txt", "1");
    r.write("listed/skip.tmp", "s");

    let entries = vec![
        ShapeEntry {
            path: rp("a.txt"),
            kind: EntryKind::File,
            exec: false,
        },
        ShapeEntry {
            path: rp("missing/sub/x.rb"),
            kind: EntryKind::Absent,
            exec: false,
        },
        ShapeEntry {
            path: rp("was_file"),
            kind: EntryKind::File,
            exec: false,
        },
        ShapeEntry {
            path: rp("listed"),
            kind: EntryKind::DirListing,
            exec: false,
        },
    ];
    let group = vec![0, 1, 2, 3];
    let cache = CheckoutCache::new(&r.root);
    let seen = ShapeObservations::new_with_groups(entries.len(), 1);
    seen.observe_group(&entries, 0, &group, &cache);

    let extra_a = [rp("was_file/ignored.tmp"), rp("listed/skip.tmp")];
    let extra_b: [RepoPath; 0] = [];
    let obs_a = seen.observe(&entries, &group, &cache, &extra_a).unwrap();
    let obs_b = seen.observe(&entries, &group, &cache, &extra_b).unwrap();

    // Fresh un-grouped observation must match byte-for-byte for both exclusion sets.
    let plain_seen_a = ShapeObservations::new(entries.len());
    let plain_a = plain_seen_a
        .observe(&entries, &group, &cache, &extra_a)
        .unwrap();
    let plain_seen_b = ShapeObservations::new(entries.len());
    let plain_b = plain_seen_b
        .observe(&entries, &group, &cache, &extra_b)
        .unwrap();
    for i in 0..entries.len() {
        assert_eq!(*obs_a[i], *plain_a[i], "mismatch with exclusions at {i}");
        assert_eq!(*obs_b[i], *plain_b[i], "mismatch without exclusions at {i}");
    }
    assert_ne!(obs_a[2].hash, obs_b[2].hash);
    assert_ne!(obs_a[3].hash, obs_b[3].hash);

    // Zero-clone shape-entry case helpers match InputManifest methods.
    let refs: Vec<&ShapeEntry> = entries.iter().collect();
    let (idx, col) = InputManifest::case_prefix_index_and_collisions_of(&refs);
    assert!(col.is_ok());
    assert!(manifest_of(&["A.TXT"]).prefixes_collide_with(0, &idx));
    assert!(!manifest_of(&["other.txt"]).prefixes_collide_with(0, &idx));

    // Real file collision is detected via the single-pass helper.
    let colliding = [
        ShapeEntry {
            path: rp("Dir/a.rb"),
            kind: EntryKind::File,
            exec: false,
        },
        ShapeEntry {
            path: rp("dir/b.rb"),
            kind: EntryKind::File,
            exec: false,
        },
    ];
    let col_refs: Vec<&ShapeEntry> = colliding.iter().collect();
    let (_, col_err) = InputManifest::case_prefix_index_and_collisions_of(&col_refs);
    assert!(matches!(
        col_err,
        Err(ManifestError::CaseCollision { ref a, ref b }) if a == "Dir" && b == "dir"
    ));

    // Harmless all-absent collision still succeeds via fallback.
    let absent_pair = [
        ShapeEntry {
            path: rp("public/ACME"),
            kind: EntryKind::Absent,
            exec: false,
        },
        ShapeEntry {
            path: rp("public/acme"),
            kind: EntryKind::Absent,
            exec: false,
        },
    ];
    let abs_refs: Vec<&ShapeEntry> = absent_pair.iter().collect();
    let (abs_idx, abs_ok) = InputManifest::case_prefix_index_and_collisions_of(&abs_refs);
    assert!(abs_ok.is_ok());
    assert!(manifest_of(&["public/Acme"]).prefixes_collide_with(0, &abs_idx));

    // Unicode folding (German ß/SS and Greek final sigma ς/σ/Σ) and leaf-to-dir
    // promotion through the single-pass helper.
    let unicode_col = [
        ShapeEntry {
            path: rp("dir/straße/a.rb"),
            kind: EntryKind::File,
            exec: false,
        },
        ShapeEntry {
            path: rp("dir/STRASSE/b.rb"),
            kind: EntryKind::File,
            exec: false,
        },
    ];
    let u_refs: Vec<&ShapeEntry> = unicode_col.iter().collect();
    let (_, u_err) = InputManifest::case_prefix_index_and_collisions_of(&u_refs);
    assert!(matches!(u_err, Err(ManifestError::CaseCollision { .. })));

    let greek_col = [
        ShapeEntry {
            path: rp("αος/a.rb"),
            kind: EntryKind::File,
            exec: false,
        },
        ShapeEntry {
            path: rp("ΑΟΣ/b.rb"),
            kind: EntryKind::File,
            exec: false,
        },
    ];
    let g_refs: Vec<&ShapeEntry> = greek_col.iter().collect();
    let (_, g_err) = InputManifest::case_prefix_index_and_collisions_of(&g_refs);
    assert!(matches!(g_err, Err(ManifestError::CaseCollision { .. })));

    let leaf_promote = [
        ShapeEntry {
            path: rp("a/b"),
            kind: EntryKind::File,
            exec: false,
        },
        ShapeEntry {
            path: rp("a/B/c"),
            kind: EntryKind::File,
            exec: false,
        },
    ];
    let lp_refs: Vec<&ShapeEntry> = leaf_promote.iter().collect();
    let (_, lp_err) = InputManifest::case_prefix_index_and_collisions_of(&lp_refs);
    assert!(matches!(lp_err, Err(ManifestError::CaseCollision { .. })));
}

#[test]
fn observe_group_deadlock_free_under_varied_rayon_pools() {
    let r = Repo::new();
    let mut entries = Vec::new();
    for i in 0..80 {
        let p = format!("g0/f{i}.txt");
        if i % 4 == 0 {
            r.write(&p, &format!("body-{i}"));
            entries.push(ShapeEntry {
                path: rp(&p),
                kind: EntryKind::File,
                exec: false,
            });
        } else {
            entries.push(ShapeEntry {
                path: rp(&p),
                kind: EntryKind::Absent,
                exec: false,
            });
        }
    }
    for i in 0..40 {
        let p = format!("g1/x{i}.txt");
        if i % 3 == 0 {
            r.write(&p, &format!("g1-{i}"));
            entries.push(ShapeEntry {
                path: rp(&p),
                kind: EntryKind::File,
                exec: false,
            });
        } else {
            entries.push(ShapeEntry {
                path: rp(&p),
                kind: EntryKind::Absent,
                exec: false,
            });
        }
    }
    let g0: Vec<usize> = (0..80).collect();
    let g1: Vec<usize> = (80..120).collect();

    for threads in [1usize, 2, 8] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap();
        let cache = CheckoutCache::new(&r.root);
        let seen = ShapeObservations::new_with_groups(entries.len(), 2);
        let expected_g0: Vec<InputEntry> = {
            let s = ShapeObservations::new(entries.len());
            s.observe(&entries, &g0, &cache, &[])
                .unwrap()
                .into_iter()
                .map(|e| (*e).clone())
                .collect()
        };
        let expected_g1: Vec<InputEntry> = {
            let s = ShapeObservations::new(entries.len());
            s.observe(&entries, &g1, &cache, &[])
                .unwrap()
                .into_iter()
                .map(|e| (*e).clone())
                .collect()
        };
        pool.install(|| {
            rayon::scope(|s| {
                for w in 0..(threads * 2) {
                    let entries = &entries;
                    let cache = &cache;
                    let seen = &seen;
                    let g0 = &g0;
                    let g1 = &g1;
                    let expected_g0 = &expected_g0;
                    let expected_g1 = &expected_g1;
                    s.spawn(move |_| {
                        let (gi, group, exp) = if w % 2 == 0 {
                            (0, g0, expected_g0)
                        } else {
                            (1, g1, expected_g1)
                        };
                        seen.observe_group(entries, gi, group, cache);
                        let got = seen.observe(entries, group, cache, &[]).unwrap();
                        assert_eq!(got.len(), exp.len());
                        for (a, b) in got.iter().zip(exp.iter()) {
                            assert_eq!(**a, *b);
                        }
                    });
                }
            });
        });
    }
}

/// `realpath()` walking a directory observes only that it is a real
/// directory: its contents are not inputs, but replacing it with a symlink
/// (which changes what `realpath()` returns) is a mismatch.
#[cfg(unix)]
#[test]
fn stat_of_a_directory_is_type_only() {
    let r = Repo::new();
    r.write("fixtures/b.json", "{}");
    r.write("other/b.json", "{}");
    let obs = [(rp("fixtures"), Observation::Stat)];
    let m = capture(&r.root, &obs);
    let e = entry(&m, "fixtures");
    assert_eq!(e.kind, EntryKind::Dir);
    assert_eq!(e.size, 0);
    assert!(diff(&m, &r.root).is_empty());
    // New files inside do not matter.
    r.write("fixtures/new.json", "{}");
    assert!(diff(&m, &r.root).is_empty(), "{:?}", diff(&m, &r.root));
    // The directory replaced by a symlink to an identical directory does.
    r.rm("fixtures");
    r.symlink("fixtures", "other");
    assert_eq!(whats(&diff(&m, &r.root)), ["entry:fixtures"]);
    // So does a file in its place.
    r.rm("fixtures");
    r.write("fixtures", "x");
    assert_eq!(whats(&diff(&m, &r.root)), ["entry:fixtures"]);
    // And its absence.
    r.rm("fixtures");
    assert_eq!(whats(&diff(&m, &r.root)), ["entry:fixtures"]);
}

#[test]
fn stat_of_a_file_hashes_it_and_a_listing_implies_the_type() {
    let r = Repo::new();
    r.write("d/f.txt", "1");
    let m = capture(
        &r.root,
        &[
            (rp("d/f.txt"), Observation::Stat),
            (rp("d"), Observation::Stat),
            readdir("d"),
        ],
    );
    assert_eq!(entry(&m, "d/f.txt").kind, EntryKind::File);
    assert_eq!(entry(&m, "d").kind, EntryKind::DirListing);
    assert_eq!(m.entries.len(), 2, "{:?}", m.entries);
    r.write("d/f.txt", "2");
    assert_eq!(whats(&diff(&m, &r.root)), ["entry:d/f.txt"]);
    // A missing path cannot have been stat'ed.
    let err = InputManifest::capture(&r.root, &[(rp("nope"), Observation::Stat)], vec![], &[]);
    assert!(err.is_err());
    // The `dir` tag is part of the root encoding.
    let dir_only = capture(&r.root, &[(rp("d"), Observation::Stat)]);
    let listing = capture(&r.root, &[readdir("d")]);
    assert_ne!(dir_only.root(), listing.root());
    assert_eq!(entry(&dir_only, "d").hash, crate::manifest::dir_type_hash());
}

/// Regression (cargo, a package at the repository root): the root listing
/// included the local `target/` directory, which a fresh checkout does not
/// have, so the unit could never be skipped there. An excluded path is left
/// out of its parent's listing (present or not), and nothing else changes.
#[test]
fn excluded_paths_are_left_out_of_their_parents_listing() {
    let r = Repo::new();
    r.write("src/lib.rs", "x");
    r.mkdir("target/debug");
    let obs = [
        readdir("."),
        readdir("src"),
        read("src/lib.rs"),
        (rp("target"), Observation::Exclude),
    ];
    let m = capture(&r.root, &obs);
    assert_eq!(entry(&m, "target").kind, EntryKind::Excluded);
    assert_eq!(entry(&m, ".").size, 1, "only src: {:?}", m.entries);
    assert!(diff(&m, &r.root).is_empty());
    // A fresh checkout without target/: still the same.
    r.rm("target");
    assert!(diff(&m, &r.root).is_empty());
    assert_eq!(capture(&r.root, &obs).root(), m.root());
    // Other new names at the same level are still noticed.
    r.write("new.rs", "");
    assert_eq!(whats(&diff(&m, &r.root)), ["entry:."]);
    r.rm("new.rs");
    // The kind is part of the root, and it round-trips through JSON.
    let plain = capture(&r.root, &[readdir("."), readdir("src"), read("src/lib.rs")]);
    assert_ne!(plain.root(), m.root());
    let back: InputManifest = serde_json::from_value(serde_json::to_value(&m).unwrap()).unwrap();
    assert_eq!(back.root(), m.root());
    assert!(diff(&back, &r.root).is_empty());
    // An excluded path cannot also be an input.
    let both = InputManifest::capture(
        &r.root,
        &[read("src/lib.rs"), (rp("src/lib.rs"), Observation::Exclude)],
        vec![],
        &[],
    );
    assert!(both.is_err());
}

// ------------------------------------------------------------- compact ----

#[test]
fn compact_round_trips_and_keeps_the_root() {
    let m = golden_manifest();
    let c = m.to_compact();
    let back = InputManifest::from_compact(c.as_bytes()).unwrap();
    assert_eq!(back, m);
    assert_eq!(
        back.root(),
        GOLDEN_ROOT,
        "the root hashes entries, not bytes"
    );
    // A captured manifest (sorted, every field) too.
    let r = sample_repo();
    let m = capture(&r.root, &sample_obs());
    let back = InputManifest::from_compact(m.to_compact().as_bytes()).unwrap();
    assert_eq!(back, m);
    assert_eq!(back.root(), m.root());
    assert!(diff(&back, &r.root).is_empty());
}

/// The stored bytes of the golden manifest: changing the encoding makes every
/// stored manifest unreadable to the other version (the root is unaffected).
#[test]
fn compact_encoding_is_pinned() {
    let m = golden_manifest();
    let h = |b: &[u8]| b3(b);
    let expected = format!(
        concat!(
            r#"{{"v":2,"entries":["#,
            r#"["src","d",2,"{}"],"#,
            r#"["a.txt","f",5,"{}"],"#,
            r#"["bin/run.sh","f",10,"{}",1],"#,
            r#"["missing.json","a",0,"{}"],"#,
            r#"["link","l",5,"{}"]],"#,
            r#""externals":[["vitest","5.0.2"],["ms","2.1.3"]],"#,
            r#""env":[["TZ","{}"],["HOME",null]]}}"#
        ),
        m.entries[0].hash,
        h(b"hello"),
        h(b"#!/bin/sh\n"),
        ABSENT_HASH,
        h(b"a.txt"),
        h(b"UTC"),
    );
    assert_eq!(m.to_compact(), expected);
    // Valid JSON, much smaller than the predicate's JSON form.
    let _: serde_json::Value = serde_json::from_str(&expected).unwrap();
    assert!(expected.len() < serde_json::to_string(&m).unwrap().len());
}

#[test]
fn compact_covers_every_kind_and_special_strings() {
    let kinds = [
        EntryKind::File,
        EntryKind::Symlink,
        EntryKind::Absent,
        EntryKind::DirListing,
        EntryKind::Dir,
        EntryKind::Excluded,
    ];
    let mut codes = std::collections::BTreeSet::new();
    for k in kinds {
        assert_eq!(EntryKind::from_code(k.code()), Some(k));
        assert!(codes.insert(k.code()), "code {} reused", k.code());
    }
    let m = InputManifest {
        entries: kinds
            .iter()
            .enumerate()
            .map(|(i, k)| InputEntry {
                path: rp(&format!("d\"ir/é\t\u{1}{i}")),
                kind: *k,
                exec: i == 0,
                size: u64::MAX - i as u64,
                hash: b3(&[i as u8]),
            })
            .collect(),
        externals: vec![External {
            name: "a\"b".into(),
            version: "\n".into(),
        }],
        env: vec![EnvEntry {
            key: "K\u{1}".into(),
            hash: ABSENT_HASH.into(),
        }],
    };
    let back = InputManifest::from_compact(m.to_compact().as_bytes()).unwrap();
    assert_eq!(back, m);
    assert_eq!(back.root(), m.root());
    let empty = InputManifest::default();
    assert_eq!(
        empty.to_compact(),
        r#"{"v":2,"entries":[],"externals":[],"env":[]}"#
    );
    assert_eq!(
        InputManifest::from_compact(empty.to_compact().as_bytes()).unwrap(),
        empty
    );
}

#[test]
fn compact_rejects_anything_else() {
    let h = "ab".repeat(32);
    for bad in [
        String::new(),
        "[]".to_owned(),
        r#"{"v":1,"entries":[],"externals":[],"env":[]}"#.to_owned(),
        r#"{"v":2,"entries":[],"externals":[]}"#.to_owned(),
        r#"{"v":2,"entries":[],"externals":[],"env":[],"x":1}"#.to_owned(),
        format!(r#"{{"v":2,"entries":[["a","z",1,"{h}"]],"externals":[],"env":[]}}"#),
        format!(r#"{{"v":2,"entries":[["a","f",1,"{h}",0]],"externals":[],"env":[]}}"#),
        format!(r#"{{"v":2,"entries":[["a","f",1,"{h}",true]],"externals":[],"env":[]}}"#),
        format!(r#"{{"v":2,"entries":[["a","f",-1,"{h}"]],"externals":[],"env":[]}}"#),
        format!(r#"{{"v":2,"entries":[["a","f","1","{h}"]],"externals":[],"env":[]}}"#),
        r#"{"v":2,"entries":[["a","f",1]],"externals":[],"env":[]}"#.to_owned(),
        format!(r#"{{"v":2,"entries":[["../a","f",1,"{h}"]],"externals":[],"env":[]}}"#),
        format!(r#"{{"v":2,"entries":[["a//b","f",1,"{h}"]],"externals":[],"env":[]}}"#),
        format!(r#"{{"v":2,"entries":[["a/","f",1,"{h}"]],"externals":[],"env":[]}}"#),
        r#"{"v":2,"entries":[],"externals":[["a"]],"env":[]}"#.to_owned(),
        r#"{"v":2,"entries":[],"externals":[],"env":[["K",1]]}"#.to_owned(),
    ] {
        assert!(
            matches!(
                InputManifest::from_compact(bad.as_bytes()),
                Err(ManifestError::Compact(_))
            ),
            "accepted {bad:?}"
        );
    }
}

// ------------------------------------------------------- checkout cache ----

/// Diffs and captures through a [`CheckoutCache`] (fresh, or shared by
/// several manifests and exclusion sets, as a plan shares one) give exactly
/// the uncached results, after every kind of change.
#[cfg(unix)]
#[test]
fn checkout_cache_gives_the_uncached_mismatches_and_captures() {
    let r = Repo::new();
    r.write("src/a.rs", "a");
    r.write("src/b.rs", "b");
    r.write("bin/run.sh", "#!/bin/sh\n");
    r.chmod("bin/run.sh", 0o755);
    r.symlink("link", "src/a.rs");
    r.symlink("dirlink", "src");
    r.mkdir("docs");
    r.mkdir("target/debug");
    let env = env_of(&[("A", "1")]);
    let obs1 = vec![
        read("src/a.rs"),
        read("src/b.rs"),
        read("bin/run.sh"),
        read("link"),
        read("dirlink/b.rs"),
        readdir("."),
        readdir("src"),
        probe("missing.txt"),
        (rp("target"), Observation::Exclude),
        (rp("docs"), Observation::Stat),
    ];
    let obs2 = vec![
        read("src/a.rs"),
        readdir("src"),
        readdir("."),
        read("link"),
        probe("gone.txt"),
    ];
    let m1 = capture_env(&r.root, &obs1, &["A"], &env);
    let m2 = capture_env(&r.root, &obs2, &["A", "B"], &env);

    let shared = CheckoutCache::new(&r.root);
    let extras: [Vec<RepoPath>; 2] = [vec![], vec![rp("tmp"), rp("src/gen.rs")]];
    let check = |stage: &str, shared: &CheckoutCache| {
        let fresh = CheckoutCache::new(&r.root);
        for (i, m) in [&m1, &m2].into_iter().enumerate() {
            for extra in &extras {
                let lookup = |k: &str| env.get(k).cloned();
                let plain = m.diff_against_checkout_excluding(&r.root, lookup, extra);
                for (which, cache) in [("fresh", &fresh), ("shared", shared)] {
                    let cached = m.diff_against_cache(cache, lookup, extra);
                    match (&plain, &cached) {
                        (Ok(a), Ok(b)) => assert_eq!(
                            a, b,
                            "{stage}: manifest {i}, extra {extra:?}, {which} cache"
                        ),
                        // Both fail (with several failing entries, which
                        // error is reported depends on the threads, cached
                        // or not; one failing entry is compared below).
                        (Err(_), Err(_)) => {}
                        (a, b) => panic!("{stage}: manifest {i}, {which} cache: {a:?} vs {b:?}"),
                    }
                }
            }
        }
        for obs in [&obs1, &obs2] {
            let lookup = |k: &str| env.get(k).cloned();
            let keys = vec!["A".to_owned()];
            let plain = InputManifest::capture_with_env(&r.root, obs, vec![], &keys, lookup);
            let cached = InputManifest::capture_cached(&fresh, obs, vec![], &keys, lookup);
            match (plain, cached) {
                (Ok(a), Ok(b)) => assert_eq!(a, b, "{stage}: capture"),
                (Err(_), Err(_)) => {}
                (a, b) => panic!("{stage}: capture: {a:?} vs {b:?}"),
            }
        }
    };

    // Unchanged: nothing differs, through the shared cache too.
    check("unchanged", &shared);
    assert!(
        m1.diff_against_cache(&shared, |k| env.get(k).cloned(), &[])
            .unwrap()
            .is_empty()
    );

    // Every kind of change (a new cache each time: the checkout changed).
    r.write("src/b.rs", "b2");
    r.chmod("bin/run.sh", 0o644);
    r.write("missing.txt", "now here");
    r.write("src/c.rs", "c");
    r.rm("link");
    r.symlink("link", "src/b.rs");
    r.rm("docs");
    r.write("docs", "a file now");
    r.write("tmp/out.log", "ignored");
    r.write("src/gen.rs", "generated");
    r.write("target/debug/x", "build output");
    let shared = CheckoutCache::new(&r.root);
    check("changed", &shared);
    let changed = m1
        .diff_against_cache(&shared, |k| env.get(k).cloned(), &[])
        .unwrap();
    assert_eq!(
        whats(&changed),
        [
            "entry:.",
            "entry:bin/run.sh",
            "entry:dirlink/b.rs",
            "entry:docs",
            "entry:link",
            "entry:missing.txt",
            "entry:src",
            "entry:src/b.rs",
        ]
    );

    // An unreadable file and a directory turned into a symlink: errors and
    // mismatches as uncached.
    r.chmod("src/a.rs", 0o000);
    r.rm("dirlink");
    r.symlink("dirlink", "bin");
    let shared = CheckoutCache::new(&r.root);
    check("unreadable", &shared);
    // One failing entry: the same error, cached or not, and again from a
    // cache that already failed to read it (a failure is not kept).
    let one = InputManifest {
        entries: vec![entry(&m1, "src/a.rs").clone()],
        ..Default::default()
    };
    let plain = one.diff_against_checkout_excluding(&r.root, |_| None, &[]);
    for _ in 0..2 {
        let cached = one.diff_against_cache(&shared, |_| None, &[]);
        match (&plain, &cached) {
            (Ok(a), Ok(b)) => assert_eq!(a, b), // readable: the tests run as root
            (Err(a), Err(b)) => assert_eq!(a.to_string(), b.to_string()),
            (a, b) => panic!("one entry: {a:?} vs {b:?}"),
        }
    }
    r.chmod("src/a.rs", 0o644);
}

// ------------------------------------------------------- base manifests --

/// A manifest encoded on top of a base lists only its own entries; decoded
/// with the base it is the same manifest, with the same root.
#[test]
fn compact_on_a_base_round_trips() {
    let file = |p: &str, h: &str| InputEntry {
        path: rp(p),
        kind: EntryKind::File,
        exec: false,
        size: 3,
        hash: h.to_owned(),
    };
    let base = InputManifest {
        entries: vec![file("lib/a.rb", "a1"), file("lib/b.rb", "b1")],
        externals: vec![],
        env: vec![],
    };
    let unit = InputManifest {
        entries: vec![
            file("lib/a.rb", "a1"),
            file("test/u_test.rb", "u1"),
            file("lib/b.rb", "b1"),
        ],
        externals: vec![External {
            name: "rails".into(),
            version: "8".into(),
        }],
        env: vec![],
    };
    let delta = unit.to_compact_on(&base);
    assert!(
        delta.contains(&format!("\"base\":\"{}\"", base.root())),
        "{delta}"
    );
    assert!(
        delta.contains("test/u_test.rb") && !delta.contains("lib/a.rb"),
        "{delta}"
    );
    assert_eq!(
        InputManifest::compact_base(delta.as_bytes())
            .unwrap()
            .as_deref(),
        Some(base.root().as_str())
    );
    assert_eq!(
        InputManifest::compact_base(unit.to_compact().as_bytes()).unwrap(),
        None
    );
    // Without the base: an error naming it, never a manifest with fewer
    // entries.
    assert!(matches!(
        InputManifest::from_compact(delta.as_bytes()),
        Err(ManifestError::NeedsBase(r)) if r == base.root()
    ));
    let base_bytes = base.to_compact();
    let back = InputManifest::from_compact_with(delta.as_bytes(), |r| {
        assert_eq!(r, base.root());
        Ok(base_bytes.clone().into_bytes())
    })
    .unwrap();
    assert_eq!(back.root(), unit.root());
    let mut want: Vec<_> = unit.entries.clone();
    want.sort();
    let mut got = back.entries.clone();
    got.sort();
    assert_eq!(got, want);
    assert_eq!(back.externals, unit.externals);
    // A base that is not all in the manifest, or that carries externals,
    // gives the plain encoding.
    let other = InputManifest {
        entries: vec![file("lib/c.rb", "c1")],
        externals: vec![],
        env: vec![],
    };
    assert_eq!(unit.to_compact_on(&other), unit.to_compact());
    assert_eq!(unit.to_compact_on(&unit), unit.to_compact());
    // A manifest that is its base (no externals, the same entries) is
    // written plainly: it would otherwise name its own root.
    assert_eq!(base.to_compact_on(&base), base.to_compact());
    let plain = InputManifest::from_compact(base.to_compact_on(&base).as_bytes()).unwrap();
    assert_eq!(plain.root(), base.root());
    // A base whose bytes hash to another root, or with a base of its own,
    // is refused.
    let wrong = other.to_compact();
    assert!(matches!(
        InputManifest::from_compact_with(delta.as_bytes(), |_| Ok(wrong.clone().into_bytes())),
        Err(ManifestError::Compact(m)) if m.contains("hash to")
    ));
    assert!(matches!(
        InputManifest::from_compact_with(delta.as_bytes(), |_| Ok(delta.clone().into_bytes())),
        Err(ManifestError::Compact(m)) if m.contains("base of its own")
    ));
    assert!(matches!(
        InputManifest::from_compact_with(delta.as_bytes(), |r| Err(ManifestError::MissingBase(
            r.to_owned()
        ))),
        Err(ManifestError::MissingBase(_))
    ));
}

// ------------------------------------------- observe and from_observed ----

/// A checkout and the observations of one unit over every entry kind: a
/// plain and an executable file, a symlink (Unix), an absent probe, a
/// listing whose excluded child is left out, a type-only directory, an
/// autoload directory with a hit, a normalized hit and a miss.
fn every_kind_repo() -> (Repo, Vec<(RepoPath, Observation)>) {
    let r = Repo::new();
    r.write("src/a.rb", "a\n");
    r.write("src/b.rb", "b\n");
    r.write("bin/run", "#!/bin/sh\n");
    #[cfg(unix)]
    r.chmod("bin/run", 0o755);
    r.mkdir("build/target");
    r.write("build/keep.txt", "k\n");
    r.write("app/models/user.rb", "class User; end\n");
    r.write("app/models/html_parser.rb", "class HTMLParser; end\n");
    #[cfg(unix)]
    r.symlink("src/link.rb", "a.rb");
    let mut obs = vec![
        read("src/a.rb"),
        read("bin/run"),
        probe("src/missing.rb"),
        readdir("build"),
        (rp("build/target"), Observation::Exclude),
        (rp("src"), Observation::Stat),
        (rp("app/models/.vci-autoload"), Observation::AutoloadDir),
        (rp(".vci-autoload/user"), Observation::AutoloadMiss),
        (rp(".vci-autoload/htmlparser"), Observation::AutoloadMiss),
        (rp(".vci-autoload/nothing"), Observation::AutoloadMiss),
    ];
    #[cfg(unix)]
    obs.push(read("src/link.rb"));
    (r, obs)
}

fn every_kind_manifest(r: &Repo, obs: &[(RepoPath, Observation)], env: &Env) -> InputManifest {
    let externals = vec![External {
        name: "rails".into(),
        version: "8.1.3".into(),
    }];
    InputManifest::capture_with_env(
        &r.root,
        obs,
        externals,
        &["TZ".to_owned(), "HOME".to_owned()],
        |k| env.get(k).cloned(),
    )
    .unwrap_or_else(|e| panic!("capture failed: {e}"))
}

/// The plan's `inputs` check for a format-3 record (STORE-V2 section 1.5
/// step 8): the attested `(path, kind, exec)` set observed at HEAD, made a
/// manifest with the attested externals and env, has the signed root exactly
/// when nothing changed; a changed file, a replaced kind, a new autoload
/// definition and a new child in a listing each move it, and a git-ignored
/// child left out does not.
#[test]
fn from_observed_reproduces_the_root_for_every_kind() {
    let (r, obs) = every_kind_repo();
    let env = env_of(&[("TZ", "UTC")]);
    let m = every_kind_manifest(&r, &obs, &env);
    let kinds: std::collections::BTreeSet<EntryKind> = m.entries.iter().map(|e| e.kind).collect();
    for k in [
        EntryKind::File,
        EntryKind::Absent,
        EntryKind::DirListing,
        EntryKind::Dir,
        EntryKind::Excluded,
        EntryKind::AutoloadMiss,
        EntryKind::AutoloadDir,
    ] {
        assert!(kinds.contains(&k), "{k:?} not captured: {:#?}", m.entries);
    }
    #[cfg(unix)]
    {
        assert!(kinds.contains(&EntryKind::Symlink));
        assert!(entry(&m, "bin/run").exec);
    }
    assert_eq!(entry(&m, ".vci-autoload/user").size, 1);
    assert_eq!(entry(&m, ".vci-autoload/htmlparser").size, 1);
    assert_eq!(entry(&m, ".vci-autoload/nothing").size, 0);
    assert_eq!(entry(&m, "build").size, 1, "target is left out");

    let resolved = ResolvedManifest::of(&m);
    assert_eq!(resolved.set.len(), m.entries.len());
    let cache = CheckoutCache::new(&r.root);
    let observed = InputManifest::observe(&resolved.set, &cache, &[]).unwrap();
    assert_eq!(observed.len(), resolved.set.len());
    let back = InputManifest::from_observed(
        &resolved.set,
        observed,
        resolved.externals.clone(),
        resolved.env.clone(),
    )
    .unwrap();
    assert_eq!(back, m);
    assert_eq!(back.root(), m.root());
    assert_eq!(back.entries_root(), m.entries_root());
    assert!(
        m.diff_against_cache(&cache, |k| env.get(k).cloned(), &[])
            .unwrap()
            .is_empty()
    );

    // The observation set is the attested one with whatever is there now;
    // a reordered set observes the same entries.
    let mut shuffled = resolved.set.clone();
    shuffled.reverse();
    let observed = InputManifest::observe(&shuffled, &cache, &[]).unwrap();
    let back = InputManifest::from_observed(
        &shuffled,
        observed,
        resolved.externals.clone(),
        resolved.env.clone(),
    )
    .unwrap();
    assert_eq!(back.root(), m.root());

    // A git-ignored child of a listed directory: the listing changes unless
    // the plan passes it as excluded, as diff_against_cache does.
    r.write("build/ignored.log", "x\n");
    let cache = CheckoutCache::new(&r.root);
    let root_of = |extra: &[RepoPath], cache: &CheckoutCache| {
        let observed = InputManifest::observe(&resolved.set, cache, extra).unwrap();
        InputManifest::from_observed(
            &resolved.set,
            observed,
            resolved.externals.clone(),
            resolved.env.clone(),
        )
        .unwrap()
    };
    assert_ne!(root_of(&[], &cache).root(), m.root());
    assert_eq!(root_of(&[rp("build/ignored.log")], &cache).root(), m.root());
    assert_eq!(
        whats(
            &m.diff_against_cache(&cache, |k| env.get(k).cloned(), &[rp("build/ignored.log")])
                .unwrap()
        ),
        Vec::<&str>::new()
    );
    r.rm("build/ignored.log");

    // A changed file: the root moves, and the observed entry names it.
    r.write("src/a.rb", "changed\n");
    let cache = CheckoutCache::new(&r.root);
    let now = root_of(&[], &cache);
    assert_ne!(now.root(), m.root());
    assert_ne!(now.entries_root(), m.entries_root());
    let changed: Vec<&str> = now
        .entries
        .iter()
        .zip(&m.entries)
        .filter(|(a, b)| a != b)
        .map(|(a, _)| a.path.as_str())
        .collect();
    assert_eq!(changed, ["src/a.rb"]);
    assert_eq!(
        whats(
            &m.diff_against_cache(&cache, |k| env.get(k).cloned(), &[])
                .unwrap()
        ),
        ["entry:src/a.rb"]
    );
    r.write("src/a.rb", "a\n");

    // A file replaced by a directory: the kind found is reported (the
    // attested kind only chose how to look), and the root moves.
    r.rm("bin/run");
    r.mkdir("bin/run");
    let cache = CheckoutCache::new(&r.root);
    let now = root_of(&[], &cache);
    assert_eq!(entry(&now, "bin/run").kind, EntryKind::DirListing);
    assert_ne!(now.root(), m.root());
    r.rm("bin/run");
    r.write("bin/run", "#!/bin/sh\n");
    #[cfg(unix)]
    r.chmod("bin/run", 0o755);

    // A file added to the autoload directory defines the missed constant.
    r.write("app/models/nothing.rb", "class Nothing; end\n");
    let cache = CheckoutCache::new(&r.root);
    let now = root_of(&[], &cache);
    assert_eq!(entry(&now, ".vci-autoload/nothing").size, 1);
    assert_ne!(now.root(), m.root());
    r.rm("app/models/nothing.rb");

    // Everything put back: the root again.
    let cache = CheckoutCache::new(&r.root);
    assert_eq!(root_of(&[], &cache).root(), m.root());

    // The attested externals and env enter the root as given: a store that
    // moved an external or an env value changes the root (and is caught by
    // their own checks), the files being the same.
    let mut other = resolved.clone();
    other.externals[0].version = "8.1.4".into();
    let observed = InputManifest::observe(&other.set, &cache, &[]).unwrap();
    let back =
        InputManifest::from_observed(&other.set, observed, other.externals, other.env).unwrap();
    assert_ne!(back.root(), m.root());
}

/// The observations of a shape shared by its units' sets
/// ([`ShapeObservations`], 2.10.1) give each set exactly what
/// [`InputManifest::observe`] gives it: the same entries in the same order,
/// with the set's own exclusions (a listing two sets share is hashed with
/// each set's) and autoload directories, whichever set came first and with
/// or without git-ignored children; [`Descriptor::resolve_indices`] names
/// the entries [`Descriptor::resolve`] copies, and
/// [`InputManifest::root_of`] the observation's sorted entries is the root
/// of the manifest `from_observed` makes. A path that cannot be observed
/// fails every set that names it the same way, however often.
#[test]
fn shape_observations_give_each_set_what_observe_gives_it() {
    let (r, obs) = every_kind_repo();
    let env = env_of(&[("TZ", "UTC")]);
    let m = every_kind_manifest(&r, &obs, &env);
    // Units sharing most of m's paths: one lists `build` without leaving
    // `target` out, one has no autoload directory (its lookup of `user`
    // then finds nothing), one reads a file m does not.
    let lists = capture(&r.root, &[read("src/a.rb"), readdir("build")]);
    let no_autoload = capture(
        &r.root,
        &[
            read("src/a.rb"),
            (rp(".vci-autoload/user"), Observation::AutoloadMiss),
        ],
    );
    let other = capture(&r.root, &[read("src/a.rb"), read("src/b.rb")]);
    let waived: Vec<String> = vec![];
    let all = [&m, &lists, &no_autoload, &other];
    let units: Vec<UnitInputs<'_>> = all
        .iter()
        .map(|m| UnitInputs {
            header: 0,
            group: Some(""),
            manifest: m,
            waived: &waived,
        })
        .collect();
    let run = Run::build(&units).unwrap();
    let shape = Shape::decode(&run.shape.bytes).unwrap();
    let tables = Tables::decode(&run.tables[0].bytes).unwrap();
    assert_eq!(shape.groups.len(), 1, "a group the units share");
    let descriptors: Vec<Descriptor> = run
        .units
        .iter()
        .map(|u| Descriptor::decode(&u.descriptor.encode(&tables).unwrap(), &tables).unwrap())
        .collect();
    let same =
        |cache: &CheckoutCache, seen: &ShapeObservations, order: &[usize], extra: &[RepoPath]| {
            for &u in order {
                let d = &descriptors[u];
                let resolved = d.resolve(&shape, &tables).unwrap();
                let idx = d.resolve_indices(&shape, &tables).unwrap();
                let copied: Vec<ShapeEntry> =
                    idx.set.iter().map(|&i| shape.entries[i].clone()).collect();
                assert_eq!(copied, resolved.set, "unit {u}");
                assert_eq!(idx.externals, resolved.externals);
                assert_eq!(idx.env, resolved.env);
                let want = InputManifest::observe(&resolved.set, cache, extra).unwrap();
                let got: Vec<InputEntry> = seen
                    .observe(&shape.entries, &idx.set, cache, extra)
                    .unwrap()
                    .into_iter()
                    .map(|e| e.into_owned())
                    .collect();
                assert_eq!(got, want, "unit {u}, extra {extra:?}");
                let manifest = InputManifest::from_observed(
                    &resolved.set,
                    want,
                    resolved.externals.clone(),
                    resolved.env.clone(),
                )
                .unwrap();
                let mut sorted: Vec<&InputEntry> = got.iter().collect();
                sorted.reverse();
                assert_eq!(
                    InputManifest::root_of(sorted, &resolved.externals, &resolved.env),
                    manifest.root()
                );
            }
        };
    let cache = CheckoutCache::new(&r.root);
    let idx = descriptors[0].resolve_indices(&shape, &tables).unwrap();
    let seen = ShapeObservations::new(shape.entries.len());
    let observed = seen.observe(&shape.entries, &idx.set, &cache, &[]).unwrap();
    assert_eq!(
        InputManifest::root_of(
            observed.iter().map(|e| &**e).collect(),
            &idx.externals,
            &idx.env
        ),
        m.root(),
        "nothing changed since m was captured"
    );
    for order in [[0, 1, 2, 3], [3, 2, 1, 0], [1, 0, 3, 2]] {
        let seen = ShapeObservations::new(shape.entries.len());
        same(&cache, &seen, &order, &[]);
        same(&cache, &seen, &order, &[]);
    }
    // The listing of `build` differs between m (target left out) and the
    // unit that lists it whole, through the same observations.
    let seen = ShapeObservations::new(shape.entries.len());
    let build = |u: usize| -> InputEntry {
        let idx = descriptors[u].resolve_indices(&shape, &tables).unwrap();
        seen.observe(&shape.entries, &idx.set, &cache, &[])
            .unwrap()
            .into_iter()
            .find(|e| e.path.as_str() == "build")
            .unwrap()
            .into_owned()
    };
    let (whole, without_target) = (build(1), build(0));
    assert_eq!((whole.kind, whole.size), (EntryKind::DirListing, 2));
    assert_eq!(
        (without_target.kind, without_target.size),
        (EntryKind::DirListing, 1)
    );

    // A git-ignored child of the listed directory, left out or not.
    r.write("build/ignored.log", "x\n");
    let cache = CheckoutCache::new(&r.root);
    let seen = ShapeObservations::new(shape.entries.len());
    same(&cache, &seen, &[0, 1, 2, 3], &[]);
    same(&cache, &seen, &[0, 1, 2, 3], &[rp("build/ignored.log")]);
    r.rm("build/ignored.log");

    // Sets that cannot be observed fail every time with observe's error:
    // an autoload marker without a parent directory (the autoload index
    // cannot be made, before any entry is observed) and a lookup whose path
    // is not `.vci-autoload/<name>` (one entry cannot be observed).
    let se = |path: RepoPath, kind: EntryKind| ShapeEntry {
        path,
        kind,
        exec: false,
    };
    let bad = Shape {
        entries: vec![
            se(RepoPath::root(), EntryKind::AutoloadDir),
            se(rp("app/models/.vci-autoload"), EntryKind::AutoloadDir),
            se(rp("src/a.rb"), EntryKind::File),
            se(rp("src/not/a/lookup"), EntryKind::AutoloadMiss),
        ],
        groups: vec![],
    };
    let seen = ShapeObservations::new(bad.entries.len());
    for idx in [vec![0, 2], vec![1, 2, 3], vec![2, 3], vec![2]] {
        for _ in 0..2 {
            let set: Vec<ShapeEntry> = idx.iter().map(|&i| bad.entries[i].clone()).collect();
            let want = InputManifest::observe(&set, &cache, &[]).map_err(|e| e.to_string());
            let got = seen
                .observe(&bad.entries, &idx, &cache, &[])
                .map(|v| v.into_iter().map(|e| e.into_owned()).collect::<Vec<_>>())
                .map_err(|e| e.to_string());
            assert_eq!(got, want, "{idx:?}");
            assert_eq!(want.is_err(), idx != [2], "{idx:?}: {want:?}");
        }
    }
}

/// [`Descriptor::resolve_indices`] fails where [`Descriptor::resolve`]
/// does, with the same error: an index past the shape, an own entry the
/// group has, a group the shape lacks.
#[test]
fn resolve_indices_fails_as_resolve_does() {
    let (r, obs) = every_kind_repo();
    let env = env_of(&[("TZ", "UTC")]);
    let m = every_kind_manifest(&r, &obs, &env);
    let other = capture(&r.root, &[read("src/a.rb"), read("src/b.rb")]);
    let waived: Vec<String> = vec![];
    let units = [
        UnitInputs {
            header: 0,
            group: Some(""),
            manifest: &m,
            waived: &waived,
        },
        UnitInputs {
            header: 0,
            group: Some(""),
            manifest: &other,
            waived: &waived,
        },
    ];
    let run = Run::build(&units).unwrap();
    let shape = Shape::decode(&run.shape.bytes).unwrap();
    let tables = Tables::decode(&run.tables[0].bytes).unwrap();
    let d = Descriptor::decode(&run.units[0].descriptor.encode(&tables).unwrap(), &tables).unwrap();
    let g = d.group.expect("a group");
    let both = |d: &Descriptor| {
        (
            d.resolve(&shape, &tables)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            d.resolve_indices(&shape, &tables)
                .map(|_| ())
                .map_err(|e| e.to_string()),
        )
    };
    let mut past = d.clone();
    past.own.push(shape.entries.len() + 3);
    let mut overlap = d.clone();
    overlap.own.push(shape.groups[g as usize][0]);
    overlap.own.sort_unstable();
    let mut no_group = d.clone();
    no_group.group = Some(g + 1);
    for bad in [past, overlap, no_group] {
        let (a, b) = both(&bad);
        assert!(a.is_err(), "{bad:?}");
        assert_eq!(a, b);
    }
    assert_eq!(both(&d), (Ok(()), Ok(())));
}

/// STORE-V2 section 1.6 (end) and section 6 M1: the ten store-side
/// mutations the security review's harness ran
/// (the design security review's attack run, unit #896: docs/design/STORE-V2.md section 4), here on a
/// run of two units over `every_kind_repo` whose objects go through
/// `Run::build`, the encoders and the decoders, and whose descriptor is
/// resolved and observed at HEAD through the `CheckoutCache`. Each
/// mutation of the decoded shape, tables or descriptor either fails a
/// decoder rule or gives an observed manifest whose `root()` is not the
/// signed one. A file's kind and exec bit come from HEAD, never from the
/// shape's label, so the exec mutation is run with the change at HEAD it
/// would hide (and shown to change nothing without it).
#[test]
fn the_security_harness_mutations_each_move_the_root_or_fail_a_decoder_rule() {
    let (r, obs) = every_kind_repo();
    let env = env_of(&[("TZ", "UTC")]);
    let m = every_kind_manifest(&r, &obs, &env);
    let signed = m.root();
    // Another unit of the run, reading a file this one does not.
    let other = capture(&r.root, &[read("src/b.rb")]);
    let waived: Vec<String> = vec![];
    let units = [
        UnitInputs {
            header: 0,
            group: None,
            manifest: &m,
            waived: &waived,
        },
        UnitInputs {
            header: 0,
            group: None,
            manifest: &other,
            waived: &waived,
        },
    ];
    let run = Run::build(&units).unwrap();
    let shape = Shape::decode(&run.shape.bytes).unwrap();
    let tables = Tables::decode(&run.tables[0].bytes).unwrap();
    let d = Descriptor::decode(&run.units[0].descriptor.encode(&tables).unwrap(), &tables).unwrap();
    assert_eq!(d.group, None);
    let cache = CheckoutCache::new(&r.root);

    // The plan's path over store objects: every object through its encoder
    // and decoder (so a mutation the decoders refuse stops here), the
    // descriptor resolved, the set observed at HEAD, the root compared.
    let root_of = |shape: &Shape,
                   tables: &Tables,
                   d: &Descriptor,
                   cache: &CheckoutCache|
     -> Result<String, DecodeError> {
        let shape = Shape::decode(&shape.encode().unwrap())?;
        let tables = Tables::decode(&tables.encode().unwrap())?;
        let d = Descriptor::decode(&d.encode(&tables).unwrap(), &tables)?;
        let resolved = d.resolve(&shape, &tables)?;
        let observed = InputManifest::observe(&resolved.set, cache, &[]).unwrap();
        Ok(
            InputManifest::from_observed(&resolved.set, observed, resolved.externals, resolved.env)
                .unwrap()
                .root(),
        )
    };
    assert_eq!(root_of(&shape, &tables, &d, &cache).unwrap(), signed);
    let index = |path: &str, kind: EntryKind| {
        shape
            .entries
            .iter()
            .position(|e| e.path.as_str() == path && e.kind == kind)
            .unwrap_or_else(|| panic!("{path} {kind:?} in the shape"))
    };
    let a_rb = index("src/a.rb", EntryKind::File);
    let b_rb = index("src/b.rb", EntryKind::File);
    assert!(d.own.contains(&a_rb) && !d.own.contains(&b_rb));
    // A shape row added at its sorted place, referenced by the descriptor.
    let with_row = |shape: &Shape, d: &Descriptor, e: ShapeEntry| -> (Shape, Descriptor) {
        let mut s = shape.clone();
        let pos = s.entries.partition_point(|x| *x < e);
        s.entries.insert(pos, e);
        let mut x = d.clone();
        x.own = x
            .own
            .iter()
            .map(|&i| if i >= pos { i + 1 } else { i })
            .collect();
        x.own.push(pos);
        x.own.sort_unstable();
        (s, x)
    };
    let se = |path: &str, kind: EntryKind, exec: bool| ShapeEntry {
        path: rp(path),
        kind,
        exec,
    };

    // 1. Shape kind relabel d -> t on a listed directory: observed type-only.
    let mut s = shape.clone();
    s.entries[index("build", EntryKind::DirListing)].kind = EntryKind::Dir;
    assert_ne!(
        root_of(&s, &tables, &d, &cache).unwrap(),
        signed,
        "kind relabel"
    );

    // 2. Descriptor index swapped to another unit's path of the same kind.
    let mut x = d.clone();
    x.own = x
        .own
        .iter()
        .map(|&i| if i == a_rb { b_rb } else { i })
        .collect();
    x.own.sort_unstable();
    assert_ne!(
        root_of(&shape, &tables, &x, &cache).unwrap(),
        signed,
        "index swap"
    );

    // 3. An own entry omitted.
    let mut x = d.clone();
    x.own.retain(|&i| i != a_rb);
    assert_ne!(
        root_of(&shape, &tables, &x, &cache).unwrap(),
        signed,
        "omitted entry"
    );

    // 4. An env (idx, hash) override changed (TZ is the set name).
    let tz = tables.env_names.iter().position(|k| k == "TZ").unwrap();
    assert_eq!(d.env_values.len(), 1);
    assert_eq!(d.env_values[0].0, tz);
    let mut x = d.clone();
    x.env_values[0].1 = [7; 32];
    assert_ne!(
        root_of(&shape, &tables, &x, &cache).unwrap(),
        signed,
        "env override changed"
    );

    // 5. An env bitmap bit cleared: a read name dropped (HOME, unset) moves
    // the root; the set name's bit cleared with its override kept is a
    // decoder rule (section 1.6 rule 4), at decode and at resolve.
    let home = tables.env_names.iter().position(|k| k == "HOME").unwrap();
    let mut x = d.clone();
    x.env_read.retain(|&i| i != home);
    assert_ne!(
        root_of(&shape, &tables, &x, &cache).unwrap(),
        signed,
        "env bit cleared"
    );
    let mut x = d.clone();
    x.env_read.retain(|&i| i != tz);
    let bytes = x.encode(&tables).unwrap();
    assert_eq!(
        Descriptor::decode(&bytes, &tables),
        Err(DecodeError::EnvOverride("the name's bitmap bit is clear"))
    );
    assert_eq!(
        x.resolve(&shape, &tables),
        Err(DecodeError::EnvOverride("the name's bitmap bit is clear"))
    );

    // 6. An externals pair changed in the tables, and the bit cleared.
    let mut t = tables.clone();
    t.externals[0].version = "8.1.4".into();
    assert_ne!(
        root_of(&shape, &t, &d, &cache).unwrap(),
        signed,
        "externals pair changed"
    );
    let mut x = d.clone();
    x.externals.clear();
    assert_ne!(
        root_of(&shape, &tables, &x, &cache).unwrap(),
        signed,
        "externals bit cleared"
    );

    // 7. An x row added under a listed d: the listing is observed without
    // the child and the exclusion itself is an entry.
    let (s, x) = with_row(&shape, &d, se("build/keep.txt", EntryKind::Excluded, false));
    assert_ne!(
        root_of(&s, &tables, &x, &cache).unwrap(),
        signed,
        "x under a d"
    );

    // 8. The exec bit: the observer reports HEAD's mode, so the shape's bit
    // alone changes nothing on an unchanged file, and the change at HEAD
    // it would hide moves the root whatever the shape says.
    #[cfg(unix)]
    {
        let mut s = shape.clone();
        let run_i = index("bin/run", EntryKind::File);
        assert!(s.entries[run_i].exec);
        s.entries[run_i].exec = false;
        assert_eq!(root_of(&s, &tables, &d, &cache).unwrap(), signed);
        r.chmod("bin/run", 0o644);
        let changed = CheckoutCache::new(&r.root);
        assert_ne!(
            root_of(&s, &tables, &d, &changed).unwrap(),
            signed,
            "exec bit flipped"
        );
        assert_ne!(root_of(&shape, &tables, &d, &changed).unwrap(), signed);
        r.chmod("bin/run", 0o755);
        assert_eq!(
            root_of(&shape, &tables, &d, &CheckoutCache::new(&r.root)).unwrap(),
            signed
        );
    }

    // 9. Section confusion: an entry named "externals" with the externals
    // cleared is an absent entry and an empty list, both in the root.
    let (s, mut x) = with_row(&shape, &d, se("externals", EntryKind::Absent, false));
    x.externals.clear();
    assert_ne!(
        root_of(&s, &tables, &x, &cache).unwrap(),
        signed,
        "section confusion"
    );

    // 10. The same path twice through two shape rows (f, 0) and (f, 1), both
    // referenced: two observed entries of one file. An equal row twice is
    // refused by the encoder here and by the decoder in
    // tests/adversarial.rs (shape_entries_duplicated_or_out_of_order).
    let (s, x) = with_row(&shape, &d, se("src/a.rb", EntryKind::File, true));
    assert_ne!(
        root_of(&s, &tables, &x, &cache).unwrap(),
        signed,
        "duplicate rows"
    );
    let (s, _) = with_row(&shape, &d, se("src/a.rb", EntryKind::File, false));
    assert_eq!(s.encode(), Err(EncodeError::Unsorted("shape entries")));
}

/// The observation must follow the set it was made from, one entry per
/// element in order; anything else is a caller's error, never a manifest
/// whose root could match.
#[test]
fn from_observed_requires_the_observation_to_follow_the_set() {
    let m = golden_manifest();
    let set = ResolvedManifest::of(&m).set;
    let mut sorted = m.entries.clone();
    sorted.sort();
    let ok = InputManifest::from_observed(&set, sorted.clone(), m.externals.clone(), m.env.clone())
        .unwrap();
    assert_eq!(ok.root(), m.root());
    assert_eq!(ok.entries, sorted);
    // Unsorted observed entries are sorted into the manifest.
    let mut rev = sorted.clone();
    rev.reverse();
    let mut set_rev = set.clone();
    set_rev.reverse();
    let ok =
        InputManifest::from_observed(&set_rev, rev, m.externals.clone(), m.env.clone()).unwrap();
    assert_eq!(ok.entries, sorted);
    // One entry short.
    let e = InputManifest::from_observed(&set, sorted[1..].to_vec(), vec![], vec![]).unwrap_err();
    assert!(matches!(e, ManifestError::Observed(_)), "{e}");
    // Another path at an index.
    let mut swapped = sorted.clone();
    swapped.swap(0, 1);
    let e = InputManifest::from_observed(&set, swapped, vec![], vec![]).unwrap_err();
    assert!(
        matches!(&e, ManifestError::Observed(s) if s.contains("bin/run.sh") && s.contains("a.txt")),
        "{e}"
    );
    // The kind may differ (HEAD's kind is what was found): no error, the
    // root decides.
    let mut other_kind = sorted.clone();
    other_kind[0].kind = EntryKind::Absent;
    let ok = InputManifest::from_observed(&set, other_kind, vec![], vec![]).unwrap();
    assert_ne!(ok.root(), m.root());
}
