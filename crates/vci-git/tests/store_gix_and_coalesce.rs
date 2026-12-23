//! Regression tests for in-process `gix` reads and coalesced protocol v2 cold
//! partial-clone fetches in `git-meta`.

use std::path::Path;
use std::process::Command;

use camino::Utf8Path;
use vci_git::{AttestStore, Repo};

const SIGNER: &str = "0123456789abcdef";
const KEY1: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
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

fn has_object(dir: &Path, oid: &str) -> bool {
    Command::new("git")
        .current_dir(dir)
        .env("GIT_NO_LAZY_FETCH", "1")
        .args(["cat-file", "-e", oid])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn open_repo(dir: &Path) -> Repo {
    Repo::discover(Utf8Path::from_path(dir).unwrap()).unwrap()
}

fn seed_code_repo(bare: &Path, seed: &Path) {
    git(bare, &["init", "--bare", "-q"]);
    git(bare, &["config", "uploadpack.allowFilter", "true"]);
    git(bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
    git(seed, &["init", "-q", "-b", "main"]);
    git(seed, &["config", "user.name", "test"]);
    git(seed, &["config", "user.email", "test@example.com"]);
    std::fs::write(seed.join("README.md"), "hello\n").unwrap();
    git(seed, &["add", "."]);
    git(seed, &["commit", "-q", "-m", "init"]);
    git(seed, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git(seed, &["push", "-q", "-u", "origin", "main"]);
    git(bare, &["symbolic-ref", "HEAD", "refs/heads/main"]);
}

#[test]
fn cold_partial_fetch_coalesces_commits_tip_tree_and_tombstones() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let seed = tmp.path().join("seed");
    let fresh = tmp.path().join("fresh");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    seed_code_repo(&bare, &seed);

    let seed_repo = open_repo(&seed);
    let seed_store = AttestStore::new(&seed_repo);

    // Commit 1 on refs/meta/main
    seed_store
        .put("tests/a.test.ts", SIGNER, KEY1, br#"{"v":1,"a":1}"#)
        .unwrap();
    let env_b = seed_store
        .put("tests/b.test.ts", SIGNER, KEY1, br#"{"v":1,"b":1}"#)
        .unwrap();
    seed_store.push(Some("origin")).unwrap();
    let tip1 = git(&bare, &["rev-parse", "refs/meta/main"]);
    let tip1_tree = git(&bare, &["rev-parse", &format!("{tip1}^{{tree}}")]);

    // Commit 2: add another attestation and delete b (creating a tombstone).
    std::thread::sleep(std::time::Duration::from_millis(20));
    seed_store
        .put("tests/c.test.ts", SIGNER, KEY1, br#"{"v":1,"c":1}"#)
        .unwrap();
    seed_store.remove_envelopes(vec![env_b]).unwrap();
    seed_store.push(Some("origin")).unwrap();
    let tip2 = git(&bare, &["rev-parse", "refs/meta/main"]);
    let tip2_tree = git(&bare, &["rev-parse", &format!("{tip2}^{{tree}}")]);
    assert_ne!(tip1_tree, tip2_tree);

    let listing = git(&bare, &["ls-tree", "-r", &tip2]);
    let value_oids: Vec<String> = listing
        .lines()
        .filter(|l| l.ends_with("/__value"))
        .map(|l| l.split_whitespace().nth(2).unwrap().to_owned())
        .collect();
    let tomb_oids: Vec<String> = listing
        .lines()
        .filter(|l| l.contains("/__tombstones/") && l.ends_with("/__deleted"))
        .map(|l| l.split_whitespace().nth(2).unwrap().to_owned())
        .collect();
    assert_eq!(value_oids.len(), 2, "{listing}");
    assert_eq!(tomb_oids.len(), 1, "{listing}");

    // Fresh partial clone: cold `fetch` coalesces ls-refs + tip tree + commits + tombstones.
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--filter=blob:none",
            bare.to_str().unwrap(),
            fresh.to_str().unwrap(),
        ],
    );
    let fresh_repo = open_repo(&fresh);
    let fresh_store = AttestStore::new(&fresh_repo);
    let out = fresh_store.fetch(Some("origin")).unwrap();
    assert!(out.found);

    // Never shallow, full commit chain present, tip tree present, old tree & value blobs NOT downloaded, tombstones present.
    assert!(!fresh.join(".git/shallow").exists());
    assert_eq!(
        git(&fresh, &["rev-parse", "--is-shallow-repository"]),
        "false"
    );
    assert_eq!(
        git(&fresh, &["rev-list", "--count", "refs/meta/remotes/main"]),
        git(&bare, &["rev-list", "--count", "refs/meta/main"])
    );
    assert!(has_object(&fresh, &tip2_tree), "tip tree must be local");
    assert!(
        !has_object(&fresh, &tip1_tree),
        "old commit tree must not be downloaded"
    );
    for oid in &value_oids {
        assert!(
            !has_object(&fresh, oid),
            "value blob {oid} must remain promised"
        );
    }
    for oid in &tomb_oids {
        assert!(
            has_object(&fresh, oid),
            "tombstone blob {oid} must be local"
        );
    }

    // Repository integrity checks pass.
    git(&fresh, &["fsck", "--connectivity-only"]);

    // On-demand hydration of promised values works and returns exact envelopes.
    fresh_store
        .hydrate_units(["tests/a.test.ts", "tests/c.test.ts"])
        .unwrap();
    let reader = fresh_store.reader().unwrap();
    let a = reader.candidates("tests/a.test.ts").unwrap();
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].bytes, br#"{"v":1,"a":1}"#);
    let b = reader.candidates("tests/b.test.ts").unwrap();
    assert!(b.is_empty(), "deleted key b must stay deleted");
}

#[test]
fn cold_partial_fetch_single_commit_and_missing_ref_and_tree_filter_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin with spaces.git");
    let seed = tmp.path().join("seed");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    seed_code_repo(&bare, &seed);

    // 1. Missing remote ref before any push: clean MissingRef outcome.
    let c_empty = tmp.path().join("c_empty");
    let file_url = format!("file://{}", bare.to_str().unwrap().replace(' ', "%20"));
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--filter=blob:none",
            &file_url,
            c_empty.to_str().unwrap(),
        ],
    );
    let r_empty = open_repo(&c_empty);
    let out_empty = AttestStore::new(&r_empty).fetch(Some("origin")).unwrap();
    assert!(!out_empty.found);

    // 2. Single-commit history (0 parents): skips tree:0 command cleanly.
    let seed_repo = open_repo(&seed);
    let seed_store = AttestStore::new(&seed_repo);
    seed_store
        .put(
            "tests/only.test.ts",
            SIGNER,
            KEY1,
            br#"{"v":1,"only":true}"#,
        )
        .unwrap();
    seed_store.push(Some("origin")).unwrap();

    let c_single = tmp.path().join("c_single");
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--filter=blob:none",
            &file_url,
            c_single.to_str().unwrap(),
        ],
    );
    let r_single = open_repo(&c_single);
    let s_single = AttestStore::new(&r_single);
    let out_single = s_single.fetch(Some("origin")).unwrap();
    assert!(out_single.found);
    assert!(!c_single.join(".git/shallow").exists());
    assert_eq!(
        git(
            &c_single,
            &["rev-list", "--count", "refs/meta/remotes/main"]
        ),
        "1"
    );

    // 3. Multi-commit history when server refuses tree filters (`uploadpackfilter.tree.allow = false`):
    // falls back to `git fetch --filter=blob:none` cleanly.
    seed_store
        .put(
            "tests/second.test.ts",
            SIGNER,
            KEY1,
            br#"{"v":1,"two":true}"#,
        )
        .unwrap();
    seed_store.push(Some("origin")).unwrap();
    git(&bare, &["config", "uploadpackfilter.tree.allow", "false"]);

    let c_notree = tmp.path().join("c_notree");
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--filter=blob:none",
            bare.to_str().unwrap(),
            c_notree.to_str().unwrap(),
        ],
    );
    let r_notree = open_repo(&c_notree);
    let out_notree = AttestStore::new(&r_notree).fetch(Some("origin")).unwrap();
    assert!(out_notree.found);
    assert_eq!(
        git(
            &c_notree,
            &["rev-list", "--count", "refs/meta/remotes/main"]
        ),
        "2"
    );

    // 4. Non-partial server (`uploadpack.allowFilter = false`): single full pack works cleanly.
    git(&bare, &["config", "uploadpack.allowFilter", "false"]);
    let c_full = tmp.path().join("c_full");
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            bare.to_str().unwrap(),
            c_full.to_str().unwrap(),
        ],
    );
    let r_full = open_repo(&c_full);
    let out_full = AttestStore::new(&r_full).fetch(Some("origin")).unwrap();
    assert!(out_full.found);
    assert_eq!(
        git(&c_full, &["rev-list", "--count", "refs/meta/remotes/main"]),
        "2"
    );
}
