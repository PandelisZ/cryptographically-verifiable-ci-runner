//! Integration tests for Post-`v117` Optimization Target #3 (`vci-git`):
//! unified repo-scoped `GitDirInfo` / `REPO_SCOPE` / `GLOBAL_RO_SCOPES` /
//! `DirectPackOdb` cache invalidation across:
//! 1. `HEAD` mutation (commit, branch switch, detached `HEAD`, `merge_base`),
//! 2. linked worktree `commondir` resolution, independent `HEAD`s, and
//!    worktree removal/recreation at the same path,
//! 3. `objects/info/alternates` create / remove on both read and `AttestStore`
//!    push/fetch paths (`DirectPackOdb` fail-closed fallback),
//! 4. `refs/meta/main` updates across two clones (cold hydrate, pack-v2 push
//!    over 40 objects, diverged push, `GLOBAL_MISSING_DB` invalidation, zero-WAL
//!    & `git fsck` parity),
//! 5. `vci-memo.v1` missing / populated / removed / updated invalidation
//!    across active `RoScope` / `GitMetaStore` sessions.

mod common;

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use camino::Utf8Path;
use tempfile::TempDir;
use vci_git::{AttestStore, GitMetaStore, PushStatus, Repo};
use vci_store::{AttestationStore as _, KeyHint};

use common::{git, utf8, write};

const SIGNER: &str = "0123456789abcdef";

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn hex64(n: usize) -> String {
    format!("{n:064x}")
}

fn open_repo(dir: &Utf8Path) -> Repo {
    Repo::discover(dir).expect("discover repo")
}

fn configure_meta_remote(clone: &Utf8Path, bare: &Utf8Path) {
    git(clone, &["config", "user.name", "Test"]);
    git(clone, &["config", "user.email", "test@example.com"]);
    git(clone, &["config", "remote.origin.url", bare.as_str()]);
    git(clone, &["config", "remote.origin.meta", "true"]);
    git(
        clone,
        &[
            "config",
            "remote.origin.fetch",
            "+refs/meta/main:refs/meta/remotes/main",
        ],
    );
}

fn seed_bare_with_two_clones(
    tmp: &TempDir,
) -> (
    camino::Utf8PathBuf,
    camino::Utf8PathBuf,
    camino::Utf8PathBuf,
) {
    let base = utf8(tmp);
    let bare = base.join("remote.bare");
    let seed = base.join("seed");
    let a = base.join("clone-a");
    let b = base.join("clone-b");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    git(&bare, &["init", "--bare", "-q"]);
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);

    git(&seed, &["init", "-q", "-b", "main"]);
    write(&seed, "a.txt", "alpha\n");
    git(&seed, &["add", "a.txt"]);
    git(&seed, &["commit", "-q", "-m", "initial"]);
    git(&seed, &["push", "-q", bare.as_str(), "main"]);

    git(&base, &["clone", "-q", bare.as_str(), a.as_str()]);
    git(&base, &["clone", "-q", bare.as_str(), b.as_str()]);
    configure_meta_remote(&a, &bare);
    configure_meta_remote(&b, &bare);
    (bare, a, b)
}

#[test]
fn head_change_commit_branch_switch_and_detach_invalidates_cache() {
    let tmp = TempDir::new().unwrap();
    let root = utf8(&tmp);
    git(&root, &["init", "-q", "-b", "main"]);
    write(&root, "f.txt", "v1\n");
    git(&root, &["add", "f.txt"]);
    git(&root, &["commit", "-q", "-m", "c1"]);
    let c1 = git(&root, &["rev-parse", "HEAD"]);

    let repo = open_repo(&root);
    assert_eq!(repo.head_commit().unwrap(), c1);
    assert_eq!(
        repo.show_file(&c1, "f.txt").unwrap().as_deref(),
        Some(b"v1\n".as_slice())
    );

    // Advance HEAD on `main`.
    write(&root, "f.txt", "v2\n");
    git(&root, &["commit", "-q", "-am", "c2"]);
    let c2 = git(&root, &["rev-parse", "HEAD"]);
    assert_ne!(c1, c2);
    assert_eq!(repo.head_commit().unwrap(), c2);
    assert_eq!(repo.merge_base(&c1, &c2).unwrap(), c1);
    assert_eq!(
        repo.show_file(&c2, "f.txt").unwrap().as_deref(),
        Some(b"v2\n".as_slice())
    );

    // Switch to a new branch diverging from `c1`.
    git(&root, &["checkout", "-q", "-b", "feature", &c1]);
    write(&root, "f.txt", "feat\n");
    git(&root, &["commit", "-q", "-am", "c3"]);
    let c3 = git(&root, &["rev-parse", "HEAD"]);
    assert_eq!(repo.head_commit().unwrap(), c3);
    assert_eq!(repo.merge_base(&c2, &c3).unwrap(), c1);
    assert_eq!(
        repo.show_file(&c3, "f.txt").unwrap().as_deref(),
        Some(b"feat\n".as_slice())
    );

    // Detach HEAD back to `c1`, then reattach to `main`.
    git(&root, &["checkout", "-q", "--detach", &c1]);
    assert_eq!(repo.head_commit().unwrap(), c1);
    git(&root, &["checkout", "-q", "main"]);
    assert_eq!(repo.head_commit().unwrap(), c2);
}

#[test]
fn linked_worktree_commondir_and_independent_head_invalidation() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let main_dir = base.join("main-repo");
    let wt_dir = base.join("linked-wt");
    std::fs::create_dir_all(&main_dir).unwrap();
    git(&main_dir, &["init", "-q", "-b", "main"]);
    write(&main_dir, "x.txt", "base\n");
    git(&main_dir, &["add", "x.txt"]);
    git(&main_dir, &["commit", "-q", "-m", "base"]);
    let c1 = git(&main_dir, &["rev-parse", "HEAD"]);

    git(
        &main_dir,
        &["worktree", "add", "-q", "-b", "wt-branch", wt_dir.as_str()],
    );

    let main_repo = open_repo(&main_dir);
    let wt_repo = open_repo(&wt_dir);
    assert_ne!(
        main_repo.git_dir().unwrap(),
        wt_repo.git_dir().unwrap(),
        "linked worktree must have its own git_dir"
    );
    assert_eq!(
        main_repo.common_git_dir().unwrap(),
        wt_repo.common_git_dir().unwrap(),
        "linked worktree must resolve commondir to main common_dir"
    );
    assert_eq!(main_repo.head_commit().unwrap(), c1);
    assert_eq!(wt_repo.head_commit().unwrap(), c1);

    // Commit in linked worktree: only `wt_repo` HEAD moves, `main_repo` stays at `c1`.
    write(&wt_dir, "x.txt", "wt-v2\n");
    git(&wt_dir, &["commit", "-q", "-am", "wt commit"]);
    let c_wt = git(&wt_dir, &["rev-parse", "HEAD"]);
    assert_ne!(c_wt, c1);
    assert_eq!(wt_repo.head_commit().unwrap(), c_wt);
    assert_eq!(main_repo.head_commit().unwrap(), c1);
    assert_eq!(main_repo.merge_base(&c1, &c_wt).unwrap(), c1);

    // Remove linked worktree and recreate at the exact same path on a different branch.
    git(
        &main_dir,
        &["worktree", "remove", "--force", wt_dir.as_str()],
    );
    write(&main_dir, "x.txt", "main-v2\n");
    git(&main_dir, &["commit", "-q", "-am", "main commit"]);
    let c_main2 = git(&main_dir, &["rev-parse", "HEAD"]);
    git(
        &main_dir,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "wt-branch-2",
            wt_dir.as_str(),
        ],
    );

    let wt_repo2 = open_repo(&wt_dir);
    assert_eq!(wt_repo2.head_commit().unwrap(), c_main2);
    assert_eq!(main_repo.head_commit().unwrap(), c_main2);
    assert_eq!(
        wt_repo2.common_git_dir().unwrap(),
        main_repo.common_git_dir().unwrap()
    );
}

#[test]
fn alternates_mutation_invalidates_direct_pack_odb_and_push_path() {
    let tmp = TempDir::new().unwrap();
    let (bare, clone_a, _clone_b) = seed_bare_with_two_clones(&tmp);
    let base = utf8(&tmp);

    // External repo whose objects are only reachable when `objects/info/alternates` points to it.
    let alt_dir = base.join("alt-ext");
    std::fs::create_dir_all(&alt_dir).unwrap();
    git(&alt_dir, &["init", "-q", "-b", "main"]);
    write(&alt_dir, "ext.txt", "external-payload\n");
    git(&alt_dir, &["add", "ext.txt"]);
    git(&alt_dir, &["commit", "-q", "-m", "ext"]);
    let ext_commit = git(&alt_dir, &["rev-parse", "HEAD"]);

    let repo = open_repo(&clone_a);
    assert!(!repo.has_object(&ext_commit).unwrap());

    let hint = KeyHint {
        issued: now_unix(),
        tree: None,
    };
    let store = AttestStore::new(&repo);
    store
        .put_hinted("alt/test", SIGNER, &hex64(1), Some(&hint), b"{\"v\":1}")
        .unwrap();
    let out1 = store.push(Some("origin")).unwrap();
    assert_eq!(out1.status, PushStatus::Pushed);

    // Add `objects/info/alternates` pointing to `alt_dir/.git/objects`.
    let alt_file = clone_a.join(".git/objects/info/alternates");
    std::fs::create_dir_all(alt_file.parent().unwrap()).unwrap();
    std::fs::write(&alt_file, format!("{alt_dir}/.git/objects\n")).unwrap();
    assert!(
        repo.has_object(&ext_commit).unwrap(),
        "alternates addition must be observed immediately"
    );

    // Push again while alternates are active (must fail closed to fallback path and succeed).
    store
        .put_hinted("alt/test", SIGNER, &hex64(2), Some(&hint), b"{\"v\":2}")
        .unwrap();
    let out2 = store.push(Some("origin")).unwrap();
    assert_eq!(out2.status, PushStatus::Pushed);

    // Remove alternates and verify immediate invalidation + fast path works again.
    std::fs::remove_file(&alt_file).unwrap();
    assert!(
        !repo.has_object(&ext_commit).unwrap(),
        "alternates removal must be observed immediately"
    );
    store
        .put_hinted("alt/test", SIGNER, &hex64(3), Some(&hint), b"{\"v\":3}")
        .unwrap();
    let out3 = store.push(Some("origin")).unwrap();
    assert_eq!(out3.status, PushStatus::Pushed);

    git(&bare, &["fsck", "--full", "--no-dangling"]);
}

#[test]
fn refs_meta_main_update_pack_v2_and_diverged_push_invalidate_caches() {
    let tmp = TempDir::new().unwrap();
    let (bare, clone_a, clone_b) = seed_bare_with_two_clones(&tmp);

    let repo_a = open_repo(&clone_a);
    let repo_b = open_repo(&clone_b);
    let store_a = AttestStore::new(&repo_a);
    let store_b = AttestStore::new(&repo_b);

    // Clone B probes before DB exists (warms `GLOBAL_MISSING_DB`).
    assert!(store_b.list(Some("batch/0000")).unwrap().is_empty());

    let hint = KeyHint {
        issued: now_unix(),
        tree: None,
    };

    // Clone A writes 60 entries (> MIN_OBJECTS_FOR_PACK=40) and pushes pack-v2 via DirectPackOdb.
    {
        let g = store_a.batch().unwrap();
        for i in 0..60 {
            let body = format!("{{\"i\":{i}}}");
            store_a
                .put_hinted(
                    &format!("batch/{i:04}"),
                    SIGNER,
                    &hex64(100 + i),
                    Some(&hint),
                    body.as_bytes(),
                )
                .unwrap();
        }
        let _ = g.finish().unwrap();
    }
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // Clone B fetches and hydrates; must immediately see all 60 entries (`GLOBAL_MISSING_DB` invalidated).
    store_b.fetch(Some("origin")).unwrap();
    let hyd_b = store_b
        .hydrate_units(["batch/0000", "batch/0029", "batch/0059"])
        .unwrap();
    assert_eq!(hyd_b.resolved, 3);
    for i in [0usize, 29, 59] {
        let got = store_b.list(Some(&format!("batch/{i:04}"))).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].bytes, format!("{{\"i\":{i}}}").as_bytes());
    }

    // Diverged update: A and B both write distinct keys concurrently and push.
    store_a
        .put_hinted(
            "div/a",
            SIGNER,
            &hex64(900),
            Some(&hint),
            b"{\"from\":\"a\"}",
        )
        .unwrap();
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    store_b
        .put_hinted(
            "div/b",
            SIGNER,
            &hex64(901),
            Some(&hint),
            b"{\"from\":\"b\"}",
        )
        .unwrap();
    assert_eq!(
        store_b.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // Clone A fetches + hydrates again and must observe B's key alongside its own.
    store_a.fetch(Some("origin")).unwrap();
    let hyd_a = store_a.hydrate_units(["div/b"]).unwrap();
    assert_eq!(hyd_a.resolved, 1);
    let got_b = store_a.list(Some("div/b")).unwrap();
    assert_eq!(got_b.len(), 1);
    assert_eq!(got_b[0].bytes, b"{\"from\":\"b\"}");

    // WAL must be cleanly truncated on both clones and bare remote must pass full fsck.
    for clone in [&clone_a, &clone_b] {
        let wal = clone.join(".git/git-meta.sqlite-wal");
        if wal.exists() {
            assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0);
        }
    }
    git(&bare, &["fsck", "--full", "--no-dangling"]);
}

#[test]
fn memo_file_create_modify_remove_invalidates_ro_scope_memo_cache() {
    let tmp = TempDir::new().unwrap();
    let (_bare, clone_a, _clone_b) = seed_bare_with_two_clones(&tmp);

    let repo = open_repo(&clone_a);
    let head = repo.head_commit().unwrap();
    let tree = repo.tree_of(&head).unwrap();
    let tree16 = &tree[..16];

    // Seed SQLite DB so `GitMetaStore` activates `RoScope` + `RoScopeMemoState`.
    let hint = KeyHint {
        issued: now_unix(),
        tree: Some(tree16.to_owned()),
    };
    {
        let raw = AttestStore::new(&repo);
        raw.put_hinted(
            "cargo/demo",
            SIGNER,
            &hex64(500),
            Some(&hint),
            b"{\"ok\":true}",
        )
        .unwrap();
    }

    let gm = GitMetaStore::new(repo);
    let memo_path = clone_a.join(".git/vci-memo.v1");
    assert!(!memo_path.exists());

    // Repeated reads while memo is absent (hits `RoScopeMemoState::Missing`).
    assert!(gm.passing_on(tree16).is_empty());
    assert!(gm.passing_on(tree16).is_empty());

    // Populate memo through `remember_passing` -> must invalidate `Missing` -> `Trusted`.
    gm.remember_passing(
        tree16,
        &[("cargo/demo".to_owned(), "vci:attestation:k1".to_owned())],
    );
    assert!(memo_path.exists());
    let expected1: BTreeMap<String, String> =
        [("cargo/demo".to_owned(), "vci:attestation:k1".to_owned())]
            .into_iter()
            .collect();
    assert_eq!(gm.passing_on(tree16), expected1);
    assert_eq!(gm.passing_on(tree16), expected1);

    // Update memo with a second unit -> must reflect immediately.
    gm.remember_passing(
        tree16,
        &[("cargo/demo2".to_owned(), "vci:attestation:k2".to_owned())],
    );
    let expected2: BTreeMap<String, String> = [
        ("cargo/demo".to_owned(), "vci:attestation:k1".to_owned()),
        ("cargo/demo2".to_owned(), "vci:attestation:k2".to_owned()),
    ]
    .into_iter()
    .collect();
    assert_eq!(gm.passing_on(tree16), expected2);

    // External corruption after `remember_passing` while `gm` is still alive
    // must fail closed immediately.
    std::fs::write(&memo_path, b"VCIMM1\0\0corrupted").unwrap();
    assert!(gm.passing_on(tree16).is_empty());

    // Drop active RoScope, remove `vci-memo.v1` externally, and open a fresh
    // `GitMetaStore` -> must observe removal immediately.
    drop(gm);
    std::fs::remove_file(&memo_path).unwrap();
    let gm2 = GitMetaStore::new(open_repo(&clone_a));
    assert!(gm2.passing_on(tree16).is_empty());
}

#[test]
fn packed_refs_absent_created_updated_and_removed_invalidates_cache() {
    let tmp = TempDir::new().unwrap();
    let root = utf8(&tmp);
    git(&root, &["init", "-q", "-b", "main"]);
    write(&root, "f.txt", "v1\n");
    git(&root, &["add", "f.txt"]);
    git(&root, &["commit", "-q", "-m", "c1"]);
    let c1 = git(&root, &["rev-parse", "HEAD"]);
    git(&root, &["branch", "topic", &c1]);

    let packed_path = root.join(".git/packed-refs");
    assert!(!packed_path.exists());
    // Backdate `.git` so `settled_dir_stamp` caches `has_packed_refs = false`.
    let _ = std::process::Command::new("touch")
        .args(["-d", "10 seconds ago", root.join(".git").as_str()])
        .status();

    let repo = open_repo(&root);
    // Prime the absent `packed-refs` cache on repeated misses and hits.
    assert!(repo.resolve("refs/heads/does-not-exist").is_err());
    assert!(repo.resolve("refs/heads/does-not-exist").is_err());
    assert_eq!(repo.resolve("refs/heads/topic").unwrap(), c1);

    // Pack refs so `refs/heads/topic` exists ONLY in `packed-refs`.
    git(&root, &["pack-refs", "--all"]);
    assert!(packed_path.exists());
    assert!(!root.join(".git/refs/heads/topic").exists());
    assert_eq!(repo.resolve("refs/heads/topic").unwrap(), c1);
    assert!(repo.resolve("refs/heads/does-not-exist").is_err());

    // Advance `topic` and re-pack: cached `packed-refs` must see the new OID.
    git(&root, &["checkout", "-q", "topic"]);
    write(&root, "f.txt", "v2\n");
    git(&root, &["commit", "-q", "-am", "c2"]);
    let c2 = git(&root, &["rev-parse", "HEAD"]);
    assert_ne!(c1, c2);
    git(&root, &["checkout", "-q", "main"]);
    git(&root, &["pack-refs", "--all"]);
    assert!(!root.join(".git/refs/heads/topic").exists());
    assert_eq!(repo.resolve("refs/heads/topic").unwrap(), c2);

    // Removing `packed-refs` must invalidate the cached packed entry immediately.
    std::fs::remove_file(&packed_path).unwrap();
    assert!(repo.resolve("refs/heads/topic").is_err());
}

#[test]
fn diverged_merge_base_is_ancestor_grafts_and_replace_invalidation() {
    let tmp = TempDir::new().unwrap();
    let root = utf8(&tmp);
    git(&root, &["init", "-q", "-b", "main"]);
    write(&root, "base.txt", "base\n");
    git(&root, &["add", "base.txt"]);
    git(&root, &["commit", "-q", "-m", "base"]);
    let base = git(&root, &["rev-parse", "HEAD"]);

    // Diverged branch `a` (2 commits ahead) and branch `b` (3 commits ahead).
    git(&root, &["checkout", "-q", "-b", "branch-a", &base]);
    write(&root, "a1.txt", "a1\n");
    git(&root, &["add", "a1.txt"]);
    git(&root, &["commit", "-q", "-m", "a1"]);
    let a1 = git(&root, &["rev-parse", "HEAD"]);
    write(&root, "a2.txt", "a2\n");
    git(&root, &["add", "a2.txt"]);
    git(&root, &["commit", "-q", "-m", "a2"]);
    let a2 = git(&root, &["rev-parse", "HEAD"]);

    git(&root, &["checkout", "-q", "-b", "branch-b", &base]);
    write(&root, "b1.txt", "b1\n");
    git(&root, &["add", "b1.txt"]);
    git(&root, &["commit", "-q", "-m", "b1"]);
    let b1 = git(&root, &["rev-parse", "HEAD"]);
    write(&root, "b2.txt", "b2\n");
    git(&root, &["add", "b2.txt"]);
    git(&root, &["commit", "-q", "-m", "b2"]);
    let b2 = git(&root, &["rev-parse", "HEAD"]);

    // Disjoint orphan root.
    git(&root, &["checkout", "-q", "--orphan", "orphan-br"]);
    git(&root, &["rm", "-rfq", "."]);
    write(&root, "o.txt", "orphan\n");
    git(&root, &["add", "o.txt"]);
    git(&root, &["commit", "-q", "-m", "orphan"]);
    let orphan = git(&root, &["rev-parse", "HEAD"]);

    // Criss-cross merge between `a1` and `b1`.
    git(&root, &["checkout", "-q", "-b", "cc-1", &a1]);
    git(&root, &["merge", "-q", "--no-edit", &b1]);
    let cc1 = git(&root, &["rev-parse", "HEAD"]);
    git(&root, &["checkout", "-q", "-b", "cc-2", &b1]);
    git(&root, &["merge", "-q", "--no-edit", &a1]);
    let cc2 = git(&root, &["rev-parse", "HEAD"]);

    // Backdate `.git/info` and `.git/refs` so `settled_dir_stamp` genuinely
    // populates `GIT_DIR_INFO_CACHE` with `has_info_grafts = false` and
    // `has_replace_dir = false`.
    let _ = std::process::Command::new("touch")
        .args([
            "-d",
            "10 seconds ago",
            root.join(".git/info").as_str(),
            root.join(".git/refs").as_str(),
        ])
        .status();

    let repo = open_repo(&root);
    // Warm direct DAG caches.
    assert_eq!(repo.merge_base(&a2, &b2).unwrap(), base);
    assert_eq!(repo.merge_base(&base, &a2).unwrap(), base);
    assert!(repo.merge_base(&a2, &orphan).is_err());
    // Criss-cross must return one of the valid LCAs (`a1` or `b1`), matching git.
    let cc_lca = repo.merge_base(&cc1, &cc2).unwrap();
    assert!(
        cc_lca == a1 || cc_lca == b1,
        "unexpected criss-cross LCA {cc_lca}"
    );

    // Adding `info/grafts` to sever `a2`'s parent must invalidate cached DAG
    // safety immediately so `merge_base(&a2, &b2)` sees the graft.
    let grafts_path = root.join(".git/info/grafts");
    std::fs::create_dir_all(grafts_path.parent().unwrap()).unwrap();
    std::fs::write(&grafts_path, format!("{a2}\n")).unwrap();
    assert!(repo.merge_base(&a2, &b2).is_err());
    std::fs::remove_file(&grafts_path).unwrap();
    assert_eq!(repo.merge_base(&a2, &b2).unwrap(), base);

    // Adding a `refs/replace/<oid>` entry must invalidate cached `has_replace_dir`
    // and fall back cleanly to `git` (which runs with `GIT_NO_REPLACE_OBJECTS=1`).
    let replace_dir = root.join(".git/refs/replace");
    std::fs::create_dir_all(&replace_dir).unwrap();
    std::fs::write(replace_dir.join(&a2), format!("{orphan}\n")).unwrap();
    assert_eq!(repo.merge_base(&a2, &b2).unwrap(), base);
    std::fs::remove_file(replace_dir.join(&a2)).unwrap();
    std::fs::remove_dir(&replace_dir).unwrap();
    assert_eq!(repo.merge_base(&a2, &b2).unwrap(), base);
}

#[test]
fn loose_tree_mutations_and_repack_preserve_direct_pack_odb_coherence() {
    let tmp = TempDir::new().unwrap();
    let (bare, clone_a, clone_b) = seed_bare_with_two_clones(&tmp);

    // Seed initial attestations from clone A and fetch in clone B.
    {
        let repo_a = open_repo(&clone_a);
        let sa = AttestStore::new(&repo_a);
        for i in 0..8 {
            sa.put(
                &format!("unit/init-{i:02}"),
                SIGNER,
                &hex64(10 + i),
                format!(r#"{{"v":{i}}}"#).as_bytes(),
            )
            .unwrap();
        }
        assert_eq!(sa.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    }
    {
        let repo_b = open_repo(&clone_b);
        let sb = AttestStore::new(&repo_b);
        assert!(sb.fetch(Some("origin")).unwrap().found);
    }

    // Unpack all packs in clone A so commits and trees are loose, then perform
    // a diverged push from clone B followed by a diverged loose-tree push from A.
    let pack_dir = clone_a.join(".git/objects/pack");
    if pack_dir.exists() {
        for entry in std::fs::read_dir(&pack_dir).unwrap().flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("pack") {
                let moved = tmp.path().join(p.file_name().unwrap());
                std::fs::rename(&p, &moved).unwrap();
                let idx = p.with_extension("idx");
                if idx.exists() {
                    std::fs::remove_file(&idx).unwrap();
                }
                let pack_bytes = std::fs::read(&moved).unwrap();
                let mut child = std::process::Command::new("git")
                    .current_dir(&clone_a)
                    .arg("unpack-objects")
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .unwrap();
                std::io::Write::write_all(child.stdin.as_mut().unwrap(), &pack_bytes).unwrap();
                assert!(child.wait().unwrap().success());
                std::fs::remove_file(&moved).unwrap();
            }
        }
    }

    {
        let repo_b = open_repo(&clone_b);
        let sb = AttestStore::new(&repo_b);
        sb.put("unit/remote-1", SIGNER, &hex64(200), br#"{"r":1}"#)
            .unwrap();
        assert_eq!(sb.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    }

    let repo_a = open_repo(&clone_a);
    let sa = AttestStore::new(&repo_a);
    for i in 0..6 {
        sa.put(
            &format!("unit/loose-{i:02}"),
            SIGNER,
            &hex64(300 + i),
            format!(r#"{{"l":{i}}}"#).as_bytes(),
        )
        .unwrap();
    }
    assert_eq!(sa.push(Some("origin")).unwrap().status, PushStatus::Pushed);

    // Repack clone A (`git repack -ad`) so all loose objects vanish into a pack,
    // then perform another diverged push cycle using the SAME `Repo` handle.
    git(&clone_a, &["repack", "-adq"]);
    {
        let repo_b = open_repo(&clone_b);
        let sb = AttestStore::new(&repo_b);
        assert!(sb.fetch(Some("origin")).unwrap().found);
        sb.put("unit/remote-2", SIGNER, &hex64(400), br#"{"r":2}"#)
            .unwrap();
        assert_eq!(sb.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    }
    sa.put("unit/post-repack", SIGNER, &hex64(500), br#"{"p":1}"#)
        .unwrap();
    assert_eq!(sa.push(Some("origin")).unwrap().status, PushStatus::Pushed);

    // Verify all keys exist on the bare remote and pass strict `git fsck`.
    git(&bare, &["fsck", "--full", "--no-dangling"]);
    git(&clone_a, &["fsck", "--full", "--no-dangling"]);
    let repo_b = open_repo(&clone_b);
    let sb = AttestStore::new(&repo_b);
    assert!(sb.fetch(Some("origin")).unwrap().found);
    let entries = sb.list(None).unwrap();
    assert_eq!(entries.len(), 8 + 6 + 3);
}

#[test]
fn gitfile_repo_and_cold_missing_db_invalidation() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let wt = base.join("gitfile-wt");
    let separate_gd = base.join("separate.git");
    std::fs::create_dir_all(&wt).unwrap();
    git(
        &wt,
        &[
            "init",
            "-q",
            "-b",
            "main",
            "--separate-git-dir",
            separate_gd.as_str(),
        ],
    );
    assert!(wt.join(".git").is_file());
    write(&wt, "hello.txt", "world\n");
    git(&wt, &["add", "hello.txt"]);
    git(&wt, &["commit", "-q", "-m", "c1"]);
    let c1 = git(&wt, &["rev-parse", "HEAD"]);

    let repo = open_repo(&wt);
    assert_eq!(repo.head_commit().unwrap(), c1);

    // Cold missing `git-meta.sqlite` probes must return empty without error,
    // and writing via `AttestStore` must invalidate the missing-DB cache.
    let store = AttestStore::new(&repo);
    assert!(store.list(None).unwrap().is_empty());
    assert!(store.list(None).unwrap().is_empty());
    store
        .put("unit/gitfile", SIGNER, &hex64(600), br#"{"gf":true}"#)
        .unwrap();
    let list = store.list(None).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].target, "path:unit/gitfile");

    // Advance HEAD & pack refs in the separate gitdir.
    git(&wt, &["branch", "alt", &c1]);
    git(&wt, &["pack-refs", "--all"]);
    write(&wt, "hello.txt", "world2\n");
    git(&wt, &["commit", "-q", "-am", "c2"]);
    let c2 = git(&wt, &["rev-parse", "HEAD"]);
    assert_eq!(repo.head_commit().unwrap(), c2);
    assert_eq!(repo.resolve("refs/heads/alt").unwrap(), c1);
}
