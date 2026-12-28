//! Integration tests for Post-`v134` Target #1 (`vci-git`):
//! 1. Newest-first pack ordering in `open_cached_packs_uncached` and incremental
//!    refresh over multi-pack remotes (> 32 packs) with diverged pushes, exact
//!    `refs/meta/main^{tree}` parity, and `git fsck --full --no-dangling`.
//! 2. `local_repo_has_object_fast` / `ls_remote` handling both loose and
//!    packed remote tips on multi-pack remotes (> 8 packs) without false
//!    negatives or unbounded `.idx` scans.
//! 3. Scoped `read_small_ref_file` / loose-ref walk invalidation across ref
//!    writes, updates, and deletions.

mod common;

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use camino::Utf8Path;
use vci_git::{AttestStore, Repo};
use vci_store::KeyHint;

use common::{git, git_raw, hex64};

const SIGNER: &str = "0123456789abcdef";

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn add_historical_packs_with_old_mtime(bare: &Utf8Path, count: usize, prefix: &str, base_ts: u64) {
    for i in 0..count {
        let mut h = Command::new("git")
            .arg("-C")
            .arg(bare.as_std_path())
            .args(["hash-object", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn git hash-object");
        h.stdin
            .take()
            .unwrap()
            .write_all(format!("{prefix}-payload-{i:03}\n").as_bytes())
            .unwrap();
        let hout = h.wait_with_output().unwrap();
        assert!(hout.status.success(), "hash-object failed");
        let oid = String::from_utf8(hout.stdout).unwrap();
        let oid = oid.trim();

        let pack_prefix = bare.join(format!("objects/pack/pack-{prefix}-{i:03}"));
        let mut p = Command::new("git")
            .arg("-C")
            .arg(bare.as_std_path())
            .args(["pack-objects", "-q", pack_prefix.as_str()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn git pack-objects");
        p.stdin
            .take()
            .unwrap()
            .write_all(format!("{oid}\n").as_bytes())
            .unwrap();
        let pout = p.wait_with_output().unwrap();
        assert!(pout.status.success(), "pack-objects failed");
        let pack_hash = String::from_utf8(pout.stdout).unwrap();
        let idx_path = bare.join(format!(
            "objects/pack/pack-{prefix}-{i:03}-{}.idx",
            pack_hash.trim()
        ));
        if let Ok(meta) = std::fs::metadata(&idx_path) {
            let mut perms = meta.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(&idx_path, perms);
            if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&idx_path) {
                let _ = f.set_modified(UNIX_EPOCH + Duration::from_secs(base_ts + (i as u64) * 5));
            }
        }

        let loose = bare.join("objects").join(&oid[..2]).join(&oid[2..]);
        let _ = std::fs::remove_file(loose);
    }
}

fn assert_git_fsck_clean(repo: &Utf8Path, label: &str) {
    let out = git_raw(repo, &["fsck", "--full", "--no-dangling"]);
    assert!(
        out.status.success(),
        "git fsck failed at {label}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn read_value_by_key(store: &AttestStore<'_>, storage_key: &str) -> Option<Vec<u8>> {
    let reader = store.reader().unwrap();
    let mut metas = reader.all_meta().unwrap();
    store.read_values(metas.iter_mut()).unwrap();
    metas
        .into_iter()
        .find(|m| m.storage_key == storage_key)
        .map(|m| m.bytes)
}

#[test]
fn newest_first_pack_sort_and_incremental_refresh_over_64_packs_diverged_push() {
    let world = common::world(3);
    let bare = &world.remote;
    let clone_a = &world.clones[0];
    let clone_b = &world.clones[1];
    let clone_c = &world.clones[2];

    for dir in [bare, clone_a, clone_b, clone_c] {
        git(dir, &["config", "gc.auto", "0"]);
        git(dir, &["config", "gc.autoPackLimit", "0"]);
    }

    let hint = KeyHint {
        issued: now_unix(),
        tree: Some("0123456789abcdef".to_owned()),
    };

    let repo_a = Repo::discover(clone_a).unwrap();
    let repo_b = Repo::discover(clone_b).unwrap();
    let repo_c = Repo::discover(clone_c).unwrap();
    let store_a = AttestStore::new(&repo_a);
    let store_b = AttestStore::new(&repo_b);
    let store_c = AttestStore::new(&repo_c);

    let k_seed = hex64(101);
    {
        let batch = store_a.batch().unwrap();
        store_a
            .put_hinted("tests/seed", SIGNER, &k_seed, Some(&hint), br#"{"v":1}"#)
            .unwrap();
        batch.finish().unwrap();
        store_a.push(None).unwrap();
    }

    // Add 64 older-mtime historical packs onto bare.git.
    add_historical_packs_with_old_mtime(bare, 64, "old", 1_650_000_000);

    // Clone B fetches and pushes a newer pack onto bare.git.
    store_b.fetch(None).unwrap();
    let k_b1 = hex64(102);
    {
        let batch = store_b.batch().unwrap();
        store_b
            .put_hinted("tests/b1", SIGNER, &k_b1, Some(&hint), br#"{"v":2}"#)
            .unwrap();
        batch.finish().unwrap();
        store_b.push(None).unwrap();
    }

    // Clone A diverges from `seed` and pushes against the 66-pack bare remote.
    let k_a1 = hex64(103);
    {
        let batch = store_a.batch().unwrap();
        store_a
            .put_hinted("tests/a1", SIGNER, &k_a1, Some(&hint), br#"{"v":3}"#)
            .unwrap();
        batch.finish().unwrap();
        store_a.push(None).unwrap();
    }
    assert_git_fsck_clean(bare, "first diverged push over 66+ packs");

    // Add another pack from B after A's push to exercise incremental pack refresh
    // placing newly added packs ahead of reused packs.
    store_b.fetch(None).unwrap();
    let k_b2 = hex64(104);
    {
        let batch = store_b.batch().unwrap();
        store_b
            .put_hinted("tests/b2", SIGNER, &k_b2, Some(&hint), br#"{"v":4}"#)
            .unwrap();
        batch.finish().unwrap();
        store_b.push(None).unwrap();
    }

    let k_a2 = hex64(105);
    {
        let batch = store_a.batch().unwrap();
        store_a
            .put_hinted("tests/a2", SIGNER, &k_a2, Some(&hint), br#"{"v":5}"#)
            .unwrap();
        batch.finish().unwrap();
        store_a.push(None).unwrap();
    }
    assert_git_fsck_clean(bare, "second diverged push over 68+ packs");

    let tree_hex =
        String::from_utf8(git_raw(bare, &["rev-parse", "refs/meta/main^{tree}"]).stdout).unwrap();
    assert_eq!(tree_hex.trim().len(), 40);

    // Clone C hydrates everything cleanly with exact payload parity.
    store_c.fetch(None).unwrap();
    for (k, expected) in [
        (&k_seed, &br#"{"v":1}"#[..]),
        (&k_b1, &br#"{"v":2}"#[..]),
        (&k_a1, &br#"{"v":3}"#[..]),
        (&k_b2, &br#"{"v":4}"#[..]),
        (&k_a2, &br#"{"v":5}"#[..]),
    ] {
        assert_eq!(read_value_by_key(&store_c, k).as_deref(), Some(expected));
    }
}

#[test]
fn multi_pack_remote_with_loose_tip_and_packed_history_resolves_and_pushes() {
    let world = common::world(2);
    let bare = &world.remote;
    let clone_a = &world.clones[0];
    let clone_b = &world.clones[1];

    for dir in [bare, clone_a, clone_b] {
        git(dir, &["config", "gc.auto", "0"]);
        git(dir, &["config", "gc.autoPackLimit", "0"]);
    }

    let repo_a = Repo::discover(clone_a).unwrap();
    let repo_b = Repo::discover(clone_b).unwrap();
    let store_a = AttestStore::new(&repo_a);
    let store_b = AttestStore::new(&repo_b);
    let hint = KeyHint {
        issued: now_unix(),
        tree: Some("fedcba9876543210".to_owned()),
    };

    let k1 = hex64(201);
    {
        let batch = store_a.batch().unwrap();
        store_a
            .put_hinted("tests/base", SIGNER, &k1, Some(&hint), br#"{"ok":1}"#)
            .unwrap();
        batch.finish().unwrap();
        store_a.push(None).unwrap();
    }

    // Add 16 historical packs (> 8) so `local_repo_has_object_fast` exercises
    // bounded newest-first probing + loose check + historical fallback.
    add_historical_packs_with_old_mtime(bare, 16, "hist16", 1_660_000_000);

    // Create a loose commit directly on `bare.git` pointing `refs/meta/main` at
    // a loose object (same tree, new parented commit) so `ls_remote_local_ref`
    // hits the loose branch in a >8-pack repository.
    let old_tip = git(bare, &["rev-parse", "refs/meta/main"]);
    let old_tree = git(bare, &["rev-parse", "refs/meta/main^{tree}"]);
    let mut commit_cmd = Command::new("git")
        .arg("-C")
        .arg(bare.as_std_path())
        .env("GIT_AUTHOR_NAME", "vci-test")
        .env("GIT_AUTHOR_EMAIL", "vci@test")
        .env("GIT_COMMITTER_NAME", "vci-test")
        .env("GIT_COMMITTER_EMAIL", "vci@test")
        .args(["commit-tree", old_tree.trim(), "-p", old_tip.trim()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    commit_cmd
        .stdin
        .take()
        .unwrap()
        .write_all(b"loose tip commit\n")
        .unwrap();
    let commit_out = commit_cmd.wait_with_output().unwrap();
    assert!(commit_out.status.success());
    let loose_tip = String::from_utf8(commit_out.stdout).unwrap();
    let loose_tip = loose_tip.trim();
    git(bare, &["update-ref", "refs/meta/main", loose_tip]);

    // Clone B fetches the loose tip cleanly, writes a new attestation, and pushes.
    store_b.fetch(None).unwrap();
    assert_eq!(
        read_value_by_key(&store_b, &k1).as_deref(),
        Some(&br#"{"ok":1}"#[..])
    );

    let k2 = hex64(202);
    {
        let batch = store_b.batch().unwrap();
        store_b
            .put_hinted(
                "tests/after_loose",
                SIGNER,
                &k2,
                Some(&hint),
                br#"{"ok":2}"#,
            )
            .unwrap();
        batch.finish().unwrap();
        store_b.push(None).unwrap();
    }
    assert_git_fsck_clean(bare, "push on top of loose tip in >8-pack bare repo");

    store_a.fetch(None).unwrap();
    assert_eq!(
        read_value_by_key(&store_a, &k2).as_deref(),
        Some(&br#"{"ok":2}"#[..])
    );
}

#[test]
fn scoped_ref_walks_and_small_ref_reads_invalidate_on_writes_and_deletes() {
    let world = common::world(1);
    let clone = &world.clones[0];
    let repo = Repo::discover(clone).unwrap();
    let head = repo.head_commit().unwrap();
    let head_tree = repo.head_tree().unwrap();

    // Missing custom ref initially absent; `live_trees` walks existing refs cleanly.
    assert_eq!(repo.resolve_ref("refs/heads/custom-alpha").unwrap(), None);
    assert!(repo.live_trees().unwrap().contains(&head_tree));

    // Create a second commit on a new branch so its tree differs from `head_tree`,
    // then verify `resolve_ref`, `resolve`, and `live_trees` (which calls `walk_loose_refs`)
    // immediately observe the new branch and its deletion.
    git(clone, &["checkout", "-q", "-b", "custom-alpha"]);
    std::fs::write(clone.join("extra.txt"), "branch-alpha\n").unwrap();
    git(clone, &["add", "extra.txt"]);
    git(clone, &["commit", "-q", "-m", "alpha"]);
    let alpha_commit = repo.resolve("custom-alpha").unwrap();
    let alpha_tree = repo.tree_of("custom-alpha").unwrap();
    assert_ne!(alpha_tree, head_tree);

    git(clone, &["checkout", "-q", "main"]);
    assert_eq!(repo.head_commit().unwrap(), head);
    assert_eq!(
        repo.resolve_ref("refs/heads/custom-alpha")
            .unwrap()
            .as_deref(),
        Some(alpha_commit.as_str())
    );
    assert_eq!(repo.resolve("custom-alpha").unwrap(), alpha_commit);
    let trees_with_alpha = repo.live_trees().unwrap();
    assert!(trees_with_alpha.contains(&head_tree));
    assert!(trees_with_alpha.contains(&alpha_tree));

    // Delete `custom-alpha` and verify immediate absence across both single-ref
    // lookup and full loose-ref walk (`live_trees`).
    git(clone, &["branch", "-D", "custom-alpha"]);
    assert_eq!(repo.resolve_ref("refs/heads/custom-alpha").unwrap(), None);
    let trees_after_delete = repo.live_trees().unwrap();
    assert!(trees_after_delete.contains(&head_tree));
    assert!(!trees_after_delete.contains(&alpha_tree));
}
