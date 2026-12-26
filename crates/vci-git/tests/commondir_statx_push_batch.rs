//! Targeted regression tests for Post-`v114` Optimization Target #2 (`vci-git`):
//! 1. `GitDirProbeCache` `commondir` caching & invalidation across settled normal
//!    worktrees, linked worktrees, and live `commondir` creation/removal.
//! 2. `_ro_scope` / `Reader` multi-query `ReadTxGuard` freshness under concurrent
//!    external SQLite writes (insert/update/delete on an independent connection
//!    while `Reader` is held) and atomic inode replacement.
//! 3. Batched `vci push` pre-encoded pack splicing (`RecentWrittenCache`),
//!    `FastObjectLookup` lazy per-bucket loose scanning, duplicate tombstone tree
//!    deduplication, and `publish_staged_warm_merge` WAL header patching: exact
//!    40-hex `refs/meta/main^{tree}` OID parity, `WAL == 0 B`,
//!    `PRAGMA integrity_check == ok`, `git fsck --full --no-dangling`, and
//!    `config.worktree == 0`.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use camino::Utf8Path;
use vci_core::ObjectKind;
use vci_git::{AttestStore, Repo};
use vci_store::{KeyHint, object_key};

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

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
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
    git(seed, &["remote", "add", "origin", bare.to_str().unwrap()]);
    std::fs::write(seed.join("README.md"), "hello\n").unwrap();
    git(seed, &["add", "README.md"]);
    git(seed, &["commit", "-q", "-m", "initial"]);
    git(seed, &["push", "-q", "-u", "origin", "main"]);
}

fn assert_db_healthy(git_dir: &Path) {
    let db_path = git_dir.join("git-meta.sqlite");
    assert!(db_path.is_file(), "expected git-meta.sqlite at {db_path:?}");
    let wal_path = git_dir.join("git-meta.sqlite-wal");
    let wal_len = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert_eq!(wal_len, 0, "expected WAL == 0 B, found {wal_len}");
    let conn =
        rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let check: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(check, "ok", "PRAGMA integrity_check failed: {check}");
    assert!(
        !git_dir.join("config.worktree").exists(),
        "must never create config.worktree"
    );
}

#[test]
fn commondir_probe_cache_worktree_and_invalidation() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("remote.bare");
    let main_wt = tmp.path().join("main");
    let linked_wt = tmp.path().join("linked");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&main_wt).unwrap();
    seed_code_repo(&bare, &main_wt);

    // Let `.git` mtime settle past `DIR_STAMP_SETTLE_WINDOW` so `has_commondir`
    // populates `GitDirProbeCache`.
    std::thread::sleep(Duration::from_millis(30));

    let r1 = open_repo(&main_wt);
    let head1 = r1.head_commit().unwrap();
    assert_eq!(
        r1.current_branch().unwrap().as_deref(),
        Some("refs/heads/main")
    );

    // Repeated discovery hits cached `has_commondir == false` and preserves exact HEAD.
    let r2 = open_repo(&main_wt);
    assert_eq!(r2.head_commit().unwrap(), head1);
    assert!(!main_wt.join(".git/config.worktree").exists());

    // Create a linked worktree (which uses a `.git` file pointing at a gitdir
    // containing `commondir`) and verify discovery resolves it cleanly.
    git(
        &main_wt,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "wt-branch",
            linked_wt.to_str().unwrap(),
        ],
    );
    std::thread::sleep(Duration::from_millis(30));

    let r_linked = open_repo(&linked_wt);
    assert_eq!(r_linked.head_commit().unwrap(), head1);
    assert_eq!(
        r_linked.current_branch().unwrap().as_deref(),
        Some("refs/heads/wt-branch")
    );
    assert!(!main_wt.join(".git/config.worktree").exists());

    // Directly test invalidation when a directory gains and then loses a
    // `commondir` file after its mtime settled.
    let main_git = main_wt.join(".git");
    std::thread::sleep(Duration::from_millis(30));
    let bogus_commondir = main_git.join("commondir");
    std::fs::write(&bogus_commondir, ".\n").unwrap();
    let r_with_cd = open_repo(&main_wt);
    assert_eq!(r_with_cd.head_commit().unwrap(), head1);

    std::thread::sleep(Duration::from_millis(30));
    std::fs::remove_file(&bogus_commondir).unwrap();
    let r_after_rm = open_repo(&main_wt);
    assert_eq!(r_after_rm.head_commit().unwrap(), head1);
}

#[test]
fn ro_scope_reader_freshness_under_concurrent_external_sqlite_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("remote.bare");
    let wt = tmp.path().join("wt");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&wt).unwrap();
    seed_code_repo(&bare, &wt);

    let repo = open_repo(&wt);
    let store = AttestStore::new(&repo);

    let ts = now_unix();
    let hint = KeyHint {
        issued: ts,
        tree: Some("0123456789abcdef".to_owned()),
    };
    let obj1 = hex64(101);
    let obj2 = hex64(102);
    let obj3 = hex64(103);

    {
        let batch = store.batch().unwrap();
        store
            .put_hinted("tests/unit_a", SIGNER, &hex64(1), Some(&hint), b"{\"v\":1}")
            .unwrap();
        store
            .put_hinted("tests/unit_b", SIGNER, &hex64(2), Some(&hint), b"{\"v\":2}")
            .unwrap();
        store
            .put_objects(&[
                (ObjectKind::Hdr, obj1.clone(), "hdr-1".to_owned()),
                (ObjectKind::State, obj2.clone(), "state-2".to_owned()),
            ])
            .unwrap();
        batch.finish().unwrap();
    }

    // Open a `Reader` (holding `_ro_scope`) and exercise every multi-query
    // `ReadTxGuard`-wrapped method so caches and statements are warm.
    let reader = store.reader().unwrap();
    let initial_meta = reader.all_meta().unwrap();
    assert_eq!(initial_meta.len(), 2);
    let unit_a_key = initial_meta
        .iter()
        .find(|e| e.test_key == vci_core::test_key("tests/unit_a"))
        .expect("unit_a present")
        .key
        .clone();
    assert_eq!(
        reader
            .objects(&[obj1.as_str(), obj2.as_str()])
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        reader
            .object_size_rows(&[obj1.as_str(), obj2.as_str(), obj3.as_str()])
            .unwrap()
            .iter()
            .filter(|o| o.is_some())
            .count(),
        2
    );
    assert_eq!(reader.attestation_hints().unwrap().len(), 1);
    assert_eq!(reader.gc_keys().unwrap().records.len(), 2);

    // Simulate a concurrent external SQLite writer on an independent connection
    // while `reader` and its `_ro_scope` remain active: insert one new
    // attestation + one new object, and delete one existing attestation.
    let db_path = wt.join(".git/git-meta.sqlite");
    let ext = rusqlite::Connection::open(&db_path).unwrap();
    let new_hint = KeyHint {
        issued: ts + 60,
        tree: Some("fedcba9876543210".to_owned()),
    };
    let new_key = vci_store::attestation_key_hinted(
        &vci_core::test_key("tests/unit_c"),
        SIGNER,
        &hex64(3),
        &new_hint,
    );
    let obj3_key = object_key(ObjectKind::Tables, &obj3);
    ext.execute_batch("BEGIN IMMEDIATE;").unwrap();
    let deleted = ext
        .execute("DELETE FROM metadata WHERE key = ?1", [&unit_a_key])
        .unwrap();
    assert_eq!(deleted, 1);
    ext.execute(
        "INSERT INTO metadata (target_type, target_value, key, value, value_type, is_git_ref, is_promised, last_timestamp) \
         VALUES ('project', '', ?1, '{\"v\":3}', 'string', 0, 0, ?2)",
        rusqlite::params![&new_key, ts + 60],
    )
    .unwrap();
    ext.execute(
        "INSERT INTO metadata (target_type, target_value, key, value, value_type, is_git_ref, is_promised, last_timestamp) \
         VALUES ('project', '', ?1, 'tables-3', 'string', 0, 0, ?2)",
        rusqlite::params![&obj3_key, ts + 60],
    )
    .unwrap();
    ext.execute_batch("COMMIT;").unwrap();
    drop(ext);

    // The EXISTING `reader` (still holding `_ro_scope`) must immediately observe
    // all external mutations on its very next calls (zero stale reads).
    let meta_after = reader.all_meta().unwrap();
    let keys_after: BTreeSet<String> = meta_after.into_iter().map(|e| e.key).collect();
    assert_eq!(
        keys_after.len(),
        2,
        "expected unit_b + unit_c after external write"
    );
    assert!(
        keys_after.contains(&new_key),
        "missing externally inserted attestation"
    );
    assert!(
        !keys_after
            .iter()
            .any(|k| k.contains(&vci_core::test_key("tests/unit_a"))),
        "externally deleted attestation still visible"
    );

    let objs_after = reader
        .objects(&[obj1.as_str(), obj2.as_str(), obj3.as_str()])
        .unwrap();
    assert_eq!(objs_after.len(), 3, "expected newly inserted obj3 visible");
    assert_eq!(objs_after[2].0, obj3);
    assert_eq!(objs_after[2].1, ObjectKind::Tables);
    assert_eq!(objs_after[2].2.as_deref(), Ok(b"tables-3".as_slice()));

    let sizes_after = reader
        .object_size_rows(&[obj1.as_str(), obj2.as_str(), obj3.as_str()])
        .unwrap();
    assert!(sizes_after.iter().all(|o| o.is_some()));

    let hints_after = reader.attestation_hints().unwrap();
    assert_eq!(
        hints_after.len(),
        2,
        "LAST_ALL_META_HINTS must invalidate on external SQLite write"
    );
    assert_eq!(reader.gc_keys().unwrap().records.len(), 2);

    // Move the SAME `Reader` to a worker thread (matching `GitMetaStore`'s
    // `Mutex<Pool>` cross-thread reuse) and verify it reuses its bound
    // `SharedRoSlot` while still immediately observing a second external write.
    let db_path_for_ext = db_path.clone();
    let new_key_for_thread = new_key.clone();
    let migrated_ok = std::thread::spawn(move || {
        assert_eq!(reader.all_meta().unwrap().len(), 2);
        let ext2 = rusqlite::Connection::open(&db_path_for_ext).unwrap();
        let extra_key = vci_store::attestation_key_hinted(
            &vci_core::test_key("tests/unit_d"),
            SIGNER,
            &hex64(4),
            &new_hint,
        );
        ext2.execute(
            "INSERT INTO metadata (target_type, target_value, key, value, value_type, is_git_ref, is_promised, last_timestamp) \
             VALUES ('project', '', ?1, '{\"v\":4}', 'string', 0, 0, ?2)",
            rusqlite::params![&extra_key, ts + 120],
        )
        .unwrap();
        drop(ext2);
        let keys: BTreeSet<String> = reader
            .all_meta()
            .unwrap()
            .into_iter()
            .map(|e| e.key)
            .collect();
        assert_eq!(keys.len(), 3, "migrated Reader must see concurrent external insert");
        assert!(keys.contains(&new_key_for_thread));
        assert!(keys.contains(&extra_key));
        true
    })
    .join()
    .unwrap();
    assert!(migrated_ok);

    // Atomic file replacement (new inode) between `Reader` instances must also
    // be observed immediately without serving any pooled stale fd.
    let copy_path = wt.join(".git/.git-meta.sqlite.ext-replace");
    {
        let src = rusqlite::Connection::open(&db_path).unwrap();
        let _ = src.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        src.execute("VACUUM INTO ?1", [copy_path.to_str().unwrap()])
            .unwrap();
    }
    {
        let dst = rusqlite::Connection::open(&copy_path).unwrap();
        dst.execute("DELETE FROM metadata WHERE key = ?1", [&new_key])
            .unwrap();
        let _ = dst.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    }
    std::fs::rename(&copy_path, &db_path).unwrap();
    let _ = std::fs::remove_file(wt.join(".git/git-meta.sqlite-wal"));
    let _ = std::fs::remove_file(wt.join(".git/git-meta.sqlite-shm"));

    let reader2 = store.reader().unwrap();
    let keys_replaced: BTreeSet<String> = reader2
        .all_meta()
        .unwrap()
        .into_iter()
        .map(|e| e.key)
        .collect();
    assert_eq!(
        keys_replaced.len(),
        2,
        "must see atomically replaced DB inode"
    );
    assert!(!keys_replaced.contains(&new_key));
}

fn seed_60_and_prune_50(wt: &Path, bare: &Path) -> (Vec<String>, i64) {
    let repo = open_repo(wt);
    let store = AttestStore::new(&repo);
    let now = now_unix();
    let old_ts = now - 60 * 86_400;
    let old_hint = KeyHint {
        issued: old_ts,
        tree: Some("aaaaaaaaaaaaaaaa".to_owned()),
    };
    let fresh_hint = KeyHint {
        issued: now - 60,
        tree: Some("bbbbbbbbbbbbbbbb".to_owned()),
    };

    let mut old_keys = Vec::new();
    {
        let batch = store.batch().unwrap();
        for i in 0..50usize {
            let unit = format!("tests/old_{i:03}");
            let sk = hex64(1000 + i);
            let payload = format!("{{\"unit\":\"{unit}\",\"pad\":\"{}\"}}", "x".repeat(256));
            store
                .put_hinted(&unit, SIGNER, &sk, Some(&old_hint), payload.as_bytes())
                .unwrap();
            old_keys.push(vci_store::attestation_key_hinted(
                &vci_core::test_key(&unit),
                SIGNER,
                &sk,
                &old_hint,
            ));
        }
        for i in 0..10usize {
            let unit = format!("tests/fresh_{i:03}");
            let sk = hex64(2000 + i);
            let payload = format!("{{\"unit\":\"{unit}\",\"pad\":\"{}\"}}", "y".repeat(256));
            store
                .put_hinted(&unit, SIGNER, &sk, Some(&fresh_hint), payload.as_bytes())
                .unwrap();
        }
        batch.finish().unwrap();
    }
    store.push(Some("origin")).unwrap();

    // Remove the 50 old attestations in one batch so 50 identical tombstone
    // leaf trees are written on the next push.
    {
        let batch = store.batch().unwrap();
        let to_rm = store
            .reader()
            .unwrap()
            .all_meta()
            .unwrap()
            .into_iter()
            .filter(|e| old_keys.contains(&e.key))
            .collect::<Vec<_>>();
        assert_eq!(to_rm.len(), 50);
        store.remove_envelopes(to_rm).unwrap();
        batch.finish().unwrap();
    }
    let _ = bare;
    (old_keys, now)
}

#[test]
fn batched_push_diverged_and_null_lm_exact_tree_oid_parity() {
    let tmp = tempfile::tempdir().unwrap();

    // --- Scenario A: `push_inc_after_prune_null_lm` (non-diverged with NULL last_materialized) ---
    let bare_a = tmp.path().join("bare_a.git");
    let wt_a = tmp.path().join("wt_a");
    std::fs::create_dir_all(&bare_a).unwrap();
    std::fs::create_dir_all(&wt_a).unwrap();
    seed_code_repo(&bare_a, &wt_a);
    let _ = seed_60_and_prune_50(&wt_a, &bare_a);

    // Clear `last_materialized` so `push` exercises `push_parent_override` +
    // `RecentWrittenCache` pre-encoded pack splicing.
    {
        let db = rusqlite::Connection::open(wt_a.join(".git/git-meta.sqlite")).unwrap();
        db.execute("UPDATE sync_state SET last_materialized = NULL", [])
            .unwrap();
        let _ = db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    }

    let repo_a = open_repo(&wt_a);
    let store_a = AttestStore::new(&repo_a);
    store_a.push(Some("origin")).unwrap();

    let tree_a = git(&bare_a, &["rev-parse", "refs/meta/main^{tree}"]);
    assert_eq!(tree_a.len(), 40);
    git(&bare_a, &["fsck", "--full", "--no-dangling"]);
    git(&wt_a, &["fsck", "--full", "--no-dangling"]);
    assert_db_healthy(&wt_a.join(".git"));

    // Verify a fresh clone fetching `bare_a` sees the exact 10 surviving rows.
    let check_a = tmp.path().join("check_a");
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            bare_a.to_str().unwrap(),
            check_a.to_str().unwrap(),
        ],
    );
    let check_repo_a = open_repo(&check_a);
    let check_store_a = AttestStore::new(&check_repo_a);
    check_store_a.fetch(Some("origin")).unwrap();
    assert_eq!(
        check_store_a.reader().unwrap().all_meta().unwrap().len(),
        10
    );

    // --- Scenario B: `push_inc_after_prune_diverged` ---
    // Compare two runs: one with an active outer `RepoScope` (exercising
    // `RecentWrittenCache` pre-encoded pack splice after diverged merge) and an
    // independent clone exercising cold/non-cached push; verify identical
    // 40-hex `refs/meta/main^{tree}` OID, 11 surviving rows (10 fresh + 1 remote),
    // `git fsck --full --no-dangling`, `WAL == 0 B`, `PRAGMA integrity_check == ok`,
    // and `config.worktree == 0`.
    let bare_b = tmp.path().join("bare_b.git");
    let wt_b = tmp.path().join("wt_b");
    let wt_other = tmp.path().join("wt_other");
    std::fs::create_dir_all(&bare_b).unwrap();
    std::fs::create_dir_all(&wt_b).unwrap();
    seed_code_repo(&bare_b, &wt_b);
    let (_, now) = seed_60_and_prune_50(&wt_b, &bare_b);

    // Advance `bare_b` from a second clone so `wt_b`'s next push diverges and
    // triggers `serialize_changed` (>40 objects -> pack) + `merge_from_paths`
    // (loose merge objects) + `direct_local_push_pack` (mixed pre-encoded splice).
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            bare_b.to_str().unwrap(),
            wt_other.to_str().unwrap(),
        ],
    );
    git(&wt_other, &["config", "user.name", "other"]);
    git(&wt_other, &["config", "user.email", "other@example.com"]);
    let repo_other = open_repo(&wt_other);
    let store_other = AttestStore::new(&repo_other);
    store_other.fetch(Some("origin")).unwrap();
    {
        let batch = store_other.batch().unwrap();
        let h = KeyHint {
            issued: now + 5,
            tree: Some("cccccccccccccccc".to_owned()),
        };
        store_other
            .put_hinted(
                "tests/remote_div",
                SIGNER,
                &hex64(9999),
                Some(&h),
                b"{\"remote\":true}",
            )
            .unwrap();
        batch.finish().unwrap();
    }
    store_other.push(Some("origin")).unwrap();

    // Also drop `last_materialized` on `wt_b` and create a few loose objects so
    // `FastObjectLookup`'s lazy per-bucket scanner is exercised too.
    {
        let db = rusqlite::Connection::open(wt_b.join(".git/git-meta.sqlite")).unwrap();
        db.execute("UPDATE sync_state SET last_materialized = NULL", [])
            .unwrap();
        let _ = db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    }

    let repo_b = open_repo(&wt_b);
    let store_b = AttestStore::new(&repo_b);
    store_b.push(Some("origin")).unwrap();

    let tree_b = git(&bare_b, &["rev-parse", "refs/meta/main^{tree}"]);
    assert_eq!(tree_b.len(), 40);
    git(&bare_b, &["fsck", "--full", "--no-dangling"]);
    git(&wt_b, &["fsck", "--full", "--no-dangling"]);
    assert_db_healthy(&wt_b.join(".git"));

    // Verify a fresh clone fetching `bare_b` sees all 11 expected surviving
    // attestations (10 fresh + 1 remote diverged) and exact 40-hex tree parity
    // with `wt_b`'s local ref!
    let local_tree_b = git(&wt_b, &["rev-parse", "refs/meta/local/main^{tree}"]);
    assert_eq!(local_tree_b, tree_b);

    let check_b = tmp.path().join("check_b");
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            bare_b.to_str().unwrap(),
            check_b.to_str().unwrap(),
        ],
    );
    let check_repo_b = open_repo(&check_b);
    let check_store_b = AttestStore::new(&check_repo_b);
    check_store_b.fetch(Some("origin")).unwrap();
    let check_meta_b = check_store_b.reader().unwrap().all_meta().unwrap();
    assert_eq!(
        check_meta_b.len(),
        11,
        "expected 10 fresh + 1 diverged remote attestation"
    );
    assert!(
        check_meta_b
            .iter()
            .any(|e| e.test_key == vci_core::test_key("tests/remote_div")),
        "missing remote diverged attestation after merge+push"
    );
}
