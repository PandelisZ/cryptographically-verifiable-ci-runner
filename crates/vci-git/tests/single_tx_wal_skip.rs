//! Regression tests for Post-`v108` Optimization Target #1:
//! 1. Fresh-store v6 schema initialization (`vci_gc_clean` + 3 triggers +
//!    `vci_tree_listing_flags`) and single-transaction `gc_batch` -> `push`
//!    stamp folding with zero schema-version bumps and `WAL == 0 B`.
//! 2. Zero-change no-op push invariance (equal-tree orphan adoption without
//!    merge-commit/pack creation, fast-forward zero-change without large
//!    `vci_tree_listing` BLOB rewrites, and fail-closed tombstone restamp).
//! 3. Diverged / `last_materialized IS NULL` / empty `sync_state` push parity.
//! 4. Unchanged large push `vci_complete` persistence with `WAL == 0 B`.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use camino::Utf8Path;
use vci_git::{AttestStore, GitMetaStore, PushStatus, Repo};
use vci_store::AttestationStore as _;

const S1: &str = "0123456789abcdef";

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .args(args)
        .output()
        .expect("git spawn");
    assert!(
        out.status.success(),
        "git {:?} in {} failed: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn open_repo(dir: &Path) -> Repo {
    Repo::discover(Utf8Path::from_path(dir).unwrap()).unwrap()
}

fn seed_repo(bare: &Path, work: &Path) {
    std::fs::create_dir_all(bare).unwrap();
    std::fs::create_dir_all(work).unwrap();
    git(bare, &["init", "--bare", "-q", "-b", "main"]);
    git(bare, &["config", "uploadpack.allowFilter", "true"]);
    git(bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
    git(work, &["init", "-q", "-b", "main"]);
    git(work, &["config", "user.name", "Test"]);
    git(work, &["config", "user.email", "test@example.com"]);
    std::fs::write(work.join("README.md"), "hello\n").unwrap();
    git(work, &["add", "."]);
    git(work, &["commit", "-q", "-m", "init"]);
    git(work, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git(work, &["push", "-q", "-u", "origin", "main"]);
}

fn assert_clean_store(work: &Path, bare: &Path) {
    let wal_path = work.join(".git/git-meta.sqlite-wal");
    let wal_len = std::fs::metadata(&wal_path).map_or(0, |m| m.len());
    assert_eq!(wal_len, 0, "WAL must be 0 B after operation");
    let db = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
    let ic: String = db
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ic, "ok", "PRAGMA integrity_check must be ok");
    git(work, &["fsck", "--full", "--no-dangling"]);
    git(bare, &["fsck", "--full", "--no-dangling"]);
}

fn schema_version(work: &Path) -> i64 {
    let db = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
    db.pragma_query_value(None, "schema_version", |r| r.get(0))
        .unwrap()
}

fn gc_clean_row_count(work: &Path) -> i64 {
    let db = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
    db.query_row("SELECT COUNT(*) FROM vci_gc_clean", [], |r| r.get(0))
        .unwrap()
}

/// Fresh-store v6 schema pre-creates `vci_gc_clean` (+ 3 triggers) and
/// `vci_tree_listing_flags`, and `gc_batch.finish_without_checkpoint()` folds
/// the clean stamp into `push`'s single `BEGIN IMMEDIATE` transaction with
/// zero `schema_version` bumps and `WAL == 0 B`.
#[test]
fn fresh_store_push_folds_gc_clean_without_schema_ddl() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    seed_repo(&bare, &work);

    let repo = open_repo(&work);
    let gm = AttestStore::new(&repo);
    {
        let b = gm.batch().unwrap();
        for i in 0..4usize {
            gm.put(
                &format!("tests/u{i}.test.ts"),
                S1,
                &format!("{i:064x}"),
                format!(r#"{{"v":3,"u":{i}}}"#).as_bytes(),
            )
            .unwrap();
        }
        assert!(b.finish().unwrap().is_empty());
    }

    // Fresh v6 store must already contain `vci_gc_clean`, `vci_tree_listing_flags`,
    // and all 6 auxiliary triggers (3 `vci_cover` + 3 `vci_gc_clean`).
    {
        let db = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
        let has_gc_clean: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'vci_gc_clean'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let has_flags: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'vci_tree_listing_flags'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let triggers: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(has_gc_clean, 1);
        assert_eq!(has_flags, 1);
        assert_eq!(triggers, 6);
    }

    let ver_before = schema_version(&work);

    // Mirror `vci push`'s `gc_batch` + `collect_objects` + `finish_without_checkpoint()`
    // followed immediately by `gm.push()`.
    let store = GitMetaStore::new(open_repo(&work));
    let gc_batch = gm.batch().unwrap();
    let collected = store.collect_objects(Duration::from_secs(86400)).unwrap();
    assert_eq!(collected.objects + collected.state + collected.links, 0);
    assert!(gc_batch.finish_without_checkpoint().unwrap().is_empty());

    // Zero-removal `gc_batch` deferred `vci_gc_clean` instead of opening a
    // standalone transaction or dirtying the WAL before `push()`.
    assert_eq!(
        std::fs::metadata(work.join(".git/git-meta.sqlite-wal")).map_or(0, |m| m.len()),
        0
    );
    assert_eq!(
        gc_clean_row_count(&work),
        0,
        "vci_gc_clean must stay deferred until folded into push"
    );

    let pushed = gm.push(Some("origin")).unwrap();
    assert_eq!(pushed.status, PushStatus::Pushed);
    assert_eq!(
        schema_version(&work),
        ver_before,
        "fresh-store push must not bump SQLite schema_version"
    );
    assert_eq!(
        gc_clean_row_count(&work),
        1,
        "push must fold deferred vci_gc_clean stamp into its transaction"
    );
    assert_clean_store(&work, &bare);

    // Standalone `collect_objects` (no enclosing `gc_batch`) must still stamp immediately.
    {
        let db = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
        db.execute("DELETE FROM vci_gc_clean", []).unwrap();
        db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
    }
    let _ = store.collect_objects(Duration::from_secs(86400)).unwrap();
    assert_eq!(gc_clean_row_count(&work), 1);
    assert_clean_store(&work, &bare);

    // Fail-closed check: if a concurrent mutation happens between deferred
    // `collect_objects` and `push`, `write_gc_clean_on` must refuse to stamp.
    {
        let db = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
        db.execute("DELETE FROM vci_gc_clean", []).unwrap();
        db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
    }
    let gc_batch2 = gm.batch().unwrap();
    let _ = store.collect_objects(Duration::from_secs(86400)).unwrap();
    assert!(gc_batch2.finish_without_checkpoint().unwrap().is_empty());
    // Mutate `metadata` directly before `push` (simulating a concurrent writer).
    {
        let db = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
        db.execute(
            "INSERT INTO metadata (target_type, target_value, key, value, value_type, last_timestamp, is_git_ref, is_promised) \
             VALUES ('path', 'tests/concurrent.test.ts', ?1, '\"{}\"', 'string', 9999999999999, 0, 0)",
            [format!("vci:att:{:064x}:{S1}:{:064x}:1.-", 99, 99)],
        )
        .unwrap();
        db.execute(
            "INSERT INTO metadata_log (target_type, target_value, key, value, value_type, operation, email, timestamp) \
             VALUES ('path', 'tests/concurrent.test.ts', ?1, '\"{}\"', 'string', 'set', 'test@example.com', 9999999999999)",
            [format!("vci:att:{:064x}:{S1}:{:064x}:1.-", 99, 99)],
        )
        .unwrap();
        db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
    }
    let pushed2 = gm.push(Some("origin")).unwrap();
    assert_eq!(pushed2.status, PushStatus::Pushed);
    assert_eq!(
        gc_clean_row_count(&work),
        0,
        "stale deferred vci_gc_clean must fail closed when metadata changed before push"
    );
    assert_clean_store(&work, &bare);
}

/// Zero-change no-op pushes: equal-tree orphan rewrite adopts `tip` without a
/// merge commit or large `vci_tree_listing` BLOB rewrite, fast-forward
/// zero-change push skips large `vci_tree_listing` BLOB writes, and mismatched
/// held tombstones fail closed and restamp SQLite to match `tip`.
#[test]
fn zero_change_noop_push_invariance_and_fail_closed_restamp() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    seed_repo(&bare, &work);

    let repo = open_repo(&work);
    let gm = AttestStore::new(&repo);
    // Enough entries (~220) to exceed the 32 KiB `vci_tree_listing` BLOB threshold.
    {
        let b = gm.batch().unwrap();
        for i in 0..220usize {
            gm.put(
                &format!("packages/app/tests/unit_{i:04}_spec.ts"),
                S1,
                &format!("{i:064x}"),
                format!(r#"{{"v":3,"u":{i}}}"#).as_bytes(),
            )
            .unwrap();
        }
        assert!(b.finish().unwrap().is_empty());
    }
    assert_eq!(gm.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    // Create a tombstone and push it so `held` is non-empty too.
    {
        let target = "packages/app/tests/unit_0000_spec.ts";
        let entries = gm.list(Some(target)).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(gm.remove(&entries[0]).unwrap());
    }
    assert_eq!(gm.push(Some("origin")).unwrap().status, PushStatus::Pushed);

    let tip_orig = git(&bare, &["rev-parse", "refs/meta/main"]);
    let tree_orig = git(&bare, &["rev-parse", &format!("{tip_orig}^{{tree}}")]);

    // (a) Rewrite bare `refs/meta/main` to an orphan commit with the EXACT same tree.
    let orphan = git(&bare, &["commit-tree", &tree_orig, "-m", "orphan-rewrite"]);
    git(&bare, &["update-ref", "refs/meta/main", &orphan]);
    // Ensure `vci_tree_listing` is empty so we verify zero BLOB churn on push.
    {
        let db = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
        db.execute("DELETE FROM vci_tree_listing", []).unwrap();
        db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
    }

    let out = gm.push(Some("origin")).unwrap();
    assert_eq!(out.status, PushStatus::UpToDate);
    assert_eq!(git(&bare, &["rev-parse", "refs/meta/main"]), orphan);
    assert_eq!(
        git(&bare, &["rev-parse", "refs/meta/main^{tree}"]),
        tree_orig
    );
    assert_eq!(git(&work, &["rev-parse", "refs/meta/local/main"]), orphan);
    {
        let db = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
        let listing_rows: i64 = db
            .query_row("SELECT COUNT(*) FROM vci_tree_listing", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            listing_rows, 0,
            "zero-change equal-tree push must not rewrite large vci_tree_listing BLOB"
        );
        let covered: String = db
            .query_row("SELECT local FROM vci_cover LIMIT 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(covered, orphan);
        let has_complete: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM vci_complete WHERE commit_id = ?1",
                [&orphan],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(has_complete, 1);
    }
    assert_clean_store(&work, &bare);

    // (b) Fast-forward zero-change push (child commit with identical tree).
    let ff_child = git(
        &bare,
        &["commit-tree", &tree_orig, "-p", &orphan, "-m", "ff-noop"],
    );
    git(&bare, &["update-ref", "refs/meta/main", &ff_child]);
    let out_ff = gm.push(Some("origin")).unwrap();
    assert_eq!(out_ff.status, PushStatus::UpToDate);
    assert_eq!(git(&work, &["rev-parse", "refs/meta/local/main"]), ff_child);
    assert_eq!(
        git(&bare, &["rev-parse", "refs/meta/main^{tree}"]),
        tree_orig
    );
    {
        let db = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
        let listing_rows: i64 = db
            .query_row("SELECT COUNT(*) FROM vci_tree_listing", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            listing_rows, 0,
            "fast-forward zero-change push must not rewrite large vci_tree_listing BLOB"
        );
    }
    assert_clean_store(&work, &bare);

    // (c) Fail-closed restamp check: perturb SQLite's held tombstone timestamp
    // and push against another equal-tree orphan commit. `verify_zero_change_merge`
    // must decline the short-circuit and restamp SQLite's tombstone to match `tip`.
    let real_ts: i64 = {
        let db = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
        let ts: i64 = db
            .query_row("SELECT timestamp FROM tombstones LIMIT 1", [], |r| r.get(0))
            .unwrap();
        db.execute("UPDATE tombstones SET timestamp = ?1", [ts - 123_456])
            .unwrap();
        db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
        ts
    };
    let orphan2 = git(
        &bare,
        &["commit-tree", &tree_orig, "-m", "orphan-rewrite-2"],
    );
    git(&bare, &["update-ref", "refs/meta/main", &orphan2]);
    let out_restamp = gm.push(Some("origin")).unwrap();
    assert_eq!(out_restamp.status, PushStatus::UpToDate);
    let restored_ts: i64 = {
        let db = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
        db.query_row("SELECT timestamp FROM tombstones LIMIT 1", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(
        restored_ts, real_ts,
        "mismatched held tombstone must fail closed and restamp to tip's timestamp"
    );
    assert_clean_store(&work, &bare);
}

/// Diverged pushes across warm `last_materialized`, `last_materialized IS NULL`,
/// and empty `sync_state` must preserve exact tree contents, tombstones, and
/// `WAL == 0 B` without regressions.
#[test]
fn diverged_null_lm_and_empty_sync_state_push_safety() {
    for mode in ["warm_lm", "null_lm", "empty_sync_state"] {
        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("bare.git");
        let work_a = tmp.path().join("work_a");
        let work_b = tmp.path().join("work_b");
        seed_repo(&bare, &work_a);

        let repo_a = open_repo(&work_a);
        let gm_a = AttestStore::new(&repo_a);
        {
            let b = gm_a.batch().unwrap();
            for i in 0..220usize {
                gm_a.put(
                    &format!("packages/app/tests/shared_{i:04}.ts"),
                    S1,
                    &format!("{i:064x}"),
                    format!(r#"{{"v":3,"u":{i}}}"#).as_bytes(),
                )
                .unwrap();
            }
            assert!(b.finish().unwrap().is_empty());
        }
        assert_eq!(
            gm_a.push(Some("origin")).unwrap().status,
            PushStatus::Pushed
        );

        // Clone B fetches the shared 220-unit tree.
        std::fs::create_dir_all(&work_b).unwrap();
        git(&work_b, &["clone", "-q", bare.to_str().unwrap(), "."]);
        git(&work_b, &["config", "user.name", "Peer"]);
        git(&work_b, &["config", "user.email", "peer@example.com"]);
        let repo_b = open_repo(&work_b);
        let gm_b = AttestStore::new(&repo_b);
        assert!(gm_b.fetch(Some("origin")).unwrap().found);

        // Peer B removes unit 1 and adds a new peer unit, then pushes to bare.
        {
            let e1 = gm_b
                .list(Some("packages/app/tests/shared_0001.ts"))
                .unwrap();
            assert_eq!(e1.len(), 1);
            assert!(gm_b.remove(&e1[0]).unwrap());
            gm_b.put(
                "packages/app/tests/peer_added.ts",
                S1,
                &format!("{:064x}", 9001),
                br#"{"v":3,"peer":true}"#,
            )
            .unwrap();
        }
        assert_eq!(
            gm_b.push(Some("origin")).unwrap().status,
            PushStatus::Pushed
        );

        // Clone A diverges: removes unit 2, adds a local unit, and applies `mode`.
        std::thread::sleep(Duration::from_millis(10));
        {
            let e2 = gm_a
                .list(Some("packages/app/tests/shared_0002.ts"))
                .unwrap();
            assert_eq!(e2.len(), 1);
            assert!(gm_a.remove(&e2[0]).unwrap());
            gm_a.put(
                "packages/app/tests/local_added.ts",
                S1,
                &format!("{:064x}", 9002),
                br#"{"v":3,"local":true}"#,
            )
            .unwrap();
        }
        if mode == "null_lm" {
            let db = rusqlite::Connection::open(work_a.join(".git/git-meta.sqlite")).unwrap();
            db.execute("UPDATE sync_state SET last_materialized = NULL", [])
                .unwrap();
            db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
                .unwrap();
        } else if mode == "empty_sync_state" {
            let db = rusqlite::Connection::open(work_a.join(".git/git-meta.sqlite")).unwrap();
            db.execute("DELETE FROM sync_state", []).unwrap();
            db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
                .unwrap();
        }

        let res = gm_a.push(Some("origin")).unwrap();
        assert_eq!(res.status, PushStatus::Pushed, "mode={mode}");
        assert_clean_store(&work_a, &bare);

        // Verify all expected entries in Clone A and in a fresh verifier clone.
        assert_eq!(
            gm_a.list(Some("packages/app/tests/peer_added.ts"))
                .unwrap()
                .len(),
            1,
            "mode={mode}: peer_added must be materialized"
        );
        assert_eq!(
            gm_a.list(Some("packages/app/tests/local_added.ts"))
                .unwrap()
                .len(),
            1,
            "mode={mode}: local_added must remain"
        );
        assert!(
            gm_a.list(Some("packages/app/tests/shared_0001.ts"))
                .unwrap()
                .is_empty(),
            "mode={mode}: peer deletion must be applied"
        );
        assert!(
            gm_a.list(Some("packages/app/tests/shared_0002.ts"))
                .unwrap()
                .is_empty(),
            "mode={mode}: local deletion must stay deleted"
        );

        let verify = tmp.path().join("verify");
        std::fs::create_dir_all(&verify).unwrap();
        git(&verify, &["clone", "-q", bare.to_str().unwrap(), "."]);
        let repo_v = open_repo(&verify);
        let gm_v = AttestStore::new(&repo_v);
        assert!(gm_v.fetch(Some("origin")).unwrap().found);
        assert_eq!(
            gm_v.list(Some("packages/app/tests/peer_added.ts"))
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            gm_v.list(Some("packages/app/tests/local_added.ts"))
                .unwrap()
                .len(),
            1
        );
        assert!(
            gm_v.list(Some("packages/app/tests/shared_0001.ts"))
                .unwrap()
                .is_empty()
        );
        assert!(
            gm_v.list(Some("packages/app/tests/shared_0002.ts"))
                .unwrap()
                .is_empty()
        );
        assert_eq!(gm_v.list(None).unwrap().len(), 220);
        assert_clean_store(&verify, &bare);
    }
}

/// Unchanged large push: initial root push leaves `vci_complete` unset, then
/// the subsequent unchanged push persists `vci_complete` and folds deferred
/// `vci_gc_clean` cleanly with `WAL == 0 B` and exact `refs/meta/main^{tree}`.
#[test]
fn unchanged_large_push_marks_complete_and_leaves_zero_wal() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    seed_repo(&bare, &work);

    let repo = open_repo(&work);
    let gm = AttestStore::new(&repo);
    {
        let b = gm.batch().unwrap();
        for i in 0..1_000usize {
            gm.put(
                &format!("packages/app/tests/big_{i:04}.ts"),
                S1,
                &format!("{i:064x}"),
                format!(r#"{{"v":3,"u":{i}}}"#).as_bytes(),
            )
            .unwrap();
        }
        assert!(b.finish().unwrap().is_empty());
    }
    assert_eq!(gm.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    let tip = git(&bare, &["rev-parse", "refs/meta/main"]);
    let tree_before = git(&bare, &["rev-parse", "refs/meta/main^{tree}"]);
    {
        let db = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
        let complete_rows: i64 = db
            .query_row("SELECT COUNT(*) FROM vci_complete", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            complete_rows, 0,
            "initial root push must not prematurely mark vci_complete"
        );
    }

    // Run `gc_batch` + `collect_objects` + `finish_without_checkpoint()` then
    // an unchanged push (`PushStatus::UpToDate`). `mark_complete` must persist
    // `vci_complete` AND fold the deferred `vci_gc_clean` stamp with `WAL == 0 B`.
    let store = GitMetaStore::new(open_repo(&work));
    let gc_batch = gm.batch().unwrap();
    let _ = store.collect_objects(Duration::from_secs(86400)).unwrap();
    assert!(gc_batch.finish_without_checkpoint().unwrap().is_empty());

    let out = gm.push(Some("origin")).unwrap();
    assert_eq!(out.status, PushStatus::UpToDate);
    assert_eq!(
        git(&bare, &["rev-parse", "refs/meta/main^{tree}"]),
        tree_before
    );
    {
        let db = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
        let has_complete: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM vci_complete WHERE commit_id = ?1",
                [&tip],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(has_complete, 1, "unchanged push must record vci_complete");
        let gc_rows: i64 = db
            .query_row("SELECT COUNT(*) FROM vci_gc_clean", [], |r| r.get(0))
            .unwrap();
        assert_eq!(gc_rows, 1, "unchanged push must fold deferred vci_gc_clean");
    }
    assert_clean_store(&work, &bare);
}
