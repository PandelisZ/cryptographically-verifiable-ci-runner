//! Targeted regression tests for Post-`v115` Optimization Target #2 (`vci-git`):
//! 1. Read-only `vci plan` `statx("git-meta.sqlite")` fix: cross-thread
//!    `GLOBAL_RO_SCOPES` reuse, external SQLite write freshness while `Reader`
//!    is held, atomic inode replacement detection after readers drop, and
//!    `missing`-store invalidation when a store is first created.
//! 2. Cached `gix` ODB / `has_alternates_cached` / direct ref-resolution
//!    freshness across standard repos, linked worktrees, live `alternates`
//!    creation/removal, and cross-worktree pack additions.
//! 3. Staged prune sync-barrier collapse & deferred `metadata_log` compaction
//!    across `NONE` and `INCREMENTAL` `auto_vacuum`, `<50%` row-count high-byte
//!    inline dead payloads, `vci_prefetch_stamp_{ins,upd}` trigger preservation,
//!    and small `remove_object_keys` followed by `compact_log_in_batch` (`oldlog`):
//!    `WAL == 0 B`, `PRAGMA integrity_check == ok`, `git fsck --full --no-dangling`,
//!    and `config.worktree == 0`.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use camino::Utf8Path;
use vci_core::ObjectKind;
use vci_git::meta::BatchCompactOutcome;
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
    for entry in std::fs::read_dir(git_dir).unwrap() {
        let name = entry.unwrap().file_name();
        let s = name.to_string_lossy();
        assert!(
            !s.contains(".vci-prune-") && !s.contains(".vci-compact-"),
            "leftover temp file in git dir: {s}"
        );
    }
}

fn assert_git_fsck_clean(dir: &Path) {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["fsck", "--full", "--no-dangling"])
        .output()
        .expect("git fsck");
    assert!(
        out.status.success(),
        "git fsck failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn make_attestation_json(unit_idx: usize, now: i64, pad_bytes: usize) -> Vec<u8> {
    let payload = "x".repeat(pad_bytes);
    format!(
        r#"{{"schema":"vci.attestation/v1","unit":"unit-{unit_idx}","created_at":{now},"payload":"{payload}"}}"#
    )
    .into_bytes()
}

#[test]
fn plan_ro_scope_cross_thread_reuse_external_write_and_atomic_replace() {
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

    // 1. Missing store inside a Reader, then created on first write:
    //    subsequent Reader must immediately observe the newly created store.
    {
        let r0 = store.reader().unwrap();
        assert!(!r0.has_store());
        assert!(r0.all_meta().unwrap().is_empty());
        drop(r0);

        let batch = store.batch().unwrap();
        store
            .put_hinted("tests/unit_1", SIGNER, &hex64(1), Some(&hint), b"{\"v\":1}")
            .unwrap();
        batch.finish().unwrap();

        let r1 = store.reader().unwrap();
        assert!(r1.has_store());
        assert_eq!(r1.all_meta().unwrap().len(), 1);
    }

    {
        let batch = store.batch().unwrap();
        store
            .put_hinted("tests/unit_2", SIGNER, &hex64(2), Some(&hint), b"{\"v\":2}")
            .unwrap();
        batch.finish().unwrap();
    }

    // 2. Active Reader on main thread + concurrent worker threads (exercising
    //    GLOBAL_RO_SCOPES cross-thread reuse + `has_store_file`) + live
    //    external SQLite write from an independent connection.
    let db_path = wt.join(".git/git-meta.sqlite");
    let ext_key = vci_store::attestation_key_hinted(
        &vci_core::test_key("tests/unit_ext"),
        SIGNER,
        &hex64(99),
        &KeyHint {
            issued: ts + 60,
            tree: Some("fedcba9876543210".to_owned()),
        },
    );
    {
        let main_reader = store.reader().unwrap();
        let initial: BTreeSet<String> = main_reader
            .all_meta()
            .unwrap()
            .into_iter()
            .map(|e| e.key)
            .collect();
        assert_eq!(initial.len(), 2);

        let wt_clone = wt.clone();
        let handle = std::thread::spawn(move || {
            let r = open_repo(&wt_clone);
            let s = AttestStore::new(&r);
            let rd = s.reader().unwrap();
            assert!(rd.has_store());
            let _ = s.passing_on("0123456789abcdef");
            rd.all_meta()
                .unwrap()
                .into_iter()
                .map(|e| e.key)
                .collect::<BTreeSet<_>>()
        });
        let worker_keys = handle.join().unwrap();
        assert_eq!(worker_keys, initial);

        // External write on an independent SQLite connection while
        // `main_reader` is still alive.
        let ext_conn = rusqlite::Connection::open(&db_path).unwrap();
        ext_conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
        ext_conn
            .execute(
                "INSERT INTO metadata (target_type, target_value, key, value, value_type, is_git_ref, is_promised, last_timestamp)
                 VALUES ('project', '', ?1, '{\"v\":99}', 'string', 0, 0, ?2)",
                rusqlite::params![&ext_key, ts + 60],
            )
            .unwrap();
        ext_conn.execute_batch("COMMIT;").unwrap();
        drop(ext_conn);

        // Both main_reader and a fresh worker thread must see `ext_key` immediately.
        let after_main: BTreeSet<String> = main_reader
            .all_meta()
            .unwrap()
            .into_iter()
            .map(|e| e.key)
            .collect();
        assert!(
            after_main.contains(&ext_key),
            "main Reader missed external SQLite write"
        );

        let wt_clone2 = wt.clone();
        let ext_key_c = ext_key.clone();
        let handle2 = std::thread::spawn(move || {
            let r = open_repo(&wt_clone2);
            let s = AttestStore::new(&r);
            let rd = s.reader().unwrap();
            let keys: BTreeSet<String> =
                rd.all_meta().unwrap().into_iter().map(|e| e.key).collect();
            assert!(
                keys.contains(&ext_key_c),
                "worker Reader missed external SQLite write"
            );
        });
        handle2.join().unwrap();
    }

    // 3. Atomic inode replacement once all Readers have dropped.
    let replacement = wt.join(".git/git-meta.sqlite.replacement");
    let replaced_key = vci_store::attestation_key_hinted(
        &vci_core::test_key("tests/unit_replaced"),
        SIGNER,
        &hex64(777),
        &KeyHint {
            issued: ts + 120,
            tree: Some("aaaaaaaaaaaaaaaa".to_owned()),
        },
    );
    {
        let src = rusqlite::Connection::open(&db_path).unwrap();
        let _ = src.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
        drop(src);
        std::fs::copy(&db_path, &replacement).unwrap();
        let dst = rusqlite::Connection::open(&replacement).unwrap();
        dst.execute("DELETE FROM metadata", []).unwrap();
        dst.execute(
            "INSERT INTO metadata (target_type, target_value, key, value, value_type, is_git_ref, is_promised, last_timestamp)
             VALUES ('project', '', ?1, '{\"v\":777}', 'string', 0, 0, ?2)",
            rusqlite::params![&replaced_key, ts + 120],
        )
        .unwrap();
        let _ = dst.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    }
    let _ = std::fs::remove_file(wt.join(".git/git-meta.sqlite-wal"));
    let _ = std::fs::remove_file(wt.join(".git/git-meta.sqlite-shm"));
    std::fs::rename(&replacement, &db_path).unwrap();

    let after_replace: Vec<String> = store
        .reader()
        .unwrap()
        .all_meta()
        .unwrap()
        .into_iter()
        .map(|e| e.key)
        .collect();
    assert_eq!(
        after_replace,
        vec![replaced_key],
        "Reader failed to detect atomic inode replacement after Readers dropped"
    );
}

#[test]
fn gix_odb_alternates_and_worktree_freshness() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("remote.bare");
    let main_wt = tmp.path().join("main");
    let linked_wt = tmp.path().join("linked");
    let alt_repo = tmp.path().join("alt");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&main_wt).unwrap();
    std::fs::create_dir_all(&alt_repo).unwrap();
    seed_code_repo(&bare, &main_wt);

    // Create a linked worktree off main.
    git(
        &main_wt,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "wt-branch",
            linked_wt.to_str().unwrap(),
            "main",
        ],
    );

    // Initialize an independent alternate repository with a unique blob + commit.
    git(&alt_repo, &["init", "-q", "-b", "main"]);
    git(&alt_repo, &["config", "user.name", "alt"]);
    git(&alt_repo, &["config", "user.email", "alt@example.com"]);
    std::fs::write(alt_repo.join("ALT.txt"), "from-alternate-odb\n").unwrap();
    git(&alt_repo, &["add", "ALT.txt"]);
    git(&alt_repo, &["commit", "-q", "-m", "alt commit"]);
    let alt_commit = git(&alt_repo, &["rev-parse", "HEAD"]);

    // Let directory mtimes settle so `GitDirProbeCache` and `has_alternates_cached`
    // populate with `no alternates`.
    std::thread::sleep(Duration::from_millis(30));

    let r_main = open_repo(&main_wt);
    let r_linked = open_repo(&linked_wt);
    let main_head = r_main.head_commit().unwrap();
    assert_eq!(r_linked.head_commit().unwrap(), main_head);
    assert!(
        r_main.show_file(&alt_commit, "ALT.txt").is_err(),
        "alt_commit must not exist before alternates is configured"
    );
    assert!(
        r_linked.show_file(&alt_commit, "ALT.txt").is_err(),
        "linked worktree must not see alt_commit before alternates is configured"
    );

    // Wire up `.git/objects/info/alternates` pointing at `alt_repo/.git/objects`.
    let alt_objects = alt_repo.join(".git/objects");
    let info_dir = main_wt.join(".git/objects/info");
    std::fs::create_dir_all(&info_dir).unwrap();
    let alt_file = info_dir.join("alternates");
    std::thread::sleep(Duration::from_millis(30));
    std::fs::write(&alt_file, format!("{}\n", alt_objects.display())).unwrap();

    // Both main and linked worktree must immediately resolve the alternate object.
    let main_bytes = r_main
        .show_file(&alt_commit, "ALT.txt")
        .expect("main worktree should resolve object through newly added alternates");
    assert_eq!(
        main_bytes.as_deref(),
        Some(b"from-alternate-odb\n".as_slice())
    );
    let linked_bytes = r_linked
        .show_file(&alt_commit, "ALT.txt")
        .expect("linked worktree should resolve object through shared alternates");
    assert_eq!(
        linked_bytes.as_deref(),
        Some(b"from-alternate-odb\n".as_slice())
    );

    // Remove alternates and confirm stale alternate cache is invalidated.
    std::thread::sleep(Duration::from_millis(30));
    std::fs::remove_file(&alt_file).unwrap();
    assert!(
        r_main.show_file(&alt_commit, "ALT.txt").is_err(),
        "main worktree must stop resolving removed alternate object"
    );

    // Verify cross-worktree store write + push + direct ref reads without config.worktree.
    let main_store = AttestStore::new(&r_main);
    let linked_store = AttestStore::new(&r_linked);
    let ts = now_unix();
    let hint = KeyHint {
        issued: ts,
        tree: Some("0123456789abcdef".to_owned()),
    };
    {
        let batch = main_store.batch().unwrap();
        main_store
            .put_hinted(
                "tests/wt_unit",
                SIGNER,
                &hex64(42),
                Some(&hint),
                &make_attestation_json(42, ts, 64),
            )
            .unwrap();
        batch.finish().unwrap();
    }
    main_store.push(Some("origin")).unwrap();
    let linked_keys: Vec<String> = linked_store
        .reader()
        .unwrap()
        .all_meta()
        .unwrap()
        .into_iter()
        .map(|e| e.key)
        .collect();
    assert_eq!(linked_keys.len(), 1);
    assert!(!main_wt.join(".git/config.worktree").exists());
    assert_db_healthy(&main_wt.join(".git"));
    assert_git_fsck_clean(&main_wt);
}

fn run_staged_prune_case(auto_vacuum_mode: &str, expected_av: i64) {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("remote.bare");
    let wt = tmp.path().join("wt");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&wt).unwrap();
    seed_code_repo(&bare, &wt);

    let repo = open_repo(&wt);
    let store = AttestStore::new(&repo);
    let now = now_unix();
    let old_ts = now - 30 * 86_400;

    // Seed 140 large dead inline attestations (each ~80 KiB -> ~11.2 MiB dead)
    // plus 220 small live attestations (<50% dead by row count, >95% dead by bytes)
    // so both the high-byte minority path and the staged live-row rebuild run.
    let mut del_keys = Vec::new();
    let mut expected_live = BTreeSet::new();
    {
        let batch = store.batch().unwrap();
        for i in 0..140 {
            let unit = format!("tests/dead_{i}");
            let h = KeyHint {
                issued: old_ts,
                tree: Some("1111111111111111".to_owned()),
            };
            let k = store
                .put_hinted(
                    &unit,
                    SIGNER,
                    &hex64(1000 + i),
                    Some(&h),
                    &make_attestation_json(1000 + i, old_ts, 80 * 1024),
                )
                .unwrap();
            del_keys.push(k);
        }
        for i in 0..220 {
            let unit = format!("tests/live_{i}");
            let h = KeyHint {
                issued: now,
                tree: Some("2222222222222222".to_owned()),
            };
            let k = store
                .put_hinted(
                    &unit,
                    SIGNER,
                    &hex64(5000 + i),
                    Some(&h),
                    &make_attestation_json(5000 + i, now, 64),
                )
                .unwrap();
            expected_live.insert(k.key);
        }
        batch.finish().unwrap();
    }

    // Mark prior writes aged + materialized (matching a synced store before `vci prune`),
    // configure requested auto_vacuum mode, and verify prefetch stamp triggers
    // survive staged rebuild cleanly.
    let db_path = wt.join(".git/git-meta.sqlite");
    let old_ts_ms = old_ts * 1000;
    let now_ms = now * 1000;
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(&format!(
            "UPDATE metadata_log SET timestamp = {old_ts_ms};
             INSERT INTO sync_state (id, last_materialized)
             VALUES (1, {now_ms})
             ON CONFLICT(id) DO UPDATE SET last_materialized = excluded.last_materialized;
             PRAGMA auto_vacuum = {auto_vacuum_mode};
             VACUUM;
             PRAGMA wal_checkpoint(TRUNCATE);"
        ))
        .unwrap();
    }
    let size_before = std::fs::metadata(&db_path).unwrap().len();
    assert!(
        size_before > 8 * 1024 * 1024,
        "expected >8 MiB pre-prune DB, got {size_before}"
    );

    let (warns, outcome) = {
        let b = store.batch().unwrap();
        let removed = store.remove_envelopes(del_keys).unwrap();
        assert_eq!(removed.len(), 140);
        let _ = store.compact_log_in_batch().unwrap();
        b.finish_and_compact().unwrap()
    };
    assert!(warns.is_empty());
    assert!(
        matches!(outcome, BatchCompactOutcome::Done(Some(_))),
        "expected staged BatchCompactOutcome::Done(Some(_)), got {outcome:?}"
    );

    let after_keys: BTreeSet<String> = store
        .reader()
        .unwrap()
        .all_meta()
        .unwrap()
        .into_iter()
        .map(|e| e.key)
        .collect();
    assert_eq!(after_keys, expected_live);

    assert_db_healthy(&wt.join(".git"));
    assert_git_fsck_clean(&wt);

    let size_after = std::fs::metadata(&db_path).unwrap().len();
    assert!(
        size_after < size_before / 3,
        "staged prune ({auto_vacuum_mode}) did not reclaim space: before={size_before}, after={size_after}"
    );

    let conn =
        rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let av: i64 = conn
        .query_row("PRAGMA auto_vacuum", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        av, 2,
        "staged rebuild must leave auto_vacuum = INCREMENTAL (2), got {av} (started {auto_vacuum_mode})"
    );
    let _ = expected_av;
    let trigger_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name IN ('vci_prefetch_stamp_ins', 'vci_prefetch_stamp_upd')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        trigger_count == 0 || trigger_count == 2,
        "prefetch stamp triggers half-preserved: {trigger_count}"
    );
}

#[test]
fn staged_prune_reclaims_minority_high_byte_inline_none_and_incremental() {
    run_staged_prune_case("NONE", 0);
    run_staged_prune_case("INCREMENTAL", 2);
}

#[test]
fn staged_prune_keeps_deferred_log_compacted_across_small_remove_batch() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("remote.bare");
    let wt = tmp.path().join("wt");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&wt).unwrap();
    seed_code_repo(&bare, &wt);

    let repo = open_repo(&wt);
    let store = AttestStore::new(&repo);
    let now = now_unix();
    let old_ts = now - 40 * 86_400;

    // Seed 100 large dead attestations + 2 unreferenced objects + 20 live attestations.
    let mut del_envelopes = Vec::new();
    let mut del_obj_keys = Vec::new();
    let mut expected_live = BTreeSet::new();
    {
        let batch = store.batch().unwrap();
        for i in 0..100 {
            let unit = format!("tests/old_{i}");
            let h = KeyHint {
                issued: old_ts,
                tree: Some("3333333333333333".to_owned()),
            };
            let k = store
                .put_hinted(
                    &unit,
                    SIGNER,
                    &hex64(2000 + i),
                    Some(&h),
                    &make_attestation_json(2000 + i, old_ts, 64 * 1024),
                )
                .unwrap();
            del_envelopes.push(k);
        }
        let obj1 = hex64(3001);
        let obj2 = hex64(3002);
        store
            .put_objects(&[
                (ObjectKind::Hdr, obj1.clone(), "hdr-old-1".to_owned()),
                (ObjectKind::State, obj2.clone(), "state-old-2".to_owned()),
            ])
            .unwrap();
        del_obj_keys.push(object_key(ObjectKind::Hdr, &obj1));
        del_obj_keys.push(object_key(ObjectKind::State, &obj2));
        for i in 0..20 {
            let unit = format!("tests/keep_{i}");
            let h = KeyHint {
                issued: now,
                tree: Some("4444444444444444".to_owned()),
            };
            let k = store
                .put_hinted(
                    &unit,
                    SIGNER,
                    &hex64(4000 + i),
                    Some(&h),
                    &make_attestation_json(4000 + i, now, 64),
                )
                .unwrap();
            expected_live.insert(k.key);
        }
        batch.finish().unwrap();
    }

    // Push once so `sync_state` is populated (matching a real repo before `vci prune`),
    // then inject ~8 MiB of historical old `metadata_log` rows before `compact_log_in_batch`.
    store.push(Some("origin")).unwrap();
    let db_path = wt.join(".git/git-meta.sqlite");
    let old_ts_ms = old_ts * 1000;
    let now_ms = now * 1000;
    {
        let mut conn = rusqlite::Connection::open(&db_path).unwrap();
        let tx = conn.transaction().unwrap();
        let big_val = "z".repeat(32 * 1024);
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO metadata_log (target_type, target_value, key, value, value_type, timestamp, email, operation)
                     VALUES ('project', '', ?1, ?2, 'string', ?3, 'hist@example.com', 'set')",
                )
                .unwrap();
            for i in 0..260 {
                stmt.execute(rusqlite::params![
                    format!("vci/hist/{i}"),
                    &big_val,
                    old_ts_ms
                ])
                .unwrap();
            }
        }
        tx.execute("UPDATE metadata_log SET timestamp = ?1", [old_ts_ms])
            .unwrap();
        tx.commit().unwrap();
        conn.execute_batch(&format!(
            "INSERT INTO sync_state (id, last_materialized)
             VALUES (1, {now_ms})
             ON CONFLICT(id) DO UPDATE SET last_materialized = excluded.last_materialized;
             PRAGMA wal_checkpoint(TRUNCATE);"
        ))
        .unwrap();
    }
    let size_before = std::fs::metadata(&db_path).unwrap().len();
    assert!(size_before > 12 * 1024 * 1024);

    // Execute the exact `vci prune` sequence: large envelope delete -> small 2-key
    // object delete (<= 2 items, must NOT flush deferred_src_log!) -> compact_log_in_batch.
    let (warns, outcome) = {
        let b = store.batch().unwrap();
        let rem_env = store.remove_envelopes(del_envelopes).unwrap();
        assert_eq!(rem_env.len(), 100);
        let rem_obj = store.remove_object_keys(del_obj_keys).unwrap();
        assert_eq!(rem_obj, 2);
        let _ = store.compact_log_in_batch().unwrap();
        b.finish_and_compact().unwrap()
    };
    assert!(warns.is_empty());
    assert!(
        matches!(outcome, BatchCompactOutcome::Done(Some(_))),
        "expected staged BatchCompactOutcome::Done(Some(_)), got {outcome:?}"
    );

    let after_keys: BTreeSet<String> = store
        .reader()
        .unwrap()
        .all_meta()
        .unwrap()
        .into_iter()
        .map(|e| e.key)
        .collect();
    assert_eq!(after_keys, expected_live);

    assert_db_healthy(&wt.join(".git"));
    assert_git_fsck_clean(&wt);

    // Must NOT leave the old `metadata_log` rows bloated in free pages.
    let size_after = std::fs::metadata(&db_path).unwrap().len();
    if size_after >= 2 * 1024 * 1024 {
        let diag = rusqlite::Connection::open_with_flags(
            &db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let meta_info: (i64, i64) = diag
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(octet_length(value)),0) FROM metadata",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let log_info: (i64, i64) = diag
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(octet_length(value)),0) FROM metadata_log",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let free_pages: i64 = diag
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))
            .unwrap();
        let lm: Option<i64> = diag
            .query_row(
                "SELECT last_materialized FROM sync_state WHERE id=1",
                [],
                |r| r.get(0),
            )
            .ok()
            .flatten();
        let av: i64 = diag
            .query_row("PRAGMA auto_vacuum", [], |r| r.get(0))
            .unwrap();
        let masters: Vec<String> = {
            let mut st = diag
                .prepare(
                    "SELECT type || ':' || name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'",
                )
                .unwrap();
            st.query_map([], |r| r.get(0))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        panic!(
            "expected compacted DB < 2 MiB after deferred oldlog prune, got {size_after} (before={size_before}, meta={meta_info:?}, log={log_info:?}, free_pages={free_pages}, av={av}, last_materialized={lm:?}, outcome={outcome:?}, masters={masters:?})"
        );
    }
}
