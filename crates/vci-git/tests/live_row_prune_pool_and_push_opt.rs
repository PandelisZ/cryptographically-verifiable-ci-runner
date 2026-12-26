//! Regression tests for Post-`v111` Optimization Target #1:
//! 1. High-eviction live-row staged warm prune (`try_staged_live_row_remove_batch`)
//!    parity (`NONE` & `INCREMENTAL`), fail-closed fallbacks, and exact metadata preservation.
//! 2. Cross-thread shared RO SQLite handle pooling (`GLOBAL_RO_SHARED`), same-thread
//!    re-entrancy, external inode/file replacement invalidation, and `HEAD_CACHE` freshness.
//! 3. `10k`/incremental no-op push short-circuit soundness (`LAST_ALL_META_HINTS`,
//!    `metadata_all_valid_targets`, lazy `deletion_records_ro`, `ro_modified_keys_since`,
//!    and `purge_unserializable_rows` SQL superset filter).

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::time::{SystemTime, UNIX_EPOCH};

use camino::Utf8Path;
use vci_git::meta::BatchCompactOutcome;
use vci_git::{AttestStore, PushStatus, Repo, StoredEnvelope};
use vci_store::{KeyHint, parse_key_hint};

const SIGNER: &str = "0123456789abcdef";

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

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

fn db_path(dir: &Path) -> std::path::PathBuf {
    dir.join(".git").join("git-meta.sqlite")
}

fn assert_db_healthy_and_wal_zero(dir: &Path) {
    let dbp = db_path(dir);
    let wal = dir.join(".git").join("git-meta.sqlite-wal");
    let wal_len = std::fs::metadata(&wal).map(|m| m.len()).unwrap_or(0);
    assert_eq!(wal_len, 0, "expected WAL == 0 B at {}", wal.display());
    let con = rusqlite::Connection::open(&dbp).unwrap();
    let ok: String = con
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ok, "ok");
    let uv: i32 = con
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(uv, 6);
    let idx_count: i64 = con
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_autoindex_%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(idx_count, 13, "all 13 secondary indexes must exist");
    let trg_count: i64 = con
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'trigger'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(trg_count, 6, "all 6 auxiliary triggers must exist");
}

fn logical_db_merkle(dir: &Path) -> String {
    let con = rusqlite::Connection::open(db_path(dir)).unwrap();
    let mut buf = Vec::new();

    {
        let mut s = con
            .prepare(
                "SELECT target_type, target_value, key, value, value_type, is_git_ref, is_promised \
                 FROM metadata ORDER BY target_type, target_value, key",
            )
            .unwrap();
        for r in s
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })
            .unwrap()
        {
            let (tt, tv, k, v, vt, ig, ip) = r.unwrap();
            buf.extend_from_slice(format!("M|{tt}|{tv}|{k}|{v}|{vt}|{ig}|{ip}\n").as_bytes());
        }
    }

    {
        let mut s = con
            .prepare(
                "SELECT tombstone_type, target_type, target_value, key, entry_id, value \
                 FROM tombstones ORDER BY tombstone_type, target_type, target_value, key, entry_id",
            )
            .unwrap();
        for r in s
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                ))
            })
            .unwrap()
        {
            let (tmt, tt, tv, k, eid, v) = r.unwrap();
            buf.extend_from_slice(format!("T|{tmt}|{tt}|{tv}|{k}|{eid}|{v}\n").as_bytes());
        }
    }

    {
        let mut s = con
            .prepare(
                "SELECT rowid, target_type, target_value, key, operation \
                 FROM metadata_log ORDER BY rowid",
            )
            .unwrap();
        for r in s
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .unwrap()
        {
            let (rid, tt, tv, k, op) = r.unwrap();
            buf.extend_from_slice(format!("L|{rid}|{tt}|{tv}|{k}|{op}\n").as_bytes());
        }
    }

    {
        let mut s = con
            .prepare(
                "SELECT DISTINCT target_type, target_value, key \
                 FROM vci_cover_gone ORDER BY target_type, target_value, key",
            )
            .unwrap();
        for r in s
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .unwrap()
        {
            let (tt, tv, k) = r.unwrap();
            buf.extend_from_slice(format!("G|{tt}|{tv}|{k}\n").as_bytes());
        }
    }

    vci_core::blake3_hex(&buf)
}

fn hex64(n: usize) -> String {
    format!("{n:064x}")
}

/// Seed a >= 2.5 MiB store with `total` rows (40 KiB each), a pre-existing
/// tombstone (overlapping index 0 + one disjoint), non-contiguous `metadata_log`
/// rowids, and a `vci_gc_clean` row.
fn seed_large_store(
    dir: &Path,
    total: usize,
    auto_vacuum_incremental: bool,
) -> Vec<StoredEnvelope> {
    let repo = open_repo(dir);
    let st = AttestStore::new(&repo);
    let hint = KeyHint {
        issued: 1_700_000_000,
        tree: Some("0123456789abcdef".to_owned()),
    };
    let payload = format!("\"{}\"", "x".repeat(40 * 1024));
    let mut envs = Vec::with_capacity(total);
    {
        let batch = st.batch().unwrap();
        for i in 0..total {
            let unit = format!("pkg/mod{}/test_{i:03}.rs", i % 5);
            let env = st
                .put_hinted(
                    &unit,
                    SIGNER,
                    &hex64(i + 1),
                    Some(&hint),
                    payload.as_bytes(),
                )
                .unwrap();
            envs.push(env);
        }
        assert!(batch.finish().unwrap().is_empty());
    }
    {
        let con = rusqlite::Connection::open(db_path(dir)).unwrap();
        let mode = if auto_vacuum_incremental { 2 } else { 0 };
        con.execute_batch(&format!(
            "PRAGMA auto_vacuum = {mode}; VACUUM; PRAGMA wal_checkpoint(TRUNCATE);"
        ))
        .unwrap();
        let e0 = &envs[0];
        let tv0 = e0.target.strip_prefix("path:").unwrap();
        con.execute(
            "INSERT OR REPLACE INTO tombstones \
             (tombstone_type, target_type, target_value, key, entry_id, value, timestamp, email) \
             VALUES ('metadata', 'path', ?1, ?2, '', '', 1000, 'old@example.com')",
            rusqlite::params![tv0, &e0.key],
        )
        .unwrap();
        con.execute(
            "INSERT OR REPLACE INTO tombstones \
             (tombstone_type, target_type, target_value, key, entry_id, value, timestamp, email) \
             VALUES ('metadata', 'path', 'pkg/disjoint.rs', 'vci:attestation:old', '', '', 2000, 'old@example.com')",
            [],
        )
        .unwrap();
        // Create a gap in metadata_log rowids to verify exact rowid preservation.
        con.execute("DELETE FROM metadata_log WHERE rowid = 2", [])
            .unwrap();
        con.execute(
            "INSERT OR REPLACE INTO vci_gc_clean \
             (id, state_min_newest, grace_min_issued, legacy, legacy_unread, blocked, legacy_reads_max, clean_max_id, clean_row_count) \
             VALUES (1, 1, 1, 0, 0, 0, 0, 99999, ?1)",
            [total as i64],
        )
        .unwrap();
        con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }
    assert!(
        std::fs::metadata(db_path(dir)).unwrap().len() >= 2 * 1024 * 1024,
        "seeded store must exceed 2 MiB live-row rebuild threshold"
    );
    envs
}

#[test]
fn live_row_staged_prune_high_eviction_none_and_incremental_parity() {
    for auto_vacuum_incremental in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let bare_a = tmp.path().join("bare_a.git");
        let bare_b = tmp.path().join("bare_b.git");
        let work_fast = tmp.path().join("work_fast");
        let work_ref = tmp.path().join("work_ref");
        std::fs::create_dir_all(&bare_a).unwrap();
        std::fs::create_dir_all(&bare_b).unwrap();
        std::fs::create_dir_all(&work_fast).unwrap();
        std::fs::create_dir_all(&work_ref).unwrap();
        seed_code_repo(&bare_a, &work_fast);
        seed_code_repo(&bare_b, &work_ref);

        let envs_fast = seed_large_store(&work_fast, 80, auto_vacuum_incremental);
        let envs_ref = seed_large_store(&work_ref, 80, auto_vacuum_incremental);
        let before_bytes = std::fs::metadata(db_path(&work_fast)).unwrap().len();

        // Delete 70 of 80 rows (87.5% eviction -> triggers staged live-row rebuild on work_fast).
        let del_fast: Vec<StoredEnvelope> = envs_fast[..70].to_vec();
        let del_ref: Vec<StoredEnvelope> = envs_ref[..70].to_vec();

        // Fast path: idle lazy batch, no concurrent opener.
        let (rep_before, rep_after) = {
            let repo = open_repo(&work_fast);
            let st = AttestStore::new(&repo);
            let b = st.batch().unwrap();
            let removed = st.remove_envelopes(del_fast).unwrap();
            assert_eq!(removed.len(), 70);
            let (warns, outcome) = b.finish_and_compact().unwrap();
            assert!(warns.is_empty());
            match outcome {
                BatchCompactOutcome::Done(Some(pair)) => pair,
                other => panic!("expected BatchCompactOutcome::Done(Some(..)), got {other:?}"),
            }
        };

        // Reference path: hold an open SQLite handle so staged rebuild & staged copy both fail
        // closed to in-place WAL + full compaction.
        {
            let _hold = rusqlite::Connection::open(db_path(&work_ref)).unwrap();
            let repo = open_repo(&work_ref);
            let st = AttestStore::new(&repo);
            let b = st.batch().unwrap();
            let removed = st.remove_envelopes(del_ref).unwrap();
            assert_eq!(removed.len(), 70);
            let (warns, _) = b.finish_and_compact().unwrap();
            assert!(warns.is_empty());
            drop(_hold);
            let _ = st.compact_store().unwrap();
        }

        assert_db_healthy_and_wal_zero(&work_fast);
        assert_db_healthy_and_wal_zero(&work_ref);

        let after_bytes = std::fs::metadata(db_path(&work_fast)).unwrap().len();
        assert_eq!(rep_before, before_bytes);
        assert_eq!(rep_after, after_bytes);
        assert!(
            after_bytes + 2 * 1024 * 1024 < before_bytes,
            "expected >2 MiB compaction (70x40 KiB dead metadata rows reclaimed): before={before_bytes}, after={after_bytes}"
        );

        // Verify exact logical Merkle parity (metadata, tombstones, metadata_log rowids, vci_cover_gone).
        assert_eq!(
            logical_db_merkle(&work_fast),
            logical_db_merkle(&work_ref),
            "logical DB state mismatch for auto_vacuum_incremental={auto_vacuum_incremental}"
        );

        // Verify vci_gc_clean was cleared because rows were deleted, and overlapping tombstone was upserted.
        {
            let con = rusqlite::Connection::open(db_path(&work_fast)).unwrap();
            let gc_rows: i64 = con
                .query_row("SELECT count(*) FROM vci_gc_clean", [], |r| r.get(0))
                .unwrap();
            assert_eq!(
                gc_rows, 0,
                "vci_gc_clean must be cleared on non-empty deletion"
            );
            let e0 = &envs_fast[0];
            let tv0 = e0.target.strip_prefix("path:").unwrap();
            let ts0: i64 = con
                .query_row(
                    "SELECT timestamp FROM tombstones WHERE target_type = 'path' AND target_value = ?1 AND key = ?2",
                    rusqlite::params![tv0, &e0.key],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(
                ts0 > 1000,
                "overlapping tombstone timestamp must be upserted"
            );
        }

        // Normalize only wall-clock deletion timestamps before push so we verify
        // exact 40-hex `refs/meta/main^{tree}` parity across every path and blob!
        for dir in [&work_fast, &work_ref] {
            let con = rusqlite::Connection::open(db_path(dir)).unwrap();
            con.execute_batch(
                "UPDATE metadata SET last_timestamp = 1700000000000; \
                 UPDATE tombstones SET timestamp = 1700000001000; \
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )
            .unwrap();
        }

        // Verify exact 40-hex Git tree OID parity after push!
        let r_fast = AttestStore::new(&open_repo(&work_fast))
            .push(Some("origin"))
            .unwrap();
        let r_ref = AttestStore::new(&open_repo(&work_ref))
            .push(Some("origin"))
            .unwrap();
        assert_eq!(r_fast.status, PushStatus::Pushed);
        assert_eq!(r_ref.status, PushStatus::Pushed);
        let tree_fast = git(&bare_a, &["rev-parse", "refs/meta/main^{tree}"]);
        let tree_ref = git(&bare_b, &["rev-parse", "refs/meta/main^{tree}"]);
        assert_eq!(
            tree_fast, tree_ref,
            "40-hex refs/meta/main^{{tree}} must match"
        );
    }
}

#[test]
fn live_row_staged_prune_fallbacks_and_edge_cases() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    seed_code_repo(&bare, &work);

    // Sub-case A: non-empty `list_values` + unknown auxiliary table + empty `sync_state`
    // must fail closed without losing the unknown table, list_values, or empty sync_state.
    let envs = seed_large_store(&work, 70, false);
    {
        let con = rusqlite::Connection::open(db_path(&work)).unwrap();
        con.execute_batch(
            "DELETE FROM sync_state; \
             CREATE TABLE custom_aux (k TEXT PRIMARY KEY); \
             INSERT INTO custom_aux VALUES ('keep-me'); \
             INSERT INTO list_values (metadata_id, value, timestamp) VALUES (1, 'v1', 1); \
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();
    }
    {
        let repo = open_repo(&work);
        let st = AttestStore::new(&repo);
        let b = st.batch().unwrap();
        assert_eq!(
            st.remove_envelopes(envs[10..65].to_vec()).unwrap().len(),
            55
        );
        let (warns, _) = b.finish_and_compact().unwrap();
        assert!(warns.is_empty());
    }
    assert_db_healthy_and_wal_zero(&work);
    {
        let con = rusqlite::Connection::open(db_path(&work)).unwrap();
        let aux: String = con
            .query_row("SELECT k FROM custom_aux", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            aux, "keep-me",
            "unknown table must survive fail-closed fallback"
        );
        let lv: i64 = con
            .query_row("SELECT count(*) FROM list_values", [], |r| r.get(0))
            .unwrap();
        assert_eq!(lv, 1, "list_values must survive fail-closed fallback");
        let ss: i64 = con
            .query_row("SELECT count(*) FROM sync_state", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ss, 0, "empty sync_state must stay empty");
    }

    // Sub-case B: empty `sync_state` on the eligible live-row rebuild path stays empty,
    // AND an all-miss batch (>= 36 non-existent keys) preserves `vci_gc_clean`.
    let bare2 = tmp.path().join("bare2.git");
    let work2 = tmp.path().join("work2");
    std::fs::create_dir_all(&bare2).unwrap();
    std::fs::create_dir_all(&work2).unwrap();
    seed_code_repo(&bare2, &work2);
    let envs2 = seed_large_store(&work2, 70, false);
    {
        let con = rusqlite::Connection::open(db_path(&work2)).unwrap();
        con.execute_batch("DELETE FROM sync_state; PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }
    {
        let missing: Vec<StoredEnvelope> = (0..36)
            .map(|i| StoredEnvelope {
                target: format!("path:pkg/missing_{i}.rs"),
                key: format!(
                    "vci:attestation:{}:{SIGNER}:{}:1234.0123456789abcdef",
                    hex64(9000 + i),
                    hex64(9500 + i)
                ),
                test_key: hex64(9000 + i),
                signer: SIGNER.to_owned(),
                storage_key: hex64(9500 + i),
                issued: Some(0x1234),
                tree: Some("0123456789abcdef".to_owned()),
                bytes: Vec::new(),
                error: None,
            })
            .collect();
        let repo = open_repo(&work2);
        let st = AttestStore::new(&repo);
        let b = st.batch().unwrap();
        assert_eq!(st.remove_envelopes(missing).unwrap().len(), 0);
        let (warns, _) = b.finish_and_compact().unwrap();
        assert!(warns.is_empty());
    }
    {
        let con = rusqlite::Connection::open(db_path(&work2)).unwrap();
        let gc_rows: i64 = con
            .query_row("SELECT count(*) FROM vci_gc_clean", [], |r| r.get(0))
            .unwrap();
        assert_eq!(gc_rows, 1, "all-miss batch must preserve vci_gc_clean");
    }
    {
        let repo = open_repo(&work2);
        let st = AttestStore::new(&repo);
        let b = st.batch().unwrap();
        assert_eq!(st.remove_envelopes(envs2[..60].to_vec()).unwrap().len(), 60);
        let (warns, _) = b.finish_and_compact().unwrap();
        assert!(warns.is_empty());
    }
    assert_db_healthy_and_wal_zero(&work2);
    {
        let con = rusqlite::Connection::open(db_path(&work2)).unwrap();
        let ss: i64 = con
            .query_row("SELECT count(*) FROM sync_state", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ss, 0, "live-row rebuild must preserve empty sync_state");
    }
}

#[test]
fn global_ro_pool_cross_thread_reuse_reentrancy_and_invalidation() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    seed_code_repo(&bare, &work);

    let hint = KeyHint {
        issued: now_unix(),
        tree: Some("0123456789abcdef".to_owned()),
    };
    let e1 = {
        let repo = open_repo(&work);
        let st = AttestStore::new(&repo);
        let b = st.batch().unwrap();
        let e = st
            .put_hinted("src/a.rs", SIGNER, &hex64(1), Some(&hint), b"\"v1\"")
            .unwrap();
        assert!(b.finish().unwrap().is_empty());
        e
    };

    // 1. Multi-threaded concurrent reads + same-thread re-entrant nested readers
    //    (proves GLOBAL_RO_SHARED reuse & SHARED_RO_BORROW_DEPTH never deadlock).
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let w = work.clone();
        let bar = Arc::clone(&barrier);
        let k1_c = e1.key.clone();
        handles.push(std::thread::spawn(move || {
            let repo = open_repo(&w);
            let st = AttestStore::new(&repo);
            bar.wait();
            let r1 = st.reader().unwrap();
            let c1 = r1.candidates("src/a.rs").unwrap();
            assert_eq!(c1.len(), 1);
            assert_eq!(c1[0].key, k1_c);
            // Nested re-entrant read on the same thread while holding r1!
            let r2 = st.reader().unwrap();
            let all = r2.all_meta().unwrap();
            assert_eq!(all.len(), 1);
            assert_eq!(all[0].key, k1_c);
            // Keep both readers alive across each other's queries.
            assert_eq!(r1.candidates("src/a.rs").unwrap().len(), 1);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // 2. External file replacement (new inode via sibling copy + rename) must invalidate
    //    GLOBAL_RO_SHARED immediately on every worker thread.
    let bare_alt = tmp.path().join("bare_alt.git");
    let work_alt = tmp.path().join("work_alt");
    std::fs::create_dir_all(&bare_alt).unwrap();
    std::fs::create_dir_all(&work_alt).unwrap();
    seed_code_repo(&bare_alt, &work_alt);
    {
        let repo = open_repo(&work_alt);
        let st = AttestStore::new(&repo);
        let b = st.batch().unwrap();
        st.put_hinted("src/a.rs", SIGNER, &hex64(1), Some(&hint), b"\"v1\"")
            .unwrap();
        st.put_hinted("src/b.rs", SIGNER, &hex64(2), Some(&hint), b"\"v2\"")
            .unwrap();
        assert!(b.finish().unwrap().is_empty());
    }
    let staged = work.join(".git").join("git-meta.sqlite.replaced");
    std::fs::copy(db_path(&work_alt), &staged).unwrap();
    std::fs::rename(&staged, db_path(&work)).unwrap();

    let barrier2 = Arc::new(Barrier::new(4));
    let mut handles2 = Vec::new();
    for _ in 0..4 {
        let w = work.clone();
        let bar = Arc::clone(&barrier2);
        handles2.push(std::thread::spawn(move || {
            let repo = open_repo(&w);
            let st = AttestStore::new(&repo);
            bar.wait();
            let all = st.reader().unwrap().all_meta().unwrap();
            assert_eq!(
                all.len(),
                2,
                "external DB file replacement must invalidate global RO pool"
            );
        }));
    }
    for h in handles2 {
        h.join().unwrap();
    }

    // 3. Subsequent RW write + drop leaves WAL == 0 B (no lingering RO fd pinning WAL).
    {
        let repo = open_repo(&work);
        let st = AttestStore::new(&repo);
        let b = st.batch().unwrap();
        st.put_hinted("src/c.rs", SIGNER, &hex64(3), Some(&hint), b"\"v3\"")
            .unwrap();
        assert!(b.finish().unwrap().is_empty());
    }
    assert_db_healthy_and_wal_zero(&work);
}

#[test]
fn head_cache_invalidation_across_branch_switch_commit_and_detach() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    seed_code_repo(&bare, &work);

    let c1 = git(&work, &["rev-parse", "HEAD"]);
    let repo = open_repo(&work);
    assert_eq!(repo.head_commit().unwrap(), c1);

    // Advance HEAD via a new commit on main.
    std::fs::write(work.join("a.txt"), "one\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-q", "-m", "c2"]);
    let c2 = git(&work, &["rev-parse", "HEAD"]);
    assert_ne!(c1, c2);
    assert_eq!(repo.head_commit().unwrap(), c2);

    // Switch to a new branch and commit.
    git(&work, &["checkout", "-q", "-b", "feat"]);
    std::fs::write(work.join("b.txt"), "two\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-q", "-m", "c3"]);
    let c3 = git(&work, &["rev-parse", "HEAD"]);
    assert_eq!(repo.head_commit().unwrap(), c3);

    // Detach HEAD onto c1.
    git(&work, &["checkout", "-q", "--detach", &c1]);
    assert_eq!(repo.head_commit().unwrap(), c1);

    // Switch back to main.
    git(&work, &["checkout", "-q", "main"]);
    assert_eq!(repo.head_commit().unwrap(), c2);
}

#[test]
fn push_noop_short_circuit_soundness_under_adversarial_mutations() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    let peer = tmp.path().join("peer");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&peer).unwrap();
    seed_code_repo(&bare, &work);
    git(&peer, &["clone", "-q", bare.to_str().unwrap(), "."]);
    git(&peer, &["config", "user.name", "peer"]);
    git(&peer, &["config", "user.email", "peer@example.com"]);

    let hint = KeyHint {
        issued: now_unix(),
        tree: Some("0123456789abcdef".to_owned()),
    };
    let k3 = format!(
        "vci:attestation:{}:{SIGNER}:{}:{:x}.0123456789abcdef",
        vci_core::test_key("src/c.rs"),
        hex64(3),
        hint.issued
    );

    // Initial write + push.
    let e1 = {
        let repo = open_repo(&work);
        let st = AttestStore::new(&repo);
        let b = st.batch().unwrap();
        let e = st
            .put_hinted("src/a.rs", SIGNER, &hex64(1), Some(&hint), b"\"v1\"")
            .unwrap();
        assert!(b.finish().unwrap().is_empty());
        assert_eq!(st.push(Some("origin")).unwrap().status, PushStatus::Pushed);
        e
    };

    // Warm no-op push after `all_meta()` (primes LAST_ALL_META_HINTS + metadata_all_valid_targets).
    {
        let repo = open_repo(&work);
        let st = AttestStore::new(&repo);
        let all = st.reader().unwrap().all_meta().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(
            st.push(Some("origin")).unwrap().status,
            PushStatus::UpToDate
        );
    }

    // Adversarial #1: in-process put must invalidate caches & push.
    let e2 = {
        let repo = open_repo(&work);
        let st = AttestStore::new(&repo);
        let b = st.batch().unwrap();
        let e = st
            .put_hinted("src/b.rs", SIGNER, &hex64(2), Some(&hint), b"\"v2\"")
            .unwrap();
        assert!(b.finish().unwrap().is_empty());
        assert_eq!(st.push(Some("origin")).unwrap().status, PushStatus::Pushed);
        e
    };

    // Prime LAST_ALL_META_HINTS again, then Adversarial #2: raw external rusqlite INSERT
    // bypassing AttestStore & SQLITE_WRITE_EPOCH!
    {
        let repo = open_repo(&work);
        let st = AttestStore::new(&repo);
        let _ = st.reader().unwrap().all_meta().unwrap();
        let con = rusqlite::Connection::open(db_path(&work)).unwrap();
        let ts_ms = (now_unix() + 5) * 1000;
        con.execute(
            "INSERT INTO metadata (target_type, target_value, key, value, value_type, last_timestamp, is_git_ref, is_promised) \
             VALUES ('path', 'src/c.rs', ?1, '\"v3\"', 'string', ?2, 0, 0)",
            rusqlite::params![k3, ts_ms],
        )
        .unwrap();
        con.execute(
            "INSERT INTO metadata_log (target_type, target_value, key, value, value_type, operation, email, timestamp) \
             VALUES ('path', 'src/c.rs', ?1, '', 'string', 'set', 'ext@example.com', ?2)",
            rusqlite::params![k3, ts_ms],
        )
        .unwrap();
        con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        drop(con);
        assert_eq!(
            st.push(Some("origin")).unwrap().status,
            PushStatus::Pushed,
            "external SQLite INSERT must not be skipped by no-op push short-circuit"
        );
    }

    // Adversarial #3: raw external DELETE + tombstone INSERT must push deletion to remote.
    {
        let repo = open_repo(&work);
        let st = AttestStore::new(&repo);
        let _ = st.reader().unwrap().all_meta().unwrap();
        let con = rusqlite::Connection::open(db_path(&work)).unwrap();
        let ts_ms = (now_unix() + 10) * 1000;
        con.execute(
            "DELETE FROM metadata WHERE target_type = 'path' AND target_value = 'src/c.rs' AND key = ?1",
            [&k3],
        )
        .unwrap();
        con.execute(
            "INSERT OR REPLACE INTO tombstones \
             (tombstone_type, target_type, target_value, key, entry_id, value, timestamp, email) \
             VALUES ('metadata', 'path', 'src/c.rs', ?1, '', '', ?2, 'ext@example.com')",
            rusqlite::params![k3, ts_ms],
        )
        .unwrap();
        con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        drop(con);
        assert_eq!(
            st.push(Some("origin")).unwrap().status,
            PushStatus::Pushed,
            "external deletion + tombstone must not be skipped"
        );
    }

    // Adversarial #4: verify the external deletion in #3 actually removed `k3`
    // from the remote `refs/meta/main` tree, and an expired tombstone row does
    // not break no-op push convergence.
    {
        let remote_tree = git(&bare, &["ls-tree", "-r", "--name-only", "refs/meta/main"]);
        assert!(
            !remote_tree.contains(&k3),
            "remote tree must no longer contain externally deleted key"
        );
        let con = rusqlite::Connection::open(db_path(&work)).unwrap();
        con.execute(
            "INSERT OR REPLACE INTO tombstones \
             (tombstone_type, target_type, target_value, key, entry_id, value, timestamp, email) \
             VALUES ('metadata', 'path', 'src/expired.rs', 'vci:attestation:old', '', '', 1, 'old@example.com')",
            [],
        )
        .unwrap();
        con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }
    let _ = AttestStore::new(&open_repo(&work))
        .push(Some("origin"))
        .unwrap();

    // Adversarial #5: remote ref advances via peer push -> work must fetch & merge cleanly.
    let e_peer = {
        let repo = open_repo(&peer);
        let st = AttestStore::new(&repo);
        let b = st.batch().unwrap();
        let e = st
            .put_hinted("src/peer.rs", SIGNER, &hex64(4), Some(&hint), b"\"vpeer\"")
            .unwrap();
        assert!(b.finish().unwrap().is_empty());
        assert_eq!(st.push(Some("origin")).unwrap().status, PushStatus::Pushed);
        e
    };
    let _ = AttestStore::new(&open_repo(&work))
        .push(Some("origin"))
        .unwrap();
    {
        let keys: BTreeSet<String> = AttestStore::new(&open_repo(&work))
            .reader()
            .unwrap()
            .all_meta()
            .unwrap()
            .into_iter()
            .map(|e| e.key)
            .collect();
        assert!(keys.contains(&e1.key));
        assert!(keys.contains(&e2.key));
        assert!(keys.contains(&e_peer.key));
        assert!(!keys.contains(&k3));
    }

    // Adversarial #6: `last_materialized = NULL` with a local insert still pushes cleanly.
    {
        let repo = open_repo(&work);
        let st = AttestStore::new(&repo);
        let b = st.batch().unwrap();
        st.put_hinted("src/d.rs", SIGNER, &hex64(5), Some(&hint), b"\"v5\"")
            .unwrap();
        assert!(b.finish().unwrap().is_empty());
        let con = rusqlite::Connection::open(db_path(&work)).unwrap();
        con.execute("UPDATE sync_state SET last_materialized = NULL", [])
            .unwrap();
        con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }
    assert_eq!(
        AttestStore::new(&open_repo(&work))
            .push(Some("origin"))
            .unwrap()
            .status,
        PushStatus::Pushed
    );
}

#[test]
fn purge_unserializable_rows_and_all_meta_hint_parity() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    seed_code_repo(&bare, &work);

    // Seed an initial valid row via AttestStore so v6 schema exists, then insert edge-case
    // hinted/unhinted keys directly to verify `all_meta()` fast-path hint parity against `parse_key_hint`.
    {
        let repo = open_repo(&work);
        let st = AttestStore::new(&repo);
        let b = st.batch().unwrap();
        st.put("src/h0.rs", SIGNER, &hex64(99), b"\"ok\"").unwrap();
        assert!(b.finish().unwrap().is_empty());
    }
    let tk2 = hex64(2);
    let tk3 = hex64(3);
    let tk4 = hex64(4);
    let sk = hex64(99);
    let k_dash = format!("vci:attestation:{tk2}:{SIGNER}:{sk}:65f00000.-");
    let k_upper = format!("vci:attestation:{tk3}:{SIGNER}:{sk}:0000000a.0123456789ABCDEF");
    let k_norm = format!("vci:attestation:{tk4}:{SIGNER}:{sk}:65f00001.fedcba9876543210");
    {
        let con = rusqlite::Connection::open(db_path(&work)).unwrap();
        for (i, k) in [&k_dash, &k_upper, &k_norm].iter().enumerate() {
            let tv = format!("src/h{}.rs", i + 1);
            con.execute(
                "INSERT INTO metadata (target_type, target_value, key, value, value_type, last_timestamp, is_git_ref, is_promised) \
                 VALUES ('path', ?1, ?2, '\"ok\"', 'string', 1000, 0, 0)",
                rusqlite::params![tv, k],
            )
            .unwrap();
        }
        con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }

    let repo = open_repo(&work);
    let st = AttestStore::new(&repo);
    let envs = st.reader().unwrap().all_meta().unwrap();
    assert_eq!(envs.len(), 4);
    for env in &envs {
        let expected: Option<KeyHint> = parse_key_hint(&env.key);
        assert_eq!(env.issued, expected.as_ref().map(|h| h.issued));
        assert_eq!(env.tree, expected.and_then(|h| h.tree));
    }

    // Push once so the store is clean, then prime `LAST_ALL_META_HINTS`.
    assert_eq!(st.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    let _ = st.reader().unwrap().all_meta().unwrap();

    // Inject every category of unserializable row (NUL in path, short path < 3,
    // non-alphanumeric commit, unknown target_type, plus malformed tombstone AND
    // a non-attestation `vci:object:...` row with bad target so `scanned_rows < meta_count`
    // fails closed even after `all_meta()`!).
    {
        let con = rusqlite::Connection::open(db_path(&work)).unwrap();
        let bad_rows = [
            ("path", "src/a\0b.rs", "vci:attestation:bad1"),
            ("path", "ab", "vci:attestation:bad2"),
            ("commit", "bad/commit!", "vci:attestation:bad3"),
            ("bogus_type", "valid_target_len", "vci:attestation:bad4"),
            ("path", "x\0y.rs", "vci:object:non_attest_bad"),
        ];
        for (tt, tv, k) in bad_rows {
            con.execute(
                "INSERT INTO metadata (target_type, target_value, key, value, value_type, last_timestamp, is_git_ref, is_promised) \
                 VALUES (?1, ?2, ?3, '\"x\"', 'string', 1000, 0, 0)",
                rusqlite::params![tt, tv, k],
            )
            .unwrap();
        }
        con.execute(
            "INSERT INTO tombstones (tombstone_type, target_type, target_value, key, entry_id, value, timestamp, email) \
             VALUES ('metadata', 'path', ?1, 'vci:attestation:badt', '', '', 1000, 't@e')",
            ["t\0bad.rs"],
        )
        .unwrap();
        con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }

    // Call `all_meta()` BEFORE `push()` so LAST_ALL_META_HINTS is fresh on this DB
    // (must set `metadata_all_valid_targets = false` and fail closed!).
    let _ = st.reader().unwrap().all_meta().unwrap();
    let res = st.push(Some("origin")).unwrap();
    assert!(
        res.warnings
            .iter()
            .any(|w| w.contains("removed 6 entries from the local git-meta store")),
        "expected all 6 malformed rows purged, warnings={:?}",
        res.warnings
    );

    let con = rusqlite::Connection::open(db_path(&work)).unwrap();
    let bad_left: i64 = con
        .query_row(
            "SELECT count(*) FROM metadata WHERE key LIKE '%bad%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let bad_tomb_left: i64 = con
        .query_row(
            "SELECT count(*) FROM tombstones WHERE key LIKE '%bad%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(bad_left, 0);
    assert_eq!(bad_tomb_left, 0);
}
