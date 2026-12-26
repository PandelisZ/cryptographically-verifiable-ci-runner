//! Adversarial regression tests for Post-`v112` Optimization Target #1:
//! 1. Pooled RW->RO->RW handle handoff without `-shm` 3x remap: guarantees
//!    `WAL == 0 B`, `PRAGMA integrity_check == ok`, and immediate fresh
//!    visibility across in-process cross-thread `BatchGuard` commits,
//!    re-entrant `Reader` + nested `BatchGuard`, and external raw SQLite commits.
//! 2. `metadata_log`-heavy (`fetched8M`) staged live-row prune parity
//!    (`DeferredSrcLog` with/without `compact_log_in_batch`, mid-batch
//!    automatic flush, exact `metadata_log` rowid preservation, and fail-closed
//!    fallback when `metadata_log` is recent).
//! 3. Direct path-based Git queries (`merge_base_direct`, `has_commit_object_direct`,
//!    loose & packed objects, and `COMMONDIR_CACHE` safety).

use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use camino::Utf8Path;
use vci_git::meta::BatchCompactOutcome;
use vci_git::{AttestStore, GitError, Repo, StoredEnvelope};
use vci_store::KeyHint;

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
            buf.extend_from_slice(
                format!(
                    "M|{tt}|{tv}|{k}|{vt}|{ig}|{ip}|{}\n",
                    vci_core::blake3_hex(v.as_bytes())
                )
                .as_bytes(),
            );
        }
    }
    {
        let mut s = con
            .prepare(
                "SELECT tombstone_type, target_type, target_value, key, entry_id, value, email \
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
                    r.get::<_, String>(6)?,
                ))
            })
            .unwrap()
        {
            let (ty, tt, tv, k, eid, v, em) = r.unwrap();
            buf.extend_from_slice(format!("T|{ty}|{tt}|{tv}|{k}|{eid}|{v}|{em}\n").as_bytes());
        }
    }
    {
        let mut s = con
            .prepare(
                "SELECT rowid, target_type, target_value, key, value, value_type, operation, email \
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
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                ))
            })
            .unwrap()
        {
            let (rid, tt, tv, k, v, vt, op, em) = r.unwrap();
            buf.extend_from_slice(
                format!(
                    "L|{rid}|{tt}|{tv}|{k}|{vt}|{op}|{em}|{}\n",
                    vci_core::blake3_hex(v.as_bytes())
                )
                .as_bytes(),
            );
        }
    }
    {
        let has_cg: bool = con
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='vci_cover_gone')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        if has_cg {
            let mut s = con
                .prepare("SELECT target_value, key FROM vci_cover_gone ORDER BY target_value, key")
                .unwrap();
            for r in s
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .unwrap()
            {
                let (tv, k) = r.unwrap();
                buf.extend_from_slice(format!("G|{tv}|{k}\n").as_bytes());
            }
        }
    }
    vci_core::blake3_hex(&buf)
}

/// Seed a `fetched8M`-shaped store: small `metadata.value` (~100 B each) across
/// `total` rows, plus `metadata_log` rows holding large ~20 KiB payloads (either
/// aged >24h with `last_materialized` set so `compact_log_in_batch` can drop
/// them, or recent so they must be retained).
fn seed_fetched_log_heavy_store(
    dir: &Path,
    total: usize,
    old_log: bool,
    auto_vacuum_incremental: bool,
) -> Vec<StoredEnvelope> {
    let repo = open_repo(dir);
    let st = AttestStore::new(&repo);
    let hint = KeyHint {
        issued: 1_700_000_000,
        tree: Some("0123456789abcdef".to_owned()),
    };
    let mut envs = Vec::with_capacity(total);
    {
        let b = st.batch().unwrap();
        for i in 0..total {
            let unit = format!("pkg/u{i:04}.rs");
            let payload = format!(r#"{{"version":2,"unit":"{unit}","n":{i}}}"#);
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
        let (warns, _) = b.finish_and_compact().unwrap();
        assert!(warns.is_empty());
    }
    {
        let con = rusqlite::Connection::open(db_path(dir)).unwrap();
        let mode = if auto_vacuum_incremental { 2 } else { 0 };
        con.execute_batch(&format!(
            "PRAGMA auto_vacuum = {mode}; VACUUM; PRAGMA wal_checkpoint(TRUNCATE);"
        ))
        .unwrap();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let log_ts = if old_log {
            now_ms - 72 * 60 * 60 * 1000
        } else {
            now_ms - 60 * 1000
        };
        let last_mat = now_ms - 60 * 60 * 1000;
        let big_log_val = "L".repeat(20 * 1024);
        con.execute(
            "UPDATE metadata_log SET value = ?1, timestamp = ?2",
            rusqlite::params![&big_log_val, log_ts],
        )
        .unwrap();
        // Leave an explicit rowid gap to prove exact rowid preservation.
        con.execute("DELETE FROM metadata_log WHERE rowid = 2", [])
            .unwrap();
        con.execute(
            "INSERT OR REPLACE INTO sync_state (id, last_materialized) VALUES (1, ?1)",
            [last_mat],
        )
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
        "seeded fetched store must exceed 2 MiB staged rebuild threshold"
    );
    envs
}

#[test]
fn pooled_rw_handoff_preserves_zero_wal_and_fresh_cross_thread_and_external_visibility() {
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

    // 1. Worker thread commits envelope #1 inside BatchGuard and exits, parking
    //    its idle RW handle into GLOBAL_RO_SHARED with WAL == 0 B.
    let work_t1 = work.clone();
    let hint_t1 = hint.clone();
    let e1 = std::thread::spawn(move || {
        let repo = open_repo(&work_t1);
        let st = AttestStore::new(&repo);
        let b = st.batch().unwrap();
        let e = st
            .put_hinted("pkg/u1.rs", SIGNER, &hex64(1), Some(&hint_t1), b"\"v1\"")
            .unwrap();
        let (warns, _) = b.finish_and_compact().unwrap();
        assert!(warns.is_empty());
        e
    })
    .join()
    .unwrap();
    assert_db_healthy_and_wal_zero(&work);

    // 2. Main thread opens Reader (reusing the parked RW handle as RO), sees e1,
    //    then runs a second RW commit (upgrading parked handle in place without
    //    closing/remapping -shm), and drops — WAL must stay 0 B.
    let e2 = {
        let repo = open_repo(&work);
        let st = AttestStore::new(&repo);
        {
            let reader = st.reader().unwrap();
            let got = reader.candidates("pkg/u1.rs").unwrap();
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].key, e1.key);
        }
        {
            let b = st.batch().unwrap();
            let e = st
                .put_hinted("pkg/u2.rs", SIGNER, &hex64(2), Some(&hint), b"\"v2\"")
                .unwrap();
            let (warns, _) = b.finish_and_compact().unwrap();
            assert!(warns.is_empty());
            e
        }
    };
    assert_db_healthy_and_wal_zero(&work);

    // 3. Adversarial external writer (simulating another process) inserts a new
    //    row directly into SQLite while the handle is parked in GLOBAL_RO_SHARED.
    let ext_unit = "pkg/ext_proc.rs";
    let ext_key = format!(
        "vci:attestation:{}:{SIGNER}:{}:1234.0123456789abcdef",
        vci_core::test_key(ext_unit),
        hex64(199)
    );
    {
        let con = rusqlite::Connection::open(db_path(&work)).unwrap();
        con.execute(
            "INSERT INTO metadata (target_type, target_value, key, value, value_type, is_git_ref, is_promised) \
             VALUES ('path', ?1, ?2, '\"ext\"', 'string', 0, 0)",
            rusqlite::params![ext_unit, &ext_key],
        )
        .unwrap();
        con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }

    // 4. Another worker thread reads via Reader (must see e1, e2, AND external row),
    //    then commits e3 while holding a nested outer Reader (re-entrancy test!).
    let work_t2 = work.clone();
    let e1_k = e1.key.clone();
    let e2_k = e2.key.clone();
    let ext_k = ext_key.clone();
    let hint_t2 = hint.clone();
    let e3 = std::thread::spawn(move || {
        let repo = open_repo(&work_t2);
        let st = AttestStore::new(&repo);
        let outer_reader = st.reader().unwrap();
        assert_eq!(outer_reader.candidates("pkg/u1.rs").unwrap()[0].key, e1_k);
        assert_eq!(outer_reader.candidates("pkg/u2.rs").unwrap()[0].key, e2_k);
        let ext = outer_reader.candidates(ext_unit).unwrap();
        assert_eq!(ext.len(), 1, "must see external process commit immediately");
        assert_eq!(ext[0].key, ext_k);

        // Nested RW commit while outer_reader is still alive on this thread.
        let e3 = {
            let b = st.batch().unwrap();
            let e = st
                .put_hinted("pkg/u3.rs", SIGNER, &hex64(3), Some(&hint_t2), b"\"v3\"")
                .unwrap();
            let (warns, _) = b.finish_and_compact().unwrap();
            assert!(warns.is_empty());
            e
        };
        // Re-check visibility after nested RW commit.
        assert_eq!(outer_reader.candidates("pkg/u3.rs").unwrap()[0].key, e3.key);
        drop(outer_reader);
        e3
    })
    .join()
    .unwrap();

    // 5. After all handles/threads settle, WAL MUST be 0 B and all 4 rows intact.
    assert_db_healthy_and_wal_zero(&work);
    let repo = open_repo(&work);
    let st = AttestStore::new(&repo);
    let reader = st.reader().unwrap();
    assert_eq!(reader.candidates("pkg/u1.rs").unwrap()[0].key, e1.key);
    assert_eq!(reader.candidates("pkg/u2.rs").unwrap()[0].key, e2.key);
    assert_eq!(reader.candidates("pkg/u3.rs").unwrap()[0].key, e3.key);
    assert_eq!(reader.candidates(ext_unit).unwrap()[0].key, ext_key);
}

#[test]
fn fetched_old_log_staged_prune_reclaims_log_and_matches_reference_parity() {
    for (auto_vacuum_incremental, call_compact_log) in [(false, true), (true, true), (false, false)]
    {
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

        let envs_fast =
            seed_fetched_log_heavy_store(&work_fast, 160, true, auto_vacuum_incremental);
        let envs_ref = seed_fetched_log_heavy_store(&work_ref, 160, true, auto_vacuum_incremental);
        let before_bytes = std::fs::metadata(db_path(&work_fast)).unwrap().len();
        assert!(before_bytes >= 3 * 1024 * 1024);

        let del_fast: Vec<StoredEnvelope> = envs_fast[..140].to_vec();
        let del_ref: Vec<StoredEnvelope> = envs_ref[..140].to_vec();

        // Fast path: staged live-row rebuild with deferred src.metadata_log.
        let outcome = {
            let repo = open_repo(&work_fast);
            let st = AttestStore::new(&repo);
            let b = st.batch().unwrap();
            let removed = st.remove_envelopes(del_fast).unwrap();
            assert_eq!(removed.len(), 140);
            if call_compact_log {
                let dropped = st.compact_log_in_batch().unwrap();
                assert_eq!(dropped, 159, "160 seeded rows minus deleted rowid=2");
            }
            let (warns, outcome) = b.finish_and_compact().unwrap();
            assert!(warns.is_empty());
            outcome
        };

        // Reference path: hold an open connection so staged rebuild fails closed.
        {
            let _hold = rusqlite::Connection::open(db_path(&work_ref)).unwrap();
            let repo = open_repo(&work_ref);
            let st = AttestStore::new(&repo);
            let b = st.batch().unwrap();
            let removed = st.remove_envelopes(del_ref).unwrap();
            assert_eq!(removed.len(), 140);
            if call_compact_log {
                let dropped = st.compact_log_in_batch().unwrap();
                assert_eq!(dropped, 159);
            }
            let (warns, _) = b.finish_and_compact().unwrap();
            assert!(warns.is_empty());
            drop(_hold);
        }

        assert_db_healthy_and_wal_zero(&work_fast);
        assert_db_healthy_and_wal_zero(&work_ref);

        let after_bytes = std::fs::metadata(db_path(&work_fast)).unwrap().len();
        if call_compact_log {
            match outcome {
                BatchCompactOutcome::Done(Some((rep_before, rep_after))) => {
                    assert_eq!(rep_before, before_bytes);
                    assert_eq!(rep_after, after_bytes);
                }
                other => panic!(
                    "expected Done(Some(..)) on old-log fetched prune (incr={auto_vacuum_incremental}), got {other:?}"
                ),
            }
            assert!(
                after_bytes * 4 < before_bytes,
                "expected >75% shrinkage when old metadata_log is evicted: before={before_bytes}, after={after_bytes}"
            );
        }

        // Exact logical Merkle parity including metadata_log rowids!
        assert_eq!(
            logical_db_merkle(&work_fast),
            logical_db_merkle(&work_ref),
            "logical Merkle mismatch (incr={auto_vacuum_incremental}, compact_log={call_compact_log})"
        );
    }
}

#[test]
fn fetched_recent_log_fails_closed_and_deferred_midbatch_flush_preserves_parity() {
    // 1. Recent metadata_log (<24h) on fetched8M shape cannot reclaim >=1/3 of DB,
    //    so live-row rebuild must fail closed cleanly with 100% parity.
    {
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

        let envs_fast = seed_fetched_log_heavy_store(&work_fast, 160, false, false);
        let envs_ref = seed_fetched_log_heavy_store(&work_ref, 160, false, false);

        for (work, del) in [
            (&work_fast, envs_fast[..140].to_vec()),
            (&work_ref, envs_ref[..140].to_vec()),
        ] {
            let _hold =
                (work == &work_ref).then(|| rusqlite::Connection::open(db_path(work)).unwrap());
            let repo = open_repo(work);
            let st = AttestStore::new(&repo);
            let b = st.batch().unwrap();
            assert_eq!(st.remove_envelopes(del).unwrap().len(), 140);
            assert_eq!(st.compact_log_in_batch().unwrap(), 0);
            let (warns, _) = b.finish_and_compact().unwrap();
            assert!(warns.is_empty());
        }
        assert_db_healthy_and_wal_zero(&work_fast);
        assert_db_healthy_and_wal_zero(&work_ref);
        assert_eq!(logical_db_merkle(&work_fast), logical_db_merkle(&work_ref));
    }

    // 2. Old-log staged rebuild followed by a tiny mid-batch mutation (<=2 keys)
    //    must automatically flush deferred src.metadata_log before mutating,
    //    preserving 100% parity.
    {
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

        let envs_fast = seed_fetched_log_heavy_store(&work_fast, 160, true, false);
        let envs_ref = seed_fetched_log_heavy_store(&work_ref, 160, true, false);

        for (work, envs, hold) in [
            (&work_fast, &envs_fast, false),
            (&work_ref, &envs_ref, true),
        ] {
            let _hold = hold.then(|| rusqlite::Connection::open(db_path(work)).unwrap());
            let repo = open_repo(work);
            let st = AttestStore::new(&repo);
            let b = st.batch().unwrap();
            assert_eq!(
                st.remove_envelopes(envs[..140].to_vec()).unwrap().len(),
                140
            );
            // Triggers <=2 remove_key_sql fallback -> must flush deferred src.metadata_log cleanly!
            assert_eq!(
                st.remove_envelopes(envs[140..142].to_vec()).unwrap().len(),
                2
            );
            assert_eq!(st.compact_log_in_batch().unwrap(), 159);
            let (warns, _) = b.finish_and_compact().unwrap();
            assert!(warns.is_empty());
        }
        assert_db_healthy_and_wal_zero(&work_fast);
        assert_db_healthy_and_wal_zero(&work_ref);
        assert_eq!(logical_db_merkle(&work_fast), logical_db_merkle(&work_ref));
    }
}

#[test]
fn direct_merge_base_has_object_and_commondir_parity() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    seed_code_repo(&bare, &work);

    let c1 = git(&work, &["rev-parse", "HEAD"]);
    std::fs::write(work.join("f2.txt"), "two\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-q", "-m", "c2"]);
    let c2 = git(&work, &["rev-parse", "HEAD"]);

    // Side branch diverging from c1.
    git(&work, &["checkout", "-q", "-b", "side", &c1]);
    std::fs::write(work.join("side.txt"), "side\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-q", "-m", "side"]);
    let c_side = git(&work, &["rev-parse", "HEAD"]);

    // Orphan branch (no merge base).
    git(&work, &["checkout", "-q", "--orphan", "orphan"]);
    git(&work, &["rm", "-rf", "-q", "."]);
    std::fs::write(work.join("orphan.txt"), "orphan\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-q", "-m", "orphan"]);
    let c_orphan = git(&work, &["rev-parse", "HEAD"]);

    git(&work, &["checkout", "-q", "main"]);
    let tree_oid = git(&work, &["rev-parse", "HEAD^{tree}"]);
    let blob_oid = git(&work, &["rev-parse", "HEAD:README.md"]);

    // Exercise both loose objects (before gc) and packed objects (after gc).
    for packed in [false, true] {
        if packed {
            git(&work, &["gc", "--aggressive", "-q"]);
        }
        let repo = open_repo(&work);
        assert_eq!(repo.merge_base(&c2, &c2).unwrap(), c2);
        assert_eq!(repo.merge_base(&c2, &c1).unwrap(), c1);
        assert_eq!(repo.merge_base(&c1, &c2).unwrap(), c1);
        assert_eq!(repo.merge_base(&c2, &c_side).unwrap(), c1);
        assert!(matches!(
            repo.merge_base(&c2, &c_orphan),
            Err(GitError::NoMergeBase(..))
        ));

        assert!(repo.has_object(&c1).unwrap());
        assert!(repo.has_object(&c2).unwrap());
        assert!(repo.has_object(&c_side).unwrap());
        assert!(!repo.has_object(&tree_oid).unwrap());
        assert!(!repo.has_object(&blob_oid).unwrap());
        assert!(
            !repo
                .has_object("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
                .unwrap()
        );
        assert!(!repo.has_object("not-an-oid").unwrap());
    }
}
