//! Regression tests for Post-`v119` `vci-git` Optimization Target #1:
//! 1. Bounded 512-entry LRU loose-tree caching + `read_tree_entries` routing on
//!    unpacked >64-tree repositories (diverged incremental push parity).
//! 2. Freelist-dominated compaction (`freelist_bytes >= 16 MiB` and
//!    `freelist_bytes * 3 >= db_len`) routing directly into the `1f+1d, cfr=0`
//!    staged live-row rebuild for both small (`< 32`) removals and direct
//!    `compact_store()`.
//! 3. `PRAGMA page_size = 32768` on large (`>= 4 MiB` live) staged rebuild
//!    SQLite DBs with exact logical Merkle parity and bidirectional 4 KiB <->
//!    32 KiB readability.
//! 4. Push/fetch ref & pack handle reuse with strict invalidation on external
//!    ref updates, repacks, and pack deletions.

use std::path::Path;
use std::process::Command;

use camino::Utf8PathBuf;
use vci_git::meta::BatchCompactOutcome;
use vci_git::{AttestStore, KeyHint, PushStatus, Repo, StoredEnvelope};

const SIGNER: &str = "0123456789abcdef";
const EMAIL: &str = "opt1@example.com";

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
    assert!(
        out.status.success(),
        "git {args:?} in {} failed:\nstdout: {}\nstderr: {}",
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn open_repo(dir: &Path) -> Repo {
    let utf8 = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
    Repo::discover(&utf8).unwrap()
}

fn db_path(dir: &Path) -> std::path::PathBuf {
    dir.join(".git").join("git-meta.sqlite")
}

fn seed_bare_and_work(bare: &Path, work: &Path) {
    std::fs::create_dir_all(bare).unwrap();
    std::fs::create_dir_all(work).unwrap();
    git(bare, &["init", "--bare", "-q", "-b", "main"]);
    git(work, &["init", "-q", "-b", "main"]);
    git(work, &["config", "user.name", "Test"]);
    git(work, &["config", "user.email", EMAIL]);
    git(work, &["remote", "add", "origin", bare.to_str().unwrap()]);
    std::fs::write(work.join("README.md"), "seed\n").unwrap();
    git(work, &["add", "README.md"]);
    git(work, &["commit", "-q", "-m", "init"]);
    git(work, &["push", "-q", "-u", "origin", "main"]);
}

fn clone_work(bare: &Path, dst: &Path) {
    let parent = dst.parent().unwrap();
    std::fs::create_dir_all(parent).unwrap();
    git(
        parent,
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            dst.file_name().unwrap().to_str().unwrap(),
        ],
    );
    git(dst, &["config", "user.name", "Test"]);
    git(dst, &["config", "user.email", EMAIL]);
}

fn hex64(n: usize) -> String {
    format!("{n:064x}")
}

fn assert_db_healthy_and_wal_zero(dir: &Path) {
    let db = db_path(dir);
    let wal = std::path::PathBuf::from(format!("{}-wal", db.display()));
    if wal.exists() {
        assert_eq!(
            std::fs::metadata(&wal).unwrap().len(),
            0,
            "WAL must be 0 B at {}",
            wal.display()
        );
    }
    let con = rusqlite::Connection::open(&db).unwrap();
    let check: String = con
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(check, "ok");
}

fn logical_db_merkle(dir: &Path) -> String {
    let con = rusqlite::Connection::open(db_path(dir)).unwrap();
    let mut buf = Vec::new();
    {
        let mut s = con
            .prepare(
                "SELECT target_type, target_value, key, value, value_type, \
                 is_git_ref, is_promised, COALESCE(source_ref, ''), COALESCE(promised_commit, '') \
                 FROM metadata ORDER BY target_type, target_value, key",
            )
            .unwrap();
        let rows = s
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                ))
            })
            .unwrap();
        for row in rows {
            let (tt, tv, k, v, vt, ig, ip, sr, pc) = row.unwrap();
            buf.extend_from_slice(
                format!("M|{tt}|{tv}|{k}|{vt}|{ig}|{ip}|{sr}|{pc}|{v}\n").as_bytes(),
            );
        }
    }
    {
        let mut s = con
            .prepare(
                "SELECT tombstone_type, target_type, target_value, key, entry_id, value \
                 FROM tombstones ORDER BY tombstone_type, target_type, target_value, key, entry_id",
            )
            .unwrap();
        for row in s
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
            let (tmt, tt, tv, k, eid, v) = row.unwrap();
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
        for row in s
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
            let (rid, tt, tv, k, op) = row.unwrap();
            buf.extend_from_slice(format!("L|{rid}|{tt}|{tv}|{k}|{op}\n").as_bytes());
        }
    }
    vci_core::blake3_hex(&buf)
}

fn unpack_all_objects(dir: &Path) {
    let pack_dir = dir.join(".git/objects/pack");
    if !pack_dir.exists() {
        return;
    }
    let packs: Vec<std::path::PathBuf> = std::fs::read_dir(&pack_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("pack"))
        .collect();
    for p in packs {
        let bytes = std::fs::read(&p).unwrap();
        let idx = p.with_extension("idx");
        let prom = p.with_extension("promisor");
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&idx);
        let _ = std::fs::remove_file(&prom);
        let mut child = Command::new("git")
            .current_dir(dir)
            .args(["unpack-objects", "-q"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write as _;
        child.stdin.as_mut().unwrap().write_all(&bytes).unwrap();
        assert!(child.wait().unwrap().success());
    }
}

/// Target #1: >64-unit unpacked repository (all loose trees/blobs) diverged
/// incremental push produces exact tree/Merkle parity and passes `git fsck`.
#[test]
fn loose_tree_lru_unpacked_diverged_push_parity_and_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    seed_bare_and_work(&bare, &a);
    clone_work(&bare, &b);

    let hint = KeyHint {
        issued: 1_700_000_000,
        tree: Some("0123456789abcdef".to_owned()),
    };

    // Seed 85 distinct path trees (> old 64-entry ODB_OBJ_CACHE_MAX_TREES) and push.
    {
        let repo = open_repo(&a);
        let st = AttestStore::new(&repo);
        let batch = st.batch().unwrap();
        for i in 0..85 {
            let unit = format!("pkg/group_{:02}/unit_{i:03}.rs", i % 10);
            st.put_hinted(&unit, SIGNER, &hex64(i + 1), Some(&hint), b"\"ok\"")
                .unwrap();
        }
        assert!(batch.finish().unwrap().is_empty());
        assert_eq!(st.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    }

    // Clone B fetches, then both A and B diverge with disjoint updates while A
    // has ALL objects unpacked as loose files (stressing loose-tree LRU paths).
    {
        let repo_b = open_repo(&b);
        let st_b = AttestStore::new(&repo_b);
        assert!(st_b.fetch(Some("origin")).unwrap().found);
        st_b.put_hinted(
            "pkg/group_00/peer_b.rs",
            SIGNER,
            &hex64(9001),
            Some(&hint),
            b"\"from-b\"",
        )
        .unwrap();
        assert_eq!(
            st_b.push(Some("origin")).unwrap().status,
            PushStatus::Pushed
        );
    }

    unpack_all_objects(&a);

    {
        let repo_a = open_repo(&a);
        let st_a = AttestStore::new(&repo_a);
        let batch = st_a.batch().unwrap();
        for i in 0..15 {
            let unit = format!("pkg/group_{:02}/unit_{i:03}.rs", i % 10);
            st_a.put_hinted(&unit, SIGNER, &hex64(5000 + i), Some(&hint), b"\"v2\"")
                .unwrap();
        }
        assert!(batch.finish().unwrap().is_empty());
        assert_eq!(
            st_a.push(Some("origin")).unwrap().status,
            PushStatus::Pushed
        );
    }

    // Peer B fetches the merged tip; both repos must agree on exact tree OID & Merkle.
    {
        let repo_b = open_repo(&b);
        let st_b = AttestStore::new(&repo_b);
        assert!(st_b.fetch(Some("origin")).unwrap().found);
    }

    let tree_a = git(&a, &["rev-parse", "refs/meta/local/main^{tree}"]);
    let tree_b = git(&b, &["rev-parse", "refs/meta/local/main^{tree}"]);
    let tree_bare = git(&bare, &["rev-parse", "refs/meta/main^{tree}"]);
    assert_eq!(tree_a, tree_bare);
    assert_eq!(tree_b, tree_bare);
    assert_db_healthy_and_wal_zero(&a);
    assert_db_healthy_and_wal_zero(&b);
    git(&a, &["fsck", "--full", "--no-dangling"]);
    git(&bare, &["fsck", "--full", "--no-dangling"]);
}

/// Helper: seed a store with ~19 MiB of dead freelist pages (`freelist_bytes * 3 >= db_len`,
/// `freelist_bytes >= 16 MiB`) and ~10 surviving live rows.
fn seed_freelist_dominated_store(dir: &Path) -> Vec<StoredEnvelope> {
    let repo = open_repo(dir);
    let st = AttestStore::new(&repo);
    let hint = KeyHint {
        issued: 1_700_000_000,
        tree: Some("0123456789abcdef".to_owned()),
    };
    let big_val = format!("\"{}\"", "z".repeat(60 * 1024));
    let mut keep_envs = Vec::new();
    {
        let batch = st.batch().unwrap();
        for i in 0..10 {
            let env = st
                .put_hinted(
                    &format!("live/u{i:02}.rs"),
                    SIGNER,
                    &hex64(i + 1),
                    Some(&hint),
                    b"\"live\"",
                )
                .unwrap();
            keep_envs.push(env);
        }
        for i in 0..320 {
            st.put_hinted(
                &format!("bloat/b{i:03}.rs"),
                SIGNER,
                &hex64(1000 + i),
                Some(&hint),
                big_val.as_bytes(),
            )
            .unwrap();
        }
        assert!(batch.finish().unwrap().is_empty());
    }
    // Delete the 320 bloat rows directly via SQLite (with auto_vacuum=NONE) so
    // the file stays ~19+ MiB with >18 MiB of dead freelist pages and empty WAL.
    {
        let con = rusqlite::Connection::open(db_path(dir)).unwrap();
        con.execute_batch(
            "PRAGMA auto_vacuum = NONE;
             DELETE FROM metadata WHERE target_value LIKE 'bloat/%';
             DELETE FROM metadata_log WHERE target_value LIKE 'bloat/%';
             UPDATE metadata_log SET timestamp = 1000 WHERE rowid IN (SELECT rowid FROM metadata_log LIMIT 3);
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();
        let page_size: i64 = con.query_row("PRAGMA page_size", [], |r| r.get(0)).unwrap();
        let free: i64 = con
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))
            .unwrap();
        assert!(
            free * page_size >= 16 * 1024 * 1024,
            "expected >=16 MiB freelist, got {} bytes",
            free * page_size
        );
    }
    assert_db_healthy_and_wal_zero(dir);
    keep_envs
}

/// Target #2: Freelist-dominated DBs route directly into the `1f+1d, cfr=0`
/// staged live-row rebuild for BOTH:
/// (a) small `< STAGED_WARM_BATCH_MIN_ITEMS` (`3 < 32`) `remove_envelopes` batches, and
/// (b) direct `compact_store()` calls.
#[test]
fn freelist_dominated_compact_and_small_remove_use_staged_rebuild() {
    let tmp = tempfile::tempdir().unwrap();

    // (a) Direct `compact_store()` on freelist-dominated DB: fast staged rebuild vs reference.
    let bare_a = tmp.path().join("bare_a.git");
    let work_fast = tmp.path().join("work_fast");
    let bare_b = tmp.path().join("bare_b.git");
    let work_ref = tmp.path().join("work_ref");
    seed_bare_and_work(&bare_a, &work_fast);
    seed_bare_and_work(&bare_b, &work_ref);
    let _ = seed_freelist_dominated_store(&work_fast);
    let _ = seed_freelist_dominated_store(&work_ref);

    let before_fast = std::fs::metadata(db_path(&work_fast)).unwrap().len();
    assert!(before_fast >= 16 * 1024 * 1024);

    let compacted_fast = {
        let repo = open_repo(&work_fast);
        let st = AttestStore::new(&repo);
        st.compact_store().unwrap()
    };
    let (v_before, v_after) = compacted_fast.vacuumed.expect("must vacuum freelist");
    let after_fast = std::fs::metadata(db_path(&work_fast)).unwrap().len();
    assert_eq!(v_before, before_fast);
    assert_eq!(v_after, after_fast);
    assert!(
        after_fast < 1024 * 1024,
        "expected <1 MiB after staged freelist rebuild, got {after_fast}"
    );
    assert_db_healthy_and_wal_zero(&work_fast);

    // Reference path: hold an open SQLite handle so staged rebuild falls back to in-place VACUUM.
    let compacted_ref = {
        let _hold = rusqlite::Connection::open(db_path(&work_ref)).unwrap();
        let repo = open_repo(&work_ref);
        let st = AttestStore::new(&repo);
        st.compact_store().unwrap()
    };
    assert!(compacted_ref.vacuumed.is_some());
    assert_eq!(compacted_fast.log_rows, compacted_ref.log_rows);
    assert_eq!(
        logical_db_merkle(&work_fast),
        logical_db_merkle(&work_ref),
        "staged freelist compact_store must match in-place VACUUM logical state"
    );

    // (b) Small (< 32 items) `remove_envelopes` batch on a freelist-dominated DB.
    let bare_c = tmp.path().join("bare_c.git");
    let work_small = tmp.path().join("work_small");
    let bare_d = tmp.path().join("bare_d.git");
    let work_small_ref = tmp.path().join("work_small_ref");
    seed_bare_and_work(&bare_c, &work_small);
    seed_bare_and_work(&bare_d, &work_small_ref);
    let envs_fast = seed_freelist_dominated_store(&work_small);
    let envs_ref = seed_freelist_dominated_store(&work_small_ref);

    {
        let repo = open_repo(&work_small);
        let st = AttestStore::new(&repo);
        let b = st.batch().unwrap();
        let removed = st.remove_envelopes(envs_fast[..3].to_vec()).unwrap();
        assert_eq!(removed.len(), 3);
        let (warns, outcome) = b.finish_and_compact().unwrap();
        assert!(warns.is_empty());
        assert!(
            matches!(outcome, BatchCompactOutcome::Done(Some(_))),
            "expected staged rebuild Done(Some(..)), got {outcome:?}"
        );
    }
    {
        let _hold = rusqlite::Connection::open(db_path(&work_small_ref)).unwrap();
        let repo = open_repo(&work_small_ref);
        let st = AttestStore::new(&repo);
        let b = st.batch().unwrap();
        let removed = st.remove_envelopes(envs_ref[..3].to_vec()).unwrap();
        assert_eq!(removed.len(), 3);
        let (warns, _) = b.finish_and_compact().unwrap();
        assert!(warns.is_empty());
        drop(_hold);
        let _ = st.compact_store().unwrap();
    }
    let after_small = std::fs::metadata(db_path(&work_small)).unwrap().len();
    assert!(
        after_small < 1024 * 1024,
        "small remove on freelist-dominated DB must compact via staged rebuild (<1 MiB), got {after_small}"
    );
    assert_db_healthy_and_wal_zero(&work_small);
    assert_eq!(
        logical_db_merkle(&work_small),
        logical_db_merkle(&work_small_ref),
        "small staged rebuild must match reference logical state"
    );
}

/// Target #3: Large (`>= 4 MiB` surviving live bytes) staged live-row rebuild
/// creates a `PRAGMA page_size = 32768` SQLite DB with exact logical Merkle
/// parity, `WAL == 0 B`, `integrity_check == ok`, and bidirectional 4 KiB <->
/// 32 KiB readability across readers/writers/push/fetch.
#[test]
fn staged_rebuild_page_size_32k_and_bidirectional_compat() {
    let tmp = tempfile::tempdir().unwrap();
    let bare_fast = tmp.path().join("bare_fast.git");
    let work_fast = tmp.path().join("work_fast");
    let bare_ref = tmp.path().join("bare_ref.git");
    let work_ref = tmp.path().join("work_ref");
    seed_bare_and_work(&bare_fast, &work_fast);
    seed_bare_and_work(&bare_ref, &work_ref);

    let hint = KeyHint {
        issued: 1_700_000_000,
        tree: Some("0123456789abcdef".to_owned()),
    };
    // 62 KiB inline payload matching `inline33M_*`: 180 rows (~11 MiB metadata),
    // prune 100 rows -> 80 surviving rows (~5 MiB live >= 4 MiB threshold -> 32 KiB pages).
    let payload = format!("\"{}\"", "p".repeat(62 * 1024));
    let seed = |dir: &Path| -> Vec<StoredEnvelope> {
        let repo = open_repo(dir);
        let st = AttestStore::new(&repo);
        let mut envs = Vec::with_capacity(180);
        {
            let batch = st.batch().unwrap();
            for i in 0..180 {
                let env = st
                    .put_hinted(
                        &format!("big/u{i:03}.rs"),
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
        // Clear old metadata_log rows and ensure 4 KiB starting page_size.
        {
            let con = rusqlite::Connection::open(db_path(dir)).unwrap();
            con.execute_batch(
                "DELETE FROM metadata_log;
                 PRAGMA page_size = 4096;
                 PRAGMA auto_vacuum = INCREMENTAL;
                 VACUUM;
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )
            .unwrap();
            let ps: i64 = con.query_row("PRAGMA page_size", [], |r| r.get(0)).unwrap();
            assert_eq!(ps, 4096);
        }
        envs
    };

    let envs_fast = seed(&work_fast);
    let envs_ref = seed(&work_ref);

    // Fast path: staged live-row rebuild -> must upgrade to 32 KiB page_size.
    {
        let repo = open_repo(&work_fast);
        let st = AttestStore::new(&repo);
        let b = st.batch().unwrap();
        let removed = st.remove_envelopes(envs_fast[..100].to_vec()).unwrap();
        assert_eq!(removed.len(), 100);
        let (warns, outcome) = b.finish_and_compact().unwrap();
        assert!(warns.is_empty());
        assert!(matches!(outcome, BatchCompactOutcome::Done(Some(_))));
    }

    // Reference path: hold an active WAL reader transaction so staged rebuild
    // falls back cleanly to 4 KiB in-place WAL + compaction.
    {
        let _hold = rusqlite::Connection::open(db_path(&work_ref)).unwrap();
        _hold
            .execute_batch("BEGIN DEFERRED; SELECT count(*) FROM metadata;")
            .unwrap();
        let repo = open_repo(&work_ref);
        let st = AttestStore::new(&repo);
        let b = st.batch().unwrap();
        let removed = st.remove_envelopes(envs_ref[..100].to_vec()).unwrap();
        assert_eq!(removed.len(), 100);
        let (warns, _) = b.finish_and_compact().unwrap();
        assert!(warns.is_empty());
        _hold.execute_batch("COMMIT;").unwrap();
        drop(_hold);
        let _ = st.compact_store().unwrap();
    }

    assert_db_healthy_and_wal_zero(&work_fast);
    assert_db_healthy_and_wal_zero(&work_ref);

    let fast_ps: i64 = rusqlite::Connection::open(db_path(&work_fast))
        .unwrap()
        .query_row("PRAGMA page_size", [], |r| r.get(0))
        .unwrap();
    let ref_ps: i64 = rusqlite::Connection::open(db_path(&work_ref))
        .unwrap()
        .query_row("PRAGMA page_size", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        fast_ps, 32_768,
        "large staged rebuild must use 32 KiB pages"
    );
    assert_eq!(ref_ps, 4096, "reference DB stays at 4 KiB pages");

    // Exact logical content parity between 32 KiB and 4 KiB DBs.
    assert_eq!(
        logical_db_merkle(&work_fast),
        logical_db_merkle(&work_ref),
        "32 KiB staged rebuild must have identical logical Merkle to 4 KiB reference"
    );

    // Bidirectional readability: read, mutate, and push from the 32 KiB store,
    // and read from the 4 KiB store.
    {
        let repo_fast = open_repo(&work_fast);
        let st_fast = AttestStore::new(&repo_fast);
        assert_eq!(st_fast.list(None).unwrap().len(), 80);
        st_fast
            .put_hinted(
                "big/after32k.rs",
                SIGNER,
                &hex64(9999),
                Some(&hint),
                b"\"ok\"",
            )
            .unwrap();
        assert_eq!(
            st_fast.push(Some("origin")).unwrap().status,
            PushStatus::Pushed
        );
    }
    {
        let repo_ref = open_repo(&work_ref);
        let st_ref = AttestStore::new(&repo_ref);
        assert_eq!(st_ref.list(None).unwrap().len(), 80);
    }
    git(&work_fast, &["fsck", "--full", "--no-dangling"]);
    git(&bare_fast, &["fsck", "--full", "--no-dangling"]);
}

/// Target #4: Ref & pack handle reuse invalidates cleanly on external ref
/// updates, repacks, and pack deletions.
#[test]
fn ref_and_pack_cache_invalidation_on_external_mutations() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    seed_bare_and_work(&bare, &a);
    clone_work(&bare, &b);

    let hint = KeyHint {
        issued: 1_700_000_000,
        tree: Some("0123456789abcdef".to_owned()),
    };

    // Cold fetch on empty remote caches absent refs/meta/local/main cleanly.
    {
        let repo_a = open_repo(&a);
        let st_a = AttestStore::new(&repo_a);
        assert!(!st_a.fetch(Some("origin")).unwrap().found);
    }

    // Peer B pushes initial attestations; A fetches and must immediately see them
    // (negative loose-ref cache invalidated across operations / external updates).
    {
        let repo_b = open_repo(&b);
        let st_b = AttestStore::new(&repo_b);
        let batch = st_b.batch().unwrap();
        for i in 0..50 {
            st_b.put_hinted(
                &format!("mod/u{i:02}.rs"),
                SIGNER,
                &hex64(i + 1),
                Some(&hint),
                b"\"v1\"",
            )
            .unwrap();
        }
        assert!(batch.finish().unwrap().is_empty());
        assert_eq!(
            st_b.push(Some("origin")).unwrap().status,
            PushStatus::Pushed
        );
    }
    {
        let repo_a = open_repo(&a);
        let st_a = AttestStore::new(&repo_a);
        assert!(st_a.fetch(Some("origin")).unwrap().found);
        assert_eq!(st_a.list(None).unwrap().len(), 50);
    }

    // External `git repack -adq` + external ref push on B -> A must observe the
    // new packfile and updated ref with zero stale cache hits.
    git(&a, &["repack", "-adq"]);
    {
        let repo_b = open_repo(&b);
        let st_b = AttestStore::new(&repo_b);
        st_b.put_hinted("mod/u99.rs", SIGNER, &hex64(999), Some(&hint), b"\"v2\"")
            .unwrap();
        assert_eq!(
            st_b.push(Some("origin")).unwrap().status,
            PushStatus::Pushed
        );
    }
    {
        let repo_a = open_repo(&a);
        let st_a = AttestStore::new(&repo_a);
        assert!(st_a.fetch(Some("origin")).unwrap().found);
        assert_eq!(st_a.list(None).unwrap().len(), 51);
    }
    assert_db_healthy_and_wal_zero(&a);
    git(&a, &["fsck", "--full", "--no-dangling"]);
}
