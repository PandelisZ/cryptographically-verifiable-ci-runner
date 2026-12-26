//! Regression tests for Post-`v109` Optimization Target #1:
//! 1. Cold-hydrate sync deferral with atomic temp-file-then-rename publication
//!    and crash-reconstructible cache semantics.
//! 2. `last_materialized IS NULL` zero-change fast-path (no WAL poisoning,
//!    exact 40-hex tree OID parity, JSON escape & escaped-path fidelity, and
//!    fail-closed protection against unrecorded drops).
//! 3. Staged warm `vci prune` with relaxed thresholds (`>= 32` items), stale
//!    `0 B` `-wal`/`-shm` sidecar cleanup, and concurrent-reader fallback.
//! 4. Diverged push (normal and empty `sync_state`) 40-hex tree OID parity and
//!    `.git/config.worktree` stat-dedup cache invalidation.

use std::path::Path;
use std::process::Command;

use camino::Utf8Path;
use vci_git::{AttestStore, PushStatus, Repo};

const S1: &str = "0123456789abcdef";
const S2: &str = "fedcba9876543210";

fn hex64(b: u8) -> String {
    format!("{b:02x}").repeat(32)
}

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

fn clone_work(bare: &Path, work: &Path) {
    git(
        bare.parent().unwrap(),
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            work.to_str().unwrap(),
        ],
    );
    git(work, &["config", "user.name", "Test"]);
    git(work, &["config", "user.email", "test@example.com"]);
}

fn assert_clean_store(work: &Path, bare: &Path) {
    let db_path = work.join(".git/git-meta.sqlite");
    let wal_path = work.join(".git/git-meta.sqlite-wal");
    let wal_len = std::fs::metadata(&wal_path).map_or(0, |m| m.len());
    assert_eq!(wal_len, 0, "WAL must be 0 B");
    let db = rusqlite::Connection::open(&db_path).unwrap();
    let ic: String = db
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ic, "ok", "PRAGMA integrity_check must be ok");
    let jm: String = db
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .unwrap();
    assert_eq!(jm.to_ascii_lowercase(), "wal");
    for entry in std::fs::read_dir(work.join(".git")).unwrap().flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        assert!(
            !name.starts_with(".git-meta.sqlite.init.")
                && !name.starts_with(".git-meta.sqlite.stage."),
            "leftover temp sqlite file in .git: {name}"
        );
    }
    git(work, &["fsck", "--full", "--no-dangling"]);
    git(bare, &["fsck", "--full", "--no-dangling"]);
}

fn meta_rows_sorted(work: &Path) -> Vec<(String, String, String, String)> {
    let db = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
    let mut stmt = db
        .prepare(
            "SELECT target_type, target_value, key, value FROM metadata \
             ORDER BY target_type, target_value, key",
        )
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Cold hydration publishes a valid WAL-mode SQLite file atomically without
/// leftover `.init.*` temp files, and deleting the cache file (simulating a
/// crash before persist) reconstructs identically from authoritative git objects.
#[test]
fn cold_hydrate_atomic_publication_and_crash_reconstruction() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let seed = tmp.path().join("seed");
    let cold = tmp.path().join("cold");
    seed_repo(&bare, &seed);

    {
        let r = open_repo(&seed);
        let s = AttestStore::new(&r);
        let b = s.batch().unwrap();
        for i in 0..24u8 {
            let p = format!("src/pkg_{}/u_{i}.rs", i / 8);
            s.put(
                &p,
                S1,
                &hex64(i + 1),
                format!(r#"{{"unit":{i},"tag":"cold"}}"#).as_bytes(),
            )
            .unwrap();
        }
        b.finish().unwrap();
        assert_eq!(s.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    }

    clone_work(&bare, &cold);
    assert!(!cold.join(".git/git-meta.sqlite").exists());

    let r_cold = open_repo(&cold);
    let s_cold = AttestStore::new(&r_cold);
    s_cold.fetch(Some("origin")).unwrap();
    assert_clean_store(&cold, &bare);
    let first_rows = meta_rows_sorted(&cold);
    assert_eq!(first_rows.len(), 24);

    // Simulate power-loss before directory sync: DB file absent on next boot,
    // authoritative git refs/objects intact -> reconstruct cleanly.
    std::fs::remove_file(cold.join(".git/git-meta.sqlite")).unwrap();
    let _ = std::fs::remove_file(cold.join(".git/git-meta.sqlite-wal"));
    let _ = std::fs::remove_file(cold.join(".git/git-meta.sqlite-shm"));
    git(&cold, &["update-ref", "-d", "refs/meta/local/main"]);

    s_cold.fetch(Some("origin")).unwrap();
    assert_clean_store(&cold, &bare);
    assert_eq!(meta_rows_sorted(&cold), first_rows);
}

/// Clearing `sync_state.last_materialized` to `NULL` before a same-tree
/// fast-forward push must produce exact 40-hex tree OID parity, repopulate
/// `last_materialized`, and leave `WAL == 0 B` + `integrity_check == ok`.
#[test]
fn null_lm_zero_change_ff_preserves_tree_oid_and_clean_wal() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    seed_repo(&bare, &work);

    let r = open_repo(&work);
    let s = AttestStore::new(&r);
    {
        let b = s.batch().unwrap();
        for i in 0..40u8 {
            let p = format!("src/mod_{}/f_{i}.rs", i / 10);
            s.put(
                &p,
                S1,
                &hex64(i + 1),
                format!("vci3\n{{\"i\":{i},\"msg\":\"line1\\nline2\\\"q\\\"\\\\end\"}}").as_bytes(),
            )
            .unwrap();
        }
        b.finish().unwrap();
        assert_eq!(s.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    }

    let orig_tip = git(&bare, &["rev-parse", "refs/meta/main"]);
    let orig_tree = git(&bare, &["rev-parse", "refs/meta/main^{tree}"]);

    // Advance remote with a same-tree commit so `materialize_zero_change_tx` runs.
    let new_tip = git(
        &bare,
        &[
            "commit-tree",
            &orig_tree,
            "-p",
            &orig_tip,
            "-m",
            "peer same-tree commit",
        ],
    );
    git(&bare, &["update-ref", "refs/meta/main", &new_tip]);

    {
        let db = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
        db.execute("UPDATE sync_state SET last_materialized = NULL", [])
            .unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }

    let pushed = s.push(Some("origin")).unwrap();
    assert_eq!(pushed.status, PushStatus::UpToDate);
    assert_eq!(git(&bare, &["rev-parse", "refs/meta/main"]), new_tip);
    assert_eq!(
        git(&bare, &["rev-parse", "refs/meta/main^{tree}"]),
        orig_tree
    );
    assert_clean_store(&work, &bare);

    let db = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
    let lm: Option<i64> = db
        .query_row(
            "SELECT last_materialized FROM sync_state LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        lm.is_some_and(|v| v > 0),
        "last_materialized must be repopulated after null_lm fast-path"
    );
}

/// With `last_materialized IS NULL`, values containing JSON escapes (including
/// non-ASCII UTF-8), escaped git-meta paths (`~tilde/__under`), mutated rows,
/// and added rows must match a fresh clean reference's exact 40-hex tree OID,
/// while an unrecorded direct SQLite drop must still fail closed.
#[test]
fn null_lm_escapes_mutations_parity_and_unrecorded_drop_fails_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let bare_a = tmp.path().join("bare_a.git");
    let work_a = tmp.path().join("work_a");
    let bare_ref = tmp.path().join("bare_ref.git");
    let work_ref = tmp.path().join("work_ref");
    seed_repo(&bare_a, &work_a);
    seed_repo(&bare_ref, &work_ref);

    let r_a = open_repo(&work_a);
    let s_a = AttestStore::new(&r_a);
    let r_ref = open_repo(&work_ref);
    let s_ref = AttestStore::new(&r_ref);

    let v_keep = "vci3\n{\"text\":\"a\\\"b\\\\c\\nd\\te café 日本語\"}".as_bytes();
    let v_mut_old = b"vci3\n{\"rev\":1}";
    let v_mut_new = "vci3\n{\"rev\":2,\"note\":\"updated\\n\\t\\\"ok\\\" é\"}".as_bytes();
    let v_added = b"vci3\n{\"added\":true}";

    s_a.put("~tilde/__under/unit.rs", S1, &hex64(1), v_keep)
        .unwrap();
    s_a.put("src/mut_target.rs", S1, &hex64(2), v_mut_old)
        .unwrap();
    assert_eq!(s_a.push(Some("origin")).unwrap().status, PushStatus::Pushed);

    // Null out `last_materialized`, then verify zero-change stays UpToDate.
    {
        let db = rusqlite::Connection::open(work_a.join(".git/git-meta.sqlite")).unwrap();
        db.execute("UPDATE sync_state SET last_materialized = NULL", [])
            .unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }
    let tree_before = git(&bare_a, &["rev-parse", "refs/meta/main^{tree}"]);
    assert_eq!(
        s_a.push(Some("origin")).unwrap().status,
        PushStatus::UpToDate
    );
    assert_eq!(
        git(&bare_a, &["rev-parse", "refs/meta/main^{tree}"]),
        tree_before
    );

    // Mutate one row + add one row, then null out `last_materialized` again and push.
    s_a.put("src/mut_target.rs", S1, &hex64(2), v_mut_new)
        .unwrap();
    s_a.put("src/new_target.rs", S1, &hex64(3), v_added)
        .unwrap();
    {
        let db = rusqlite::Connection::open(work_a.join(".git/git-meta.sqlite")).unwrap();
        db.execute("UPDATE sync_state SET last_materialized = NULL", [])
            .unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }
    assert_eq!(s_a.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    assert_clean_store(&work_a, &bare_a);

    // Build identical final state cleanly in reference repo and compare 40-hex tree OID.
    s_ref
        .put("~tilde/__under/unit.rs", S1, &hex64(1), v_keep)
        .unwrap();
    s_ref
        .put("src/mut_target.rs", S1, &hex64(2), v_mut_new)
        .unwrap();
    s_ref
        .put("src/new_target.rs", S1, &hex64(3), v_added)
        .unwrap();
    assert_eq!(
        s_ref.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert_eq!(
        git(&bare_a, &["rev-parse", "refs/meta/main^{tree}"]),
        git(&bare_ref, &["rev-parse", "refs/meta/main^{tree}"]),
        "null_lm mutated push must match clean reference 40-hex tree OID"
    );

    // Unrecorded direct SQLite drop (no tombstone, no metadata_log) while
    // `last_materialized IS NULL` must fail closed (never drop the key from
    // `refs/meta/main`, instead restoring the lost row from `local_ref`).
    let expected_tree = git(&bare_ref, &["rev-parse", "refs/meta/main^{tree}"]);
    {
        let db = rusqlite::Connection::open(work_a.join(".git/git-meta.sqlite")).unwrap();
        db.execute(
            "DELETE FROM metadata WHERE target_value = 'src/new_target.rs'",
            [],
        )
        .unwrap();
        db.execute("UPDATE sync_state SET last_materialized = NULL", [])
            .unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }
    let outcome = s_a.push(Some("origin")).unwrap();
    assert_eq!(
        git(&bare_a, &["rev-parse", "refs/meta/main^{tree}"]),
        expected_tree,
        "unrecorded direct SQLite drop with null_lm must never drop the remote key"
    );
    assert!(
        outcome.notes.iter().any(|n| n.contains("restored 1 entry")),
        "expected restore note on unrecorded drop, got: {:?}",
        outcome.notes
    );
    assert_eq!(
        meta_rows_sorted(&work_a).len(),
        3,
        "dropped row must be restored into local SQLite"
    );
    assert_clean_store(&work_a, &bare_a);
}

/// Bulk remove of >= 32 items via `finish_and_compact` succeeds cleanly even
/// when stale `0 B` `-wal` and `-shm` sidecars are present on an idle DB, and
/// also falls back cleanly when another connection actively holds the DB open.
#[test]
fn staged_warm_prune_cleans_stale_sidecars_and_handles_concurrent_reader() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    seed_repo(&bare, &work);

    let r = open_repo(&work);
    let s = AttestStore::new(&r);
    {
        let b = s.batch().unwrap();
        for i in 0..90u8 {
            let p = format!("src/prune_{}/u_{i}.rs", i / 15);
            s.put(&p, S1, &hex64(i + 1), b"vci3\n{\"ok\":true}")
                .unwrap();
        }
        b.finish().unwrap();
        assert_eq!(s.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    }

    let all = s.list(None).unwrap();
    assert_eq!(all.len(), 90);
    let batch1: Vec<_> = all.iter().take(40).cloned().collect();
    let batch2: Vec<_> = all.iter().skip(40).take(40).cloned().collect();

    // Leave stale 0 B `-wal` and `-shm` sidecars on an idle DB (simulating an
    // earlier process exiting with `NO_CKPT_ON_CLOSE = true`).
    let db_path = work.join(".git/git-meta.sqlite");
    let wal_path = work.join(".git/git-meta.sqlite-wal");
    let shm_path = work.join(".git/git-meta.sqlite-shm");
    if !wal_path.exists() {
        std::fs::write(&wal_path, b"").unwrap();
    }
    if !shm_path.exists() {
        std::fs::write(&shm_path, vec![0u8; 32768]).unwrap();
    }

    // Batch 1: 40 items (>= relaxed threshold 32) on idle DB with stale sidecars.
    {
        let b = s.batch().unwrap();
        let removed = s.remove_envelopes(batch1).unwrap();
        assert_eq!(removed.len(), 40);
        let (warnings, _outcome) = b.finish_and_compact().unwrap();
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    }
    assert_clean_store(&work, &bare);
    assert!(
        !shm_path.exists(),
        "staged publish must leave no stale -shm sidecar"
    );
    assert_eq!(meta_rows_sorted(&work).len(), 50);

    // Batch 2: 40 items while a concurrent RO connection holds the DB open
    // (`try_open_staged_warm_batch` must detect live `-shm` and fall back cleanly).
    let live_reader =
        rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let count_before: i64 = live_reader
        .query_row("SELECT COUNT(*) FROM metadata", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count_before, 50);
    {
        let b = s.batch().unwrap();
        let removed = s.remove_envelopes(batch2).unwrap();
        assert_eq!(removed.len(), 40);
        let (warnings, _outcome) = b.finish_and_compact().unwrap();
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    }
    drop(live_reader);

    // Final push verifies tombstones + remaining 10 rows push cleanly.
    assert_eq!(s.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    assert_clean_store(&work, &bare);
    assert_eq!(meta_rows_sorted(&work).len(), 10);
}

/// Diverged push (both with `sync_state` populated and with `sync_state` empty)
/// produces exact 40-hex `refs/meta/main^{tree}` parity against a single-writer
/// reference, and toggling `extensions.worktreeConfig` + editing `config.worktree`
/// invalidates config caches immediately.
#[test]
fn diverged_merge_tree_oid_parity_and_worktree_config_invalidation() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let work_a = tmp.path().join("work_a");
    let work_b = tmp.path().join("work_b");
    let bare_ref = tmp.path().join("bare_ref.git");
    let work_ref = tmp.path().join("work_ref");
    seed_repo(&bare, &work_a);
    seed_repo(&bare_ref, &work_ref);

    let r_a = open_repo(&work_a);
    let s_a = AttestStore::new(&r_a);
    let r_ref = open_repo(&work_ref);
    let s_ref = AttestStore::new(&r_ref);

    for (st, who) in [(&s_a, "base"), (&s_ref, "base")] {
        for i in 0..8u8 {
            st.put(
                &format!("src/base_{i}.rs"),
                S1,
                &hex64(i + 1),
                format!("vci3\n{{\"who\":\"{who}\",\"i\":{i}}}").as_bytes(),
            )
            .unwrap();
        }
        assert_eq!(st.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    }

    clone_work(&bare, &work_b);
    let r_b = open_repo(&work_b);
    let s_b = AttestStore::new(&r_b);
    s_b.fetch(Some("origin")).unwrap();

    // Diverged round 1: normal sync_state.
    s_b.put(
        "src/peer_b_1.rs",
        S2,
        &hex64(0xb1),
        b"vci3\n{\"from\":\"b1\"}",
    )
    .unwrap();
    assert_eq!(s_b.push(Some("origin")).unwrap().status, PushStatus::Pushed);

    s_a.put(
        "src/local_a_1.rs",
        S1,
        &hex64(0xa1),
        b"vci3\n{\"from\":\"a1\"}",
    )
    .unwrap();
    assert_eq!(s_a.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    assert_clean_store(&work_a, &bare);

    // Diverged round 2: empty `sync_state`.
    s_b.put(
        "src/peer_b_2.rs",
        S2,
        &hex64(0xb2),
        b"vci3\n{\"from\":\"b2\"}",
    )
    .unwrap();
    assert_eq!(s_b.push(Some("origin")).unwrap().status, PushStatus::Pushed);

    s_a.put(
        "src/local_a_2.rs",
        S1,
        &hex64(0xa2),
        b"vci3\n{\"from\":\"a2\"}",
    )
    .unwrap();
    {
        let db = rusqlite::Connection::open(work_a.join(".git/git-meta.sqlite")).unwrap();
        db.execute("DELETE FROM sync_state", []).unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }
    assert_eq!(s_a.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    assert_clean_store(&work_a, &bare);

    // Reference repo writes the exact same 4 diverged keys and pushes.
    s_ref
        .put(
            "src/peer_b_1.rs",
            S2,
            &hex64(0xb1),
            b"vci3\n{\"from\":\"b1\"}",
        )
        .unwrap();
    s_ref
        .put(
            "src/local_a_1.rs",
            S1,
            &hex64(0xa1),
            b"vci3\n{\"from\":\"a1\"}",
        )
        .unwrap();
    s_ref
        .put(
            "src/peer_b_2.rs",
            S2,
            &hex64(0xb2),
            b"vci3\n{\"from\":\"b2\"}",
        )
        .unwrap();
    s_ref
        .put(
            "src/local_a_2.rs",
            S1,
            &hex64(0xa2),
            b"vci3\n{\"from\":\"a2\"}",
        )
        .unwrap();
    assert_eq!(
        s_ref.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert_eq!(
        git(&bare, &["rev-parse", "refs/meta/main^{tree}"]),
        git(&bare_ref, &["rev-parse", "refs/meta/main^{tree}"]),
        "diverged merge tree OID must match single-writer reference"
    );

    // Verify `.git/config.worktree` stat-dedup cache invalidates cleanly when
    // `extensions.worktreeConfig` is enabled and `config.worktree` is modified.
    git(&work_a, &["config", "extensions.worktreeConfig", "true"]);
    git(
        &work_a,
        &["config", "--worktree", "meta.namespace", "wt-ns-1"],
    );
    s_a.put("src/wt_1.rs", S1, &hex64(0xe1), b"vci3\n{\"wt\":1}")
        .unwrap();
    assert_eq!(s_a.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    assert!(
        !git(&bare, &["rev-parse", "refs/wt-ns-1/main"]).is_empty(),
        "push after enabling config.worktree must honor wt-ns-1"
    );

    git(
        &work_a,
        &["config", "--worktree", "meta.namespace", "wt-ns-2"],
    );
    s_a.put("src/wt_2.rs", S1, &hex64(0xe2), b"vci3\n{\"wt\":2}")
        .unwrap();
    assert_eq!(s_a.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    assert!(
        !git(&bare, &["rev-parse", "refs/wt-ns-2/main"]).is_empty(),
        "editing config.worktree in-place must invalidate cached namespace"
    );
}
