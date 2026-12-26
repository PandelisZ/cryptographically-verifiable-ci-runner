//! Targeted regression tests for Post-`v113` Optimization Target #1 (`vci-git`):
//! 1. Stat-stamped fail-closed in-process `vci-memo.v1` cache (`passing_on` /
//!    `remember_passing`): cache hit, idempotent no-rewrite fast path, and
//!    immediate invalidation on external rewrite, corruption, truncation,
//!    deletion, and concurrent replacement.
//! 2. Unified `GitDirProbeCache` invalidation on ref/HEAD/packed-refs/config/
//!    shallow/legacy-dirs/worktree mutations + `live_trees`/`branch_namesakes` parity.
//! 3. Deferred-index staged warm prune (`try_staged_live_row_remove_batch`):
//!    exact V6 schema parity (13 indexes + 6 triggers + `user_version=6`),
//!    `PRAGMA integrity_check == ok`, `WAL == 0 B`, parity against reference
//!    deletion across `auto_vacuum=NONE` and `INCREMENTAL`, old `metadata_log`
//!    compaction, and crash-safety (uncommitted batch drop leaves live DB untouched).
//! 4. Parked RW connection reuse on standalone auto-prune removals
//!    (`remove_envelopes`, `remove_manifest`, `remove_manifests`,
//!    `remove_object_keys`, `remove_run_state_keys`).

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use camino::Utf8Path;
use vci_core::ObjectKind;
use vci_git::meta::BatchCompactOutcome;
use vci_git::{AttestStore, Repo, StoredEnvelope};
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
    assert!(
        trg_count >= 6,
        "all >= 6 auxiliary triggers must exist (got {trg_count})"
    );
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
            let (tmt, tt, tv, k, eid, v, em) = r.unwrap();
            buf.extend_from_slice(
                format!(
                    "T|{tmt}|{tt}|{tv}|{k}|{eid}|{em}|{}\n",
                    vci_core::blake3_hex(v.as_bytes())
                )
                .as_bytes(),
            );
        }
    }
    {
        let mut s = con
            .prepare(
                "SELECT type, name, sql FROM sqlite_master \
                 WHERE name NOT LIKE 'sqlite_autoindex_%' ORDER BY type, name",
            )
            .unwrap();
        for r in s
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })
            .unwrap()
        {
            let (ty, nm, sql) = r.unwrap();
            buf.extend_from_slice(format!("S|{ty}|{nm}|{}\n", sql.unwrap_or_default()).as_bytes());
        }
    }
    vci_core::blake3_hex(&buf)
}

#[test]
fn memo_cache_hits_idempotent_noop_and_fail_closed_invalidation() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let wt = tmp.path().join("wt");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&wt).unwrap();
    seed_code_repo(&bare, &wt);

    let repo = open_repo(&wt);
    let store = AttestStore::new(&repo);
    let hint = KeyHint {
        issued: now_unix(),
        tree: Some("aaaa1111bbbb2222".to_owned()),
    };

    // Seed the SQLite store so `has_store_file()` is true.
    let g = store.batch().unwrap();
    store
        .put_hinted("unit/a", SIGNER, &hex64(1), Some(&hint), b"{\"ok\":true}")
        .unwrap();
    let _ = g.finish().unwrap();

    let memo_path = wt.join(".git").join("vci-memo.v1");
    assert!(!memo_path.exists());
    assert!(store.passing_on("aaaa1111bbbb2222").is_empty());

    // Populate two trees into vci-memo.v1.
    store.remember_passing(
        "aaaa1111bbbb2222",
        &[
            ("demo/a".to_owned(), "vci:attestation:k1".to_owned()),
            ("demo/b".to_owned(), "vci:attestation:k2".to_owned()),
        ],
    );
    store.remember_passing(
        "cccc3333dddd4444",
        &[("demo/c".to_owned(), "vci:attestation:k3".to_owned())],
    );
    assert!(memo_path.exists());

    // Repeated reads hit the stat-validated cache and isolate by tree16.
    let expected_a: BTreeMap<String, String> = [
        ("demo/a".to_owned(), "vci:attestation:k1".to_owned()),
        ("demo/b".to_owned(), "vci:attestation:k2".to_owned()),
    ]
    .into_iter()
    .collect();
    let expected_c: BTreeMap<String, String> =
        [("demo/c".to_owned(), "vci:attestation:k3".to_owned())]
            .into_iter()
            .collect();
    for _ in 0..5 {
        assert_eq!(store.passing_on("aaaa1111bbbb2222"), expected_a);
        assert_eq!(store.passing_on("cccc3333dddd4444"), expected_c);
        assert!(store.passing_on("ffff9999eeee8888").is_empty());
    }

    // Re-remembering identical fresh entries must be a zero-rewrite no-op
    // (preserving file inode on Unix).
    #[cfg(unix)]
    let ino_before = {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(&memo_path).unwrap().ino()
    };
    store.remember_passing(
        "aaaa1111bbbb2222",
        &[
            ("demo/a".to_owned(), "vci:attestation:k1".to_owned()),
            ("demo/b".to_owned(), "vci:attestation:k2".to_owned()),
        ],
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let ino_after = std::fs::metadata(&memo_path).unwrap().ino();
        assert_eq!(
            ino_before, ino_after,
            "fresh idempotent remember_passing must skip atomic rewrite"
        );
    }

    // Updating a key atomically replaces the file and is immediately visible.
    store.remember_passing(
        "aaaa1111bbbb2222",
        &[("demo/a".to_owned(), "vci:attestation:k1_v2".to_owned())],
    );
    let updated = store.passing_on("aaaa1111bbbb2222");
    assert_eq!(
        updated.get("demo/a").map(String::as_str),
        Some("vci:attestation:k1_v2")
    );
    assert_eq!(
        updated.get("demo/b").map(String::as_str),
        Some("vci:attestation:k2")
    );

    // External tamper (flip checksum byte via atomic rename) -> fail-closed empty!
    let mut raw = std::fs::read(&memo_path).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0xff;
    let tamper_tmp = wt.join(".git").join("vci-memo.tamper");
    std::fs::write(&tamper_tmp, &raw).unwrap();
    std::fs::rename(&tamper_tmp, &memo_path).unwrap();
    assert!(
        store.passing_on("aaaa1111bbbb2222").is_empty(),
        "corrupted vci-memo.v1 must fail closed immediately"
    );

    // Rebuild valid memo, snapshot bytes, then test truncation & restore.
    store.remember_passing(
        "aaaa1111bbbb2222",
        &[("demo/a".to_owned(), "vci:attestation:k_rebuilt".to_owned())],
    );
    let good_bytes = std::fs::read(&memo_path).unwrap();
    assert_eq!(
        store
            .passing_on("aaaa1111bbbb2222")
            .get("demo/a")
            .map(String::as_str),
        Some("vci:attestation:k_rebuilt")
    );

    // External truncation -> fail-closed empty!
    std::fs::write(&memo_path, b"").unwrap();
    assert!(
        store.passing_on("aaaa1111bbbb2222").is_empty(),
        "truncated vci-memo.v1 must fail closed immediately"
    );

    // External restore via rename -> immediately visible again!
    let restore_tmp = wt.join(".git").join("vci-memo.restore");
    std::fs::write(&restore_tmp, &good_bytes).unwrap();
    std::fs::rename(&restore_tmp, &memo_path).unwrap();
    assert_eq!(
        store
            .passing_on("aaaa1111bbbb2222")
            .get("demo/a")
            .map(String::as_str),
        Some("vci:attestation:k_rebuilt")
    );

    // External deletion -> immediately returns empty and evicts cache!
    std::fs::remove_file(&memo_path).unwrap();
    assert!(store.passing_on("aaaa1111bbbb2222").is_empty());

    // Concurrent writers on separate threads converge cleanly with valid memo.
    let wt_arc = std::sync::Arc::new(wt.clone());
    let handles: Vec<_> = (0..4)
        .map(|tid| {
            let wt_t = std::sync::Arc::clone(&wt_arc);
            std::thread::spawn(move || {
                let r = open_repo(&wt_t);
                let s = AttestStore::new(&r);
                for iter in 0..10 {
                    s.remember_passing(
                        &format!("{tid:04x}{iter:012x}"),
                        &[(format!("u/{tid}/{iter}"), format!("k/{tid}/{iter}"))],
                    );
                    let _ = s.passing_on(&format!("{tid:04x}{iter:012x}"));
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert!(memo_path.exists());
    let _ = store.passing_on("0000000000000009");
}

#[test]
fn git_dir_probe_cache_invalidates_on_ref_config_shallow_and_worktree_mutations() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let wt = tmp.path().join("wt");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&wt).unwrap();
    seed_code_repo(&bare, &wt);

    // Wait past the 20 ms directory-stamp settle window so GitDirProbeCache
    // actively caches settled directory flags (`reftable`, `shallow`, `remotes`, `branches`).
    std::thread::sleep(Duration::from_millis(35));

    let repo = open_repo(&wt);
    let store = AttestStore::new(&repo);
    let head1 = repo.head_commit().unwrap();
    let tree1 = repo.head_tree().unwrap();
    assert_eq!(head1, git(&wt, &["rev-parse", "HEAD"]));
    assert_eq!(
        repo.current_branch().unwrap().as_deref(),
        Some("refs/heads/main")
    );
    assert!(!repo.is_shallow().unwrap());
    let rid1 = repo.repo_id().unwrap();
    let live1 = repo.live_trees().unwrap();
    assert!(live1.contains(&tree1));

    // Second call exercises settled cache hits across HEAD, config, and dir flags.
    assert_eq!(repo.head_commit().unwrap(), head1);
    assert_eq!(repo.repo_id().unwrap(), rid1);
    assert_eq!(repo.live_trees().unwrap(), live1);

    // 1. Config mutation: add a second remote -> remote_url & live_trees update immediately.
    let bare2 = tmp.path().join("bare2.git");
    std::fs::create_dir_all(&bare2).unwrap();
    git(&bare2, &["init", "--bare", "-q"]);
    git(&wt, &["remote", "add", "upstream", bare2.to_str().unwrap()]);
    assert_eq!(
        store.remote_url("upstream").unwrap().as_deref(),
        Some(bare2.to_str().unwrap())
    );
    git(&wt, &["remote", "remove", "upstream"]);
    assert_eq!(store.remote_url("upstream").unwrap(), None);

    // 2. Branch switch & new commit -> HEAD cache invalidates immediately.
    git(&wt, &["checkout", "-q", "-b", "feat/probe-test"]);
    std::fs::write(wt.join("README.md"), "hello v2\n").unwrap();
    git(&wt, &["commit", "-q", "-am", "v2"]);
    let head2 = git(&wt, &["rev-parse", "HEAD"]);
    let tree2 = git(&wt, &["rev-parse", "HEAD^{tree}"]);
    assert_ne!(head2, head1);
    assert_eq!(repo.head_commit().unwrap(), head2);
    assert_eq!(
        repo.current_branch().unwrap().as_deref(),
        Some("refs/heads/feat/probe-test")
    );
    assert!(repo.live_trees().unwrap().contains(&tree2));

    // 3. Packed refs + detached HEAD -> cache invalidates immediately.
    git(&wt, &["pack-refs", "--all"]);
    assert_eq!(repo.head_commit().unwrap(), head2);
    git(&wt, &["checkout", "-q", "--detach", &head1]);
    assert_eq!(repo.head_commit().unwrap(), head1);
    assert_eq!(repo.current_branch().unwrap(), None);
    assert!(repo.live_trees().unwrap().contains(&tree1));
    git(&wt, &["checkout", "-q", "main"]);
    assert_eq!(
        repo.current_branch().unwrap().as_deref(),
        Some("refs/heads/main")
    );

    // 4. Shallow file creation & removal (even within the same millisecond!)
    // must be observed immediately.
    let shallow_path = wt.join(".git").join("shallow");
    std::fs::write(&shallow_path, format!("{head1}\n")).unwrap();
    assert!(repo.is_shallow().unwrap());
    std::fs::remove_file(&shallow_path).unwrap();
    assert!(!repo.is_shallow().unwrap());

    // 5. Legacy `.git/branches` non-empty file triggers fallback cleanly.
    let branches_dir = wt.join(".git").join("branches");
    std::fs::create_dir_all(&branches_dir).unwrap();
    std::fs::write(branches_dir.join("legacy"), format!("{}\n", bare.display())).unwrap();
    assert!(repo.live_trees().unwrap().contains(&tree1));
    std::fs::remove_file(branches_dir.join("legacy")).unwrap();

    // 6. Linked worktree has independent HEAD while sharing common_dir config.
    let wt_linked = tmp.path().join("wt-linked");
    git(
        &wt,
        &[
            "worktree",
            "add",
            "-q",
            wt_linked.to_str().unwrap(),
            "feat/probe-test",
        ],
    );
    let linked_repo = open_repo(&wt_linked);
    assert_eq!(linked_repo.head_commit().unwrap(), head2);
    assert_eq!(repo.head_commit().unwrap(), head1);
    assert_eq!(
        linked_repo.current_branch().unwrap().as_deref(),
        Some("refs/heads/feat/probe-test")
    );
    assert_eq!(
        repo.current_branch().unwrap().as_deref(),
        Some("refs/heads/main")
    );
}

fn seed_large_prune_store(
    dir: &Path,
    bare: &Path,
    now: i64,
    incremental: bool,
    with_old_log: bool,
) -> Vec<StoredEnvelope> {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["clone", "-q", bare.to_str().unwrap(), "."]);
    let repo = open_repo(dir);
    let store = AttestStore::new(&repo);
    let old_ts = now - 40 * 86_400;

    let live_payload = vec![b'L'; 12_000];
    let dead_payload = vec![b'D'; 14_000];
    let mut dead_envs = Vec::with_capacity(260);
    {
        let g = store.batch().unwrap();
        for i in 0..20 {
            let hint = KeyHint {
                issued: now,
                tree: Some(format!("{i:016x}")),
            };
            store
                .put_hinted(
                    &format!("unit/live_{i:02}"),
                    SIGNER,
                    &hex64(i + 1),
                    Some(&hint),
                    &live_payload,
                )
                .unwrap();
        }
        for i in 0..260 {
            let hint = KeyHint {
                issued: old_ts,
                tree: Some(format!("{:016x}", 1000 + i)),
            };
            let env = store
                .put_hinted(
                    &format!("unit/dead_{i:03}"),
                    SIGNER,
                    &hex64(1000 + i),
                    Some(&hint),
                    &dead_payload,
                )
                .unwrap();
            dead_envs.push(env);
        }
        let (warns, _) = g.finish_and_compact().unwrap();
        assert!(warns.is_empty());
    }

    // Push so `last_materialized` is populated cleanly.
    store.push(Some("origin")).unwrap();

    // Set requested auto_vacuum mode and optionally seed old metadata_log rows.
    let con = rusqlite::Connection::open(db_path(dir)).unwrap();
    if incremental {
        con.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM; PRAGMA journal_mode = WAL;")
            .unwrap();
    } else {
        con.execute_batch("PRAGMA auto_vacuum = NONE; VACUUM; PRAGMA journal_mode = WAL;")
            .unwrap();
    }
    if with_old_log {
        let old_ms = (now - 72 * 3600) * 1000;
        let last_mat_ms = (now - 3600) * 1000;
        let log_val = "H".repeat(8_000);
        con.execute(
            "UPDATE metadata_log SET value = ?1, timestamp = ?2",
            rusqlite::params![&log_val, old_ms],
        )
        .unwrap();
        con.execute(
            "INSERT OR REPLACE INTO sync_state (id, last_materialized) VALUES (1, ?1)",
            [last_mat_ms],
        )
        .unwrap();
    } else {
        // Match real inline stores after routine log compaction so >80% of DB
        // bytes belong to dead `metadata` rows and both `NONE` and `INCREMENTAL`
        // unambiguously exercise `try_staged_live_row_remove_batch`.
        con.execute("DELETE FROM metadata_log", []).unwrap();
        con.execute_batch("VACUUM; PRAGMA journal_mode = WAL;")
            .unwrap();
    }
    con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    drop(con);
    assert!(
        std::fs::metadata(db_path(dir)).unwrap().len() > 2 * 1024 * 1024,
        "test DB must exceed 2 MiB staged live-row prune threshold"
    );
    dead_envs
}

#[test]
fn deferred_index_staged_prune_matches_reference_parity_and_is_crash_safe() {
    let tmp = tempfile::tempdir().unwrap();

    for (label, incremental, with_old_log) in [
        ("inline_none", false, false),
        ("inline_incr", true, false),
        ("fetched_log", false, true),
    ] {
        let bare = tmp.path().join(format!("bare_{label}.git"));
        let seed = tmp.path().join(format!("seed_{label}"));
        std::fs::create_dir_all(&bare).unwrap();
        std::fs::create_dir_all(&seed).unwrap();
        seed_code_repo(&bare, &seed);

        let seed_now = now_unix();
        let wt_staged = tmp.path().join(format!("wt_{label}_staged"));
        let wt_ref = tmp.path().join(format!("wt_{label}_ref"));
        let dead_staged =
            seed_large_prune_store(&wt_staged, &bare, seed_now, incremental, with_old_log);
        let dead_ref = seed_large_prune_store(&wt_ref, &bare, seed_now, incremental, with_old_log);

        let pre_len = std::fs::metadata(db_path(&wt_staged)).unwrap().len();
        let pre_merkle = logical_db_merkle(&wt_staged);

        // Run the full deferred-index staged prune + crash-safety mid-batch check:
        // While the unlinked staging DB is open with `PRAGMA synchronous = OFF`
        // and deferred indexes (before `finish_and_compact()`), the live DB on
        // disk must remain 100% untouched (identical Merkle, WAL == 0 B) so a
        // sudden crash (`SIGKILL`) before the final `fsync` + atomic `rename`
        // can never corrupt or partially mutate the live store.
        {
            let repo = open_repo(&wt_staged);
            let store = AttestStore::new(&repo);
            let guard = store.batch().unwrap();
            let removed = store.remove_envelopes(dead_staged).unwrap();
            assert_eq!(removed.len(), 260, "{label}: expected 260 staged removals");
            assert_db_healthy_and_wal_zero(&wt_staged);
            assert_eq!(
                logical_db_merkle(&wt_staged),
                pre_merkle,
                "{label}: live DB must remain 100% untouched until final fsync+rename"
            );
            if with_old_log {
                let _ = store.compact_log_in_batch().unwrap();
            }
            let (warns, outcome) = guard.finish_and_compact().unwrap();
            assert!(warns.is_empty(), "{label}: unexpected warnings: {warns:?}");
            assert!(
                matches!(outcome, BatchCompactOutcome::Done(Some((b, a))) if a < b),
                "{label}: expected Done(Some((before, after))) with shrinking, got {outcome:?}"
            );
        }
        assert_db_healthy_and_wal_zero(&wt_staged);
        let post_len = std::fs::metadata(db_path(&wt_staged)).unwrap().len();
        assert!(
            post_len * 3 < pre_len * 2,
            "{label}: staged deferred-index prune must shrink DB substantially ({pre_len} -> {post_len})"
        );
        if with_old_log {
            assert!(
                post_len * 3 < pre_len,
                "{label}: staged prune with log compaction must shrink DB by >67% ({pre_len} -> {post_len})"
            );
        }

        // Reference run: remove in chunks of 20 (< STAGED_WARM_BATCH_MIN_ITEMS = 50)
        // so it uses standard in-place DELETE, then compact, and assert exact
        // metadata, schema (13 indexes + 6 triggers), and tombstone key parity.
        {
            let repo = open_repo(&wt_ref);
            let store = AttestStore::new(&repo);
            let guard = store.batch().unwrap();
            let mut total = 0usize;
            for chunk in dead_ref.chunks(20) {
                total += store.remove_envelopes(chunk.to_vec()).unwrap().len();
            }
            assert_eq!(total, 260);
            if with_old_log {
                let _ = store.compact_log_in_batch().unwrap();
            }
            let (warns, _) = guard.finish_and_compact().unwrap();
            assert!(warns.is_empty());
        }
        assert_db_healthy_and_wal_zero(&wt_ref);

        let staged_con = rusqlite::Connection::open(db_path(&wt_staged)).unwrap();
        let ref_con = rusqlite::Connection::open(db_path(&wt_ref)).unwrap();
        let query_meta = |con: &rusqlite::Connection| -> Vec<(String, String, String, String)> {
            let mut s = con
                .prepare("SELECT target_type, target_value, key, value FROM metadata ORDER BY target_type, target_value, key")
                .unwrap();
            s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        let query_schema = |con: &rusqlite::Connection| -> Vec<(String, String, String)> {
            let mut s = con
                .prepare("SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_autoindex_%' ORDER BY type, name")
                .unwrap();
            s.query_map([], |r| {
                let sql: Option<String> = r.get(2)?;
                let norm = sql
                    .unwrap_or_default()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                Ok((r.get(0)?, r.get(1)?, norm))
            })
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
        };
        let query_tomb_keys = |con: &rusqlite::Connection| -> Vec<(String, String, String)> {
            let mut s = con
                .prepare("SELECT target_type, target_value, key FROM tombstones ORDER BY target_type, target_value, key")
                .unwrap();
            s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        assert_eq!(
            query_meta(&staged_con),
            query_meta(&ref_con),
            "{label}: metadata rows must match reference"
        );
        assert_eq!(
            query_schema(&staged_con),
            query_schema(&ref_con),
            "{label}: sqlite_master schema (all 13 indexes + 6 triggers) must match reference"
        );
        assert_eq!(
            query_tomb_keys(&staged_con),
            query_tomb_keys(&ref_con),
            "{label}: tombstone key sets must match reference"
        );
        drop(staged_con);
        drop(ref_con);

        // Verify post-prune push succeeds cleanly and passes git fsck.
        let repo = open_repo(&wt_staged);
        let store = AttestStore::new(&repo);
        store.push(Some("origin")).unwrap();
        assert_db_healthy_and_wal_zero(&wt_staged);
        git(&wt_staged, &["fsck", "--full", "--no-dangling"]);
    }
}

#[test]
fn auto_prune_standalone_removals_reuse_parked_rw_and_preserve_visibility() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let wt = tmp.path().join("wt");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&wt).unwrap();
    seed_code_repo(&bare, &wt);

    let repo = open_repo(&wt);
    let store = AttestStore::new(&repo);
    let t = now_unix();

    // Seed a store > 8 KiB via batch so `finish()` parks the RW handle as RO.
    let mut seeded_envs = Vec::new();
    {
        let g = store.batch().unwrap();
        for i in 0..8 {
            let hint = KeyHint {
                issued: t,
                tree: Some(format!("{i:016x}")),
            };
            let env = store
                .put_hinted(
                    &format!("unit/u{i}"),
                    SIGNER,
                    &hex64(i + 1),
                    Some(&hint),
                    &vec![b'A'; 2048],
                )
                .unwrap();
            seeded_envs.push(env);
        }
        store.put_manifest(&hex64(1), b"manifest-1").unwrap();
        store.put_manifest(&hex64(2), b"manifest-2").unwrap();
        store
            .put_objects(&[
                (ObjectKind::Shape, hex64(10), "shape-10".to_owned()),
                (ObjectKind::State, hex64(11), "state-11".to_owned()),
            ])
            .unwrap();
        let rs_key = format!("vci:run-state:{}", hex64(10));
        store
            .put_run_state_links(&[(rs_key.clone(), hex64(11))])
            .unwrap();
        let _ = g.finish().unwrap();
    }
    assert!(
        std::fs::metadata(db_path(&wt)).unwrap().len() > 8192,
        "store must exceed 8 KiB auto-batch threshold"
    );
    assert_db_healthy_and_wal_zero(&wt);

    // Trigger standalone auto-prune-style removals WITHOUT an outer batch().
    // Each takes the internal auto-batch path reusing the parked RW handle.
    let rm_env = store
        .remove_envelopes(vec![seeded_envs[0].clone()])
        .unwrap();
    assert_eq!(rm_env.len(), 1);

    assert!(store.remove_manifest(&hex64(1)).unwrap());
    assert!(!store.remove_manifest(&hex64(1)).unwrap());

    let h2 = hex64(2);
    let rm_man = store.remove_manifests([h2.as_str()]).unwrap();
    assert_eq!(rm_man, 1);

    let rm_rs = store
        .remove_run_state_keys(vec![format!("vci:run-state:{}", hex64(10))])
        .unwrap();
    assert_eq!(rm_rs, 1);

    let rm_obj = store
        .remove_object_keys(vec![
            object_key(ObjectKind::Shape, &hex64(10)),
            object_key(ObjectKind::State, &hex64(11)),
        ])
        .unwrap();
    assert_eq!(rm_obj, 2);

    assert_db_healthy_and_wal_zero(&wt);

    // Verify immediate visibility on BOTH the current thread and a fresh thread.
    assert!(store.list(Some("unit/u0")).unwrap().is_empty());
    assert_eq!(store.list(Some("unit/u1")).unwrap().len(), 1);
    assert!(store.manifest(&hex64(1)).unwrap().is_none());
    assert!(store.manifest(&hex64(2)).unwrap().is_none());

    let wt_clone = wt.clone();
    std::thread::spawn(move || {
        let r2 = open_repo(&wt_clone);
        let s2 = AttestStore::new(&r2);
        assert!(s2.list(Some("unit/u0")).unwrap().is_empty());
        assert_eq!(s2.list(Some("unit/u1")).unwrap().len(), 1);
        assert!(s2.manifest(&hex64(1)).unwrap().is_none());
        assert!(s2.manifest(&hex64(2)).unwrap().is_none());
    })
    .join()
    .unwrap();

    // Subsequent batch + push works cleanly after parked RW handoffs.
    {
        let g2 = store.batch().unwrap();
        let hint = KeyHint {
            issued: t,
            tree: Some("9999999999999999".to_owned()),
        };
        store
            .put_hinted(
                "unit/u9",
                SIGNER,
                &hex64(99),
                Some(&hint),
                b"{\"after\":\"auto-prune\"}",
            )
            .unwrap();
        let _ = g2.finish().unwrap();
    }
    store.push(Some("origin")).unwrap();
    assert_db_healthy_and_wal_zero(&wt);
    git(&wt, &["fsck", "--full", "--no-dangling"]);
}
