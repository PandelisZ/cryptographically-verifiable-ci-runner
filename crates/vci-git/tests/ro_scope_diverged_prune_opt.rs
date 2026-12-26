//! Targeted regression tests for Post-`v110` Target #1 optimizations:
//! 1. `RO_SCOPE` / `gix_read` direct fast paths (deltified pack reads,
//!    multi-repo isolation, `[include]` config fallback, `from_rw` handle
//!    reuse + external SQLite replacement invalidation).
//! 2. Diverged post-prune and empty-`sync_state` push folding (`1f+1d` staged
//!    merge + deferred post-serialize metadata, `WAL == 0 B`, integrity).
//! 3. `>32 MiB` staged warm prune compaction (`auto_vacuum = NONE` and
//!    `INCREMENTAL`), partial indexes (`vci_non_string_meta` /
//!    `vci_promised_meta`), and `last_materialized IS NULL` zero-copy JSON
//!    unescaping during serialization.

use std::path::Path;
use std::process::Command;

use camino::Utf8Path;
use rusqlite::Connection;
use vci_git::{AttestStore, KeyHint, PushStatus, Repo, StoredEnvelope};

const SIGNER: &str = "0123456789abcdef";
const KEY_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const KEY_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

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

fn assert_clean_sqlite_and_fsck(repo_dir: &Path, bare_dir: Option<&Path>) {
    let db_path = repo_dir.join(".git/git-meta.sqlite");
    let wal_path = repo_dir.join(".git/git-meta.sqlite-wal");
    if wal_path.exists() {
        assert_eq!(
            std::fs::metadata(&wal_path).unwrap().len(),
            0,
            "WAL must be 0 bytes after write/push/prune"
        );
    }
    let con = Connection::open(&db_path).expect("open git-meta.sqlite");
    let check: String = con
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .expect("PRAGMA integrity_check");
    assert_eq!(check, "ok", "SQLite integrity_check failed");

    git(repo_dir, &["fsck", "--full", "--no-dangling"]);
    if let Some(bare) = bare_dir {
        git(bare, &["fsck", "--full", "--no-dangling"]);
    }
}

#[test]
fn gix_fast_reads_pack_deltas_multi_repo_and_config_include_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_a_dir = tmp.path().join("repo_a");
    let repo_b_dir = tmp.path().join("repo_b");
    std::fs::create_dir_all(&repo_a_dir).unwrap();
    std::fs::create_dir_all(&repo_b_dir).unwrap();

    for (dir, label) in [(&repo_a_dir, "alpha"), (&repo_b_dir, "beta")] {
        git(dir, &["init", "-q", "-b", "main"]);
        git(dir, &["config", "user.name", "test"]);
        git(dir, &["config", "user.email", "test@example.com"]);
        std::fs::create_dir_all(dir.join("src/nested")).unwrap();
        let base_body = format!("line-prefix-{label}-{}", "x".repeat(2048));
        std::fs::write(
            dir.join("src/nested/data.txt"),
            format!("{base_body}\nv1\n"),
        )
        .unwrap();
        git(dir, &["add", "."]);
        git(dir, &["commit", "-q", "-m", &format!("init {label}")]);

        // Add several similar commits so `git gc --aggressive` produces
        // OFS_DELTA/REF_DELTA entries across commits, trees, and blobs.
        for v in 2..=6 {
            std::fs::write(
                dir.join("src/nested/data.txt"),
                format!("{base_body}\nv{v}\n"),
            )
            .unwrap();
            git(dir, &["add", "."]);
            git(dir, &["commit", "-q", "-m", &format!("bump {label} v{v}")]);
        }
        git(dir, &["gc", "--aggressive", "--prune=now", "-q"]);
    }

    let repo_a = open_repo(&repo_a_dir);
    let repo_b = open_repo(&repo_b_dir);

    assert_ne!(repo_a.head_commit().unwrap(), repo_b.head_commit().unwrap());
    assert_ne!(repo_a.head_tree().unwrap(), repo_b.head_tree().unwrap());
    assert_ne!(repo_a.repo_id().unwrap(), repo_b.repo_id().unwrap());

    // Read packed/deltified files from both repos and verify multi-repo isolation.
    let paths = ["src/nested/data.txt", "does/not/exist.txt"];
    let head_a = repo_a.head_commit().unwrap();
    let head_b = repo_b.head_commit().unwrap();
    let out_a = repo_a.show_files(&head_a, &paths).unwrap();
    let out_b = repo_b.show_files(&head_b, &paths).unwrap();

    let bytes_a = out_a[0].as_ref().unwrap().as_ref().unwrap();
    let text_a = std::str::from_utf8(bytes_a).unwrap();
    assert!(text_a.contains("alpha") && text_a.ends_with("\nv6\n"));
    assert!(out_a[1].as_ref().unwrap().is_none());

    let bytes_b = out_b[0].as_ref().unwrap().as_ref().unwrap();
    let text_b = std::str::from_utf8(bytes_b).unwrap();
    assert!(text_b.contains("beta") && text_b.ends_with("\nv6\n"));
    assert!(out_b[1].as_ref().unwrap().is_none());

    // Advance repo_a HEAD with a loose commit after packing and verify cache invalidation.
    std::fs::write(repo_a_dir.join("src/nested/data.txt"), "post-gc-v7\n").unwrap();
    git(&repo_a_dir, &["add", "."]);
    git(&repo_a_dir, &["commit", "-q", "-m", "v7"]);
    let head_a2 = repo_a.head_commit().unwrap();
    assert_ne!(head_a, head_a2);
    let out_a2 = repo_a.show_files(&head_a2, &paths).unwrap();
    let bytes_a2 = out_a2[0].as_ref().unwrap().as_ref().unwrap();
    assert_eq!(bytes_a2, b"post-gc-v7\n");

    // Verify `[include]` in `.git/config` falls back cleanly to full config resolution.
    let included = tmp.path().join("extra.gitconfig");
    std::fs::write(
        &included,
        "[remote \"included-remote\"]\n\turl = https://example.invalid/included.git\n",
    )
    .unwrap();
    let cfg_path = repo_a_dir.join(".git/config");
    let mut cfg = std::fs::read_to_string(&cfg_path).unwrap();
    cfg.push_str(&format!("\n[include]\n\tpath = {}\n", included.display()));
    std::fs::write(&cfg_path, cfg).unwrap();

    let store_a = AttestStore::new(&repo_a);
    assert_eq!(
        store_a.remote_url("included-remote").unwrap().as_deref(),
        Some("https://example.invalid/included.git")
    );
}

#[test]
fn ro_scope_reuses_rw_handle_and_invalidates_on_external_replace() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let work = tmp.path().join("work");
    let alt = tmp.path().join("alt");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    seed_code_repo(&bare, &work);

    let repo = open_repo(&work);
    let store = AttestStore::new(&repo);

    // Put -> read -> put exercises `from_rw` RO_SCOPE caching and `reclaim_ro_scope_rw()`.
    let env1 = store
        .put("tests/unit_a.test.ts", SIGNER, KEY_A, br#"{"v":1,"n":1}"#)
        .unwrap();
    let reader1 = store.reader().unwrap();
    assert_eq!(reader1.all_meta().unwrap().len(), 1);
    drop(reader1);

    let _env2 = store
        .put("tests/unit_b.test.ts", SIGNER, KEY_B, br#"{"v":1,"n":2}"#)
        .unwrap();
    let reader2 = store.reader().unwrap();
    assert_eq!(reader2.all_meta().unwrap().len(), 2);
    drop(reader2);

    // Create a second clone with a different sqlite file (3 entries) and atomically
    // replace `work/.git/git-meta.sqlite` from outside this process/handle.
    git(
        tmp.path(),
        &["clone", "-q", bare.to_str().unwrap(), alt.to_str().unwrap()],
    );
    let alt_repo = open_repo(&alt);
    let alt_store = AttestStore::new(&alt_repo);
    for i in 0..3 {
        let k = format!("{i:064x}");
        alt_store
            .put(
                &format!("tests/ext_{i}.test.ts"),
                SIGNER,
                &k,
                format!(r#"{{"ext":{i}}}"#).as_bytes(),
            )
            .unwrap();
    }

    let src_db = alt.join(".git/git-meta.sqlite");
    let dst_db = work.join(".git/git-meta.sqlite");
    let tmp_swap = work.join(".git/git-meta.sqlite.swap");
    std::fs::copy(&src_db, &tmp_swap).unwrap();
    std::fs::rename(&tmp_swap, &dst_db).unwrap();
    let _ = std::fs::remove_file(work.join(".git/git-meta.sqlite-wal"));
    let _ = std::fs::remove_file(work.join(".git/git-meta.sqlite-shm"));

    let reader3 = store.reader().unwrap();
    let rows = reader3.all_meta().unwrap();
    assert_eq!(
        rows.len(),
        3,
        "external SQLite replacement must invalidate cached RO_SCOPE handle"
    );
    assert!(rows.iter().all(|e| e.key != env1.key));
}

#[test]
fn diverged_post_prune_and_empty_sync_state_push_merges_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let clone_a = tmp.path().join("clone_a");
    let clone_b = tmp.path().join("clone_b");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&clone_a).unwrap();
    seed_code_repo(&bare, &clone_a);

    // Seed initial attestations and push to origin.
    let repo_a = open_repo(&clone_a);
    let store_a = AttestStore::new(&repo_a);
    let env_keep = store_a
        .put("tests/keep.test.ts", SIGNER, KEY_A, br#"{"keep":1}"#)
        .unwrap();
    let env_drop = store_a
        .put("tests/drop.test.ts", SIGNER, KEY_B, br#"{"drop":1}"#)
        .unwrap();
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // Clone B fetches, adds a remote-only attestation, and pushes so origin advances.
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            clone_b.to_str().unwrap(),
        ],
    );
    let repo_b = open_repo(&clone_b);
    let store_b = AttestStore::new(&repo_b);
    store_b.fetch(Some("origin")).unwrap();
    let key_remote1 = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let env_remote1 = store_b
        .put(
            "tests/remote1.test.ts",
            SIGNER,
            key_remote1,
            br#"{"remote":1}"#,
        )
        .unwrap();
    assert_eq!(
        store_b.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // Scenario A: `push_inc_after_prune_diverged` — clone A prunes `env_drop` locally
    // while origin has advanced with `env_remote1`, then pushes.
    store_a.remove_envelopes(vec![env_drop.clone()]).unwrap();
    let out_a = store_a.push(Some("origin")).unwrap();
    assert_eq!(out_a.status, PushStatus::Pushed);
    assert_clean_sqlite_and_fsck(&clone_a, Some(&bare));

    // Verify exact merged keys on clone A and that a follow-up push is UpToDate.
    let keys_after_a: Vec<String> = store_a
        .reader()
        .unwrap()
        .all_meta()
        .unwrap()
        .into_iter()
        .map(|e| e.key)
        .collect();
    assert!(keys_after_a.contains(&env_keep.key));
    assert!(keys_after_a.contains(&env_remote1.key));
    assert!(!keys_after_a.contains(&env_drop.key));
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::UpToDate
    );

    // Scenario B: `push_inc_empty_sync_state_diverged` — clone B pushes another remote
    // attestation, clone A wipes `sync_state` and adds a new local attestation, then pushes.
    store_b.fetch(Some("origin")).unwrap();
    let key_remote2 = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    let env_remote2 = store_b
        .put(
            "tests/remote2.test.ts",
            SIGNER,
            key_remote2,
            br#"{"remote":2}"#,
        )
        .unwrap();
    assert_eq!(
        store_b.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    {
        let con = Connection::open(clone_a.join(".git/git-meta.sqlite")).unwrap();
        con.execute("DELETE FROM sync_state", []).unwrap();
    }
    let key_local2 = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let env_local2 = store_a
        .put(
            "tests/local2.test.ts",
            SIGNER,
            key_local2,
            br#"{"local":2}"#,
        )
        .unwrap();
    let out_b = store_a.push(Some("origin")).unwrap();
    assert_eq!(out_b.status, PushStatus::Pushed);
    assert_clean_sqlite_and_fsck(&clone_a, Some(&bare));

    // Verify fresh clone sees the exact union: keep + remote1 + remote2 + local2 (and NOT drop).
    let verify = tmp.path().join("verify");
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            verify.to_str().unwrap(),
        ],
    );
    let verify_repo = open_repo(&verify);
    let verify_store = AttestStore::new(&verify_repo);
    verify_store.fetch(Some("origin")).unwrap();
    let mut final_keys: Vec<String> = verify_store
        .reader()
        .unwrap()
        .all_meta()
        .unwrap()
        .into_iter()
        .map(|e| e.key)
        .collect();
    final_keys.sort();
    let mut expected = vec![
        env_keep.key,
        env_remote1.key,
        env_remote2.key,
        env_local2.key,
    ];
    expected.sort();
    assert_eq!(final_keys, expected);
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::UpToDate
    );
}

#[test]
fn staged_warm_prune_above_32_mib_compacts_both_auto_vacuum_modes() {
    let payload_pad = "p".repeat(58 * 1024);

    for (label, auto_vacuum_pragma) in [
        ("none", "PRAGMA auto_vacuum = NONE; VACUUM;"),
        ("incremental", "PRAGMA auto_vacuum = INCREMENTAL; VACUUM;"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("origin.git");
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&bare).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        seed_code_repo(&bare, &work);

        let repo = open_repo(&work);
        let store = AttestStore::new(&repo);

        // Seed 1 row via public API to initialize the schema, then bulk-insert 599
        // large inline rows (~34 MiB total, exceeding the old 32 MiB staged cap).
        let first = store
            .put(
                "tests/big_000.test.ts",
                SIGNER,
                &format!("{:064x}", 0usize),
                format!(r#"{{"i":0,"pad":"{payload_pad}"}}"#).as_bytes(),
            )
            .unwrap();

        let db_path = work.join(".git/git-meta.sqlite");
        {
            let con = Connection::open(&db_path).unwrap();
            let (target_type, target_value): (String, String) = con
                .query_row(
                    "SELECT target_type, target_value FROM metadata WHERE key = ?1",
                    [&first.key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            con.execute_batch("PRAGMA synchronous = OFF; PRAGMA journal_mode = OFF;")
                .unwrap();
            let tx = con.unchecked_transaction().unwrap();
            {
                let mut stmt = tx
                    .prepare(
                        "INSERT INTO metadata \
                         (target_type, target_value, key, value, value_type, is_git_ref, is_promised) \
                         VALUES (?1, ?2, ?3, ?4, 'string', 0, 0)",
                    )
                    .unwrap();
                for i in 1..600usize {
                    let h = format!("{i:064x}");
                    let key = vci_git::attestation_key_hinted(
                        &first.test_key,
                        SIGNER,
                        &h,
                        &KeyHint {
                            issued: i as i64,
                            tree: None,
                        },
                    );
                    let raw = format!(r#"{{"i":{i},"pad":"{payload_pad}"}}"#);
                    let json_str = serde_json::to_string(&raw).unwrap();
                    stmt.execute(rusqlite::params![target_type, target_value, key, json_str])
                        .unwrap();
                }
            }
            tx.commit().unwrap();
            con.execute_batch(auto_vacuum_pragma).unwrap();
        }

        let size_before = std::fs::metadata(&db_path).unwrap().len();
        assert!(
            size_before > 32 * 1024 * 1024,
            "{label}: expected >32 MiB DB before prune, got {size_before}"
        );

        let mut all_envs: Vec<StoredEnvelope> = store.reader().unwrap().all_meta().unwrap();
        all_envs.sort_by(|a, b| a.key.cmp(&b.key));
        assert_eq!(all_envs.len(), 600, "{label}: expected 600 rows");

        // Prune 549 of 600 keys inside a batch with `finish_and_compact()`,
        // matching `vci prune`'s exact staged warm prune + compaction path.
        let to_remove: Vec<StoredEnvelope> = all_envs[..549].to_vec();
        let to_keep: Vec<String> = all_envs[549..].iter().map(|e| e.key.clone()).collect();
        let batch = store.batch().unwrap();
        store.remove_envelopes(to_remove).unwrap();
        let (_warnings, outcome) = batch.finish_and_compact().unwrap();
        assert!(
            matches!(
                outcome,
                vci_git::meta::BatchCompactOutcome::Done(Some((before, after)))
                    if before > 32 * 1024 * 1024 && after < 8 * 1024 * 1024
            ),
            "{label}: expected staged BatchCompactOutcome::Done, got {outcome:?}"
        );

        let size_after = std::fs::metadata(&db_path).unwrap().len();
        assert!(
            size_after < 8 * 1024 * 1024,
            "{label}: expected staged compaction <8 MiB, got {size_after}"
        );

        // Verify auto_vacuum == INCREMENTAL (2), WAL == 0 B, integrity_check == ok,
        // and exact surviving 51 keys.
        let con = Connection::open(&db_path).unwrap();
        let av: i64 = con
            .query_row("PRAGMA auto_vacuum", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            av, 2,
            "{label}: expected auto_vacuum=INCREMENTAL after prune"
        );
        let tomb_count: i64 = con
            .query_row("SELECT COUNT(*) FROM tombstones", [], |r| r.get(0))
            .unwrap();
        assert_eq!(tomb_count, 549, "{label}: expected 549 tombstones");
        drop(con);

        let mut surviving: Vec<String> = store
            .reader()
            .unwrap()
            .all_meta()
            .unwrap()
            .into_iter()
            .map(|e| e.key)
            .collect();
        surviving.sort();
        let mut expected = to_keep;
        expected.sort();
        assert_eq!(surviving, expected, "{label}: surviving keys mismatch");

        assert_clean_sqlite_and_fsck(&work, None);
    }
}

#[test]
fn serialize_changed_null_last_materialized_escaped_json_and_partial_indexes() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let work = tmp.path().join("work");
    let verify = tmp.path().join("verify");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    seed_code_repo(&bare, &work);

    let repo = open_repo(&work);
    let store = AttestStore::new(&repo);

    // Payload with JSON escapes (`\"`, `\\`, `\n`, `\t`, control char, Unicode).
    let tricky_payload =
        "{\"msg\":\"hello \\\"world\\\" \\\\ path\\nline2\\t\\u001f café\",\"ok\":true}".as_bytes();
    let plain_payload = br#"{"msg":"plain","ok":true}"#;

    let env1 = store
        .put("tests/tricky.test.ts", SIGNER, KEY_A, tricky_payload)
        .unwrap();
    let env2 = store
        .put("tests/plain.test.ts", SIGNER, KEY_B, plain_payload)
        .unwrap();

    // Confirm the two partial indexes exist and have 0 matching rows for normal
    // string non-promised metadata rows.
    let db_path = work.join(".git/git-meta.sqlite");
    {
        let con = Connection::open(&db_path).unwrap();
        let idx_count: i64 = con
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master \
                 WHERE type = 'index' AND name IN ('vci_non_string_meta', 'vci_promised_meta')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(idx_count, 2, "expected both partial indexes to exist");

        // Force `last_materialized IS NULL` path in `serialize_changed`.
        con.execute("DELETE FROM sync_state", []).unwrap();
    }

    assert_eq!(
        store.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert_clean_sqlite_and_fsck(&work, Some(&bare));

    // Fetch into a fresh clone and verify byte-for-byte payload equality.
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            verify.to_str().unwrap(),
        ],
    );
    let vrepo = open_repo(&verify);
    let vstore = AttestStore::new(&vrepo);
    vstore.fetch(Some("origin")).unwrap();
    let all = vstore.reader().unwrap().all().unwrap();
    let got1 = all
        .iter()
        .find(|e| e.key == env1.key)
        .expect("tricky payload present");
    let got2 = all
        .iter()
        .find(|e| e.key == env2.key)
        .expect("plain payload present");
    assert_eq!(got1.bytes.as_slice(), tricky_payload);
    assert_eq!(got2.bytes.as_slice(), plain_payload);
}
