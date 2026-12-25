//! Integration tests for batched manifest reads (`Reader::manifests_batch` /
//! `GitMetaStore::manifests`) and post-prune push sync/coverage invariants.

use std::path::Path;
use std::process::Command;

use camino::Utf8Path;
use vci_git::{AttestStore, GitMetaStore, PushStatus, Repo};
use vci_store::AttestationStore as _;

const SIGNER: &str = "0123456789abcdef";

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

fn hex64(n: u32) -> String {
    format!("{n:064x}")
}

fn seed_world(tmp: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let bare = tmp.join("bare.git");
    let work = tmp.join("work");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    git(&bare, &["init", "--bare", "-q", "-b", "main"]);
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
    git(&work, &["init", "-q", "-b", "main"]);
    git(&work, &["config", "user.name", "test"]);
    git(&work, &["config", "user.email", "test@example.com"]);
    std::fs::write(work.join("README.md"), "hi\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-q", "-m", "init"]);
    git(&work, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git(&work, &["push", "-q", "-u", "origin", "main"]);
    (work, bare)
}

fn assert_clean_wal_and_fsck(work: &Path, bare: &Path) {
    let db_path = work.join(".git/git-meta.sqlite");
    let wal_path = work.join(".git/git-meta.sqlite-wal");
    let wal_len = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert_eq!(wal_len, 0, "expected 0 B WAL, got {wal_len} B");
    let db =
        rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let ic: String = db
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ic, "ok");
    git(work, &["fsck", "--full", "--no-dangling"]);
    git(bare, &["fsck", "--full", "--no-dangling"]);
}

#[test]
fn manifests_batch_matches_single_manifest_across_all_edge_cases_and_chunks() {
    let tmp = tempfile::tempdir().unwrap();
    let (work, _bare) = seed_world(tmp.path());
    let repo = open_repo(&work);
    let store = AttestStore::new(&repo);

    // 1. Put 520 inline manifests (crosses SQL_CHUNK = 500).
    let mut inline_roots = Vec::new();
    for i in 1u32..=520 {
        let r = hex64(i);
        let body = format!(r#"{{"v":2,"files":{{"src/f{i}.rs":"{:016x}"}}}}"#, i);
        store.put_manifest(&r, body.as_bytes()).unwrap();
        inline_roots.push(r);
    }

    // 2. Put a large manifest stored as a git blob (`is_git_ref = 1`).
    let large_root = hex64(1000);
    let large_body = format!(r#"{{"v":2,"pad":"{}"}}"#, "z".repeat(4096));
    store
        .put_manifest(&large_root, large_body.as_bytes())
        .unwrap();

    // 3. Inject edge-case rows directly into SQLite:
    //    - missing git blob OID (`is_git_ref = 1`, nonexistent blob -> error)
    //    - non-string `value_type = 'list'` (-> error)
    //    - promised row (`is_promised = 1` -> not-fetched error)
    //    - legacy non-empty `target_value` fallback row
    let missing_blob_root = hex64(1001);
    let non_string_root = hex64(1002);
    let promised_root = hex64(1003);
    let legacy_tv_root = hex64(1004);
    let absent_root = hex64(1005);
    let invalid_root = "not-a-hex-id";

    let db_path = work.join(".git/git-meta.sqlite");
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        db.execute(
            "INSERT INTO metadata (target_type, target_value, key, value, value_type, last_timestamp, is_git_ref, is_promised) \
             VALUES ('project', '', ?1, ?2, 'string', 1000, 1, 0)",
            rusqlite::params![
                format!("vci:manifest:{missing_blob_root}"),
                "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO metadata (target_type, target_value, key, value, value_type, last_timestamp, is_git_ref, is_promised) \
             VALUES ('project', '', ?1, '[]', 'list', 1000, 0, 0)",
            rusqlite::params![format!("vci:manifest:{non_string_root}")],
        )
        .unwrap();
        db.execute(
            "INSERT INTO metadata (target_type, target_value, key, value, value_type, last_timestamp, is_git_ref, is_promised) \
             VALUES ('project', '', ?1, '', 'string', 1000, 0, 1)",
            rusqlite::params![format!("vci:manifest:{promised_root}")],
        )
        .unwrap();
        db.execute(
            "INSERT INTO metadata (target_type, target_value, key, value, value_type, last_timestamp, is_git_ref, is_promised) \
             VALUES ('project', 'legacy-tv', ?1, ?2, 'string', 1000, 0, 0)",
            rusqlite::params![
                format!("vci:manifest:{legacy_tv_root}"),
                serde_json::to_string(r#"{"v":2,"legacy":true}"#).unwrap(),
            ],
        )
        .unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }

    // Build mixed query with duplicates, out-of-order entries, invalid hex,
    // absent hex, edge cases, and all 520 inline roots.
    let mut query: Vec<&str> = vec![
        invalid_root,
        &large_root,
        &missing_blob_root,
        &non_string_root,
        &promised_root,
        &legacy_tv_root,
        &absent_root,
        &large_root,        // duplicate
        &missing_blob_root, // duplicate error
    ];
    for r in &inline_roots {
        query.push(r.as_str());
    }

    let git_store = GitMetaStore::new(open_repo(&work));
    let batch = git_store.manifests(&query).unwrap();
    assert_eq!(batch.len(), query.len());

    // Compare every single element against single-root `manifest()`.
    for (idx, (&root, got)) in query.iter().zip(batch.iter()).enumerate() {
        let single = git_store.manifest(root).unwrap();
        assert_eq!(
            got, &single,
            "mismatch between manifests() and manifest() at index {idx} (root={root})"
        );
    }

    // Spot-check specific fail-closed invariants.
    assert!(batch[0].is_none(), "invalid hex root must return None");
    assert_eq!(batch[1].as_ref().unwrap().bytes, large_body.as_bytes());
    assert!(
        batch[2].as_ref().unwrap().error.is_some(),
        "missing blob must return StoredManifest with error"
    );
    assert_eq!(
        batch[3].as_ref().unwrap().error.as_deref(),
        Some("a list value, not a string")
    );
    assert!(
        batch[4].as_ref().unwrap().error.is_some(),
        "promised manifest must return StoredManifest with error"
    );
    assert_eq!(
        batch[5].as_ref().unwrap().bytes,
        br#"{"v":2,"legacy":true}"#
    );
    assert!(batch[6].is_none(), "absent root must return None");
    assert_eq!(batch[7], batch[1], "duplicate root must match");
    assert_eq!(batch[8], batch[2], "duplicate error root must match");
}

#[test]
fn initial_push_sets_vci_cover_and_post_prune_push_preserves_invariants() {
    let tmp = tempfile::tempdir().unwrap();
    let (work, bare) = seed_world(tmp.path());
    let repo = open_repo(&work);
    let store = AttestStore::new(&repo);

    // Seed 60 attestations + 60 manifests so initial serialization writes a pack.
    for i in 1u32..=60 {
        let mroot = hex64(i);
        let mbody = format!(r#"{{"v":2,"files":{{"src/u{i}.rs":"{:016x}"}}}}"#, i);
        store.put_manifest(&mroot, mbody.as_bytes()).unwrap();
        let sk1 = format!("11{i:062x}");
        let sk2 = format!("22{i:062x}");
        let env1 = format!(r#"{{"payload":"e30=","manifest":"{mroot}","v":1}}"#);
        let env2 = format!(r#"{{"payload":"e30=","manifest":"{mroot}","v":2}}"#);
        let target = format!("src/u{i}.rs");
        store.put(&target, SIGNER, &sk1, env1.as_bytes()).unwrap();
        store.put(&target, SIGNER, &sk2, env2.as_bytes()).unwrap();
    }

    let push1 = store.push(Some("origin")).unwrap();
    assert_eq!(push1.status, PushStatus::Pushed);
    assert_clean_wal_and_fsck(&work, &bare);

    // After initial root push: `vci_cover` MUST match `refs/meta/local/main`,
    // while `vci_complete` remains unset until a fetch verifies ODB trees.
    let local_tip = git(&work, &["rev-parse", "refs/meta/local/main"]);
    {
        let db = rusqlite::Connection::open_with_flags(
            work.join(".git/git-meta.sqlite"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let covered: Option<String> = db
            .query_row("SELECT local FROM vci_cover LIMIT 1", [], |r| r.get(0))
            .ok();
        assert_eq!(
            covered.as_deref(),
            Some(local_tip.as_str()),
            "initial push should record vci_cover so post-prune push skips full cover"
        );
        let complete_count: i64 = db
            .query_row("SELECT count(*) FROM vci_complete", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            complete_count, 0,
            "initial push must not prematurely mark vci_complete"
        );
    }

    // Clone a peer, fetch, delete half the attestations on BOTH peer and work,
    // push peer first (remote diverges), then push work.
    let peer = tmp.path().join("peer");
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            peer.to_str().unwrap(),
        ],
    );
    git(&peer, &["config", "user.name", "peer"]);
    git(&peer, &["config", "user.email", "peer@example.com"]);
    let peer_repo = open_repo(&peer);
    let peer_store = AttestStore::new(&peer_repo);
    peer_store.fetch(Some("origin")).unwrap();

    // Remove the v1 attestations on peer and push.
    let peer_all = peer_store.list(None).unwrap();
    let peer_doomed: Vec<_> = peer_all
        .into_iter()
        .filter(|e| e.storage_key.starts_with("11"))
        .collect();
    assert_eq!(peer_doomed.len(), 60);
    for e in &peer_doomed {
        peer_store.remove(e).unwrap();
    }
    assert_eq!(
        peer_store.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert_clean_wal_and_fsck(&peer, &bare);

    // Also remove the v1 attestations on work and push (diverged post-prune push!).
    let work_all = store.list(None).unwrap();
    let work_doomed: Vec<_> = work_all
        .into_iter()
        .filter(|e| e.storage_key.starts_with("11"))
        .collect();
    assert_eq!(work_doomed.len(), 60);
    for e in &work_doomed {
        store.remove(e).unwrap();
    }
    let push2 = store.push(Some("origin")).unwrap();
    assert_eq!(push2.status, PushStatus::Pushed);
    assert_clean_wal_and_fsck(&work, &bare);

    // Verify all 60 v2 attestations survived and all v1 attestations are gone.
    let remaining = store.list(None).unwrap();
    assert_eq!(remaining.len(), 60);
    assert!(remaining.iter().all(|e| e.storage_key.starts_with("22")));
}

#[test]
fn cold_fetch_staged_16k_page_size_interoperates_with_push_prune_and_session() {
    let tmp = tempfile::tempdir().unwrap();
    let (work, bare) = seed_world(tmp.path());
    let repo = open_repo(&work);
    let store = AttestStore::new(&repo);

    // Seed 150 units (300 rows >= 256 threshold) so cold fetch builds its staged
    // SQLite DB with `PRAGMA page_size = 16384`.
    for i in 1u32..=150 {
        let mroot = hex64(i);
        let mbody = format!(r#"{{"v":2,"files":{{"src/f{i}.rs":"{:016x}"}}}}"#, i);
        store.put_manifest(&mroot, mbody.as_bytes()).unwrap();
        let sk = format!("33{i:062x}");
        let env = format!(r#"{{"payload":"e30=","manifest":"{mroot}","v":1}}"#);
        store
            .put(&format!("src/f{i}.rs"), SIGNER, &sk, env.as_bytes())
            .unwrap();
    }
    assert_eq!(
        store.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert_clean_wal_and_fsck(&work, &bare);

    // Cold clone fetches all 300 rows through the staged build path.
    let cold = tmp.path().join("cold");
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            cold.to_str().unwrap(),
        ],
    );
    git(&cold, &["config", "user.name", "cold"]);
    git(&cold, &["config", "user.email", "cold@example.com"]);
    let cold_repo = open_repo(&cold);
    let cold_store = AttestStore::new(&cold_repo);
    cold_store.fetch(Some("origin")).unwrap();
    assert_clean_wal_and_fsck(&cold, &bare);

    {
        let db = rusqlite::Connection::open_with_flags(
            cold.join(".git/git-meta.sqlite"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let page_size: i64 = db.query_row("PRAGMA page_size", [], |r| r.get(0)).unwrap();
        assert_eq!(
            page_size, 16384,
            "cold staged fetch with >=256 rows should use 16 KiB SQLite pages"
        );
    }

    // Verify full interoperability: read, delete, write new attestation, and push
    // from the 16 KiB-page SQLite DB back to bare.
    let fetched = cold_store.list(None).unwrap();
    assert_eq!(fetched.len(), 150);
    for entry in fetched.iter().take(30) {
        cold_store.remove(entry).unwrap();
    }
    let extra_mroot = hex64(999);
    cold_store
        .put_manifest(&extra_mroot, br#"{"v":2,"files":{"src/extra.rs":"01"}}"#)
        .unwrap();
    cold_store
        .put(
            "src/extra.rs",
            SIGNER,
            &format!("44{:062x}", 999u32),
            format!(r#"{{"payload":"e30=","manifest":"{extra_mroot}","v":1}}"#).as_bytes(),
        )
        .unwrap();
    assert_eq!(
        cold_store.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert_clean_wal_and_fsck(&cold, &bare);
    assert_eq!(cold_store.list(None).unwrap().len(), 121);
}

#[test]
fn rebuildable_marker_checkpoint_handles_prior_wal_and_preserves_zero_wal() {
    let tmp = tempfile::tempdir().unwrap();
    let (work, bare) = seed_world(tmp.path());
    let repo = open_repo(&work);
    let store = AttestStore::new(&repo);

    for i in 1u32..=10 {
        let mroot = hex64(i);
        store
            .put_manifest(
                &mroot,
                format!(r#"{{"v":2,"files":{{"src/w{i}.rs":"{i:016x}"}}}}"#).as_bytes(),
            )
            .unwrap();
        store
            .put(
                &format!("src/w{i}.rs"),
                SIGNER,
                &format!("55{i:062x}"),
                format!(r#"{{"payload":"e30=","manifest":"{mroot}","v":1}}"#).as_bytes(),
            )
            .unwrap();
    }

    // Leave uncheckpointed frames in `-wal` (holding a read-only connection
    // across the writer's close prevents SQLite's last-connection auto-checkpoint,
    // and closing a read-only connection never checkpoints either) so
    // `record_post_serialize_meta` must detect the non-empty WAL and take the
    // full durable checkpoint path.
    {
        let db_ro = rusqlite::Connection::open_with_flags(
            work.join(".git/git-meta.sqlite"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let _: i64 = db_ro
            .query_row("SELECT count(*) FROM metadata", [], |r| r.get(0))
            .unwrap();
        {
            let db = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
            db.execute_batch("PRAGMA wal_autocheckpoint = 0;").unwrap();
            db.execute(
                "INSERT OR REPLACE INTO sync_state (id, last_materialized) VALUES (1, NULL)",
                [],
            )
            .unwrap();
        }
        drop(db_ro);
    }
    let wal_before = std::fs::metadata(work.join(".git/git-meta.sqlite-wal"))
        .map(|m| m.len())
        .unwrap_or(0);
    assert!(
        wal_before > 0,
        "test setup must leave non-empty WAL frames before push"
    );

    assert_eq!(
        store.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert_clean_wal_and_fsck(&work, &bare);
    assert_eq!(store.list(None).unwrap().len(), 10);
}
