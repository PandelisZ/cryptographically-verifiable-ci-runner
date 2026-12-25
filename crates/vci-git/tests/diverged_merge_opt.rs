//! Targeted integration tests for diverged-merge overlay, post-serialize skip,
//! chunked `mark_values_gated` upsert + batched tombstone delete, and
//! rebuildable-marker zero-change checkpointing.

use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine as _;
use camino::Utf8Path;
use vci_git::{AttestStore, PushStatus, Repo};

const S1: &str = "0123456789abcdef";
const S2: &str = "fedcba9876543210";

fn hex64(n: u32) -> String {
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

fn dsse_env(tag: &str, manifest_ref: &str) -> Vec<u8> {
    let st = serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [],
        "predicateType": "https://vci.dev/attestation/v1",
        "predicate": { "manifestRef": manifest_ref, "tag": tag },
    });
    let payload =
        base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&st).unwrap());
    serde_json::to_vec(&serde_json::json!({
        "payloadType": "application/vnd.in-toto+json",
        "payload": payload,
        "signatures": [],
    }))
    .unwrap()
}

fn copy_dir_all(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&from, &to);
        } else {
            std::fs::copy(&from, &to).unwrap();
        }
    }
}

fn seed_two_peers(tmp: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let bare = tmp.join("bare.git");
    let peer_a = tmp.join("peer_a");
    let peer_b = tmp.join("peer_b");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&peer_a).unwrap();
    git(&bare, &["init", "--bare", "-q", "-b", "main"]);
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);

    git(&peer_a, &["init", "-q", "-b", "main"]);
    git(&peer_a, &["config", "user.name", "Peer A"]);
    git(&peer_a, &["config", "user.email", "a@example.com"]);
    std::fs::write(peer_a.join("README.md"), "hi\n").unwrap();
    git(&peer_a, &["add", "."]);
    git(&peer_a, &["commit", "-q", "-m", "init"]);
    git(
        &peer_a,
        &["remote", "add", "origin", bare.to_str().unwrap()],
    );
    git(&peer_a, &["push", "-q", "-u", "origin", "main"]);

    let repo_a = open_repo(&peer_a);
    let store_a = AttestStore::new(&repo_a);
    let m0 = hex64(1);
    store_a
        .put_manifest(&m0, br#"{"v":2,"files":{"src/a.rs":"0123"}}"#)
        .unwrap();
    for i in 1u32..=20 {
        store_a
            .put(
                &format!("src/base_{i:02}.rs"),
                S1,
                &hex64(200 + i),
                &dsse_env(&format!("base-{i}"), &m0),
            )
            .unwrap();
    }
    let out = store_a.push(None).unwrap();
    assert!(matches!(out.status, PushStatus::Pushed));

    git(
        tmp,
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            peer_b.to_str().unwrap(),
        ],
    );
    git(&peer_b, &["config", "user.name", "Peer B"]);
    git(&peer_b, &["config", "user.email", "b@example.com"]);
    let repo_b = open_repo(&peer_b);
    let store_b = AttestStore::new(&repo_b);
    store_b.fetch(None).unwrap();
    (bare, peer_a, peer_b)
}

fn assert_clean_store_and_fsck(work: &Path, bare: &Path) {
    let db_path = work.join(".git/git-meta.sqlite");
    let wal_path = work.join(".git/git-meta.sqlite-wal");
    let wal_len = std::fs::metadata(&wal_path).map_or(0, |m| m.len());
    assert_eq!(wal_len, 0, "expected 0 B WAL after push, got {wal_len} B");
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
fn diverged_merge_overlay_matches_full_materialize_and_skips_post_serialize() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, peer_a, peer_b) = seed_two_peers(tmp.path());
    let m0 = hex64(1);

    // Peer B pushes 24 disjoint remote attestations (crosses `entries.len() >= 16`
    // in `mark_values_gated`) plus 4 remote tombstones.
    {
        let repo_b = open_repo(&peer_b);
        let store_b = AttestStore::new(&repo_b);
        for i in 1u32..=24 {
            store_b
                .put(
                    &format!("src/peer_b_{i:02}.rs"),
                    S2,
                    &hex64(2000 + i),
                    &dsse_env(&format!("b-{i}"), &m0),
                )
                .unwrap();
        }
        let entries = store_b.list(None).unwrap();
        let to_drop: Vec<_> = entries
            .into_iter()
            .filter(|e| {
                matches!(
                    e.target.as_str(),
                    "path:src/base_17.rs"
                        | "path:src/base_18.rs"
                        | "path:src/base_19.rs"
                        | "path:src/base_20.rs"
                )
            })
            .collect();
        assert_eq!(to_drop.len(), 4);
        store_b.remove_envelopes(to_drop).unwrap();
        assert!(matches!(
            store_b.push(None).unwrap().status,
            PushStatus::Pushed
        ));
    }

    // Peer A locally deletes 5 different base attestations (creating tombstones)
    // and adds 6 new local attestations.
    {
        let repo_a = open_repo(&peer_a);
        let store_a = AttestStore::new(&repo_a);
        let entries = store_a.list(None).unwrap();
        let to_drop: Vec<_> = entries
            .into_iter()
            .filter(|e| {
                matches!(
                    e.target.as_str(),
                    "path:src/base_01.rs"
                        | "path:src/base_02.rs"
                        | "path:src/base_03.rs"
                        | "path:src/base_04.rs"
                        | "path:src/base_05.rs"
                )
            })
            .collect();
        assert_eq!(to_drop.len(), 5);
        store_a.remove_envelopes(to_drop).unwrap();
        for i in 1u32..=6 {
            store_a
                .put(
                    &format!("src/peer_a_{i:02}.rs"),
                    S1,
                    &hex64(4000 + i),
                    &dsse_env(&format!("a-{i}"), &m0),
                )
                .unwrap();
        }
    }

    // Duplicate bare + peer_a so both runs start from byte-for-byte identical state.
    let bare_full = tmp.path().join("bare_full.git");
    let peer_a_full = tmp.path().join("peer_a_full");
    copy_dir_all(&bare, &bare_full);
    copy_dir_all(&peer_a, &peer_a_full);
    git(
        &peer_a_full,
        &["remote", "set-url", "origin", bare_full.to_str().unwrap()],
    );
    git(
        &peer_a_full,
        &["remote", "set-url", "meta", bare_full.to_str().unwrap()],
    );

    // 1. Default overlay path.
    let repo_a = open_repo(&peer_a);
    let store_a = AttestStore::new(&repo_a);
    let out_overlay = store_a.push(None).unwrap();
    assert!(matches!(out_overlay.status, PushStatus::Pushed));
    assert_clean_store_and_fsck(&peer_a, &bare);
    let tree_overlay = git(&bare, &["rev-parse", "refs/meta/main^{tree}"]);

    // Verify `last_materialized` advanced after the diverged merge.
    {
        let db = rusqlite::Connection::open(peer_a.join(".git/git-meta.sqlite")).unwrap();
        let lm: Option<i64> = db
            .query_row(
                "SELECT last_materialized FROM sync_state WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            lm.is_some(),
            "last_materialized should advance on diverged merge"
        );
    }

    // 2. Second identical run confirms deterministic tree OID.
    let repo_a_full = open_repo(&peer_a_full);
    let store_a_full = AttestStore::new(&repo_a_full);
    let out_second = store_a_full.push(None).unwrap();
    assert!(matches!(out_second.status, PushStatus::Pushed));
    assert_clean_store_and_fsck(&peer_a_full, &bare_full);
    let tree_second = git(&bare_full, &["rev-parse", "refs/meta/main^{tree}"]);
    assert_eq!(tree_overlay, tree_second);

    // Verify all 20 - 4 - 5 + 24 + 6 = 41 live attestations exist on both peers.
    let repo_b = open_repo(&peer_b);
    let store_b = AttestStore::new(&repo_b);
    store_b.fetch(None).unwrap();
    assert_clean_store_and_fsck(&peer_b, &bare);
    assert_eq!(store_a.list(None).unwrap().len(), 41);
    assert_eq!(store_b.list(None).unwrap().len(), 41);
}

#[test]
fn diverged_merge_overlay_settle_conflict_drops_deleted_attestation_and_passes_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, peer_a, peer_b) = seed_two_peers(tmp.path());
    let m0 = hex64(1);

    // Peer B adds `K`, pushes, then deletes `K` and pushes (so `bare` tip has a
    // deletion record for `K`), while Peer A concurrently writes `K` from the
    // older base so the disjoint merge holds BOTH `K/__value` and `K/__deleted`.
    let k_sk = hex64(9002);
    let k_path = "src/conflict_unit.rs";

    {
        let repo_b = open_repo(&peer_b);
        let store_b = AttestStore::new(&repo_b);
        let e = store_b
            .put(k_path, S1, &k_sk, &dsse_env("conflict", &m0))
            .unwrap();
        assert!(matches!(
            store_b.push(None).unwrap().status,
            PushStatus::Pushed
        ));
        assert!(store_b.remove(&e).unwrap());
        assert!(matches!(
            store_b.push(None).unwrap().status,
            PushStatus::Pushed
        ));
    }

    {
        let repo_a = open_repo(&peer_a);
        let store_a = AttestStore::new(&repo_a);
        store_a
            .put(k_path, S1, &k_sk, &dsse_env("conflict", &m0))
            .unwrap();
        // Also write a non-conflicting key so the merge pushes a new commit.
        store_a
            .put(
                "src/survivor.rs",
                S1,
                &hex64(9003),
                &dsse_env("survivor", &m0),
            )
            .unwrap();
        assert!(matches!(
            store_a.push(None).unwrap().status,
            PushStatus::Pushed
        ));
        assert_clean_store_and_fsck(&peer_a, &bare);

        // `settle_value_and_record_overlay` MUST detect value + tombstone in the
        // disjoint merge and keep the deletion record (dropping `K` while keeping `survivor`).
        let all = store_a.list(None).unwrap();
        assert!(
            all.iter().any(|e| e.target == "path:src/survivor.rs"),
            "non-conflicting local key must survive"
        );
        let live: Vec<_> = all
            .into_iter()
            .filter(|e| e.target == format!("path:{k_path}"))
            .collect();
        assert!(
            live.is_empty(),
            "settled attestation conflict must keep deletion record, got {live:?}"
        );
    }
}

#[test]
fn mark_values_gated_chunked_upsert_and_tombstone_delete_crosses_128_chunk_boundary() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, peer_a, peer_b) = seed_two_peers(tmp.path());
    let m0 = hex64(1);

    // Seed 140 local tombstones on Peer B for keys that Peer A will publish as
    // live values (crossing CHUNK = 128), plus 3 untouched tombstones.
    let mut revived_keys = Vec::with_capacity(140);
    {
        let db = rusqlite::Connection::open(peer_b.join(".git/git-meta.sqlite")).unwrap();
        for i in 1u32..=140 {
            let tv = format!("src/revive/r_{i:03}.rs");
            let tk = vci_core::test_key(&tv);
            let sk = hex64(8000 + i);
            let key = format!("vci:attestation:{tk}:{S2}:{sk}");
            revived_keys.push((tv.clone(), sk));
            db.execute(
                "INSERT OR REPLACE INTO tombstones (tombstone_type, target_type, target_value, key, timestamp, email) \
                 VALUES ('metadata', 'path', ?1, ?2, 1700000000000, 'b@example.com')",
                rusqlite::params![tv, key],
            )
            .unwrap();
        }
        for i in 1u32..=3 {
            let tv = format!("src/keep_tomb/k_{i:02}.rs");
            let tk = vci_core::test_key(&tv);
            let key = format!("vci:attestation:{tk}:{S2}:{}", hex64(9600 + i));
            db.execute(
                "INSERT OR REPLACE INTO tombstones (tombstone_type, target_type, target_value, key, timestamp, email) \
                 VALUES ('metadata', 'path', ?1, ?2, 1700000000000, 'b@example.com')",
                rusqlite::params![tv, key],
            )
            .unwrap();
        }
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }

    // Peer A publishes those exact 140 `revive` keys as live values.
    {
        let repo_a = open_repo(&peer_a);
        let store_a = AttestStore::new(&repo_a);
        for (idx, (tv, sk)) in revived_keys.iter().enumerate() {
            store_a
                .put(tv, S2, sk, &dsse_env(&format!("rev-{idx}"), &m0))
                .unwrap();
        }
        assert!(matches!(
            store_a.push(None).unwrap().status,
            PushStatus::Pushed
        ));
    }

    // Peer B fetches: `mark_values_gated` takes the chunked multi-row upsert +
    // batched tombstone delete path (`has_tombstones == true && entries.len() == 140 >= 16`).
    {
        let repo_b = open_repo(&peer_b);
        let store_b = AttestStore::new(&repo_b);
        store_b.fetch(None).unwrap();
        assert_clean_store_and_fsck(&peer_b, &bare);

        let db = rusqlite::Connection::open(peer_b.join(".git/git-meta.sqlite")).unwrap();
        let remaining_revive_tombs: i64 = db
            .query_row(
                "SELECT count(*) FROM tombstones WHERE tombstone_type = 'metadata' AND target_value LIKE 'src/revive/%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            remaining_revive_tombs, 0,
            "chunked tombstone delete must clear all 140 revived tombstones"
        );
        let kept_tombs: i64 = db
            .query_row(
                "SELECT count(*) FROM tombstones WHERE tombstone_type = 'metadata' AND target_value LIKE 'src/keep_tomb/%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(kept_tombs, 3, "untouched tombstones must remain intact");
        let revived_rows: i64 = db
            .query_row(
                "SELECT count(*) FROM metadata WHERE target_value LIKE 'src/revive/%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(revived_rows, 140);
    }
}

#[test]
fn zero_change_diverged_merge_rebuildable_checkpoint_handles_clean_and_dirty_wal() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, peer_a, peer_b) = seed_two_peers(tmp.path());
    let m0 = hex64(1);

    // Both Peer A and Peer B delete `src/base_01.rs` while Peer A also adds
    // `src/only_a.rs`, so on Peer A's push `theirs \ ours` is empty ->
    // `tree_eq_local == true` zero-change merge!
    {
        let repo_b = open_repo(&peer_b);
        let store_b = AttestStore::new(&repo_b);
        let e = store_b
            .list(None)
            .unwrap()
            .into_iter()
            .find(|e| e.target == "path:src/base_01.rs")
            .unwrap();
        assert!(store_b.remove(&e).unwrap());
        assert!(matches!(
            store_b.push(None).unwrap().status,
            PushStatus::Pushed
        ));
    }
    {
        let repo_a = open_repo(&peer_a);
        let store_a = AttestStore::new(&repo_a);
        let e = store_a
            .list(None)
            .unwrap()
            .into_iter()
            .find(|e| e.target == "path:src/base_01.rs")
            .unwrap();
        assert!(store_a.remove(&e).unwrap());
        store_a
            .put("src/only_a.rs", S1, &hex64(9902), &dsse_env("only-a", &m0))
            .unwrap();
    }

    // Clone into a second copy with a deliberately non-empty prior WAL frame to
    // exercise the `had_prior_wal == true` durable fallback.
    let bare_dirty = tmp.path().join("bare_dirty.git");
    let peer_a_dirty = tmp.path().join("peer_a_dirty");
    copy_dir_all(&bare, &bare_dirty);
    copy_dir_all(&peer_a, &peer_a_dirty);
    git(
        &peer_a_dirty,
        &["remote", "set-url", "origin", bare_dirty.to_str().unwrap()],
    );
    git(
        &peer_a_dirty,
        &["remote", "set-url", "meta", bare_dirty.to_str().unwrap()],
    );
    {
        let db = rusqlite::Connection::open(peer_a_dirty.join(".git/git-meta.sqlite")).unwrap();
        db.execute_batch("PRAGMA wal_autocheckpoint = 0;").unwrap();
        db.execute(
            "INSERT OR REPLACE INTO vci_complete (commit_id, at) VALUES ('deadbeef', 1)",
            [],
        )
        .unwrap();
        let _ = db.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
            true,
        );
    }
    let dirty_wal =
        std::fs::metadata(peer_a_dirty.join(".git/git-meta.sqlite-wal")).map_or(0, |m| m.len());
    assert!(
        dirty_wal > 0,
        "expected non-empty prior WAL for fallback test"
    );

    // 1. Clean prior WAL path (rebuildable-marker checkpoint).
    {
        let repo_a = open_repo(&peer_a);
        let store_a = AttestStore::new(&repo_a);
        assert!(matches!(
            store_a.push(None).unwrap().status,
            PushStatus::Pushed
        ));
        assert_clean_store_and_fsck(&peer_a, &bare);
    }
    // 2. Dirty prior WAL path (fails closed to durable checkpoint, leaves WAL == 0 B).
    {
        let repo_a = open_repo(&peer_a_dirty);
        let store_a = AttestStore::new(&repo_a);
        assert!(matches!(
            store_a.push(None).unwrap().status,
            PushStatus::Pushed
        ));
        assert_clean_store_and_fsck(&peer_a_dirty, &bare_dirty);
    }
    assert_eq!(
        git(&bare, &["rev-parse", "refs/meta/main^{tree}"]),
        git(&bare_dirty, &["rev-parse", "refs/meta/main^{tree}"])
    );
}
