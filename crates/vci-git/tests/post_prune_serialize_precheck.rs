//! Integration tests for Target #1 (`vci-git` in-process post-prune
//! serialization, changed-subtree `push.pre_check`, and lean R1 hydration).

use std::path::Path;
use std::process::Command;

use base64::Engine as _;
use camino::Utf8Path;
use vci_core::ObjectKind;
use vci_git::{AttestStore, KeyHint, PushStatus, Repo};

const S1: &str = "0123456789abcdef";
const S2: &str = "fedcba9876543210";

fn hex64(b: u8) -> String {
    format!("{b:02x}").repeat(32)
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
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

fn fsck(dir: &Path) {
    git(dir, &["fsck", "--full", "--no-dangling"]);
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

fn dsse_env(tag: &str, manifest_ref: Option<&str>) -> Vec<u8> {
    let pred = match manifest_ref {
        Some(r) => serde_json::json!({ "manifestRef": r, "tag": tag }),
        None => serde_json::json!({ "manifestRef": serde_json::Value::Null, "tag": tag }),
    };
    let st = serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [],
        "predicateType": "https://vci.dev/attestation/v1",
        "predicate": pred,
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

fn assert_no_scratch_dirs(work: &Path) {
    let git_dir = work.join(".git");
    for entry in std::fs::read_dir(&git_dir).unwrap().flatten() {
        let name = entry.file_name();
        assert!(
            !name.to_string_lossy().starts_with("vci-serialize-"),
            "unexpected scratch dir left in .git: {:?}",
            name
        );
    }
}

fn assert_wal_zero_and_integrity_ok(work: &Path) {
    let db_path = work.join(".git/git-meta.sqlite");
    let wal_path = work.join(".git/git-meta.sqlite-wal");
    let wal_len = std::fs::metadata(&wal_path).map_or(0, |m| m.len());
    assert_eq!(wal_len, 0, "WAL must be 0 B after push");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
}

#[test]
fn post_prune_serialize_null_last_materialized_preserves_parity_and_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    seed_repo(&bare, &work);

    let r = open_repo(&work);
    let s = AttestStore::new(&r);
    let m1 = hex64(0xa1);
    s.put_manifest(&m1, br#"{"files":{"a.txt":"1"}}"#).unwrap();
    let mut envs_to_remove = Vec::new();
    for i in 0..12u8 {
        let unit = format!("crates/u{i:02}/src/lib.rs");
        let e_old = s
            .put_hinted(
                &unit,
                S1,
                &hex64(i + 1),
                Some(&KeyHint {
                    issued: 1000,
                    tree: Some("1111111111111111".to_owned()),
                }),
                &dsse_env("old", Some(&m1)),
            )
            .unwrap();
        s.put_hinted(
            &unit,
            S1,
            &hex64(i + 50),
            Some(&KeyHint {
                issued: 2000,
                tree: Some("2222222222222222".to_owned()),
            }),
            &dsse_env("new", Some(&m1)),
        )
        .unwrap();
        envs_to_remove.push(e_old);
    }
    assert_eq!(s.push(Some("origin")).unwrap().status, PushStatus::Pushed);

    // Prune the 12 superseded attestations, then clear `last_materialized` to
    // force the `prev.is_some() && last_materialized == NULL` in-process diff path.
    assert_eq!(s.remove_envelopes(envs_to_remove).unwrap().len(), 12);

    let db_path = work.join(".git/git-meta.sqlite");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE sync_state SET last_materialized = NULL WHERE id = 1",
            [],
        )
        .unwrap();
    }

    assert_eq!(s.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    assert_no_scratch_dirs(&work);
    fsck(&bare);
    fsck(&work);

    // Verify a fresh clone sees exactly the 12 surviving attestations and the manifest.
    let verify = tmp.path().join("verify");
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--filter=blob:none",
            bare.to_str().unwrap(),
            verify.to_str().unwrap(),
        ],
    );
    let rv = open_repo(&verify);
    let sv = AttestStore::new(&rv);
    assert!(sv.fetch(Some("origin")).unwrap().found);
    let all = sv.list(None).unwrap();
    assert_eq!(
        all.len(),
        12,
        "only the 12 newer attestations should remain"
    );
    assert!(sv.manifests().unwrap().contains(&m1));
    drop(r);
    assert_wal_zero_and_integrity_ok(&work);
}

#[test]
fn post_prune_serialize_dropped_tombstone_in_log_succeeds_and_unrecorded_drop_refuses() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    seed_repo(&bare, &work);

    let r = open_repo(&work);
    let s = AttestStore::new(&r);
    let k1 = s
        .put("src/a.rs", S1, &hex64(1), &dsse_env("a", None))
        .unwrap();
    let k2 = s
        .put("src/b.rs", S1, &hex64(2), &dsse_env("b", None))
        .unwrap();
    let k3 = s
        .put("src/c.rs", S1, &hex64(3), &dsse_env("c", None))
        .unwrap();
    assert_eq!(s.push(Some("origin")).unwrap().status, PushStatus::Pushed);

    // Delete `k1` with a tombstone and push so `k1` is absent from `prev`'s tree.
    assert!(s.remove(&k1).unwrap());
    assert_eq!(s.push(Some("origin")).unwrap().status, PushStatus::Pushed);

    // Now drop `k1`'s tombstone while leaving an `rm` entry for `k1` in `metadata_log`
    // after `last_materialized` alongside a normal delete of `k2`.
    // Because `k1`'s value path is ALREADY absent in `prev`, in-process
    // serialization must succeed cleanly without falling back or refusing.
    assert!(s.remove(&k2).unwrap());
    {
        let conn = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
        let lm: i64 = conn
            .query_row(
                "SELECT COALESCE(last_materialized, 0) FROM sync_state",
                [],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute(
            "DELETE FROM tombstones WHERE tombstone_type = 'metadata' AND target_value = 'src/a.rs' AND key = ?1",
            [&k1.key],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO metadata_log (target_type, target_value, key, value, value_type, operation, email, timestamp) \
             VALUES ('path', 'src/a.rs', ?1, '', '', 'rm', 'test@example.com', ?2)",
            rusqlite::params![&k1.key, lm + 1],
        )
        .unwrap();
    }
    assert_eq!(s.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    assert_no_scratch_dirs(&work);
    fsck(&bare);
    assert_eq!(s.list(None).unwrap().len(), 1);

    // Conversely, deleting `k3` directly from SQLite WITHOUT a tombstone while
    // `k3` still exists in `prev`'s tree must NEVER drop `k3` from the remote
    // (`cover` restores it and no value is lost).
    {
        let conn = rusqlite::Connection::open(work.join(".git/git-meta.sqlite")).unwrap();
        let lm: i64 = conn
            .query_row(
                "SELECT COALESCE(last_materialized, 0) FROM sync_state",
                [],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute(
            "DELETE FROM metadata WHERE target_type = 'path' AND target_value = 'src/c.rs' AND key = ?1",
            [&k3.key],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO metadata_log (target_type, target_value, key, value, value_type, operation, email, timestamp) \
             VALUES ('path', 'src/c.rs', ?1, '', '', 'rm', 'test@example.com', ?2)",
            rusqlite::params![&k3.key, lm + 1],
        )
        .unwrap();
    }
    let out = s.push(Some("origin")).unwrap();
    assert!(
        out.notes.iter().any(|n| n.contains("restored 1 entry")),
        "expected cover to restore unrecorded drop, got: {:?}",
        out.notes
    );
    assert_eq!(s.list(None).unwrap().len(), 1);
}

#[test]
fn post_prune_serialize_preserves_promised_rows_with_null_last_materialized() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let writer = tmp.path().join("writer");
    seed_repo(&bare, &writer);

    let rw = open_repo(&writer);
    let sw = AttestStore::new(&rw);
    let _ka = sw
        .put("src/a.rs", S1, &hex64(1), &dsse_env("a", None))
        .unwrap();
    let kb = sw
        .put("src/b.rs", S1, &hex64(2), &dsse_env("b", None))
        .unwrap();
    let _kc = sw
        .put("src/c.rs", S1, &hex64(3), &dsse_env("c", None))
        .unwrap();
    assert_eq!(sw.push(Some("origin")).unwrap().status, PushStatus::Pushed);

    // Lazy clone fetches metadata only (a, b, c all `is_promised = 1`).
    let lazy = tmp.path().join("lazy");
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--filter=blob:none",
            bare.to_str().unwrap(),
            lazy.to_str().unwrap(),
        ],
    );
    git(&lazy, &["config", "user.name", "Test"]);
    git(&lazy, &["config", "user.email", "test@example.com"]);
    let rl = open_repo(&lazy);
    let sl = AttestStore::new(&rl);
    assert!(sl.fetch(Some("origin")).unwrap().found);

    // Remove `b` while `a` and `c` stay `is_promised = 1`, and force `last_materialized = NULL`.
    assert!(sl.remove(&kb).unwrap());
    {
        let conn = rusqlite::Connection::open(lazy.join(".git/git-meta.sqlite")).unwrap();
        conn.execute(
            "UPDATE sync_state SET last_materialized = NULL WHERE id = 1",
            [],
        )
        .unwrap();
    }
    assert_eq!(sl.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    assert_no_scratch_dirs(&lazy);
    fsck(&bare);

    // Writer fetches and sees `a` and `c` preserved intact while `b` is gone.
    assert!(sw.fetch(Some("origin")).unwrap().found);
    let remaining: Vec<String> = sw
        .list(None)
        .unwrap()
        .into_iter()
        .map(|e| e.target)
        .collect();
    assert_eq!(remaining, vec!["path:src/a.rs", "path:src/c.rs"]);
}

#[test]
fn subtree_diff_pre_check_handles_first_push_lost_value_restore_and_rewrite() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    seed_repo(&bare, &work);

    let r = open_repo(&work);
    let s = AttestStore::new(&r);
    s.put("src/a.rs", S1, &hex64(1), &dsse_env("a", None))
        .unwrap();
    s.put("src/b.rs", S1, &hex64(2), &dsse_env("b", None))
        .unwrap();

    // 1. First push (`tip == None`): `all_commit_tree_objects_present` bypasses
    // full `snapshot_keys`, leaving snapshot cache untouched.
    assert_eq!(s.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    assert_eq!(
        vci_git::meta::snapshot_cache_len_for_test(Utf8Path::from_path(&work).unwrap()),
        0,
        "first push must bypass full snapshot_keys when all tree objects are present"
    );
    fsck(&bare);

    // 2. Simulate a lost value in `refs/meta/local/main` (child commit of `tip`
    // that removed `src/a.rs`'s subtree without any deletion record in SQLite).
    // `subtree_diff_push_pre_check` must detect the lost value via changed-subtree
    // diff, restore it from `tip`'s blob OID, and push cleanly with a note.
    let tip = git(&work, &["rev-parse", "refs/meta/local/main"]);
    let empty_tree = git(&work, &["mktree"]);
    // Build a child commit whose tree drops everything on `refs/meta/local/main`.
    let damaged = git(
        &work,
        &[
            "commit-tree",
            &empty_tree,
            "-p",
            &tip,
            "-m",
            "simulate lost values",
        ],
    );
    git(
        &work,
        &["update-ref", "refs/meta/local/main", &damaged, &tip],
    );
    // Add one new key so the push has a change to publish after restoring lost values.
    s.put("src/c.rs", S1, &hex64(3), &dsse_env("c", None))
        .unwrap();
    let pushed = s.push(Some("origin")).unwrap();
    assert_eq!(pushed.status, PushStatus::Pushed);
    assert!(
        pushed
            .notes
            .iter()
            .any(|n| n.contains("put back") || n.contains("restored")),
        "expected lost-value restoration note, got: {:?}",
        pushed.notes
    );
    fsck(&bare);

    // Verify all 3 values (`a`, `b`, `c`) exist on the remote.
    let verify = tmp.path().join("verify");
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            bare.to_str().unwrap(),
            verify.to_str().unwrap(),
        ],
    );
    let rv = open_repo(&verify);
    let sv = AttestStore::new(&rv);
    assert!(sv.fetch(Some("origin")).unwrap().found);
    assert_eq!(sv.list(None).unwrap().len(), 3);

    // 3. History rewrite push (`rewrite_now == true`): exercises `subtree_diff_push_pre_check`'s
    // rewrite branch and produces a valid parentless commit passing `git fsck`.
    s.put("src/d.rs", S1, &hex64(4), &dsse_env("d", None))
        .unwrap();
    let rew = s.push_rewriting_history(Some("origin")).unwrap();
    assert_eq!(rew.status, PushStatus::Pushed);
    fsck(&bare);
    let parent_line = git(
        &bare,
        &["rev-list", "--parents", "-n", "1", "refs/meta/main"],
    );
    assert_eq!(
        parent_line.split_whitespace().count(),
        1,
        "rewritten commit must have 0 parents: {parent_line}"
    );
}

#[test]
fn lean_r1_hydration_over_20_units_and_r2_ro_noop() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    seed_repo(&bare, &work);

    let rw = open_repo(&work);
    let sw = AttestStore::new(&rw);
    let m1 = hex64(0xc1);
    let m2 = hex64(0xc2);
    sw.put_manifest(&m1, br#"{"files":{"x.rs":"1"}}"#).unwrap();
    sw.put_manifest(&m2, br#"{"files":{"y.rs":"2"}}"#).unwrap();
    let obj_id = hex64(0xd1);
    sw.put_objects(&[(ObjectKind::Hdr, obj_id.clone(), "aGVsbG8=".to_owned())])
        .unwrap();

    // Seed 24 units (> 16, exercising indexed `choose_candidates_bulk <= 64`,
    // targeted `value_blob_ids <= 250`, and single-pass `hydrate_with_beside_local`).
    let mut unit_ids = Vec::new();
    for i in 0..24u8 {
        let u = format!("crates/mod{i:02}/src/lib.rs");
        sw.put_hinted(
            &u,
            S1,
            &hex64(i + 1),
            Some(&KeyHint {
                issued: 500,
                tree: Some("1111111111111111".to_owned()),
            }),
            &dsse_env("older", Some(&m1)),
        )
        .unwrap();
        sw.put_hinted(
            &u,
            S2,
            &hex64(i + 100),
            Some(&KeyHint {
                issued: 900,
                tree: Some("2222222222222222".to_owned()),
            }),
            &dsse_env("newer", Some(&m2)),
        )
        .unwrap();
        unit_ids.push(u);
    }
    assert_eq!(sw.push(Some("origin")).unwrap().status, PushStatus::Pushed);

    let consumer = tmp.path().join("consumer");
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--filter=blob:none",
            bare.to_str().unwrap(),
            consumer.to_str().unwrap(),
        ],
    );
    let rc = open_repo(&consumer);
    let sc = AttestStore::new(&rc);
    assert!(sc.fetch(Some("origin")).unwrap().found);
    let pf = sc.prefetch_ahead().unwrap();
    assert!(pf.error.is_none(), "{pf:?}");

    let u_refs: Vec<&str> = unit_ids.iter().map(String::as_str).collect();
    // R1 selects only the newer (issued == 900) envelopes across all 24 units.
    let h1 = sc
        .hydrate_units_choosing(u_refs.iter().copied(), |c| {
            c.iter()
                .enumerate()
                .filter(|(_, e)| e.issued == Some(900))
                .map(|(i, _)| i)
                .collect()
        })
        .unwrap();
    assert_eq!(
        (h1.resolved, h1.unresolved, h1.fetched),
        (24, 0, 0),
        "{h1:?}"
    );

    let db_path = consumer.join(".git/git-meta.sqlite");
    let wal_path = consumer.join(".git/git-meta.sqlite-wal");
    let read_stamp = || -> (u32, u64) {
        let mut buf = [0u8; 28];
        use std::io::Read as _;
        std::fs::File::open(&db_path)
            .unwrap()
            .read_exact(&mut buf)
            .unwrap();
        let cc = u32::from_be_bytes(buf[24..28].try_into().unwrap());
        let wal_len = std::fs::metadata(&wal_path).map_or(0, |m| m.len());
        (cc, wal_len)
    };
    let stamp_before_r2 = read_stamp();

    // R2 selects the older (issued == 500) envelopes across all 24 units:
    // must hit the single-commit RO fast path with zero RW SQLite commits!
    let h2 = sc
        .hydrate_units_choosing(u_refs.iter().copied(), |c| {
            c.iter()
                .enumerate()
                .filter(|(_, e)| e.issued == Some(500))
                .map(|(i, _)| i)
                .collect()
        })
        .unwrap();
    assert_eq!(
        (h2.resolved, h2.unresolved, h2.fetched),
        (0, 0, 0),
        "{h2:?}"
    );
    assert_eq!(
        read_stamp(),
        stamp_before_r2,
        "R2 must remain a zero-write RO fast path across 24 units"
    );
}
